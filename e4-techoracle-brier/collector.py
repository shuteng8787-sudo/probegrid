"""E4 TechOracle Brier: Machine-resolved forward calibration & Glass-Box Wall of Misses.

Creates immutable probability commitments across 3 objectively resolvable technical events:
1. High-EPSS AI CVEs entering CISA KEV within 30 days (reads Plan D D2 snapshot if present).
2. Unclaimed slopsquat-prone packages being claimed within 30 days (reads E2 snapshot).
3. Reachable AI/dev domains deploying /llms.txt within 45 days (reads E3 snapshot).
"""

from __future__ import annotations

import hashlib
import html
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

BASE_DIR = Path(__file__).resolve().parent
CMD_ROOT = BASE_DIR.parent.parent
DATA_DIR = BASE_DIR / "data"
PUBLIC_DIR = BASE_DIR / "public"
LEDGER_FILE = DATA_DIR / "calibration_ledger.jsonl"
LATEST_FILE = DATA_DIR / "techoracle_latest.json"

MAX_LEDGER_ROWS = 2000
SHANGHAI_TZ = timezone(timedelta(hours=8))


def compute_brier_score(pairs: list[tuple[float, int]]) -> float | None:
    if not pairs:
        return None
    return round(sum((p - y) ** 2 for p, y in pairs) / len(pairs), 6)


def _commit_hash(commit_id: str, prob: float, resolve_by: str, rationale: str) -> str:
    return hashlib.sha256(f"{commit_id}|{prob:.4f}|{resolve_by}|{rationale}".encode("utf-8")).hexdigest()[:24]


def _load_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        obj = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def _load_ledger(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = []
    for ln in path.read_text(encoding="utf-8", errors="replace").splitlines():
        s = ln.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
            if isinstance(obj, dict):
                rows.append(obj)
        except Exception:
            continue
    return rows


CLAIMED_PKG_STATES = {"suddenly_claimed_alert", "newly_registered_watch", "established_package", "active_unverified"}
UNADOPTED_LLMS_STATES = {"missing", "fail", "partial"}


def resolve_commitments(
    rows: list[dict[str, Any]],
    today_str: str,
    cve_status_map: dict[str, bool],
    pkg_status_map: dict[str, str],
    domain_status_map: dict[str, str],
) -> tuple[list[dict[str, Any]], int, int]:
    """Resolve due commitments objectively with first-observed pre-deadline hit tracking.

    Fixes both boundary flaws:
    - Hit observed BEFORE deadline and gone ON deadline -> resolves outcome=1 (using `first_observed_hit_date`).
    - Unreachable ON deadline and hit observed AFTER deadline -> NEVER resolves outcome=1; marked
      `unresolvable_missed_deadline_window` and excluded from Brier.
    """
    newly_resolved = 0
    deferred = 0
    out: list[dict[str, Any]] = []
    for r in rows:
        item = dict(r)
        if item.get("resolved_outcome") in (0, 1) or item.get("resolution_status") == "unresolvable_missed_deadline_window":
            out.append(item)
            continue

        kind = item.get("category")
        target = str(item.get("target_key") or "")
        deadline = str(item.get("resolve_by") or "9999-99-99")

        # Observe current state once per run
        obs: int | None = None
        if kind == "cve_to_kev":
            if target in cve_status_map:
                obs = 1 if cve_status_map[target] else 0
        elif kind == "slopsquat_claim":
            st = pkg_status_map.get(target)
            if st in CLAIMED_PKG_STATES:
                obs = 1
            elif st == "unclaimed_vacant":
                obs = 0
        elif kind == "llms_txt_adoption":
            st = domain_status_map.get(target)
            if st == "pass":
                obs = 1
            elif st in UNADOPTED_LLMS_STATES:
                obs = 0

        # Record first positive hit strictly within [date, resolve_by]
        if obs == 1 and today_str <= deadline and not item.get("first_observed_hit_date"):
            item["first_observed_hit_date"] = today_str

        if today_str >= deadline:
            outcome: int | None = None
            status_label: str | None = None
            pre_hit = item.get("first_observed_hit_date")
            if pre_hit and str(pre_hit) <= deadline:
                outcome = 1
                status_label = "resolved"
            elif today_str == deadline:
                if obs in (0, 1):
                    outcome = obs
                    status_label = "resolved"
                else:
                    status_label = "deferred_on_deadline"
                    deferred += 1
            else:
                # Past deadline with NO recorded pre-deadline hit: never back-fill from post-deadline observation!
                status_label = "unresolvable_missed_deadline_window"
                deferred += 1

            if outcome is not None:
                p = float(item["probability"])
                item["resolved_outcome"] = outcome
                item["resolved_at"] = today_str
                item["resolution_status"] = status_label
                item["brier_error"] = round((p - outcome) ** 2, 6)
                newly_resolved += 1
            elif status_label:
                item["resolution_status"] = status_label
        out.append(item)
    return out, newly_resolved, deferred


def generate_candidate_commitments(
    date_str: str,
    today_dt: datetime,
    d2_data: dict[str, Any],
    e2_data: dict[str, Any],
    e3_data: dict[str, Any],
    existing_ids: set[str],
) -> list[dict[str, Any]]:
    new_rows: list[dict[str, Any]] = []
    by_30d = (today_dt + timedelta(days=30)).strftime("%Y-%m-%d")
    by_45d = (today_dt + timedelta(days=45)).strftime("%Y-%m-%d")

    # 1. CVE -> CISA KEV within 30d (up to 6 non-KEV high-EPSS CVEs)
    seen_cves: set[str] = set()
    cve_added = 0
    for adv in d2_data.get("advisories") or []:
        if cve_added >= 6:
            break
        cve = adv.get("cve")
        epss = adv.get("epss")
        if not cve or cve in seen_cves or adv.get("in_cisa_kev") or epss is None:
            continue
        seen_cves.add(cve)
        cid = f"cve_to_kev:{cve}:{date_str[:7]}"
        if cid in existing_ids:
            continue
        # Conservative shrinkage from EPSS toward low 30-day KEV listing base rate
        p = round(max(0.02, min(0.85, float(epss) * 0.45 + 0.02)), 4)
        rat = f"EPSS={float(epss):.3f} shrunk conservatively toward 30d KEV addition base rate."
        new_rows.append({
            "commit_id": cid,
            "date": date_str,
            "category": "cve_to_kev",
            "target_key": cve,
            "question": f"Will {cve} ({adv.get('package')}) be added to CISA KEV by {by_30d}?",
            "probability": p,
            "resolve_by": by_30d,
            "rationale": rat,
            "commitment_sha256": _commit_hash(cid, p, by_30d, rat),
            "resolved_outcome": None,
        })
        existing_ids.add(cid)
        cve_added += 1

    # 2. Vacant slopsquat-prone pkg -> claimed within 30d (up to 6)
    pkg_added = 0
    for pkg in e2_data.get("packages") or []:
        if pkg_added >= 6:
            break
        if pkg.get("status") != "unclaimed_vacant":
            continue
        key = f"{pkg.get('ecosystem')}:{pkg.get('package')}"
        cid = f"slopsquat_claim:{key}:{date_str[:7]}"
        if cid in existing_ids:
            continue
        p = 0.08
        rat = "Base-rate prior for vacant AI-hallucination-prone package registration within 30d."
        new_rows.append({
            "commit_id": cid,
            "date": date_str,
            "category": "slopsquat_claim",
            "target_key": key,
            "question": f"Will vacant package {key} be registered on its registry by {by_30d}?",
            "probability": p,
            "resolve_by": by_30d,
            "rationale": rat,
            "commitment_sha256": _commit_hash(cid, p, by_30d, rat),
            "resolved_outcome": None,
        })
        existing_ids.add(cid)
        pkg_added += 1

    # 3. Missing /llms.txt -> adopted within 45d (up to 6)
    dom_added = 0
    for dom in e3_data.get("domains") or []:
        if dom_added >= 6:
            break
        llms = dom.get("llms_txt") or {}
        if llms.get("status") != "missing":
            continue
        dname = str(dom.get("domain") or "")
        cid = f"llms_txt_adoption:{dname}:{date_str[:7]}"
        if cid in existing_ids:
            continue
        p = 0.12
        rat = "Base-rate prior for major tech/media site publishing valid /llms.txt within 45d."
        new_rows.append({
            "commit_id": cid,
            "date": date_str,
            "category": "llms_txt_adoption",
            "target_key": dname,
            "question": f"Will {dname} pass /llms.txt conformance check by {by_45d}?",
            "probability": p,
            "resolve_by": by_45d,
            "rationale": rat,
            "commitment_sha256": _commit_hash(cid, p, by_45d, rat),
            "resolved_outcome": None,
        })
        existing_ids.add(cid)
        dom_added += 1

    return new_rows


def render_html(payload: dict[str, Any]) -> str:
    s = payload["summary"]
    brier_txt = f"{s['rolling_brier_score']:.4f}" if s["rolling_brier_score"] is not None else "Pending resolutions"
    active_rows = "\n".join(
        f"<tr><td><code>{html.escape(r['category'])}</code></td>"
        f"<td>{html.escape(r['question'][:88])}</td>"
        f"<td class='num'><strong>{r['probability']*100:.1f}%</strong></td>"
        f"<td>{html.escape(r['resolve_by'])}</td>"
        f"<td><code>{html.escape(r['commitment_sha256'][:12])}</code></td></tr>"
        for r in payload["active_commitments"][:40]
    )
    miss_rows = "\n".join(
        f"<tr><td>{html.escape(r['question'][:80])}</td><td class='num'>{r['probability']*100:.1f}%</td>"
        f"<td class='num'>{r['resolved_outcome']}</td><td class='num'>{r['brier_error']:.4f}</td></tr>"
        for r in payload["wall_of_misses"]
    ) or "<tr><td colspan='4' style='color:#8fa3bf'>No resolved forecasts yet — misses will be published transparently here when deadlines arrive.</td></tr>"
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>E4 · TechOracle Brier — Machine-Resolved Calibration Ledger</title>
<style>
  :root {{ color-scheme:dark; --bg:#0b1018; --card:#121926; --line:#233047; --text:#e6edf7; --muted:#8fa3bf; --accent:#38bdf8; }}
  body {{ margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); }}
  .wrap {{ max-width:1120px; margin:0 auto; padding:28px 18px 56px; }}
  a {{ color:var(--accent); text-decoration:none; }}
  .kpi {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin:18px 0 22px; }}
  .box {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:12px 14px; }}
  .box small {{ color:var(--muted); display:block; font-size:12px; }}
  .box strong {{ font-size:1.3rem; }}
  .tbl-wrap {{ overflow-x:auto; background:var(--card); border:1px solid var(--line); border-radius:12px; margin-bottom:24px; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th, td {{ padding:9px 10px; border-bottom:1px solid var(--line); text-align:left; }}
  th {{ color:var(--muted); background:#0f1623; }}
  .num {{ text-align:right; font-variant-numeric:tabular-nums; }}
</style>
</head>
<body>
<div class="wrap">
  <p><a href="../">← ProbeGrid Home</a></p>
  <h1>E4 · TechOracle Brier — Glass-Box Calibration Ledger</h1>
  <p style="color:var(--muted)">Immutable SHA-256 probability commitments resolved automatically by machine telemetry. Generated: {html.escape(payload['generated_at'])}</p>
  <div class="kpi">
    <div class="box"><small>Total Commitments</small><strong>{s['ledger_total']}</strong></div>
    <div class="box"><small>Active Open</small><strong>{s['open_count']}</strong></div>
    <div class="box"><small>Resolved</small><strong>{s['resolved_count']}</strong></div>
    <div class="box"><small>Rolling Brier Score</small><strong>{brier_txt}</strong></div>
  </div>
  <h2>Active Commitments</h2>
  <div class="tbl-wrap"><table>
    <thead><tr><th>Category</th><th>Question</th><th class="num">Prob</th><th>Resolve By</th><th>SHA-256</th></tr></thead>
    <tbody>{active_rows}</tbody>
  </table></div>
  <h2>Wall of Misses (Glass-Box Auditability)</h2>
  <div class="tbl-wrap"><table>
    <thead><tr><th>Question</th><th class="num">Committed</th><th class="num">Outcome</th><th class="num">Brier Error</th></tr></thead>
    <tbody>{miss_rows}</tbody>
  </table></div>
</div>
</body></html>
"""


def main() -> int:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    PUBLIC_DIR.mkdir(parents=True, exist_ok=True)
    now_utc = datetime.now(timezone.utc)
    date_str = now_utc.astimezone(SHANGHAI_TZ).strftime("%Y-%m-%d")

    d2_data = _load_json(CMD_ROOT / "04-SentinelLedger" / "d2-exploit-pulse" / "data" / "exploits_latest.json")
    e2_data = _load_json(BASE_DIR.parent / "e2-slopshield" / "data" / "slopshield_latest.json")
    e3_data = _load_json(BASE_DIR.parent / "e3-agentspec-check" / "data" / "conformance_latest.json")

    cve_status_map: dict[str, bool] = {}
    for a in (d2_data.get("advisories") or []):
        if a.get("cve"):
            cid = str(a["cve"])
            cve_status_map[cid] = cve_status_map.get(cid, False) or bool(a.get("in_cisa_kev"))
    pkg_status_map = {
        f"{p.get('ecosystem')}:{p.get('package')}": str(p.get("status") or "")
        for p in (e2_data.get("packages") or [])
        if p.get("package")
    }
    domain_status_map = {
        str(d.get("domain")): str((d.get("llms_txt") or {}).get("status") or "")
        for d in (e3_data.get("domains") or [])
        if d.get("domain")
    }

    rows = _load_ledger(LEDGER_FILE)
    rows, newly_resolved, deferred_cnt = resolve_commitments(rows, date_str, cve_status_map, pkg_status_map, domain_status_map)
    existing_ids = {str(r.get("commit_id") or "") for r in rows}
    new_rows = generate_candidate_commitments(date_str, now_utc, d2_data, e2_data, e3_data, existing_ids)
    all_rows = (rows + new_rows)[-MAX_LEDGER_ROWS:]

    LEDGER_FILE.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in all_rows) + ("\n" if all_rows else ""), encoding="utf-8")

    resolved = [r for r in all_rows if r.get("resolved_outcome") in (0, 1)]
    open_rows = [r for r in all_rows if r.get("resolved_outcome") not in (0, 1)]
    brier = compute_brier_score([(float(r["probability"]), int(r["resolved_outcome"])) for r in resolved])
    misses = sorted(resolved, key=lambda r: float(r.get("brier_error") or 0.0), reverse=True)[:10]

    summary = {
        "ledger_total": len(all_rows),
        "new_commitments": len(new_rows),
        "open_count": len(open_rows),
        "resolved_count": len(resolved),
        "newly_resolved": newly_resolved,
        "deferred_unresolvable_count": deferred_cnt,
        "rolling_brier_score": brier,
    }
    payload = {
        "generated_at": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "summary": summary,
        "active_commitments": list(reversed(open_rows))[:60],
        "wall_of_misses": misses,
    }
    LATEST_FILE.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    (PUBLIC_DIR / "index.html").write_text(render_html(payload), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
