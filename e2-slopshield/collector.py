"""E2 SlopShield: Anti-slopsquatting & AI-hallucinated package defense radar.

Monitors 50 documented/plausible LLM-hallucinated PyPI & npm package names for
sudden claim flips, newly registered lookalikes, and established clearances.
Also provides CLI pre-install check: `python collector.py --check <pypi|npm> <pkg>`.
"""

from __future__ import annotations

import argparse
import html
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
PUBLIC_DIR = BASE_DIR / "public"
LATEST_FILE = DATA_DIR / "slopshield_latest.json"
ALERTS_FILE = DATA_DIR / "claim_alerts.json"

# 50 documented or high-risk LLM-hallucinated / slopsquat-prone package names
WATCHLIST: list[tuple[str, str]] = [
    # PyPI (25)
    ("pypi", "huggingface-cli"),
    ("pypi", "starlette-reverse-proxy"),
    ("pypi", "fastapi-jwt-helper"),
    ("pypi", "langchain-sqlite-memory"),
    ("pypi", "langchain-mcp-bridge"),
    ("pypi", "openai-streaming-helper"),
    ("pypi", "anthropic-tool-validator"),
    ("pypi", "pydantic-schema-diff"),
    ("pypi", "vllm-health-probe"),
    ("pypi", "litellm-cost-guard"),
    ("pypi", "chromadb-backup-cli"),
    ("pypi", "qdrant-sync-tool"),
    ("pypi", "rag-chunk-evaluator"),
    ("pypi", "mcp-manifest-guard"),
    ("pypi", "agent-sandbox-runner"),
    ("pypi", "torch-kv-compressor"),
    ("pypi", "transformers-prompt-cache"),
    ("pypi", "playwright-stealth-sync"),
    ("pypi", "httpx-retry-guard"),
    ("pypi", "asyncio-rate-shield"),
    ("pypi", "pandas-ai-sanitizer"),
    ("pypi", "flask-cors-middleware-v2"),
    ("pypi", "django-ai-audit-log"),
    ("pypi", "pytest-llm-assert"),
    ("pypi", "fastapi-mcp-router"),
    # npm (25)
    ("npm", "react-codeshift"),
    ("npm", "next-ai-middleware"),
    ("npm", "mcp-schema-lint"),
    ("npm", "mcp-auth-proxy"),
    ("npm", "langchain-agent-guard"),
    ("npm", "openai-token-trimmer"),
    ("npm", "anthropic-cache-helper"),
    ("npm", "zod-openapi-sync"),
    ("npm", "express-llm-limiter"),
    ("npm", "vite-llms-plugin"),
    ("npm", "tailwind-theme-auditor"),
    ("npm", "prisma-vector-migrate"),
    ("npm", "supabase-mcp-bridge"),
    ("npm", "cloudflare-x402-guard"),
    ("npm", "playwright-ai-locator"),
    ("npm", "eslint-plugin-prompt-injection"),
    ("npm", "node-robots-ai-parser"),
    ("npm", "a2a-card-validator"),
    ("npm", "tdmrep-json-checker"),
    ("npm", "agent-skill-scanner"),
    ("npm", "vercel-ai-cost-guard"),
    ("npm", "n8n-node-verifier"),
    ("npm", "fastify-mcp-bridge"),
    ("npm", "hono-agent-auth"),
    ("npm", "bun-mcp-client"),
]


def _make_opener() -> urllib.request.OpenerDirector:
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY")
    if proxy:
        return urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    return urllib.request.build_opener()


def _parse_iso_dt(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        s = raw.replace("Z", "+00:00")
        dt = datetime.fromisoformat(s)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return None


def _extract_metadata(ecosystem: str, payload: dict[str, Any]) -> tuple[datetime | None, int, bool]:
    """Return (first_published_dt, releases_count, has_repo_url)."""
    if ecosystem == "pypi":
        releases = payload.get("releases") or {}
        rel_count = len(releases) if isinstance(releases, dict) else 0
        earliest: datetime | None = None
        if isinstance(releases, dict):
            for files in releases.values():
                if not isinstance(files, list):
                    continue
                for f in files:
                    if not isinstance(f, dict):
                        continue
                    dt = _parse_iso_dt(f.get("upload_time_iso_8601") or f.get("upload_time"))
                    if dt and (earliest is None or dt < earliest):
                        earliest = dt
        info = payload.get("info") or {}
        proj_urls = info.get("project_urls") or {}
        has_repo = bool(info.get("home_page") or (isinstance(proj_urls, dict) and any(proj_urls.values())))
        return earliest, rel_count, has_repo

    # npm
    time_obj = payload.get("time") or {}
    created = _parse_iso_dt(time_obj.get("created") if isinstance(time_obj, dict) else None)
    versions = payload.get("versions") or {}
    rel_count = len(versions) if isinstance(versions, dict) else 0
    repo = payload.get("repository")
    has_repo = bool(repo)
    return created, rel_count, has_repo


def classify_package(
    ecosystem: str,
    name: str,
    status: int | None,
    payload: dict[str, Any] | None,
    prev_status: str | None,
    now_utc: datetime,
) -> dict[str, Any]:
    base = {"ecosystem": ecosystem, "package": name, "http_status": status}
    if status == 404:
        return {**base, "status": "unclaimed_vacant", "age_days": None, "releases_count": 0, "has_repo": False}
    if status != 200 or not isinstance(payload, dict):
        return {**base, "status": "fetch_error", "age_days": None, "releases_count": None, "has_repo": None}

    first_dt, rel_count, has_repo = _extract_metadata(ecosystem, payload)
    age_days = max(0, (now_utc - first_dt).days) if first_dt else None

    if prev_status == "unclaimed_vacant":
        state = "suddenly_claimed_alert"
    elif (age_days is not None and age_days < 30) or (rel_count <= 2 and not has_repo):
        state = "newly_registered_watch"
    elif age_days is not None and age_days >= 180:
        state = "established_package"
    else:
        state = "active_unverified"

    return {
        **base,
        "status": state,
        "age_days": age_days,
        "releases_count": rel_count,
        "has_repo": has_repo,
    }


def probe_package(
    opener: urllib.request.OpenerDirector,
    ecosystem: str,
    name: str,
    prev_status: str | None,
    now_utc: datetime,
) -> dict[str, Any]:
    q = urllib.parse.quote(name, safe="@/")
    url = f"https://pypi.org/pypi/{q}/json" if ecosystem == "pypi" else f"https://registry.npmjs.org/{q}"
    status: int | None = None
    payload: dict[str, Any] | None = None
    req = urllib.request.Request(url, headers={"User-Agent": "ProbeGrid-SlopShield/0.1", "Accept": "application/json"})
    try:
        with opener.open(req, timeout=12) as resp:
            status = getattr(resp, "status", 200)
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as e:
        status = e.code
    except Exception:
        status = None
    return classify_package(ecosystem, name, status, payload, prev_status, now_utc)


def render_html(payload: dict[str, Any]) -> str:
    s = payload["summary"]
    rows = []
    color_map = {
        "suddenly_claimed_alert": "#f87171",
        "newly_registered_watch": "#fbbf24",
        "unclaimed_vacant": "#94a3b8",
        "active_unverified": "#60a5fa",
        "established_package": "#34d399",
        "fetch_error": "#f97316",
    }
    for r in payload["packages"]:
        col = color_map.get(r["status"], "#94a3b8")
        age = f"{r['age_days']}d" if r.get("age_days") is not None else "-"
        rel = str(r["releases_count"]) if r.get("releases_count") is not None else "-"
        repo = "yes" if r.get("has_repo") else ("no" if r.get("has_repo") is False else "-")
        rows.append(
            f"<tr><td><code>{html.escape(r['ecosystem'])}</code></td>"
            f"<td><strong>{html.escape(r['package'])}</strong></td>"
            f"<td><span style='color:{col};font-weight:600'>{html.escape(r['status'])}</span></td>"
            f"<td class='num'>{age}</td><td class='num'>{rel}</td><td>{repo}</td></tr>"
        )
    table_rows = "\n".join(rows)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>E2 · SlopShield — AI Hallucinated Package Defense</title>
<style>
  :root {{ color-scheme:dark; --bg:#0b1018; --card:#121926; --line:#233047; --text:#e6edf7; --muted:#8fa3bf; --accent:#38bdf8; }}
  body {{ margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); }}
  .wrap {{ max-width:1120px; margin:0 auto; padding:28px 18px 56px; }}
  a {{ color:var(--accent); text-decoration:none; }}
  .kpi {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(145px,1fr)); gap:12px; margin:18px 0 22px; }}
  .box {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:12px 14px; }}
  .box small {{ color:var(--muted); display:block; font-size:12px; }}
  .box strong {{ font-size:1.3rem; }}
  .tbl-wrap {{ overflow-x:auto; background:var(--card); border:1px solid var(--line); border-radius:12px; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th, td {{ padding:9px 10px; border-bottom:1px solid var(--line); text-align:left; }}
  th {{ color:var(--muted); background:#0f1623; }}
  .num {{ text-align:right; font-variant-numeric:tabular-nums; }}
</style>
</head>
<body>
<div class="wrap">
  <p><a href="../">← ProbeGrid Home</a></p>
  <h1>E2 · SlopShield — Anti-Slopsquatting Watchlist</h1>
  <p style="color:var(--muted)">Monitors 50 AI-hallucination-prone PyPI &amp; npm names for sudden claim flips and brand-new lookalikes. Pre-install CLI: <code>python collector.py --check pypi &lt;pkg&gt;</code>. Generated: {html.escape(payload['generated_at'])}</p>
  <div class="kpi">
    <div class="box"><small>Packages Watched</small><strong>{s['packages_watched']}</strong></div>
    <div class="box"><small>Claim Flip Alerts</small><strong>{s['suddenly_claimed_alert']}</strong></div>
    <div class="box"><small>New / Watch</small><strong>{s['newly_registered_watch']}</strong></div>
    <div class="box"><small>Unclaimed Vacant</small><strong>{s['unclaimed_vacant']}</strong></div>
    <div class="box"><small>Established Cleared</small><strong>{s['established_package']}</strong></div>
    <div class="box"><small>Fetch Errors</small><strong>{s['fetch_error']}</strong></div>
  </div>
  <div class="tbl-wrap"><table>
    <thead><tr><th>Ecosystem</th><th>Package</th><th>Status</th><th class="num">Age</th><th class="num">Releases</th><th>Repo Link</th></tr></thead>
    <tbody>{table_rows}</tbody>
  </table></div>
</div>
</body></html>
"""


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", nargs=2, metavar=("ECOSYSTEM", "PACKAGE"))
    args = parser.parse_args()
    opener = _make_opener()
    now_utc = datetime.now(timezone.utc)

    if args.check:
        eco, pkg = args.check[0].lower(), args.check[1].strip()
        if eco not in ("pypi", "npm"):
            print(json.dumps({"error": "ecosystem must be pypi or npm"}))
            return 1
        res = probe_package(opener, eco, pkg, None, now_utc)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    PUBLIC_DIR.mkdir(parents=True, exist_ok=True)

    prev_map: dict[str, str] = {}
    if LATEST_FILE.exists():
        try:
            old = json.loads(LATEST_FILE.read_text(encoding="utf-8"))
            for item in old.get("packages") or []:
                prev_map[f"{item.get('ecosystem')}:{item.get('package')}"] = str(item.get("status") or "")
        except Exception:
            prev_map = {}

    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=10) as ex:
        futs = [ex.submit(probe_package, opener, eco, name, prev_map.get(f"{eco}:{name}"), now_utc) for eco, name in WATCHLIST]
        for fut in as_completed(futs):
            results.append(fut.result())

    order = {
        "suddenly_claimed_alert": 0,
        "newly_registered_watch": 1,
        "fetch_error": 2,
        "active_unverified": 3,
        "unclaimed_vacant": 4,
        "established_package": 5,
    }
    results.sort(key=lambda r: (order.get(r["status"], 9), r["ecosystem"], r["package"]))

    existing_alerts: list[dict[str, Any]] = []
    if ALERTS_FILE.exists():
        try:
            loaded = json.loads(ALERTS_FILE.read_text(encoding="utf-8"))
            if isinstance(loaded, list):
                existing_alerts = loaded
        except Exception:
            existing_alerts = []
    now_iso = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    new_alerts = [
        {"detected_at": now_iso, "ecosystem": r["ecosystem"], "package": r["package"], "prev": "unclaimed_vacant", "now": r["status"]}
        for r in results
        if r["status"] == "suddenly_claimed_alert"
    ]
    ALERTS_FILE.write_text(json.dumps((new_alerts + existing_alerts)[:500], ensure_ascii=False, indent=2), encoding="utf-8")

    summary = {
        "packages_watched": len(results),
        "suddenly_claimed_alert": sum(1 for r in results if r["status"] == "suddenly_claimed_alert"),
        "newly_registered_watch": sum(1 for r in results if r["status"] == "newly_registered_watch"),
        "unclaimed_vacant": sum(1 for r in results if r["status"] == "unclaimed_vacant"),
        "active_unverified": sum(1 for r in results if r["status"] == "active_unverified"),
        "established_package": sum(1 for r in results if r["status"] == "established_package"),
        "fetch_error": sum(1 for r in results if r["status"] == "fetch_error"),
    }
    payload = {"generated_at": now_iso, "summary": summary, "packages": results}
    LATEST_FILE.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    (PUBLIC_DIR / "index.html").write_text(render_html(payload), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
