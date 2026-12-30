"""E3 AgentSpec Check Collector: Live conformance matrix & SVG badges for 30 domains."""

from __future__ import annotations

import argparse
import html
import json
import os
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
BADGES_DIR = BASE_DIR / "badges"
PUBLIC_DIR = BASE_DIR / "public"
LATEST_FILE = DATA_DIR / "conformance_latest.json"

sys.path.insert(0, str(BASE_DIR))
import validator  # noqa: E402

DOMAINS = [
    "openai.com", "anthropic.com", "docs.anthropic.com", "huggingface.co", "cursor.com",
    "github.com", "docs.github.com", "developers.cloudflare.com", "docs.stripe.com", "stripe.com",
    "vercel.com", "supabase.com", "linear.app", "notion.so", "figma.com",
    "apify.com", "shopify.com", "cloudflare.com", "developer.mozilla.org", "learn.microsoft.com",
    "arxiv.org", "pypi.org", "npmjs.com", "stackoverflow.com", "reuters.com",
    "bbc.com", "theguardian.com", "techcrunch.com", "wired.com", "modelcontextprotocol.io",
    "perplexity.ai", "mistral.ai", "cohere.com", "deepseek.com", "replit.com",
    "resend.com", "posthog.com", "plausible.io", "neon.tech", "turso.tech",
    "fly.io", "railway.com", "render.com", "clerk.com", "paddle.com",
    "dodopayments.com", "mintlify.com", "readme.com", "langchain.com", "llamaindex.ai",
]


def _make_opener() -> urllib.request.OpenerDirector:
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY")
    if proxy:
        return urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    return urllib.request.build_opener()


def _make_direct_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _fetch(opener: urllib.request.OpenerDirector, url: str, retries: int = 1, timeout: int = 8) -> tuple[int | None, str, str]:
    has_proxy = bool(os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY"))
    openers = [opener, _make_direct_opener()] if has_proxy else [opener]
    retryable_http = {429, 500, 502, 503, 504}
    last_http: tuple[int | None, str, str] | None = None
    for attempt in range(retries + 1):
        for op in openers:
            req = urllib.request.Request(url, headers={"User-Agent": "ProbeGrid-AgentSpec/0.2"})
            try:
                with op.open(req, timeout=timeout) as resp:
                    return getattr(resp, "status", 200), str(resp.headers.get("Content-Type") or ""), resp.read(120_000).decode("utf-8", errors="replace")
            except urllib.error.HTTPError as e:
                code = getattr(e, "code", None)
                hdrs = str((e.headers or {}).get("Content-Type") or "")
                if code not in retryable_http:
                    return code, hdrs, ""
                last_http = (code, hdrs, "")
            except Exception:
                continue
        if attempt < retries:
            time.sleep(0.8 * (attempt + 1))
    return last_http if last_http is not None else (None, "", "")


def build_shields_endpoint(domain: str, llms_st: str, tdm_st: str, a2a_st: str) -> dict[str, Any]:
    """Static Shields.io endpoint JSON (zero dynamic server cost)."""
    passes = sum(1 for x in (llms_st, tdm_st, a2a_st) if x == "pass")
    color = "brightgreen" if passes == 3 else ("blue" if passes == 2 else ("yellow" if passes == 1 else "lightgrey"))
    return {
        "schemaVersion": 1,
        "label": "AgentSpec",
        "message": f"{passes}/3 specs ({domain})",
        "color": color,
    }


def render_badge_svg(domain: str, llms_st: str, tdm_st: str, a2a_st: str) -> str:
    passes = sum(1 for x in (llms_st, tdm_st, a2a_st) if x == "pass")
    color = "#16a34a" if passes == 3 else ("#0284c7" if passes == 2 else ("#ca8a04" if passes == 1 else "#64748b"))
    label = "AgentSpec"
    val = f"{passes}/3 specs"
    lw = len(label) * 7 + 16
    vw = len(val) * 6.8 + 16
    total = lw + vw
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total:.0f}" height="20" role="img" aria-label="{html.escape(domain)}: {val}">'
        f'<rect width="{lw:.0f}" height="20" fill="#1e293b"/>'
        f'<rect x="{lw:.0f}" width="{vw:.0f}" height="20" fill="{color}"/>'
        f'<g fill="#fff" text-anchor="middle" font-family="Verdana,sans-serif" font-size="11">'
        f'<text x="{lw/2:.1f}" y="14">{label}</text>'
        f'<text x="{lw + vw/2:.1f}" y="14">{val}</text>'
        f'</g></svg>'
    )


def scan_domain(opener: urllib.request.OpenerDirector, domain: str) -> dict[str, Any]:
    l_st, l_ct, l_body = _fetch(opener, f"https://{domain}/llms.txt")
    t_st, _, t_body = _fetch(opener, f"https://{domain}/.well-known/tdmrep.json")
    a_st, _, a_body = _fetch(opener, f"https://{domain}/.well-known/agent-card.json")
    if a_st in (404, None):
        a2_st, _, a2_body = _fetch(opener, f"https://{domain}/.well-known/agent.json")
        if a2_st == 200:
            a_st, a_body = a2_st, a2_body

    llms_res = validator.validate_llms_txt(l_st, l_body, l_ct)
    tdm_res = validator.validate_tdmrep(t_st, t_body)
    a2a_res = validator.validate_a2a_agent_card(a_st, a_body)
    passes = sum(1 for r in (llms_res, tdm_res, a2a_res) if r["status"] == "pass")
    return {
        "domain": domain,
        "specs_passed": passes,
        "llms_txt": llms_res,
        "tdmrep": tdm_res,
        "a2a_agent_card": a2a_res,
    }


def render_html(payload: dict[str, Any]) -> str:
    s = payload["summary"]
    rows = []
    def _cell(res: dict[str, Any]) -> str:
        st = res["status"]
        col = {"pass": "#34d399", "partial": "#fbbf24", "fail": "#f87171", "missing": "#64748b", "unreachable": "#94a3b8"}.get(st, "#94a3b8")
        return f"<span style='color:{col};font-weight:600'>{html.escape(st)}</span> ({res['score']})"

    for d in payload["domains"]:
        rows.append(
            f"<tr><td><strong>{html.escape(d['domain'])}</strong></td>"
            f"<td>{_cell(d['llms_txt'])}</td>"
            f"<td>{_cell(d['tdmrep'])}</td>"
            f"<td>{_cell(d['a2a_agent_card'])}</td>"
            f"<td class='num'><strong>{d['specs_passed']}/3</strong></td></tr>"
        )
    table_rows = "\n".join(rows)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>E3 · AgentSpec Check — Protocol Conformance Matrix</title>
<style>
  :root {{ color-scheme:dark; --bg:#0b1018; --card:#121926; --line:#233047; --text:#e6edf7; --muted:#8fa3bf; --accent:#38bdf8; }}
  body {{ margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); }}
  .wrap {{ max-width:1120px; margin:0 auto; padding:28px 18px 56px; }}
  a {{ color:var(--accent); text-decoration:none; }}
  .kpi {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin:18px 0 22px; }}
  .box {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:12px 14px; }}
  .box small {{ color:var(--muted); display:block; font-size:12px; }}
  .box strong {{ font-size:1.3rem; }}
  .tbl-wrap {{ overflow-x:auto; background:var(--card); border:1px solid var(--line); border-radius:12px; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th, td {{ padding:9px 10px; border-bottom:1px solid var(--line); text-align:left; }}
  th {{ color:var(--muted); background:#0f1623; }}
  .num {{ text-align:right; }}
  pre {{ background:#0f1623; border:1px solid var(--line); border-radius:10px; padding:12px; overflow-x:auto; font-size:12px; }}
</style>
</head>
<body>
<div class="wrap">
  <p><a href="../">← ProbeGrid Home</a></p>
  <h1>E3 · AgentSpec Check — Open-Spec Conformance Matrix</h1>
  <p style="color:var(--muted)">Deterministic validation across <code>/llms.txt</code>, W3C <code>tdmrep.json</code>, and A2A <code>agent-card.json</code>. Generated: {html.escape(payload['generated_at'])}</p>
  <div class="kpi">
    <div class="box"><small>Domains Scanned</small><strong>{s['domains_scanned']}</strong></div>
    <div class="box"><small>llms.txt Pass</small><strong>{s['llms_pass']}</strong></div>
    <div class="box"><small>tdmrep Pass</small><strong>{s['tdmrep_pass']}</strong></div>
    <div class="box"><small>A2A Card Pass</small><strong>{s['a2a_pass']}</strong></div>
  </div>
  <div class="tbl-wrap"><table>
    <thead><tr><th>Domain</th><th>/llms.txt</th><th>tdmrep.json</th><th>A2A Card</th><th class="num">Passed</th></tr></thead>
    <tbody>{table_rows}</tbody>
  </table></div>
  <h2 style="margin-top:24px;font-size:1.1rem">Embed Static Shields.io Badge (Zero Server Cost) &amp; GitHub Actions CI</h2>
  <pre><code>![AgentSpec](https://img.shields.io/endpoint?url=https://shuteng8787-sudo.github.io/probegrid/e3/badges/docs-anthropic-com.json)

- uses: shuteng8787-sudo/probegrid/e3-agentspec-check@main
  with:
    spec: mcp-server-json
    file: ./server.json</code></pre>
  <p style="color:var(--muted);font-size:12px;margin-top:18px">Objective public protocol telemetry only (<code>/llms.txt</code>, W3C <code>tdmrep.json</code>, A2A <code>agent-card.json</code>). Not security certification, endorsement, or legal advice.</p>
</div>
</body></html>
"""


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--validate", choices=["a2a", "tdmrep", "llms-txt", "mcp-server-json"])
    parser.add_argument("--file")
    parser.add_argument("--domain", help="Validate a single live domain from CLI (e.g. docs.anthropic.com)")
    args = parser.parse_args()

    if args.domain:
        dom = args.domain.strip().removeprefix("https://").removeprefix("http://").split("/")[0]
        res = scan_domain(_make_opener(), dom)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    if args.validate and args.file:
        text = Path(args.file).read_text(encoding="utf-8", errors="replace")
        if args.validate == "a2a":
            res = validator.validate_a2a_agent_card(200, text)
        elif args.validate == "tdmrep":
            res = validator.validate_tdmrep(200, text)
        elif args.validate == "llms-txt":
            res = validator.validate_llms_txt(200, text, "text/markdown")
        else:
            res = validator.validate_mcp_server_json(text)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res["status"] == "pass" else 1

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    BADGES_DIR.mkdir(parents=True, exist_ok=True)
    PUBLIC_DIR.mkdir(parents=True, exist_ok=True)
    opener = _make_opener()

    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=15) as ex:
        futs = [ex.submit(scan_domain, opener, dom) for dom in DOMAINS]
        for fut in as_completed(futs):
            results.append(fut.result())

    results.sort(key=lambda d: (-d["specs_passed"], d["domain"]))
    for d in results:
        slug = d["domain"].replace(".", "-")
        svg = render_badge_svg(d["domain"], d["llms_txt"]["status"], d["tdmrep"]["status"], d["a2a_agent_card"]["status"])
        (BADGES_DIR / f"{slug}.svg").write_text(svg, encoding="utf-8")
        ep_json = build_shields_endpoint(d["domain"], d["llms_txt"]["status"], d["tdmrep"]["status"], d["a2a_agent_card"]["status"])
        (BADGES_DIR / f"{slug}.json").write_text(json.dumps(ep_json, ensure_ascii=False), encoding="utf-8")

    summary = {
        "domains_scanned": len(results),
        "llms_pass": sum(1 for d in results if d["llms_txt"]["status"] == "pass"),
        "llms_partial": sum(1 for d in results if d["llms_txt"]["status"] == "partial"),
        "tdmrep_pass": sum(1 for d in results if d["tdmrep"]["status"] == "pass"),
        "a2a_pass": sum(1 for d in results if d["a2a_agent_card"]["status"] == "pass"),
    }
    payload = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "summary": summary,
        "domains": results,
    }
    LATEST_FILE.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    (PUBLIC_DIR / "index.html").write_text(render_html(payload), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
