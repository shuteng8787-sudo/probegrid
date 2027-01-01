"""ProbeGrid (Plan E) unified static portal builder with full 7/7 SEO/GEO."""

from __future__ import annotations

import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT_DIR = Path(__file__).resolve().parent.parent
DIST_DIR = ROOT_DIR / "dist-site"


def _read_json(rel: str) -> dict[str, Any]:
    p = ROOT_DIR / rel
    if not p.exists():
        return {}
    try:
        obj = json.loads(p.read_text(encoding="utf-8"))
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def _copy_track(track_dir: str, out_slug: str) -> dict[str, Any]:
    src = ROOT_DIR / track_dir
    dst = DIST_DIR / out_slug
    dst.mkdir(parents=True, exist_ok=True)
    pub_html = src / "public" / "index.html"
    if pub_html.exists():
        shutil.copy2(pub_html, dst / "index.html")
    data_src = src / "data"
    if data_src.exists():
        data_dst = dst / "data"
        data_dst.mkdir(parents=True, exist_ok=True)
        for p in data_src.glob("*.json*"):
            shutil.copy2(p, data_dst / p.name)
    badges_src = src / "badges"
    if badges_src.exists():
        badges_dst = dst / "badges"
        badges_dst.mkdir(parents=True, exist_ok=True)
        for p in list(badges_src.glob("*.svg")) + list(badges_src.glob("*.json")):
            shutil.copy2(p, badges_dst / p.name)
    return {"track": out_slug, "has_html": pub_html.exists()}


def _build_mcp_telemetry_index_md(e1_full: dict[str, Any], built_at: str) -> str:
    """Neutral open-source MCP live telemetry index (strictly Layer-1, no endorsement/verified claims)."""
    eps = e1_full.get("endpoints") if isinstance(e1_full.get("endpoints"), list) else []
    s = e1_full.get("summary") if isinstance(e1_full.get("summary"), dict) else {}
    lines = [
        "# MCP Live Telemetry Index (ProbeGrid E1)",
        "",
        f"> Last updated: `{built_at}` · Probed: **{s.get('probed_count', 0)}** · Handshake OK: **{s.get('live_handshake_ok', 0)}** · Auth-Gated Live: **{s.get('auth_gated_live', 0)}**",
        "> **Disclaimer**: Independent Layer-1 open-data sandbox. Objective HTTP/JSON-RPC handshake telemetry only — **not security certification, endorsement, or legal advice.**",
        "",
        "| Server | Transport | State | Reason | HTTP | Latency | Uptime | Endpoint |",
        "| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :--- |",
    ]
    for r in eps:
        up = f"{r['uptime_pct']:.1f}%" if r.get("uptime_pct") is not None else "n/a"
        code = str(r.get("http_status") or "-")
        reason = str(r.get("reason_code") or r.get("error") or "-")[:40]
        lines.append(
            f"| `{r.get('name', '')}` | `{r.get('transport', '')}` | `{r.get('state', '')}` | `{reason}` | {code} | {r.get('latency_ms', 0)}ms | {up} | `{r.get('url', '')}` |"
        )
    return "\n".join(lines) + "\n"


def build_all() -> dict[str, Any]:
    meta_bak = (DIST_DIR / ".build_meta.json").read_text(encoding="utf-8") if (DIST_DIR / ".build_meta.json").exists() else None
    if DIST_DIR.exists():
        shutil.rmtree(DIST_DIR)
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    (DIST_DIR / ".nojekyll").write_text("", encoding="utf-8")
    if meta_bak is not None:
        (DIST_DIR / ".build_meta.json").write_text(meta_bak, encoding="utf-8")

    tracks = [
        _copy_track("e1-mcp-liveprobe", "e1"),
        _copy_track("e2-slopshield", "e2"),
        _copy_track("e3-agentspec-check", "e3"),
        _copy_track("e4-techoracle-brier", "e4"),
    ]
    e1_full = _read_json("e1-mcp-liveprobe/data/liveprobe_latest.json")
    e1 = e1_full.get("summary", {})
    e2 = _read_json("e2-slopshield/data/slopshield_latest.json").get("summary", {})
    e3 = _read_json("e3-agentspec-check/data/conformance_latest.json").get("summary", {})
    e4 = _read_json("e4-techoracle-brier/data/techoracle_latest.json").get("summary", {})

    built_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    built_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    base_url = "https://shuteng8787-sudo.github.io/probegrid"
    (DIST_DIR / "mcp-live-telemetry-index.md").write_text(_build_mcp_telemetry_index_md(e1_full, built_at), encoding="utf-8")
    json_ld = json.dumps(
        [
            {
                "@context": "https://schema.org",
                "@type": "Organization",
                "name": "ProbeGrid",
                "url": f"{base_url}/",
                "description": "Open-data AI infrastructure trust telemetry: live MCP probes, anti-slop watchlist, protocol conformance, and calibration.",
            },
            {
                "@context": "https://schema.org",
                "@type": "Dataset",
                "name": "ProbeGrid Live MCP, Anti-Slop, AgentSpec & Calibration Telemetry",
                "description": "Daily JSON-RPC 2.0 remote MCP live probes, anti-slopsquatting watchlist, llms.txt/A2A conformance checks, and Brier calibration ledger. Objective technical telemetry only; not security certification or legal advice.",
                "url": f"{base_url}/",
                "license": "https://opensource.org/licenses/MIT",
                "dateModified": built_iso,
                "creator": {"@type": "Organization", "name": "ProbeGrid"},
                "distribution": [
                    {"@type": "DataDownload", "encodingFormat": "application/json", "contentUrl": f"{base_url}/api/v1/latest.json"},
                    {"@type": "DataDownload", "encodingFormat": "application/json", "contentUrl": f"{base_url}/e1/data/liveprobe_latest.json"},
                    {"@type": "DataDownload", "encodingFormat": "application/json", "contentUrl": f"{base_url}/e2/data/slopshield_latest.json"},
                    {"@type": "DataDownload", "encodingFormat": "application/json", "contentUrl": f"{base_url}/e3/data/conformance_latest.json"},
                    {"@type": "DataDownload", "encodingFormat": "application/json", "contentUrl": f"{base_url}/e4/data/techoracle_latest.json"},
                ],
            },
        ],
        ensure_ascii=False,
    )

    html_doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ProbeGrid — Live MCP Probes, Anti-Slop, AgentSpec &amp; Calibration</title>
<meta name="description" content="Four orthogonal AI-era trust tracks: live remote MCP JSON-RPC probes, slopsquatting package defense, A2A/TDMRep/llms.txt conformance checks, and immutable Brier calibration." />
<meta property="og:title" content="ProbeGrid — Multi-Dimensional AI Trust Telemetry" />
<meta property="og:description" content="Execution-proof MCP probing, anti-slop package watchlist, protocol conformance CI Action, and glass-box calibration ledger." />
<meta property="og:type" content="website" />
<meta property="og:url" content="{base_url}/" />
<script type="application/ld+json">{json_ld}</script>
<style>
  :root {{ color-scheme: dark; --bg:#0b1018; --card:#121926; --line:#233047; --text:#e6edf7; --muted:#8fa3bf; --accent:#38bdf8; }}
  * {{ box-sizing: border-box; }}
  body {{ margin:0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background:var(--bg); color:var(--text); line-height:1.55; }}
  .wrap {{ max-width:1080px; margin:0 auto; padding:42px 20px 64px; }}
  h1 {{ margin:0 0 10px; font-size:2rem; letter-spacing:-0.02em; }}
  .sub {{ color:var(--muted); margin:0 0 28px; max-width:760px; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(240px,1fr)); gap:16px; }}
  .card {{ background:var(--card); border:1px solid var(--line); border-radius:14px; padding:20px; display:flex; flex-direction:column; gap:10px; }}
  .badge {{ display:inline-block; width:fit-content; font-size:11px; font-weight:600; color:var(--accent); background:#10253a; border:1px solid #24527a; padding:3px 9px; border-radius:999px; }}
  .card h2 {{ margin:0; font-size:1.12rem; }}
  .card p {{ margin:0; color:var(--muted); font-size:13.5px; flex:1; }}
  .stats {{ font-size:12.5px; color:var(--text); background:#0d141f; border:1px solid var(--line); border-radius:9px; padding:10px 12px; }}
  a.btn {{ display:inline-block; margin-top:4px; color:#04121d; background:var(--accent); text-decoration:none; font-weight:600; padding:7px 13px; border-radius:8px; width:fit-content; font-size:13.5px; }}
  footer {{ margin-top:34px; color:var(--muted); font-size:12px; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>ProbeGrid</h1>
  <p class="sub">Four orthogonal, open-data trust pillars beyond static archives: <strong>live execution probing</strong>, <strong>anti-slop package defense</strong>, <strong>protocol conformance gatekeeping</strong>, and <strong>machine-resolved calibration</strong>.</p>
  <div class="grid">
    <div class="card">
      <span class="badge">E1 · Execution-Proof</span>
      <h2>LiveProbe (Remote MCP)</h2>
      <p>Daily JSON-RPC 2.0 <code>initialize</code> handshake probes across remote servers listed in the Official MCP Registry.</p>
      <div class="stats">Probed: <strong>{e1.get('probed_count', 0)}</strong> · Handshake OK: <strong>{e1.get('live_handshake_ok', 0)}</strong> · Auth-gated: <strong>{e1.get('auth_gated_live', 0)}</strong></div>
      <a class="btn" href="./e1/">Open LiveProbe →</a>
    </div>
    <div class="card">
      <span class="badge">E2 · Anti-Slop</span>
      <h2>SlopShield Watchlist</h2>
      <p>Tracks 50 AI-hallucination-prone PyPI &amp; npm package names for sudden claim flips and new lookalikes.</p>
      <div class="stats">Watched: <strong>{e2.get('packages_watched', 0)}</strong> · Alerts: <strong>{e2.get('suddenly_claimed_alert', 0)}</strong> · Vacant: <strong>{e2.get('unclaimed_vacant', 0)}</strong></div>
      <a class="btn" href="./e2/">Open SlopShield →</a>
    </div>
    <div class="card">
      <span class="badge">E3 · Conformance</span>
      <h2>AgentSpec Check</h2>
      <p>Deterministic validator, SVG badges, and GitHub Action for A2A Agent Card, W3C TDMRep, <code>/llms.txt</code>, and MCP <code>server.json</code>.</p>
      <div class="stats">Domains: <strong>{e3.get('domains_scanned', 0)}</strong> · llms.txt pass: <strong>{e3.get('llms_pass', 0)}</strong> · A2A pass: <strong>{e3.get('a2a_pass', 0)}</strong></div>
      <a class="btn" href="./e3/">Open Matrix →</a>
    </div>
    <div class="card">
      <span class="badge">E4 · Calibration</span>
      <h2>TechOracle Brier</h2>
      <p>Immutable probability commitments resolved automatically by machine telemetry with a public Wall of Misses.</p>
      <div class="stats">Commits: <strong>{e4.get('ledger_total', 0)}</strong> · Open: <strong>{e4.get('open_count', 0)}</strong> · Resolved: <strong>{e4.get('resolved_count', 0)}</strong></div>
      <a class="btn" href="./e4/">Open Ledger →</a>
    </div>
  </div>
  <footer>Last built: {built_at} · Independent experimental open-data sandbox · Objective technical telemetry only; not security certification or legal advice · MIT License.</footer>
</div>
</body>
</html>
"""
    (DIST_DIR / "index.html").write_text(html_doc, encoding="utf-8")

    api_dir = DIST_DIR / "api" / "v1"
    api_dir.mkdir(parents=True, exist_ok=True)
    (api_dir / "latest.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "project": "ProbeGrid",
                "generated_at": built_iso,
                "license": "MIT",
                "disclaimer": "Objective open-data technical telemetry only; not security certification, endorsement, or legal advice.",
                "summary": {"e1_liveprobe": e1, "e2_slopshield": e2, "e3_agentspec": e3, "e4_techoracle": e4},
                "endpoints": {
                    "e1_liveprobe": f"{base_url}/e1/data/liveprobe_latest.json",
                    "e2_slopshield": f"{base_url}/e2/data/slopshield_latest.json",
                    "e3_agentspec": f"{base_url}/e3/data/conformance_latest.json",
                    "e4_techoracle": f"{base_url}/e4/data/techoracle_latest.json",
                },
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    # 7/7 SEO & GEO bundle
    (DIST_DIR / "robots.txt").write_text(
        "User-agent: *\nAllow: /\n\n"
        "User-agent: OAI-SearchBot\nAllow: /\n\n"
        "User-agent: PerplexityBot\nAllow: /\n\n"
        "User-agent: ClaudeBot\nAllow: /\n\n"
        "User-agent: GPTBot\nAllow: /\n\n"
        f"Sitemap: {base_url}/sitemap.xml\n",
        encoding="utf-8",
    )
    (DIST_DIR / "llms.txt").write_text(
        "# ProbeGrid\n\n"
        "> Multi-dimensional open-data trust telemetry: live MCP probes, anti-slop package defense, protocol conformance, and forward calibration.\n\n"
        "## Live Pages & Data\n"
        f"- [E1 LiveProbe]({base_url}/e1/): {e1.get('probed_count', 0)} remote MCP servers (`{base_url}/e1/data/liveprobe_latest.json`)\n"
        f"- [E2 SlopShield]({base_url}/e2/): {e2.get('packages_watched', 0)} watched PyPI/npm packages (`{base_url}/e2/data/slopshield_latest.json`)\n"
        f"- [E3 AgentSpec Check]({base_url}/e3/): {e3.get('domains_scanned', 0)} domains (`{base_url}/e3/data/conformance_latest.json`)\n"
        f"- [E4 TechOracle Brier]({base_url}/e4/): {e4.get('ledger_total', 0)} immutable commitments (`{base_url}/e4/data/techoracle_latest.json`)\n"
        f"- [MCP Live Telemetry Index (Markdown)]({base_url}/mcp-live-telemetry-index.md): Neutral daily handshake table (objective telemetry only)\n"
        f"- [Static API v1 Snapshot]({base_url}/api/v1/latest.json): Combined read-only JSON summary endpoint\n"
        f"- Static Shields.io Badge Endpoints: `{base_url}/e3/badges/<domain-slug>.json`\n",
        encoding="utf-8",
    )
    urls = ["/", "/e1/", "/e2/", "/e3/", "/e4/"]
    sm_items = "\n".join(f"  <url><loc>{base_url}{u}</loc><lastmod>{today}</lastmod></url>" for u in urls)
    (DIST_DIR / "sitemap.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        f"{sm_items}\n</urlset>\n",
        encoding="utf-8",
    )
    pub_date = datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S +0000")
    (DIST_DIR / "feed.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<rss version="2.0"><channel>'
        "<title>ProbeGrid Telemetry Feed</title>"
        f"<link>{base_url}/</link>"
        "<description>Live remote MCP probes, anti-slop package defense, protocol conformance, and calibration ledger.</description>"
        f"<lastBuildDate>{pub_date}</lastBuildDate>"
        "<item>"
        f"<title>Snapshot {today}: {e1.get('probed_count', 0)} MCP probed, {e2.get('packages_watched', 0)} pkgs watched, {e3.get('domains_scanned', 0)} domains checked</title>"
        f"<link>{base_url}/</link><guid>{base_url}/#{today}</guid><pubDate>{pub_date}</pubDate>"
        f"<description>Live OK: {e1.get('live_handshake_ok', 0)}, Claim alerts: {e2.get('suddenly_claimed_alert', 0)}, Commitments: {e4.get('ledger_total', 0)}</description>"
        "</item></channel></rss>\n",
        encoding="utf-8",
    )
    return {"ok": True, "built_at": built_at, "tracks": tracks}


if __name__ == "__main__":
    print(json.dumps(build_all(), ensure_ascii=False, indent=2))
