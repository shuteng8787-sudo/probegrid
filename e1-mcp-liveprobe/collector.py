"""E1 LiveProbe: Transport-aware JSON-RPC 2.0 health checks for remote MCP servers.

Pulls remote MCP endpoints from the Official MCP Registry, executes a real
JSON-RPC `initialize` POST probe, classifies liveness honestly, and tracks
rolling 90-day uptime history (ultra-lightweight JSON only).
"""

from __future__ import annotations

import html
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
PUBLIC_DIR = BASE_DIR / "public"
LATEST_FILE = DATA_DIR / "liveprobe_latest.json"
HISTORY_FILE = DATA_DIR / "uptime_history.json"
SHANGHAI_TZ = timezone(timedelta(hours=8))


def shanghai_date_str(now_dt: datetime | None = None) -> str:
    """Return YYYY-MM-DD in Asia/Shanghai (UTC+8) so 01:00 CST runs never overwrite yesterday."""
    ref = now_dt or datetime.now(timezone.utc)
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)
    return ref.astimezone(SHANGHAI_TZ).strftime("%Y-%m-%d")

MAX_ENDPOINTS = 40
MAX_HISTORY_DAYS = 90
PROBE_TIMEOUT_SEC = 8

INIT_PAYLOAD = json.dumps({
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-03-26",
        "capabilities": {},
        "clientInfo": {"name": "ProbeGrid-LiveProbe", "version": "0.1.0"},
    },
}).encode("utf-8")


def _make_opener() -> urllib.request.OpenerDirector:
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY")
    if proxy:
        return urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    return urllib.request.build_opener()


def _make_direct_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def classify_probe_response(
    status: int | None,
    content_type: str,
    body: str,
    error: str = "",
) -> str:
    """Classify a remote MCP Streamable-HTTP/SSE probe response honestly."""
    if status is None:
        return "unreachable"
    if status in (401, 403):
        return "auth_gated_live"
    if 500 <= status <= 599:
        return "server_error"
    if status == 200:
        ct = (content_type or "").lower()
        txt = (body or "").strip()
        if "text/event-stream" in ct or txt.startswith("event:") or txt.startswith("data:"):
            if '"result"' in txt or "protocolVersion" in txt:
                return "live_handshake_ok"
            return "protocol_error"
        if txt.startswith("{"):
            try:
                obj = json.loads(txt)
                if isinstance(obj, dict) and ("result" in obj or "protocolVersion" in str(obj)):
                    return "live_handshake_ok"
            except Exception:
                pass
        return "protocol_error"
    if status in (400, 404, 405, 415):
        return "protocol_error"
    return "protocol_error"


def compute_uptime_pct(samples: list[dict[str, Any]]) -> float | None:
    if not samples:
        return None
    alive = sum(1 for s in samples if s.get("state") in ("live_handshake_ok", "auth_gated_live"))
    return round((alive / len(samples)) * 100.0, 1)


def fetch_remote_endpoints(opener: urllib.request.OpenerDirector, max_servers: int = 250, limit: int = MAX_ENDPOINTS) -> list[dict[str, str]]:
    """Discover unique remote HTTP(S) MCP endpoints from Official MCP Registry."""
    endpoints: list[dict[str, str]] = []
    seen_urls: set[str] = set()
    cursor: str | None = None
    seen_cursors: set[str] = set()
    scanned = 0

    while scanned < max_servers and len(endpoints) < limit:
        params: dict[str, Any] = {"limit": 50}
        if cursor:
            params["cursor"] = cursor
        url = f"https://registry.modelcontextprotocol.io/v0/servers?{urllib.parse.urlencode(params)}"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "ProbeGrid-LiveProbe/0.1", "Accept": "application/json"})
            with opener.open(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
        except Exception:
            break

        items = data.get("servers") or []
        if not items:
            break
        scanned += len(items)

        for entry in items:
            srv = entry.get("server") if isinstance(entry, dict) and "server" in entry else entry
            if not isinstance(srv, dict):
                continue
            name = str(srv.get("name") or "").strip()
            version = str(srv.get("version") or "").strip()
            for rem in srv.get("remotes") or []:
                if not isinstance(rem, dict):
                    continue
                r_url = str(rem.get("url") or "").strip()
                if not (r_url.startswith("https://") or r_url.startswith("http://")):
                    continue
                if "{" in r_url or r_url in seen_urls:
                    continue
                seen_urls.add(r_url)
                endpoints.append({
                    "name": f"{name}@{version}" if version else name,
                    "url": r_url,
                    "transport": str(rem.get("type") or "streamable-http"),
                })
                if len(endpoints) >= limit:
                    break
            if len(endpoints) >= limit:
                break

        next_cursor = (data.get("metadata") or {}).get("nextCursor")
        if not next_cursor or next_cursor in seen_cursors:
            break
        seen_cursors.add(next_cursor)
        cursor = str(next_cursor)

    return endpoints


def probe_endpoint(opener: urllib.request.OpenerDirector, ep: dict[str, str]) -> dict[str, Any]:
    import time

    t0 = time.monotonic()
    status: int | None = None
    content_type = ""
    body = ""
    err_msg = ""
    def _build_req() -> urllib.request.Request:
        return urllib.request.Request(
            ep["url"],
            data=INIT_PAYLOAD,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
                "User-Agent": "ProbeGrid-LiveProbe/0.1",
            },
            method="POST",
        )

    has_proxy = bool(os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY"))
    openers = [opener, _make_direct_opener()] if has_proxy else [opener]
    for op in openers:
        try:
            with op.open(_build_req(), timeout=PROBE_TIMEOUT_SEC) as resp:
                status = getattr(resp, "status", 200)
                content_type = str(resp.headers.get("Content-Type") or "")
                body = resp.read(8192).decode("utf-8", errors="replace")
                err_msg = ""
                break
        except urllib.error.HTTPError as e:
            status = e.code
            content_type = str((e.headers or {}).get("Content-Type") or "")
            try:
                body = e.read(2048).decode("utf-8", errors="replace")
            except Exception:
                body = ""
            err_msg = f"HTTP {e.code}"
            break
        except Exception as exc:
            err_msg = str(exc)[:120]

    latency_ms = int(round((time.monotonic() - t0) * 1000))
    state = classify_probe_response(status, content_type, body, err_msg)
    return {
        "name": ep["name"],
        "url": ep["url"],
        "transport": ep["transport"],
        "http_status": status,
        "latency_ms": latency_ms,
        "state": state,
        "error": err_msg if state not in ("live_handshake_ok",) else "",
    }


def render_html(payload: dict[str, Any]) -> str:
    s = payload["summary"]
    rows = []
    for r in payload["endpoints"]:
        st = html.escape(r["state"])
        color = {
            "live_handshake_ok": "#34d399",
            "auth_gated_live": "#60a5fa",
            "protocol_error": "#fbbf24",
            "server_error": "#f87171",
            "unreachable": "#9ca3af",
        }.get(r["state"], "#9ca3af")
        up = f"{r['uptime_pct']:.1f}%" if r.get("uptime_pct") is not None else "n/a"
        code_txt = str(r["http_status"]) if r["http_status"] is not None else "-"
        rows.append(
            f"<tr><td><code>{html.escape(r['name'][:48])}</code></td>"
            f"<td><span style='color:{color};font-weight:600'>{st}</span></td>"
            f"<td>{code_txt}</td>"
            f"<td class='num'>{r['latency_ms']}ms</td>"
            f"<td class='num'>{up}</td>"
            f"<td><small>{html.escape(r['url'][:58])}</small></td></tr>"
        )
    table_rows = "\n".join(rows)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>E1 · LiveProbe — Remote MCP Execution-Proof Health</title>
<style>
  :root {{ color-scheme:dark; --bg:#0b1018; --card:#121926; --line:#233047; --text:#e6edf7; --muted:#8fa3bf; --accent:#38bdf8; }}
  body {{ margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); }}
  .wrap {{ max-width:1180px; margin:0 auto; padding:28px 18px 56px; }}
  a {{ color:var(--accent); text-decoration:none; }}
  .kpi {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(145px,1fr)); gap:12px; margin:18px 0 22px; }}
  .box {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:12px 14px; }}
  .box small {{ color:var(--muted); display:block; font-size:12px; }}
  .box strong {{ font-size:1.3rem; }}
  .tbl-wrap {{ overflow-x:auto; background:var(--card); border:1px solid var(--line); border-radius:12px; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th, td {{ padding:9px 10px; border-bottom:1px solid var(--line); text-align:left; }}
  th {{ color:var(--muted); background:#0f1623; white-space:nowrap; }}
  .num {{ text-align:right; font-variant-numeric:tabular-nums; }}
</style>
</head>
<body>
<div class="wrap">
  <p><a href="../">← ProbeGrid Home</a></p>
  <h1>E1 · LiveProbe — Remote MCP Endpoint Health</h1>
  <p style="color:var(--muted)">Daily transport-aware JSON-RPC 2.0 <code>initialize</code> probes across remote servers listed in the Official MCP Registry. Generated: {html.escape(payload['generated_at'])}</p>
  <div class="kpi">
    <div class="box"><small>Endpoints Probed</small><strong>{s['probed_count']}</strong></div>
    <div class="box"><small>Live Handshake OK</small><strong>{s['live_handshake_ok']}</strong></div>
    <div class="box"><small>Auth-Gated (Alive)</small><strong>{s['auth_gated_live']}</strong></div>
    <div class="box"><small>Protocol Error</small><strong>{s['protocol_error']}</strong></div>
    <div class="box"><small>5xx / Unreachable</small><strong>{s['server_error'] + s['unreachable']}</strong></div>
  </div>
  <div class="tbl-wrap"><table>
    <thead><tr><th>Server</th><th>Probe State</th><th>HTTP</th><th class="num">Latency</th><th class="num">Uptime</th><th>Endpoint</th></tr></thead>
    <tbody>{table_rows}</tbody>
  </table></div>
</div>
</body></html>
"""


def main() -> int:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    PUBLIC_DIR.mkdir(parents=True, exist_ok=True)
    opener = _make_opener()
    now_utc = datetime.now(timezone.utc)
    date_str = shanghai_date_str(now_utc)

    endpoints = fetch_remote_endpoints(opener, max_servers=300, limit=MAX_ENDPOINTS)
    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=10) as ex:
        futs = [ex.submit(probe_endpoint, opener, ep) for ep in endpoints]
        for fut in as_completed(futs):
            results.append(fut.result())

    order = {"live_handshake_ok": 0, "auth_gated_live": 1, "protocol_error": 2, "server_error": 3, "unreachable": 4}
    results.sort(key=lambda r: (order.get(r["state"], 5), r["latency_ms"], r["name"]))

    history: dict[str, list[dict[str, Any]]] = {}
    if HISTORY_FILE.exists():
        try:
            loaded = json.loads(HISTORY_FILE.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                history = loaded
        except Exception:
            history = {}

    for r in results:
        hist_list = [h for h in (history.get(r["url"]) or []) if h.get("date") != date_str]
        hist_list.append({"date": date_str, "state": r["state"], "latency_ms": r["latency_ms"]})
        hist_list = hist_list[-MAX_HISTORY_DAYS:]
        history[r["url"]] = hist_list
        r["uptime_pct"] = compute_uptime_pct(hist_list)
        r["days_observed"] = len(hist_list)

    # Keep history bounded to <= 120 endpoints
    if len(history) > 120:
        keep_keys = list(history.keys())[-120:]
        history = {k: history[k] for k in keep_keys}
    HISTORY_FILE.write_text(json.dumps(history, ensure_ascii=False, indent=2), encoding="utf-8")

    summary = {
        "probed_count": len(results),
        "live_handshake_ok": sum(1 for r in results if r["state"] == "live_handshake_ok"),
        "auth_gated_live": sum(1 for r in results if r["state"] == "auth_gated_live"),
        "protocol_error": sum(1 for r in results if r["state"] == "protocol_error"),
        "server_error": sum(1 for r in results if r["state"] == "server_error"),
        "unreachable": sum(1 for r in results if r["state"] == "unreachable"),
    }
    payload = {
        "generated_at": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": "Official MCP Registry (remote HTTP/SSE endpoints)",
        "summary": summary,
        "endpoints": results,
    }
    LATEST_FILE.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    (PUBLIC_DIR / "index.html").write_text(render_html(payload), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
