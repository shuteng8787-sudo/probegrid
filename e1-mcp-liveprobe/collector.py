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
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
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
MAX_PER_DOMAIN = 2
MAX_HISTORY_DAYS = 90
PROBE_TIMEOUT_SEC = 8


def _endpoint_domain_key(url: str) -> str:
    """Extract normalized registrable/base domain key to prevent single-domain concentration."""
    host = (urllib.parse.urlparse(url).hostname or "").strip().lower().rstrip(".")
    if not host:
        return ""
    parts = [p for p in host.split(".") if p]
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host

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


def parse_retry_after_seconds(value: str | None) -> int | None:
    """Parse HTTP Retry-After header (integer seconds or HTTP-date) safely."""
    if not value:
        return None
    raw = str(value).strip()
    if not raw:
        return None
    if raw.isdigit():
        return max(0, int(raw))
    try:
        target = parsedate_to_datetime(raw)
        if target.tzinfo is None:
            target = target.replace(tzinfo=timezone.utc)
        delta = (target - datetime.now(timezone.utc)).total_seconds()
        return max(0, int(round(delta)))
    except Exception:
        return None


def classify_unreachable_reason(error: str) -> str:
    """Split transport/network failures into actionable operator buckets."""
    low = (error or "").lower()
    if any(k in low for k in ("nxdomain", "name or service not known", "getaddrinfo failed", "nodename nor servname", "temporary failure in name resolution")):
        return "dns_nxdomain"
    if any(k in low for k in ("network is unreachable", "no route to host", "10051", "10065")):
        return "ipv6_no_route"
    if any(k in low for k in ("certificate_verify_failed", "certificate verify failed", "hostname mismatch", "self signed", "certificate has expired", "cert ")):
        return "tls_cert_error"
    if any(k in low for k in ("eof occurred", "unexpected_eof", "_ssl.c", "ssl:", "handshake")):
        return "tls_eof_or_handshake"
    if "timed out" in low or "timeout" in low:
        return "timeout"
    if "connection refused" in low or "10061" in low:
        return "connection_refused"
    if "connection reset" in low or "10054" in low:
        return "connection_reset"
    return "network_error"


def classify_auth_kind(content_type: str, body: str) -> str:
    """Distinguish API/JSON-RPC 401/403 from HTML login-page redirects."""
    ct = (content_type or "").lower()
    txt = (body or "").strip().lower()
    if "html" in ct or txt.startswith("<!doctype html") or txt.startswith("<html"):
        return "html_login_page"
    if "json" in ct or txt.startswith("{"):
        return "json_or_rpc"
    return "other"


def _extract_jsonrpc_obj(content_type: str, body: str) -> tuple[dict[str, Any] | None, bool]:
    """Extract JSON-RPC response object from application/json or text/event-stream SSE body."""
    ct = (content_type or "").lower()
    txt = (body or "").strip()
    is_sse = "text/event-stream" in ct or txt.startswith("event:") or txt.startswith("data:")
    if is_sse:
        for line in txt.splitlines():
            s = line.strip()
            if not s.startswith("data:"):
                continue
            payload = s[5:].strip()
            if not payload or not payload.startswith("{"):
                continue
            try:
                obj = json.loads(payload)
                if isinstance(obj, dict) and ("result" in obj or "error" in obj or "protocolVersion" in str(obj)):
                    return obj, True
            except Exception:
                continue
        return None, True
    if txt.startswith("{"):
        try:
            obj = json.loads(txt)
            if isinstance(obj, dict):
                return obj, False
        except Exception:
            return None, False
    return None, False


def classify_probe_details(
    status: int | None,
    content_type: str,
    body: str,
    error: str = "",
    retry_after: str | None = None,
) -> dict[str, Any]:
    """Return structured, honest classification and one-line diagnostic reason."""
    ct_short = (content_type or "").split(";", 1)[0].strip().lower()
    out: dict[str, Any] = {
        "state": "protocol_error",
        "reason_code": "http_other",
        "reason_detail": "",
        "auth_kind": None,
        "negotiated_protocol_version": None,
        "server_name": None,
        "jsonrpc_error_code": None,
        "retry_after_sec": None,
        "content_type": ct_short,
    }
    if status is None:
        code = classify_unreachable_reason(error)
        out["state"] = "unreachable"
        out["reason_code"] = code
        out["reason_detail"] = (error or code)[:96]
        return out
    if status in (401, 403):
        auth_kind = classify_auth_kind(content_type, body)
        out["state"] = "auth_gated_live"
        out["auth_kind"] = auth_kind
        out["reason_code"] = f"auth_{auth_kind}"
        out["reason_detail"] = f"HTTP {status} ({auth_kind.replace('_', ' ')})"
        return out
    if status == 429:
        ra = parse_retry_after_seconds(retry_after)
        out["state"] = "rate_limited"
        out["reason_code"] = "rate_limited_429"
        out["retry_after_sec"] = ra
        out["reason_detail"] = f"HTTP 429 rate limited (Retry-After: {ra}s)" if ra is not None else "HTTP 429 rate limited (excluded from uptime)"
        return out
    if 500 <= status <= 599:
        known = status if status in (500, 502, 503, 504) else None
        out["state"] = "server_error"
        out["reason_code"] = f"http_{known}" if known else "http_5xx"
        out["reason_detail"] = f"HTTP {status} server error"
        return out
    if status == 200:
        obj, is_sse = _extract_jsonrpc_obj(content_type, body)
        if obj is not None:
            if isinstance(obj.get("error"), dict):
                err_obj = obj["error"]
                code_val = err_obj.get("code")
                msg_val = str(err_obj.get("message") or "").strip()
                msg_low = msg_val.lower()
                out["state"] = "jsonrpc_error"
                out["jsonrpc_error_code"] = code_val
                if code_val == -32601 or "method not found" in msg_low:
                    out["reason_code"] = "jsonrpc_method_not_found"
                elif "version" in msg_low or "protocol" in msg_low:
                    out["reason_code"] = "jsonrpc_version_mismatch"
                else:
                    out["reason_code"] = "jsonrpc_error"
                out["reason_detail"] = f"JSON-RPC error {code_val}: {msg_val[:64]}" if msg_val else f"JSON-RPC error {code_val}"
                return out
            if "result" in obj or "protocolVersion" in str(obj):
                res = obj.get("result") if isinstance(obj.get("result"), dict) else {}
                proto = res.get("protocolVersion")
                srv_info = res.get("serverInfo") if isinstance(res.get("serverInfo"), dict) else {}
                srv_name = srv_info.get("name")
                out["state"] = "live_handshake_ok"
                out["reason_code"] = "sse_ok" if is_sse else "json_ok"
                out["negotiated_protocol_version"] = str(proto)[:32] if proto else None
                out["server_name"] = str(srv_name)[:48] if srv_name else None
                out["reason_detail"] = (
                    f"MCP initialize OK (proto {out['negotiated_protocol_version']})"
                    if out["negotiated_protocol_version"]
                    else "MCP initialize OK"
                )
                return out
        out["state"] = "protocol_error"
        out["reason_code"] = "sse_non_mcp" if is_sse else "non_mcp_200"
        out["reason_detail"] = f"HTTP 200 non-MCP body ({ct_short or 'unknown'})"
        return out
    if status in (400, 404, 405, 406, 415):
        out["state"] = "protocol_error"
        out["reason_code"] = f"http_{status}"
        out["reason_detail"] = f"HTTP {status} ({ct_short or 'no content-type'})"
        return out
    out["state"] = "protocol_error"
    out["reason_code"] = f"http_{status}"
    out["reason_detail"] = f"HTTP {status}"
    return out


def classify_probe_response(
    status: int | None,
    content_type: str,
    body: str,
    error: str = "",
) -> str:
    """Classify a remote MCP Streamable-HTTP/SSE probe response honestly."""
    return str(classify_probe_details(status, content_type, body, error)["state"])


def compute_uptime_pct(samples: list[dict[str, Any]]) -> float | None:
    """Compute alive percentage while excluding 429 rate_limited samples from denominator."""
    eligible = [s for s in samples if s.get("state") != "rate_limited"]
    if not eligible:
        return None
    alive = sum(1 for s in eligible if s.get("state") in ("live_handshake_ok", "auth_gated_live"))
    return round((alive / len(eligible)) * 100.0, 1)


def fetch_remote_endpoints(
    opener: urllib.request.OpenerDirector,
    max_servers: int = 500,
    limit: int = MAX_ENDPOINTS,
    max_per_domain: int = MAX_PER_DOMAIN,
) -> list[dict[str, str]]:
    """Discover unique remote HTTP(S) MCP endpoints from Official MCP Registry with per-domain diversity cap."""
    endpoints: list[dict[str, str]] = []
    seen_urls: set[str] = set()
    domain_counts: dict[str, int] = {}
    cursor: str | None = None
    seen_cursors: set[str] = set()
    scanned = 0

    while scanned < max_servers and len(endpoints) < limit:
        params: dict[str, Any] = {"limit": 50}
        if cursor:
            params["cursor"] = cursor
        url = f"https://registry.modelcontextprotocol.io/v0/servers?{urllib.parse.urlencode(params)}"
        data = None
        for attempt in range(2):
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "ProbeGrid-LiveProbe/0.1", "Accept": "application/json"})
                with opener.open(req, timeout=15) as resp:
                    data = json.loads(resp.read().decode("utf-8", errors="replace"))
                break
            except Exception:
                if attempt == 0:
                    time.sleep(1.0)
        if data is None:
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
                dom_key = _endpoint_domain_key(r_url)
                if max_per_domain > 0 and dom_key and domain_counts.get(dom_key, 0) >= max_per_domain:
                    continue
                seen_urls.add(r_url)
                if dom_key:
                    domain_counts[dom_key] = domain_counts.get(dom_key, 0) + 1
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


def probe_endpoint(
    opener: urllib.request.OpenerDirector,
    ep: dict[str, str],
    retries: int = 1,
    retry_delay: float = 0.8,
) -> dict[str, Any]:
    t0 = time.monotonic()
    status: int | None = None
    content_type = ""
    retry_after = ""
    body = ""
    err_msg = ""
    retryable_http = {502, 503, 504}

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
    for attempt in range(max(0, retries) + 1):
        status = None
        content_type = ""
        retry_after = ""
        body = ""
        err_msg = ""
        for op in openers:
            try:
                with op.open(_build_req(), timeout=PROBE_TIMEOUT_SEC) as resp:
                    status = getattr(resp, "status", 200)
                    content_type = str(resp.headers.get("Content-Type") or "")
                    retry_after = str(resp.headers.get("Retry-After") or "")
                    body = resp.read(8192).decode("utf-8", errors="replace")
                    err_msg = ""
                    break
            except urllib.error.HTTPError as e:
                status = e.code
                content_type = str((e.headers or {}).get("Content-Type") or "")
                retry_after = str((e.headers or {}).get("Retry-After") or "")
                try:
                    body = e.read(2048).decode("utf-8", errors="replace")
                except Exception:
                    body = ""
                err_msg = f"HTTP {e.code}"
                break
            except Exception as exc:
                err_msg = str(exc)[:120]
        if status is not None and status not in retryable_http:
            break
        if attempt < retries and retry_delay > 0:
            time.sleep(retry_delay * (attempt + 1))

    latency_ms = int(round((time.monotonic() - t0) * 1000))
    det = classify_probe_details(status, content_type, body, err_msg, retry_after=retry_after)
    return {
        "name": ep["name"],
        "url": ep["url"],
        "transport": ep["transport"],
        "http_status": status,
        "content_type": det["content_type"],
        "latency_ms": latency_ms,
        "state": det["state"],
        "reason_code": det["reason_code"],
        "reason_detail": det["reason_detail"],
        "auth_kind": det["auth_kind"],
        "negotiated_protocol_version": det["negotiated_protocol_version"],
        "server_name": det["server_name"],
        "jsonrpc_error_code": det["jsonrpc_error_code"],
        "retry_after_sec": det["retry_after_sec"],
        "error": err_msg if det["state"] not in ("live_handshake_ok",) else "",
    }


def render_html(payload: dict[str, Any]) -> str:
    s = payload["summary"]
    rows = []
    for r in payload["endpoints"]:
        st = html.escape(r["state"])
        color = {
            "live_handshake_ok": "#34d399",
            "auth_gated_live": "#60a5fa",
            "jsonrpc_error": "#f59e0b",
            "rate_limited": "#a78bfa",
            "protocol_error": "#fbbf24",
            "server_error": "#f87171",
            "unreachable": "#9ca3af",
        }.get(r["state"], "#9ca3af")
        up = f"{r['uptime_pct']:.1f}%" if r.get("uptime_pct") is not None else "n/a"
        code_txt = str(r["http_status"]) if r["http_status"] is not None else "-"
        reason_code = html.escape(str(r.get("reason_code") or "-"))
        reason_detail = html.escape(str(r.get("reason_detail") or r.get("error") or "")[:72])
        rows.append(
            f"<tr><td><code>{html.escape(r['name'][:48])}</code></td>"
            f"<td><span style='color:{color};font-weight:600'>{st}</span></td>"
            f"<td><code>{reason_code}</code><br><small style='color:var(--muted)'>{reason_detail}</small></td>"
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
  .wrap {{ max-width:1240px; margin:0 auto; padding:28px 18px 56px; }}
  a {{ color:var(--accent); text-decoration:none; }}
  .kpi {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(135px,1fr)); gap:12px; margin:18px 0 22px; }}
  .box {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:12px 14px; }}
  .box small {{ color:var(--muted); display:block; font-size:12px; }}
  .box strong {{ font-size:1.3rem; }}
  .tbl-wrap {{ overflow-x:auto; background:var(--card); border:1px solid var(--line); border-radius:12px; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th, td {{ padding:9px 10px; border-bottom:1px solid var(--line); text-align:left; vertical-align:top; }}
  th {{ color:var(--muted); background:#0f1623; white-space:nowrap; }}
  .num {{ text-align:right; font-variant-numeric:tabular-nums; }}
</style>
</head>
<body>
<div class="wrap">
  <p><a href="../">← ProbeGrid Home</a></p>
  <h1>E1 · LiveProbe — Remote MCP Endpoint Health</h1>
  <p style="color:var(--muted)">Daily transport-aware JSON-RPC 2.0 <code>initialize</code> probes (<code>Accept: application/json, text/event-stream</code>) across remote servers listed in the Official MCP Registry. Single-node IP vantage point; HTTP <code>429</code> responses honor <code>Retry-After</code> and are excluded from the uptime denominator (multi-ASN probing on roadmap). Generated: {html.escape(payload['generated_at'])}</p>
  <div class="kpi">
    <div class="box"><small>Endpoints Probed</small><strong>{s['probed_count']}</strong></div>
    <div class="box"><small>Live Handshake OK</small><strong>{s['live_handshake_ok']}</strong></div>
    <div class="box"><small>Auth-Gated (Alive)</small><strong>{s['auth_gated_live']}</strong></div>
    <div class="box"><small>JSON-RPC Error</small><strong>{s.get('jsonrpc_error', 0)}</strong></div>
    <div class="box"><small>Rate Limited (429)</small><strong>{s.get('rate_limited', 0)}</strong></div>
    <div class="box"><small>Protocol Error</small><strong>{s['protocol_error']}</strong></div>
    <div class="box"><small>5xx / Unreachable</small><strong>{s['server_error'] + s['unreachable']}</strong></div>
  </div>
  <div class="tbl-wrap"><table>
    <thead><tr><th>Server</th><th>Probe State</th><th>Reason / Detail</th><th>HTTP</th><th class="num">Latency</th><th class="num">Uptime</th><th>Endpoint</th></tr></thead>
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

    endpoints = fetch_remote_endpoints(opener, max_servers=600, limit=MAX_ENDPOINTS)
    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=10) as ex:
        futs = [ex.submit(probe_endpoint, opener, ep) for ep in endpoints]
        for fut in as_completed(futs):
            results.append(fut.result())

    order = {
        "live_handshake_ok": 0,
        "auth_gated_live": 1,
        "jsonrpc_error": 2,
        "rate_limited": 3,
        "protocol_error": 4,
        "server_error": 5,
        "unreachable": 6,
    }
    results.sort(key=lambda r: (order.get(r["state"], 7), r["latency_ms"], r["name"]))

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

    reason_breakdown: dict[str, int] = {}
    for r in results:
        rc = str(r.get("reason_code") or "unknown")
        reason_breakdown[rc] = reason_breakdown.get(rc, 0) + 1
    summary = {
        "probed_count": len(results),
        "live_handshake_ok": sum(1 for r in results if r["state"] == "live_handshake_ok"),
        "auth_gated_live": sum(1 for r in results if r["state"] == "auth_gated_live"),
        "jsonrpc_error": sum(1 for r in results if r["state"] == "jsonrpc_error"),
        "rate_limited": sum(1 for r in results if r["state"] == "rate_limited"),
        "protocol_error": sum(1 for r in results if r["state"] == "protocol_error"),
        "server_error": sum(1 for r in results if r["state"] == "server_error"),
        "unreachable": sum(1 for r in results if r["state"] == "unreachable"),
        "reason_breakdown": dict(sorted(reason_breakdown.items())),
        "vantage_point": "single-node IP (multi-ASN probing on roadmap; HTTP 429 excluded from uptime denominator)",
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
