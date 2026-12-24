"""ProbeGrid Static Read-Only MCP Server (Layer-1 Sandbox, 100% Offline / Zero-SSRF).

Serves strictly offline pre-generated telemetry JSON from E1 LiveProbe, E2 SlopShield,
and E3 AgentSpec Check over stdio JSON-RPC 2.0 (MCP). NEVER initiates live outbound
network requests on behalf of callers (SSRF-proof by design). Strictly physically
isolated from Layer-2 brands.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent
DISCLAIMER = (
    "Objective static telemetry from ProbeGrid (independent Layer-1 sandbox). "
    "Not security certification, endorsement, or legal advice."
)


def _load_json(rel: str) -> dict[str, Any]:
    p = ROOT_DIR / rel
    if not p.exists():
        return {}
    try:
        obj = json.loads(p.read_text(encoding="utf-8", errors="replace"))
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def lookup_mcp_live(query: str = "", state: str = "", limit: int = 20) -> dict[str, Any]:
    data = _load_json("e1-mcp-liveprobe/data/liveprobe_latest.json")
    eps = data.get("endpoints") if isinstance(data.get("endpoints"), list) else []
    q = query.strip().lower()
    st = state.strip().lower()
    matched = []
    for ep in eps:
        if q and q not in str(ep.get("name", "")).lower() and q not in str(ep.get("url", "")).lower():
            continue
        if st and str(ep.get("state", "")).lower() != st:
            continue
        matched.append(ep)
    return {
        "generated_at": data.get("generated_at"),
        "count": len(matched),
        "endpoints": matched[: max(1, min(int(limit), 50))],
        "disclaimer": DISCLAIMER,
    }


def check_slop_package(package_name: str, registry: str = "") -> dict[str, Any]:
    data = _load_json("e2-slopshield/data/slopshield_latest.json")
    pkgs = data.get("packages") if isinstance(data.get("packages"), list) else []
    q = package_name.strip().lower()
    reg = registry.strip().lower()
    hits = [
        p for p in pkgs
        if (not q or q in str(p.get("name", "")).lower())
        and (not reg or str(p.get("registry", "")).lower() == reg)
    ]
    return {
        "generated_at": data.get("generated_at"),
        "query": package_name,
        "matches": hits[:30],
        "disclaimer": DISCLAIMER,
    }


def lookup_agentspec(domain: str = "") -> dict[str, Any]:
    data = _load_json("e3-agentspec-check/data/conformance_latest.json")
    doms = data.get("domains") if isinstance(data.get("domains"), list) else []
    q = domain.strip().lower()
    hits = [d for d in doms if not q or q in str(d.get("domain", "")).lower()]
    return {
        "generated_at": data.get("generated_at"),
        "count": len(hits),
        "domains": hits[:50],
        "disclaimer": DISCLAIMER,
    }


TOOLS = [
    {
        "name": "probegrid_lookup_mcp_live",
        "description": "Query offline pre-generated E1 LiveProbe remote MCP handshake telemetry (no outbound network calls).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Substring filter on server name or URL"},
                "state": {"type": "string", "description": "Optional state filter (live_handshake_ok, auth_gated_live, unreachable, etc.)"},
                "limit": {"type": "integer", "default": 20},
            },
        },
    },
    {
        "name": "probegrid_check_slop_package",
        "description": "Query offline pre-generated E2 SlopShield hallucinated-package watchlist.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "package_name": {"type": "string", "description": "Package name substring to check"},
                "registry": {"type": "string", "description": "Optional registry filter (pypi or npm)"},
            },
            "required": ["package_name"],
        },
    },
    {
        "name": "probegrid_lookup_agentspec",
        "description": "Query offline pre-generated E3 AgentSpec conformance telemetry (/llms.txt, tdmrep.json, A2A).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {"type": "string", "description": "Domain substring filter (e.g. anthropic.com)"},
            },
        },
    },
]


def handle_rpc(req: dict[str, Any]) -> dict[str, Any] | None:
    req_id = req.get("id")
    method = str(req.get("method") or "")
    params = req.get("params") if isinstance(req.get("params"), dict) else {}

    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "probegrid-static-telemetry", "version": "0.2.0"},
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        tname = str(params.get("name") or "")
        targs = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        if tname == "probegrid_lookup_mcp_live":
            out = lookup_mcp_live(str(targs.get("query") or ""), str(targs.get("state") or ""), int(targs.get("limit") or 20))
        elif tname == "probegrid_check_slop_package":
            out = check_slop_package(str(targs.get("package_name") or ""), str(targs.get("registry") or ""))
        elif tname == "probegrid_lookup_agentspec":
            out = lookup_agentspec(str(targs.get("domain") or ""))
        else:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown tool: {tname}"}}
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False, indent=2)}]},
        }
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def main() -> int:
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except Exception:
            continue
        resp = handle_rpc(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
