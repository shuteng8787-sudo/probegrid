"""E3 AgentSpec Check: Deterministic protocol conformance validators.

Pure Python 3 stdlib. Covers 4 emerging agent-era open specs:
- A2A Agent Card (`/.well-known/agent-card.json` or `agent.json`)
- W3C TDMRep (`/.well-known/tdmrep.json`)
- `/llms.txt`
- Official MCP Registry `server.json` (`2025-12-11` schema shape)
"""

from __future__ import annotations

import json
import re
from typing import Any


def _issue(rule_id: str, message: str, fix_hint: str) -> dict[str, str]:
    return {"rule_id": rule_id, "message": message, "fix_hint": fix_hint}


def _result(spec: str, status: str, score: int, issues: list[dict[str, str]]) -> dict[str, Any]:
    return {"spec": spec, "status": status, "score": max(0, min(100, score)), "issues": issues}


def validate_a2a_agent_card(status: int | None, body: str) -> dict[str, Any]:
    if status is None:
        return _result("a2a_agent_card", "unreachable", 0, [_issue("UNREACHABLE", "Network error fetching Agent Card.", "Ensure HTTPS endpoint is publicly reachable.")])
    if status == 404:
        return _result("a2a_agent_card", "missing", 0, [_issue("NOT_FOUND", "No /.well-known/agent-card.json found.", "Serve valid JSON at /.well-known/agent-card.json.")])
    if status != 200:
        return _result("a2a_agent_card", "fail", 0, [_issue("HTTP_ERROR", f"Unexpected HTTP {status}.", "Return HTTP 200 with application/json.")])
    txt = (body or "").strip()
    if txt.lower().startswith("<html") or txt.lower().startswith("<!doctype"):
        return _result("a2a_agent_card", "fail", 0, [_issue("SOFT_404_HTML", "Returned HTML instead of JSON.", "Configure route to return raw JSON, not SPA fallback HTML.")])
    try:
        obj = json.loads(txt)
    except Exception:
        return _result("a2a_agent_card", "fail", 0, [_issue("INVALID_JSON", "Body is not valid JSON.", "Fix JSON syntax errors.")])
    if not isinstance(obj, dict):
        return _result("a2a_agent_card", "fail", 10, [_issue("NOT_OBJECT", "Agent Card root must be a JSON object.", "Wrap fields in {...}.")])

    issues: list[dict[str, str]] = []
    score = 100
    for field, pen in (("name", 25), ("url", 25), ("version", 15)):
        if not obj.get(field):
            score -= pen
            issues.append(_issue(f"MISSING_{field.upper()}", f"Missing required field `{field}`.", f"Add a non-empty string `{field}`."))
    if not (obj.get("skills") or obj.get("capabilities")):
        score -= 20
        issues.append(_issue("MISSING_CAPABILITIES", "Missing `skills` or `capabilities`.", "Declare supported `skills` array or `capabilities` object."))
    if not obj.get("description"):
        score -= 10
        issues.append(_issue("MISSING_DESCRIPTION", "Missing `description`.", "Add a concise agent description."))

    if score >= 90:
        st = "pass"
    elif score >= 50:
        st = "partial"
    else:
        st = "fail"
    return _result("a2a_agent_card", st, score, issues)


def validate_tdmrep(status: int | None, body: str) -> dict[str, Any]:
    if status is None:
        return _result("tdmrep", "unreachable", 0, [_issue("UNREACHABLE", "Network error fetching tdmrep.json.", "Verify HTTPS reachability.")])
    if status == 404:
        return _result("tdmrep", "missing", 0, [_issue("NOT_FOUND", "No /.well-known/tdmrep.json found.", "Publish W3C TDMRep JSON array at /.well-known/tdmrep.json.")])
    if status != 200:
        return _result("tdmrep", "fail", 0, [_issue("HTTP_ERROR", f"Unexpected HTTP {status}.", "Return HTTP 200 with JSON array.")])
    try:
        obj = json.loads((body or "").strip())
    except Exception:
        return _result("tdmrep", "fail", 0, [_issue("INVALID_JSON", "Body is not valid JSON.", "Fix JSON syntax.")])

    if not isinstance(obj, list):
        if isinstance(obj, dict) and ("location" in obj or "tdm-reservation" in obj):
            return _result("tdmrep", "partial", 70, [_issue("ROOT_NOT_ARRAY", "W3C TDMRep requires a top-level JSON array even for one rule.", 'Wrap the object in `[ ... ]`, e.g. `[{"location":"/","tdm-reservation":1}]`.')])
        return _result("tdmrep", "fail", 10, [_issue("ROOT_NOT_ARRAY", "TDMRep must be a top-level JSON array of rule objects.", 'Use `[{"location":"/","tdm-reservation":1}]`.')])

    if not obj:
        return _result("tdmrep", "fail", 20, [_issue("EMPTY_ARRAY", "TDMRep array is empty.", "Add at least one `{location, tdm-reservation}` entry.")])

    issues: list[dict[str, str]] = []
    score = 100
    for idx, item in enumerate(obj):
        if not isinstance(item, dict):
            score -= 40
            issues.append(_issue("INVALID_RULE", f"Item [{idx}] is not an object.", "Each rule must be a JSON object."))
            continue
        if "location" not in item:
            score -= 30
            issues.append(_issue("MISSING_LOCATION", f"Item [{idx}] missing `location`.", 'Add `"location": "/"`.'))
        if item.get("tdm-reservation") not in (0, 1):
            score -= 30
            issues.append(_issue("INVALID_RESERVATION", f"Item [{idx}] `tdm-reservation` must be 0 or 1.", 'Set `"tdm-reservation": 1` or `0`.'))

    st = "pass" if score >= 90 else ("partial" if score >= 50 else "fail")
    return _result("tdmrep", st, score, issues)


def validate_llms_txt(status: int | None, body: str, content_type: str = "") -> dict[str, Any]:
    if status is None:
        return _result("llms_txt", "unreachable", 0, [_issue("UNREACHABLE", "Network error fetching /llms.txt.", "Verify HTTPS reachability.")])
    if status == 404:
        return _result("llms_txt", "missing", 0, [_issue("NOT_FOUND", "No /llms.txt found.", "Add a Markdown /llms.txt index at site root.")])
    if status != 200:
        return _result("llms_txt", "fail", 0, [_issue("HTTP_ERROR", f"Unexpected HTTP {status}.", "Return HTTP 200 with text/plain or text/markdown.")])
    ct = (content_type or "").lower()
    txt = (body or "").strip()
    if "text/html" in ct or txt.lower().startswith("<!doctype html") or txt.lower().startswith("<html"):
        return _result("llms_txt", "fail", 0, [_issue("SOFT_404_HTML", "Returned HTML instead of Markdown/text.", "Serve plain text/markdown at /llms.txt.")])

    issues: list[dict[str, str]] = []
    score = 100
    if not re.search(r"^#\s+\S+", txt, flags=re.M):
        score -= 35
        issues.append(_issue("MISSING_H1", "Missing `# Title` H1 header.", "Start /llms.txt with `# Project Name`."))
    if not re.search(r"^>\s+\S+", txt, flags=re.M):
        score -= 15
        issues.append(_issue("MISSING_SUMMARY", "Missing `> summary` blockquote.", "Add a 1-line `> ...` summary below H1."))
    if not re.search(r"\[[^\]]+\]\(https?://[^)]+\)", txt):
        score -= 25
        issues.append(_issue("MISSING_LINKS", "No Markdown links `[name](https://...)` found.", "Add curated links to key docs and JSON feeds."))
    if len(txt) < 40:
        score -= 25
        issues.append(_issue("TOO_SHORT", "Content shorter than 40 characters.", "Expand with concise documentation pointers."))

    st = "pass" if score >= 85 else ("partial" if score >= 50 else "fail")
    return _result("llms_txt", st, score, issues)


def validate_mcp_server_json(body: str) -> dict[str, Any]:
    try:
        obj = json.loads((body or "").strip())
    except Exception:
        return _result("mcp_server_json", "fail", 0, [_issue("INVALID_JSON", "server.json is not valid JSON.", "Fix JSON syntax.")])
    if not isinstance(obj, dict):
        return _result("mcp_server_json", "fail", 10, [_issue("NOT_OBJECT", "Root must be a JSON object.", "Wrap manifest in {...}.")])

    issues: list[dict[str, str]] = []
    score = 100
    if not str(obj.get("$schema") or "").startswith("https://"):
        score -= 15
        issues.append(_issue("MISSING_SCHEMA", "Missing `$schema` URL.", "Add Official MCP Registry 2025-12-11 `$schema`."))
    name = str(obj.get("name") or "")
    if "/" not in name or "." not in name.split("/", 1)[0]:
        score -= 25
        issues.append(_issue("INVALID_NAME", "Server `name` should use reverse-DNS namespace (`io.github.user/pkg`).", "Use `io.github.<org>/<server>`."))
    if not obj.get("version"):
        score -= 20
        issues.append(_issue("MISSING_VERSION", "Missing `version`.", 'Add `"version": "0.1.0"`.'))
    if not obj.get("description"):
        score -= 15
        issues.append(_issue("MISSING_DESCRIPTION", "Missing `description`.", "Add a concise server description."))
    if not (obj.get("packages") or obj.get("remotes")):
        score -= 25
        issues.append(_issue("MISSING_TRANSPORT", "Missing `packages` or `remotes`.", "Declare at least one npm/pypi package or streamable-http remote."))

    st = "pass" if score >= 85 else ("partial" if score >= 50 else "fail")
    return _result("mcp_server_json", st, score, issues)
