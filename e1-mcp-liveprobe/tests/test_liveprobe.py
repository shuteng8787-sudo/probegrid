"""Offline unit tests for E1 LiveProbe."""

from __future__ import annotations

import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import collector  # noqa: E402


class TestLiveProbe(unittest.TestCase):
    def test_classify_all_states_and_diagnostics(self) -> None:
        self.assertEqual(
            collector.classify_probe_response(200, "application/json", '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","serverInfo":{"name":"demo"}}}'),
            "live_handshake_ok",
        )
        ok_det = collector.classify_probe_details(
            200, "application/json", '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","serverInfo":{"name":"demo-srv"}}}'
        )
        self.assertEqual(ok_det["reason_code"], "json_ok")
        self.assertEqual(ok_det["negotiated_protocol_version"], "2025-03-26")
        self.assertEqual(ok_det["server_name"], "demo-srv")

        sse_det = collector.classify_probe_details(
            200, "text/event-stream", 'event: message\ndata: {"result":{"protocolVersion":"2025-03-26"}}'
        )
        self.assertEqual(sse_det["state"], "live_handshake_ok")
        self.assertEqual(sse_det["reason_code"], "sse_ok")

        rpc_err = collector.classify_probe_details(
            200, "application/json", '{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"Method not found"}}'
        )
        self.assertEqual(rpc_err["state"], "jsonrpc_error")
        self.assertEqual(rpc_err["reason_code"], "jsonrpc_method_not_found")
        self.assertEqual(rpc_err["jsonrpc_error_code"], -32601)

        auth_json = collector.classify_probe_details(401, "application/json", '{"error":"unauthorized"}')
        self.assertEqual(auth_json["state"], "auth_gated_live")
        self.assertEqual(auth_json["auth_kind"], "json_or_rpc")
        self.assertEqual(auth_json["reason_code"], "auth_json_or_rpc")

        auth_html = collector.classify_probe_details(401, "text/html; charset=utf-8", "<html><body>Sign in</body></html>")
        self.assertEqual(auth_html["state"], "auth_gated_live")
        self.assertEqual(auth_html["auth_kind"], "html_login_page")
        self.assertEqual(auth_html["reason_code"], "auth_html_login_page")

        rl = collector.classify_probe_details(429, "application/json", '{"error":"slow down"}', retry_after="120")
        self.assertEqual(rl["state"], "rate_limited")
        self.assertEqual(rl["reason_code"], "rate_limited_429")
        self.assertEqual(rl["retry_after_sec"], 120)

        self.assertEqual(collector.classify_probe_response(200, "text/html", "<html>not mcp</html>"), "protocol_error")
        self.assertEqual(collector.classify_probe_details(405, "text/plain", "")["reason_code"], "http_405")
        self.assertEqual(collector.classify_probe_details(406, "text/plain", "")["reason_code"], "http_406")
        self.assertEqual(collector.classify_probe_details(503, "text/plain", "")["reason_code"], "http_503")
        self.assertEqual(collector.classify_probe_details(None, "", "", "getaddrinfo failed")["reason_code"], "dns_nxdomain")
        self.assertEqual(collector.classify_probe_details(None, "", "", "Network is unreachable")["reason_code"], "ipv6_no_route")
        self.assertEqual(collector.classify_probe_details(None, "", "", "[SSL: CERTIFICATE_VERIFY_FAILED] cert expired")["reason_code"], "tls_cert_error")
        self.assertEqual(collector.classify_probe_details(None, "", "", "EOF occurred in violation of protocol (_ssl.c)")["reason_code"], "tls_eof_or_handshake")
        self.assertEqual(collector.classify_probe_details(None, "", "", "The read operation timed out")["reason_code"], "timeout")

    def test_compute_uptime_pct_excludes_rate_limited_and_renders(self) -> None:
        pct = collector.compute_uptime_pct([
            {"state": "live_handshake_ok"},
            {"state": "auth_gated_live"},
            {"state": "rate_limited"},
            {"state": "unreachable"},
            {"state": "server_error"},
        ])
        self.assertEqual(pct, 50.0)
        self.assertIsNone(collector.compute_uptime_pct([{"state": "rate_limited"}]))
        html_doc = collector.render_html({
            "generated_at": "2026-12-23T00:00:00Z",
            "summary": {
                "probed_count": 1,
                "live_handshake_ok": 1,
                "auth_gated_live": 0,
                "jsonrpc_error": 0,
                "rate_limited": 0,
                "protocol_error": 0,
                "server_error": 0,
                "unreachable": 0,
            },
            "endpoints": [{
                "name": "acme/mcp@1.0",
                "url": "https://mcp.acme.example",
                "transport": "streamable-http",
                "http_status": 200,
                "latency_ms": 120,
                "state": "live_handshake_ok",
                "reason_code": "json_ok",
                "reason_detail": "MCP initialize OK (proto 2025-03-26)",
                "uptime_pct": 100.0,
            }],
        })
        self.assertIn("LiveProbe", html_doc)
        self.assertIn("live_handshake_ok", html_doc)
        self.assertIn("json_ok", html_doc)
        self.assertIn("Reason / Detail", html_doc)

    def test_shanghai_date_str_crosses_midnight_before_utc(self) -> None:
        self.assertEqual(
            collector.shanghai_date_str(datetime(2026, 12, 23, 17, 5, tzinfo=timezone.utc)),
            "2026-12-24",
        )
        self.assertEqual(
            collector.shanghai_date_str(datetime(2026, 12, 23, 15, 55, tzinfo=timezone.utc)),
            "2026-12-23",
        )

    def test_probe_endpoint_retries_transient_error(self) -> None:
        calls = {"n": 0}

        class _OkResp:
            status = 200
            headers = {"Content-Type": "application/json"}

            def read(self, _n: int) -> bytes:
                return b'{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26"}}'

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        class _FlakyOpener:
            def open(self, _req, timeout=8):
                calls["n"] += 1
                if calls["n"] == 1:
                    raise TimeoutError("transient jitter")
                return _OkResp()

        ep = {"name": "demo/mcp@1.0", "url": "https://demo.example/mcp", "transport": "streamable-http"}
        with mock.patch.dict("os.environ", {}, clear=True):
            res = collector.probe_endpoint(_FlakyOpener(), ep, retries=1, retry_delay=0)
        self.assertEqual(res["state"], "live_handshake_ok")
        self.assertEqual(calls["n"], 2)

    def test_fetch_remote_endpoints_enforces_per_domain_cap(self) -> None:
        import json as _json
        servers = [
            {"server": {"name": f"ac.newscience/srv{i}", "version": "1.0", "remotes": [{"url": f"https://sub{i}.newscience.ac/mcp", "type": "streamable-http"}]}}
            for i in range(8)
        ] + [
            {"server": {"name": "io.acme/demo", "version": "1.0", "remotes": [{"url": "https://acme.io/mcp", "type": "streamable-http"}]}},
            {"server": {"name": "dev.beta/demo", "version": "1.0", "remotes": [{"url": "https://beta.dev/mcp", "type": "streamable-http"}]}},
        ]

        class _RegResp:
            def read(self) -> bytes:
                return _json.dumps({"servers": servers, "metadata": {}}).encode("utf-8")

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        class _FakeOpener:
            def open(self, _req, timeout=15):
                return _RegResp()

        eps = collector.fetch_remote_endpoints(_FakeOpener(), max_servers=50, limit=10, max_per_domain=2)
        newscience_eps = [e for e in eps if "newscience.ac" in e["url"]]
        self.assertEqual(len(newscience_eps), 2)
        self.assertEqual(len(eps), 4)


if __name__ == "__main__":
    unittest.main()
