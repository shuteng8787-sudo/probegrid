"""Offline unit tests for E1 LiveProbe."""

from __future__ import annotations

import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import collector  # noqa: E402


class TestLiveProbe(unittest.TestCase):
    def test_classify_all_five_states(self) -> None:
        self.assertEqual(
            collector.classify_probe_response(200, "application/json", '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26"}}'),
            "live_handshake_ok",
        )
        self.assertEqual(
            collector.classify_probe_response(200, "text/event-stream", 'event: message\ndata: {"result":{"protocolVersion":"2025-03-26"}}'),
            "live_handshake_ok",
        )
        self.assertEqual(collector.classify_probe_response(401, "application/json", ""), "auth_gated_live")
        self.assertEqual(collector.classify_probe_response(403, "text/plain", ""), "auth_gated_live")
        self.assertEqual(collector.classify_probe_response(200, "text/html", "<html>not mcp</html>"), "protocol_error")
        self.assertEqual(collector.classify_probe_response(405, "text/plain", ""), "protocol_error")
        self.assertEqual(collector.classify_probe_response(503, "text/plain", ""), "server_error")
        self.assertEqual(collector.classify_probe_response(None, "", "", "timeout"), "unreachable")

    def test_compute_uptime_pct_and_render(self) -> None:
        pct = collector.compute_uptime_pct([
            {"state": "live_handshake_ok"},
            {"state": "auth_gated_live"},
            {"state": "unreachable"},
            {"state": "server_error"},
        ])
        self.assertEqual(pct, 50.0)
        html_doc = collector.render_html({
            "generated_at": "2026-12-23T00:00:00Z",
            "summary": {"probed_count": 1, "live_handshake_ok": 1, "auth_gated_live": 0, "protocol_error": 0, "server_error": 0, "unreachable": 0},
            "endpoints": [{"name": "acme/mcp@1.0", "url": "https://mcp.acme.example", "transport": "streamable-http", "http_status": 200, "latency_ms": 120, "state": "live_handshake_ok", "uptime_pct": 100.0}],
        })
        self.assertIn("LiveProbe", html_doc)
        self.assertIn("live_handshake_ok", html_doc)

    def test_shanghai_date_str_crosses_midnight_before_utc(self) -> None:
        self.assertEqual(
            collector.shanghai_date_str(datetime(2026, 12, 23, 17, 5, tzinfo=timezone.utc)),
            "2026-12-24",
        )
        self.assertEqual(
            collector.shanghai_date_str(datetime(2026, 12, 23, 15, 55, tzinfo=timezone.utc)),
            "2026-12-23",
        )


if __name__ == "__main__":
    unittest.main()
