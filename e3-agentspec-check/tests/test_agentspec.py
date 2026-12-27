"""Offline unit tests for E3 AgentSpec Check."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import collector  # noqa: E402
import validator  # noqa: E402


class TestAgentSpec(unittest.TestCase):
    def test_a2a_agent_card_validator(self) -> None:
        ok = validator.validate_a2a_agent_card(200, '{"name":"Bot","url":"https://a.example","version":"1.0","description":"Demo agent","skills":[{"id":"s1"}]}')
        self.assertEqual(ok["status"], "pass")
        self.assertEqual(validator.validate_a2a_agent_card(200, "<html>404</html>")["status"], "fail")
        self.assertEqual(validator.validate_a2a_agent_card(404, "")["status"], "missing")

    def test_tdmrep_validator(self) -> None:
        self.assertEqual(validator.validate_tdmrep(200, '[{"location":"/","tdm-reservation":1}]')["status"], "pass")
        self.assertEqual(validator.validate_tdmrep(200, '{"location":"/","tdm-reservation":1}')["status"], "partial")
        self.assertEqual(validator.validate_tdmrep(200, '{"unrelated":true}')["status"], "fail")

    def test_llms_txt_validator(self) -> None:
        good = "# Demo\n> Concise summary.\n\n- [Docs](https://example.com/docs)\n"
        self.assertEqual(validator.validate_llms_txt(200, good, "text/markdown")["status"], "pass")
        self.assertEqual(validator.validate_llms_txt(200, "<!doctype html><html></html>", "text/html")["status"], "fail")

    def test_mcp_server_json_validator_and_badge(self) -> None:
        good = '{"$schema":"https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json","name":"io.github.acme/demo","version":"0.1.0","description":"Demo MCP","packages":[{"registryType":"npm","identifier":"demo"}]}'
        self.assertEqual(validator.validate_mcp_server_json(good)["status"], "pass")
        svg = collector.render_badge_svg("example.com", "pass", "missing", "pass")
        self.assertIn("2/3 specs", svg)
        self.assertTrue(svg.startswith("<svg"))

    def test_fetch_retries_transient_errors(self) -> None:
        class _Resp:
            status = 200
            headers = {"Content-Type": "text/markdown"}

            def read(self, _n: int) -> bytes:
                return b"# Demo\n> Ok\n"

            def __enter__(self) -> "_Resp":
                return self

            def __exit__(self, *_a: object) -> None:
                return None

        class _FlakyOpener:
            def __init__(self) -> None:
                self.calls = 0

            def open(self, _req: object, timeout: int = 12) -> _Resp:
                self.calls += 1
                if self.calls == 1:
                    raise TimeoutError("transient timeout")
                return _Resp()

        op = _FlakyOpener()
        st, ct, body = collector._fetch(op, "https://example.com/llms.txt", retries=1, timeout=1)  # type: ignore[arg-type]
        self.assertEqual(st, 200)
        self.assertEqual(ct, "text/markdown")
        self.assertIn("# Demo", body)
        self.assertEqual(op.calls, 2)


if __name__ == "__main__":
    unittest.main()
