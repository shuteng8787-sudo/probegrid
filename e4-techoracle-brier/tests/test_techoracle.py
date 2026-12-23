"""Offline unit tests for E4 TechOracle Brier."""

from __future__ import annotations

import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import collector  # noqa: E402


class TestTechOracleBrier(unittest.TestCase):
    def test_generate_commitments_immutable_and_resolve_brier(self) -> None:
        now = datetime(2026, 12, 23, tzinfo=timezone.utc)
        d2 = {"advisories": [{"cve": "CVE-2026-1111", "package": "langchain", "epss": 0.4, "in_cisa_kev": False}]}
        e2 = {"packages": [{"ecosystem": "pypi", "package": "ghost-ai-pkg", "status": "unclaimed_vacant"}]}
        e3 = {"domains": [{"domain": "example.com", "llms_txt": {"status": "missing"}}]}

        c1 = collector.generate_candidate_commitments("2026-12-23", now, d2, e2, e3, set())
        self.assertEqual(len(c1), 3)
        existing_ids = {r["commit_id"] for r in c1}
        c2 = collector.generate_candidate_commitments("2026-12-23", now, d2, e2, e3, existing_ids)
        self.assertEqual(len(c2), 0)

        resolved, cnt = collector.resolve_commitments(
            c1,
            "2027-03-01",
            kev_cves={"CVE-2026-1111"},
            claimed_pkgs=set(),
            llms_domains={"example.com"},
        )
        self.assertEqual(cnt, 3)
        brier = collector.compute_brier_score([(r["probability"], r["resolved_outcome"]) for r in resolved])
        self.assertIsNotNone(brier)
        self.assertGreaterEqual(brier, 0.0)
        self.assertLessEqual(brier, 1.0)


if __name__ == "__main__":
    unittest.main()
