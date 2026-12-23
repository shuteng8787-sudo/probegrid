"""Offline unit tests for E4 TechOracle Brier (including deadline window edge cases)."""

from __future__ import annotations

import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import collector  # noqa: E402


class TestTechOracleBrier(unittest.TestCase):
    def test_pre_deadline_hit_resolves_one_even_if_gone_on_deadline(self) -> None:
        rows = [{
            "commit_id": "llms_txt_adoption:example.com:2026-12",
            "date": "2026-12-23",
            "category": "llms_txt_adoption",
            "target_key": "example.com",
            "question": "Will example.com pass /llms.txt by 2027-02-06?",
            "probability": 0.2,
            "resolve_by": "2027-02-06",
            "resolved_outcome": None,
        }]
        # Feb 5: passes -> records pre-deadline hit
        r1, n1, _ = collector.resolve_commitments(rows, "2027-02-05", {}, {}, {"example.com": "pass"})
        self.assertEqual(n1, 0)
        self.assertEqual(r1[0]["first_observed_hit_date"], "2027-02-05")
        # Feb 6: disappeared -> STILL resolves 1 because hit occurred before deadline!
        r2, n2, _ = collector.resolve_commitments(r1, "2027-02-06", {}, {}, {"example.com": "missing"})
        self.assertEqual(n2, 1)
        self.assertEqual(r2[0]["resolved_outcome"], 1)

    def test_post_deadline_hit_never_backfills_missed_deadline_window(self) -> None:
        rows = [{
            "commit_id": "llms_txt_adoption:late.com:2026-12",
            "date": "2026-12-23",
            "category": "llms_txt_adoption",
            "target_key": "late.com",
            "question": "Will late.com pass /llms.txt by 2027-02-06?",
            "probability": 0.2,
            "resolve_by": "2027-02-06",
            "resolved_outcome": None,
        }]
        # Feb 6: unreachable -> deferred on deadline
        r1, n1, d1 = collector.resolve_commitments(rows, "2027-02-06", {}, {}, {"late.com": "unreachable"})
        self.assertEqual(n1, 0)
        self.assertEqual(d1, 1)
        self.assertEqual(r1[0]["resolution_status"], "deferred_on_deadline")
        # Feb 7: passes AFTER deadline -> NEVER scored 1; marked unresolvable!
        r2, n2, d2 = collector.resolve_commitments(r1, "2027-02-07", {}, {}, {"late.com": "pass"})
        self.assertEqual(n2, 0)
        self.assertEqual(d2, 1)
        self.assertIsNone(r2[0]["resolved_outcome"])
        self.assertEqual(r2[0]["resolution_status"], "unresolvable_missed_deadline_window")

    def test_generate_commitments_immutable_and_on_deadline_resolve(self) -> None:
        now = datetime(2026, 12, 23, tzinfo=timezone.utc)
        d2 = {"advisories": [{"cve": "CVE-2026-1111", "package": "langchain", "epss": 0.4, "in_cisa_kev": False}]}
        e2 = {"packages": [{"ecosystem": "pypi", "package": "ghost-ai-pkg", "status": "unclaimed_vacant"}]}
        e3 = {"domains": [{"domain": "example.com", "llms_txt": {"status": "missing"}}]}
        c1 = collector.generate_candidate_commitments("2026-12-23", now, d2, e2, e3, set())
        self.assertEqual(len(c1), 3)
        c2 = collector.generate_candidate_commitments("2026-12-23", now, d2, e2, e3, {r["commit_id"] for r in c1})
        self.assertEqual(len(c2), 0)

        # Resolve strictly on each item's exact resolve_by date
        rows = [dict(r, resolve_by="2027-01-22") for r in c1]
        resolved, cnt, deferred = collector.resolve_commitments(
            rows,
            "2027-01-22",
            cve_status_map={"CVE-2026-1111": True},
            pkg_status_map={"pypi:ghost-ai-pkg": "unclaimed_vacant"},
            domain_status_map={"example.com": "pass"},
        )
        self.assertEqual(cnt, 3)
        self.assertEqual(deferred, 0)
        brier = collector.compute_brier_score([(r["probability"], r["resolved_outcome"]) for r in resolved])
        self.assertIsNotNone(brier)


if __name__ == "__main__":
    unittest.main()
