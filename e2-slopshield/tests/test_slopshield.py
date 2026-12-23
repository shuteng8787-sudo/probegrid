"""Offline unit tests for E2 SlopShield."""

from __future__ import annotations

import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import collector  # noqa: E402


class TestSlopShield(unittest.TestCase):
    def test_classify_package_states(self) -> None:
        now = datetime(2026, 12, 23, tzinfo=timezone.utc)
        self.assertEqual(collector.classify_package("pypi", "ghost", 404, None, None, now)["status"], "unclaimed_vacant")
        self.assertEqual(collector.classify_package("pypi", "down", None, None, None, now)["status"], "fetch_error")

        fresh = {"releases": {"0.0.1": [{"upload_time_iso_8601": "2026-12-20T00:00:00Z"}]}, "info": {"project_urls": {}}}
        self.assertEqual(collector.classify_package("pypi", "flip", 200, fresh, "unclaimed_vacant", now)["status"], "suddenly_claimed_alert")
        self.assertEqual(collector.classify_package("pypi", "newpkg", 200, fresh, None, now)["status"], "newly_registered_watch")

        old = {
            "time": {"created": "2024-01-01T00:00:00Z"},
            "versions": {"1.0.0": {}, "1.1.0": {}, "1.2.0": {}},
            "repository": {"url": "https://github.com/acme/lib"},
        }
        self.assertEqual(collector.classify_package("npm", "stable", 200, old, None, now)["status"], "established_package")


if __name__ == "__main__":
    unittest.main()
