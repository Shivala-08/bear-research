"""Parser tests using one small saved fixture per tool."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.normalize import (  # noqa: E402
    fixed_version,
    parse_cyclonedx_packages,
    parse_osv_results,
    parse_scorecard_checks,
    purl_parts,
    severity_as_reported,
)

FIXTURES = ROOT / "tests" / "fixtures"


class TestScorecardParser(unittest.TestCase):
    def setUp(self):
        self.data = json.loads((FIXTURES / "scorecard_sample.json").read_text())

    def test_status_mapping(self):
        rows = {r["check_name"]: r for r in parse_scorecard_checks(self.data, "o/r")}
        self.assertEqual(rows["Binary-Artifacts"]["status"], "pass")
        self.assertEqual(rows["Binary-Artifacts"]["score"], 10)
        self.assertEqual(rows["Code-Review"]["status"], "fail")
        self.assertEqual(rows["Code-Review"]["score"], 0)
        self.assertEqual(rows["CI-Tests"]["status"], "not_evaluated")
        self.assertEqual(rows["Security-Policy"]["status"], "fail")
        self.assertEqual(rows["Security-Policy"]["score"], 4)

    def test_missing_score_is_not_evaluated(self):
        data = {"checks": [{"name": "X", "score": None, "reason": ""}]}
        rows = parse_scorecard_checks(data, "o/r")
        self.assertEqual(rows[0]["status"], "not_evaluated")
        self.assertEqual(rows[0]["score"], "")

    def test_fixture_total(self):
        self.assertEqual(len(parse_scorecard_checks(self.data, "o/r")), 4)


class TestCycloneDxParser(unittest.TestCase):
    def setUp(self):
        self.data = json.loads((FIXTURES / "cyclonedx_sample.json").read_text())

    def test_library_components_only(self):
        rows = parse_cyclonedx_packages(self.data, "o/r")
        self.assertEqual(len(rows), 2)  # the file component is skipped
        self.assertEqual(rows[0]["name"], "@auth/core")
        self.assertEqual(rows[0]["version"], "0.41.2")
        self.assertEqual(rows[0]["purl"], "pkg:npm/%40auth/core@0.41.2")
        self.assertEqual(rows[0]["ecosystem"], "npm")
        self.assertEqual(rows[0]["direct_or_transitive"], "unknown")
        self.assertEqual(rows[0]["depth"], "unknown")

    def test_ecosystem_filter(self):
        rows = parse_cyclonedx_packages(self.data, "o/r", {"PyPI"})
        self.assertEqual(rows, [])

    def test_purl_parts(self):
        self.assertEqual(purl_parts("pkg:npm/%40auth/core@0.41.2"),
                         ("npm", "@auth/core", "0.41.2"))
        self.assertEqual(purl_parts("pkg:pypi/requests@2.31.0"),
                         ("pypi", "requests", "2.31.0"))
        self.assertIsNone(purl_parts("not-a-purl"))


class TestOsvParser(unittest.TestCase):
    def setUp(self):
        self.data = json.loads((FIXTURES / "osv_sample.json").read_text())

    def test_one_vulnerability(self):
        rows = parse_osv_results(self.data)
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["purl"], "pkg:npm/%40auth/core@0.41.2")
        self.assertEqual(row["osv_id"], "GHSA-7rqj-j65f-68wh")
        self.assertEqual(row["aliases"], "CVE-2026-73420")
        self.assertEqual(row["severity_as_reported"], "CRITICAL")
        self.assertEqual(row["fixed_version"], "0.41.3")

    def test_fixed_version_ignores_other_package(self):
        vuln = self.data["results"][0]["packages"][0]["vulnerabilities"][0]
        self.assertEqual(
            fixed_version(vuln, "pkg:npm/other@1.0.0", "other", "npm"), "")

    def test_severity_fallback_to_vector(self):
        vuln = {"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N"}]}
        self.assertEqual(severity_as_reported(vuln), "CVSS_V3:CVSS:3.1/AV:N")
        self.assertEqual(severity_as_reported({}), "")


if __name__ == "__main__":
    unittest.main()
