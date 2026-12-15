"""Tests for analysis rules: RQ1 status counts, RQ2 missing-data rule, RQ3 grouping."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.analyze import build_rq1, build_rq2, build_rq3  # noqa: E402


class TestRq1(unittest.TestCase):
    def test_not_evaluated_is_separate_and_mixed_repo_counts_in_both(self):
        projects = [
            {"repo": "a/x", "ecosystem": "npm"},
            {"repo": "a/x", "ecosystem": "PyPI"},
            {"repo": "b/y", "ecosystem": "npm"},
        ]
        checks = [
            {"repo": "a/x", "check_name": "C1", "status": "pass"},
            {"repo": "a/x", "check_name": "C1", "status": "fail"},
            {"repo": "b/y", "check_name": "C1", "status": "fail"},
            {"repo": "a/x", "check_name": "C2", "status": "not_evaluated"},
            {"repo": "b/y", "check_name": "C2", "status": "pass"},
        ]
        rows = {(r["ecosystem"], r["check_name"]): r for r in build_rq1(projects, checks)}
        npm_c1 = rows[("npm", "C1")]
        self.assertEqual((npm_c1["pass"], npm_c1["fail"], npm_c1["not_evaluated"]), (1, 2, 0))
        self.assertEqual(npm_c1["repos"], 2)
        pypi_c2 = rows[("PyPI", "C2")]
        self.assertEqual((pypi_c2["pass"], pypi_c2["fail"], pypi_c2["not_evaluated"]), (0, 0, 1))
        self.assertEqual(pypi_c2["repos"], 1)


class TestRq2(unittest.TestCase):
    def test_missing_dependency_score_is_not_low(self):
        projects = [
            {"repo": "a/x", "ecosystem": "npm", "scorecard_overall": "8"},
            {"repo": "b/y", "ecosystem": "PyPI", "scorecard_overall": "6"},
        ]
        packages = [
            {"repo": "a/x", "purl": "pkg:npm/low@1.0.0"},
            {"repo": "a/x", "purl": "pkg:npm/noscore@1.0.0"},
            {"repo": "b/y", "purl": "pkg:pypi/ok@1.0.0"},
        ]
        dep_map = [
            {"purl": "pkg:npm/low@1.0.0", "scorecard_overall": "5"},
            {"purl": "pkg:npm/noscore@1.0.0", "scorecard_overall": ""},
            {"purl": "pkg:pypi/ok@1.0.0", "scorecard_overall": "9"},
        ]
        vulns = [{"purl": "pkg:npm/noscore@1.0.0", "osv_id": "OSV-1"}]
        sample_rows = [
            {"repo": "a/x", "ecosystem": "npm"},
            {"repo": "b/y", "ecosystem": "PyPI"},
        ]
        rows = {r["threshold"]: r for r in build_rq2(
            projects, packages, dep_map, vulns, sample_rows)}
        t8 = rows[8]
        self.assertEqual(t8["well_scored_projects"], 1)  # only a/x has >= 8
        self.assertEqual(t8["well_scored_with_low_scoring_dep"], 1)
        self.assertEqual(t8["well_scored_with_vulnerable_dep"], 1)
        self.assertEqual(t8["well_scored_with_either"], 1)
        self.assertEqual(t8["share_with_either"], "1.000")
        self.assertEqual(t8["well_scored_deps_total"], 2)
        self.assertEqual(t8["well_scored_deps_with_scorecard"], 1)  # missing score excluded
        self.assertEqual(t8["well_scored_deps_with_osv_result"], 0)
        t9 = rows[9]
        self.assertEqual(t9["well_scored_projects"], 0)
        self.assertEqual(t9["share_with_either"], "")


class TestRq3(unittest.TestCase):
    def test_distinct_projects_and_vuln_count(self):
        packages = [
            {"repo": "a/x", "purl": "pkg:npm/p@1.0.0", "name": "p", "version": "1.0.0", "ecosystem": "npm"},
            {"repo": "b/y", "purl": "pkg:npm/p@1.0.0", "name": "p", "version": "1.0.0", "ecosystem": "npm"},
            {"repo": "a/x", "purl": "pkg:npm/q@1.0.0", "name": "q", "version": "1.0.0", "ecosystem": "npm"},
        ]
        dep_map = [
            {"purl": "pkg:npm/p@1.0.0", "scorecard_overall": "7.5",
             "scorecard_status": "found", "map_status": "mapped_scored"},
        ]
        vulns = [
            {"purl": "pkg:npm/p@1.0.0", "osv_id": "OSV-2"},
            {"purl": "pkg:npm/p@1.0.0", "osv_id": "OSV-1"},
        ]
        rows = build_rq3(packages, dep_map, vulns, [{"repo": "a/x"}])
        self.assertEqual(rows[0]["purl"], "pkg:npm/p@1.0.0")
        self.assertEqual(rows[0]["projects_count"], 2)
        self.assertEqual(rows[0]["vuln_count"], 2)
        self.assertEqual(rows[0]["rank"], 1)
        self.assertEqual(rows[1]["purl"], "pkg:npm/q@1.0.0")
        self.assertEqual(rows[1]["projects_count"], 1)


if __name__ == "__main__":
    unittest.main()
