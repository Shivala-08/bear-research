"""Tests for the SBOM dependency-graph resolver (src/dep_graph.py)."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src import dep_graph  # noqa: E402


def write_cdx(path: Path, dependencies: list[dict], components: list[dict] | None = None):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": components or [],
        "dependencies": dependencies,
    }))


class GraphTestCase(unittest.TestCase):
    """Point the module at a temporary raw tree for each test."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self._saved = (dep_graph.RAW, dep_graph.PROCESSED, dep_graph.SAMPLE,
                       dep_graph.OVERRIDES)
        dep_graph.RAW = self.tmp / "raw"
        dep_graph.PROCESSED = self.tmp / "processed"
        dep_graph.SAMPLE = self.tmp / "sample.csv"
        dep_graph.OVERRIDES = self.tmp / "roots_override.csv"
        (dep_graph.RAW / "sboms").mkdir(parents=True)

    def tearDown(self):
        (dep_graph.RAW, dep_graph.PROCESSED, dep_graph.SAMPLE,
         dep_graph.OVERRIDES) = self._saved
        self._tmp.cleanup()


class TestRootDetection(GraphTestCase):
    def test_component_ref_root_when_it_reaches_cataloged_packages(self):
        graph = {
            "abc123": ["pkg:pypi/anyio@4.0.0"],
            "pkg:pypi/anyio@4.0.0": ["pkg:pypi/idna@3.0.0"],
            "pkg:pypi/idna@3.0.0": [],
        }
        roots, rule, _ = dep_graph.find_roots(
            "fastapi/fastapi", graph, {"pkg:pypi/anyio@4.0.0"})
        self.assertEqual(roots, ["abc123"])
        self.assertEqual(rule, "R1_component_ref")

    def test_component_ref_ignored_when_it_reaches_nothing_cataloged(self):
        # A Rust crate sub-build whose subtree holds no cataloged package must not
        # become the root of a PyPI repository.
        graph = {
            "cratebuild": ["pkg:cargo/ahash@0.8.14"],
            "pkg:cargo/ahash@0.8.14": [],
            "pkg:pypi/pydantic": ["pkg:pypi/annotated-types@0.7.0"],
            "pkg:pypi/annotated-types@0.7.0": [],
        }
        roots, rule, _ = dep_graph.find_roots(
            "pydantic/pydantic", graph,
            {"pkg:pypi/annotated-types@0.7.0"})
        self.assertEqual(roots, ["pkg:pypi/pydantic"])
        self.assertEqual(rule, "R2a_zero_indegree_name")

    def test_scoped_package_is_not_a_repo_name_match(self):
        # @emnapi/core must never be read as the root of vuejs/core.
        graph = {
            "pkg:npm/%40emnapi/core@1.11.1": ["pkg:npm/tslib@2.0.0"],
            "pkg:npm/other@1.0.0": ["pkg:npm/tslib@2.0.0"],
            "pkg:npm/tslib@2.0.0": [],
        }
        roots, rule, _ = dep_graph.find_roots(
            "vuejs/core", graph, {"pkg:npm/tslib@2.0.0"})
        self.assertEqual(roots, [])
        self.assertEqual(rule, "R4_ambiguous")

    def test_single_zero_indegree_node_with_edges_becomes_root(self):
        graph = {
            "pkg:npm/%40emnapi/core@1.11.1": ["pkg:npm/tslib@2.0.0"],
            "pkg:npm/tslib@2.0.0": [],
        }
        roots, rule, _ = dep_graph.find_roots(
            "vuejs/core", graph, {"pkg:npm/tslib@2.0.0"})
        self.assertEqual(roots, ["pkg:npm/%40emnapi/core@1.11.1"])
        self.assertEqual(rule, "R3_single_zero_indegree")

    def test_override_wins_and_allows_multiple_roots(self):
        dep_graph.OVERRIDES.write_text(
            "repo,root_ref,evidence\n"
            "o/mono,pkg:npm/app@1.0.0,package.json\n"
            "o/mono,pkg:pypi/app@1.0.0,pyproject.toml\n"
        )
        graph = {
            "pkg:npm/app@1.0.0": ["pkg:npm/left-pad@1.3.0"],
            "pkg:pypi/app@1.0.0": ["pkg:pypi/six@1.16.0"],
            "pkg:npm/left-pad@1.3.0": [],
            "pkg:pypi/six@1.16.0": [],
        }
        roots, rule, _ = dep_graph.find_roots("o/mono", graph, set())
        self.assertEqual(rule, "R0_override")
        self.assertEqual(sorted(roots),
                         ["pkg:npm/app@1.0.0", "pkg:pypi/app@1.0.0"])

    def test_missing_graph_reports_itself(self):
        roots, rule, _ = dep_graph.find_roots("o/empty", {}, set())
        self.assertEqual(roots, [])
        self.assertEqual(rule, "graph_missing")


class TestDepthAndRelations(GraphTestCase):
    def test_bfs_depths_and_relation_labels(self):
        graph = {
            "root": ["pkg:npm/a@1.0.0"],
            "pkg:npm/a@1.0.0": ["pkg:npm/b@1.0.0"],
            "pkg:npm/b@1.0.0": ["pkg:npm/c@1.0.0"],
            "pkg:npm/c@1.0.0": [],
            "pkg:npm/orphan@1.0.0": [],
        }
        depths = dep_graph.bfs_depths(graph, "root")
        self.assertEqual(depths["pkg:npm/a@1.0.0"], 1)
        self.assertEqual(depths["pkg:npm/b@1.0.0"], 2)
        self.assertNotIn("pkg:npm/orphan@1.0.0", depths)
        self.assertEqual(dep_graph.relation_for(1), "DIRECT")
        self.assertEqual(dep_graph.relation_for(3), "INDIRECT")
        self.assertEqual(dep_graph.relation_for(None), "UNKNOWN")

    def test_multi_root_uses_minimum_depth(self):
        graph = {
            "r1": ["pkg:npm/x@1.0.0"],
            "r2": ["pkg:npm/y@1.0.0", "pkg:npm/x@1.0.0"],
            "pkg:npm/y@1.0.0": ["pkg:npm/x@1.0.0"],
            "pkg:npm/x@1.0.0": [],
        }
        depths = dep_graph.multi_root_depths(graph, ["r1", "r2"])
        self.assertEqual(depths["pkg:npm/x@1.0.0"], 1)

    def test_build_repo_marks_unknown_when_graph_missing(self):
        packages = [{"purl": "pkg:npm/a@1.0.0"}]
        rows, diag = dep_graph.build_repo("o/repo", packages)
        self.assertEqual(rows[0]["relation"], "UNKNOWN")
        self.assertEqual(rows[0]["note"], "sbom_has_no_dependency_graph")
        self.assertEqual(diag["status"], "unresolved")

    def test_build_repo_walks_saved_sbom(self):
        write_cdx(dep_graph.RAW / "sboms" / "o__repo.cdx.json", [
            {"ref": "pkg:npm/app@1.0.0", "dependsOn": ["pkg:npm/direct@1.0.0"]},
            {"ref": "pkg:npm/direct@1.0.0", "dependsOn": ["pkg:npm/deep@1.0.0"]},
            {"ref": "pkg:npm/deep@1.0.0", "dependsOn": []},
        ])
        packages = [
            {"purl": "pkg:npm/app@1.0.0"},
            {"purl": "pkg:npm/direct@1.0.0"},
            {"purl": "pkg:npm/deep@1.0.0"},
        ]
        rows, diag = dep_graph.build_repo("o/repo", packages)
        by_purl = {row["purl"]: row for row in rows}
        # The project's own package is the root, not one of its dependencies.
        self.assertEqual(by_purl["pkg:npm/app@1.0.0"]["relation"], "UNKNOWN")
        self.assertEqual(by_purl["pkg:npm/app@1.0.0"]["note"], "root_package")
        self.assertEqual(by_purl["pkg:npm/direct@1.0.0"]["relation"], "DIRECT")
        self.assertEqual(by_purl["pkg:npm/deep@1.0.0"]["relation"], "INDIRECT")
        self.assertEqual(by_purl["pkg:npm/deep@1.0.0"]["depth"], 2)
        self.assertEqual(diag["status"], "resolved")
        self.assertEqual(diag["root_rule"], "R3_single_zero_indegree")


class TestRefHelpers(unittest.TestCase):
    def test_normalize_ref_strips_cyclonedx_decorations(self):
        self.assertEqual(
            dep_graph.normalize_ref("pkg:npm/%40a/b@1.0.0?package-id=abc"),
            "pkg:npm/%40a/b@1.0.0")

    def test_purl_name_splits_scope(self):
        self.assertEqual(dep_graph.purl_name("pkg:npm/%40scope/pkg@1.0.0"),
                         ("pkg", "%40scope"))
        self.assertEqual(dep_graph.purl_name("pkg:npm/pkg@1.0.0"), ("pkg", ""))


if __name__ == "__main__":
    unittest.main()
