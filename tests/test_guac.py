"""Tests for the GUAC bridge (src/guac.py).

These tests never contact a GUAC server: they cover the pure helpers and the
file-level steps (staging, crosscheck) that do not need a live graph.
"""
from __future__ import annotations

import csv
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src import guac  # noqa: E402


class TestPackagePurls(unittest.TestCase):
    def test_scoped_and_unscoped(self):
        pkg = {"type": "npm", "namespaces": [
            {"namespace": "", "names": [{"name": "debug", "versions": [{"version": "4.4.3"}]}]},
            {"namespace": "%40scope", "names": [{"name": "pkg", "versions": [{"version": "1.0.0"}]}]},
        ]}
        self.assertEqual(
            sorted(guac.package_purls(pkg)),
            ["pkg:npm/%40scope/pkg@1.0.0", "pkg:npm/debug@4.4.3"])

    def test_versionless_node_from_depsdev_results(self):
        pkg = {"type": "npm", "namespaces": [
            {"namespace": "", "names": [{"name": "react-dom", "versions": []}]},
        ]}
        self.assertEqual(guac.package_purls(pkg), ["pkg:npm/react-dom"])

    def test_empty_package(self):
        self.assertEqual(guac.package_purls({"type": "npm", "namespaces": []}), [])


class TempTreeTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self._saved = (guac.RAW, guac.PROCESSED, guac.GUAC_DIR, guac.INGEST)
        guac.RAW = self.tmp / "raw"
        guac.PROCESSED = self.tmp / "processed"
        guac.GUAC_DIR = self.tmp / "guac"
        guac.INGEST = guac.GUAC_DIR / "ingest"
        (guac.RAW / "sboms").mkdir(parents=True)
        guac.PROCESSED.mkdir(parents=True)

    def tearDown(self):
        (guac.RAW, guac.PROCESSED, guac.GUAC_DIR, guac.INGEST) = self._saved
        self._tmp.cleanup()


class TestStaging(TempTreeTest):
    def _write_sbom(self, name: str, spec: str):
        (guac.RAW / "sboms" / name).write_text(json.dumps({
            "bomFormat": "CycloneDX",
            "specVersion": spec,
            "$schema": f"http://cyclonedx.org/schema/bom-{spec}.schema.json",
            "components": [{"name": "a", "purl": "pkg:npm/a@1.0.0"}],
            "dependencies": [{"ref": "pkg:npm/a@1.0.0", "dependsOn": []}],
        }))

    def test_stage_downgrades_only_the_spec_version(self):
        self._write_sbom("o__repo.cdx.json", "1.7")
        sample = self.tmp / "sample.csv"
        sample.write_text("repo,ecosystem,commit_sha\no/repo,npm,abc\n")
        saved_sample, saved_manifest = guac.ROOT, guac.STAGE_MANIFEST
        guac.ROOT = self.tmp
        guac.STAGE_MANIFEST = guac.GUAC_DIR / "ingest_manifest.json"
        try:
            guac.cmd_stage(None)
        finally:
            guac.ROOT = saved_sample
            guac.STAGE_MANIFEST = saved_manifest

        staged = json.loads((guac.INGEST / "o__repo.cdx.json").read_text())
        self.assertEqual(staged["specVersion"], "1.6")
        # Content of the graph survives the rewrite.
        self.assertEqual(staged["dependencies"][0]["ref"], "pkg:npm/a@1.0.0")
        self.assertEqual(len(staged["components"]), 1)

    def test_stage_records_missing_sbom(self):
        sample = self.tmp / "sample.csv"
        sample.write_text("repo,ecosystem,commit_sha\no/missing,npm,abc\n")
        saved_sample, saved_manifest = guac.ROOT, guac.STAGE_MANIFEST
        guac.ROOT = self.tmp
        guac.STAGE_MANIFEST = guac.GUAC_DIR / "ingest_manifest.json"
        try:
            guac.cmd_stage(None)
            manifest = json.loads(guac.STAGE_MANIFEST.read_text())
        finally:
            guac.ROOT = saved_sample
            guac.STAGE_MANIFEST = saved_manifest
        self.assertEqual(manifest["skipped"][0]["repo"], "o/missing")
        self.assertEqual(manifest["skipped"][0]["reason"], "no saved CycloneDX SBOM")


class TestCrosscheck(TempTreeTest):
    def _write_cdx(self, name: str, edges: dict[str, list[str]]):
        (guac.RAW / "sboms" / name).write_text(json.dumps({
            "bomFormat": "CycloneDX",
            "specVersion": "1.7",
            "components": [],
            "dependencies": [
                {"ref": ref, "dependsOn": deps} for ref, deps in edges.items()
            ],
        }))

    def test_cdx_children_strips_package_ids(self):
        self._write_cdx("o__r.cdx.json", {
            "pkg:npm/a@1.0.0?package-id=x": ["pkg:npm/b@1.0.0?package-id=y"],
        })
        children = guac.cdx_children()
        self.assertEqual(children["pkg:npm/a@1.0.0"], {"pkg:npm/b@1.0.0"})

    def test_crosscheck_counts_overlap_and_gaps(self):
        self._write_cdx("o__r.cdx.json", {
            "pkg:npm/sharp@0.34.5": [
                "pkg:npm/a@1.0.0", "pkg:npm/b@1.0.0", "pkg:npm/c@1.0.0",
            ],
            "pkg:npm/a@1.0.0": [],
        })
        edges = [
            {"subject_purl": "pkg:npm/sharp@0.34.5",
             "subject_type": "npm", "dep_purl": "pkg:npm/a@1.0.0",
             "dep_type": "DIRECT", "justification": "dependency data collected via deps.dev",
             "source": "deps.dev"},
            {"subject_purl": "pkg:npm/sharp@0.34.5",
             "subject_type": "npm", "dep_purl": "pkg:npm/z@9.0.0",
             "dep_type": "DIRECT", "justification": "dependency data collected via deps.dev",
             "source": "deps.dev"},
            {"subject_purl": "pkg:npm/sharp@0.34.5",
             "subject_type": "npm", "dep_purl": "pkg:npm/b@1.0.0",
             "dep_type": "DIRECT", "justification": "CDX BOM Dependency",
             "source": "sbom"},
        ]
        guac.write_csv(guac.PROCESSED / "guac_dep_edges.csv", guac.EDGE_FIELDS, edges)
        saved = guac.ROOT
        guac.ROOT = self.tmp
        try:
            self.assertEqual(guac.cmd_crosscheck(None), 0)
        finally:
            guac.ROOT = saved

        with (guac.PROCESSED / "guac_depsdev_crosscheck.csv").open() as fh:
            rows = list(csv.DictReader(fh))
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["cdx_children"], "3")
        self.assertEqual(row["depsdev_deps"], "2")
        self.assertEqual(row["in_both"], "1")
        self.assertEqual(row["only_cdx"], "2")
        self.assertEqual(row["only_depsdev"], "1")
        # SBOM-sourced edges must not be counted as deps.dev edges.
        self.assertNotIn("pkg:npm/b@1.0.0", row["purl"])


if __name__ == "__main__":
    unittest.main()
