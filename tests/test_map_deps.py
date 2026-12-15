"""Tests for PURL and repository metadata mapping helpers."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.map_deps import (  # noqa: E402
    extract_candidates,
    is_valid_purl,
    normalize_github_repo,
    purl_parts,
)


class TestNormalizeGithubRepo(unittest.TestCase):
    def test_urls(self):
        cases = {
            "git+https://github.com/Axios/axios.git": "axios/axios",
            "https://github.com/psf/requests": "psf/requests",
            "git://github.com/owner/repo.git": "owner/repo",
            "ssh://git@github.com/owner/repo.git": "owner/repo",
            "github:owner/repo": "owner/repo",
            "vercel/next.js": "vercel/next.js",
            "https://github.com/owner/repo/tree/main/packages/x": "owner/repo",
        }
        for value, expected in cases.items():
            self.assertEqual(normalize_github_repo(value), expected, value)

    def test_non_github(self):
        self.assertIsNone(normalize_github_repo("https://gitlab.com/owner/repo"))
        self.assertIsNone(normalize_github_repo(""))
        self.assertIsNone(normalize_github_repo(None))


class TestRegistryCandidates(unittest.TestCase):
    def test_npm_repository_object(self):
        meta = {"repository": {"url": "git+https://github.com/nextauthjs/next-auth.git"},
                "homepage": "https://authjs.dev"}
        self.assertEqual(extract_candidates("npm", meta), ["nextauthjs/next-auth"])

    def test_npm_homepage_fallback(self):
        meta = {"repository": None, "homepage": "https://github.com/owner/repo"}
        self.assertEqual(extract_candidates("npm", meta), ["owner/repo"])

    def test_pypi_source_url(self):
        meta = {"info": {"project_urls": {
            "Documentation": "https://docs.example.com",
            "Source": "https://github.com/psf/requests",
        }, "home_page": None}}
        self.assertEqual(extract_candidates("pypi", meta), ["psf/requests"])

    def test_pypi_homepage_fallback(self):
        meta = {"info": {"project_urls": {
            "Documentation": "https://docs.example.com",
            "Homepage": "https://github.com/owner/repo",
        }, "home_page": None}}
        self.assertEqual(extract_candidates("pypi", meta), ["owner/repo"])

    def test_pypi_multiple_distinct_sources(self):
        meta = {"info": {"project_urls": {
            "Source": "https://github.com/owner/one",
            "Repository": "https://github.com/owner/two",
        }, "home_page": None}}
        self.assertEqual(extract_candidates("pypi", meta), ["owner/one", "owner/two"])

    def test_purl_parts_and_validity(self):
        self.assertEqual(purl_parts("pkg:pypi/typing-extensions@4.12.2"),
                         ("pypi", "typing-extensions", "4.12.2"))
        self.assertTrue(is_valid_purl("pkg:npm/%40auth/core@0.41.2"))
        self.assertFalse(is_valid_purl(""))


if __name__ == "__main__":
    unittest.main()
