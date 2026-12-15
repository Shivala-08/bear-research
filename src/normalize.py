#!/usr/bin/env python3
"""Normalize raw Scorecard, SBOM and OSV files into processed CSVs.

Outputs (data/processed/):
  projects.csv         repo, ecosystem, commit_sha, scorecard_overall, scan_time, tool_versions
  scorecard_checks.csv repo, check_name, score, status, reason
  packages.csv         repo, purl, name, version, ecosystem, direct_or_transitive, depth
  vulns.csv            purl, osv_id, aliases, severity_as_reported, fixed_version

The rules follow the project spec:
  * Scorecard score -1 or missing means not_evaluated.
  * pass = score >= 7, fail = 0 <= score < 7. This is an explicit assumption;
    Scorecard does not define a binary pass/fail.
  * A missing SBOM does not crash; the repo simply has no package rows.
  * Direct/transitive and depth are stored as "unknown" because the Syft
    CycloneDX output does not identify the root project's direct dependencies.
"""
from __future__ import annotations

import csv
import json
import sys
from collections import OrderedDict
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "sample.csv"
RAW = ROOT / "data" / "raw"
PROCESSED = ROOT / "data" / "processed"
MANIFEST = RAW / "run_manifest.json"

PASS_THRESHOLD = 7


def repo_slug(repo: str) -> str:
    return repo.replace("/", "__")


def read_csv(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def write_csv(path: Path, fieldnames: list[str], rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def purl_parts(purl: str) -> tuple[str, str, str] | None:
    """Return (type, name, version) from a PURL, or None if unparseable."""
    if not purl or not purl.startswith("pkg:"):
        return None
    rest = purl[4:].split("?", 1)[0].split("#", 1)[0]
    if "/" not in rest:
        return None
    ptype, path = rest.split("/", 1)
    path = unquote(path)
    if not path:
        return None
    if "@" in path:
        name, version = path.rsplit("@", 1)
    else:
        name, version = path, ""
    return ptype.lower(), name, version


def display_ecosystem(purl_type: str) -> str:
    return {"npm": "npm", "pypi": "PyPI"}.get(purl_type.lower(), purl_type)


def load_manifest() -> dict:
    if MANIFEST.exists():
        try:
            return json.loads(MANIFEST.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return {}
    return {}


def parse_scorecard_checks(data: dict, repo: str) -> list[dict]:
    rows = []
    for check in data.get("checks") or []:
        score = check.get("score")
        name = check.get("name", "")
        if score is None or (isinstance(score, (int, float)) and score < 0):
            status = "not_evaluated"
            score_value: object = "" if score is None else score
        else:
            status = "pass" if score >= PASS_THRESHOLD else "fail"
            score_value = score
        rows.append({
            "repo": repo,
            "check_name": name,
            "score": score_value,
            "status": status,
            "reason": check.get("reason", "") or "",
        })
    return rows


def parse_cyclonedx_packages(data: dict, repo: str,
                             allowed_ecosystems: set[str] | None = None) -> list[dict]:
    rows = []
    seen = set()
    for comp in data.get("components") or []:
        if comp.get("type") not in (None, "library"):
            continue  # skip file/metadata components that Syft adds
        purl = comp.get("purl") or ""
        name = comp.get("name") or ""
        version = comp.get("version") or ""
        parts = purl_parts(purl) if purl else None
        if parts:
            ecos = display_ecosystem(parts[0])
            name = name or parts[1]
            version = version or parts[2]
        else:
            ecos = ""
        if allowed_ecosystems and ecos and ecos not in allowed_ecosystems:
            continue
        key = (purl, name, version)
        if key in seen:
            continue
        seen.add(key)
        rows.append({
            "repo": repo,
            "purl": purl,
            "name": name,
            "version": version,
            "ecosystem": ecos,
            "direct_or_transitive": "unknown",
            "depth": "unknown",
        })
    return rows


def severity_as_reported(vuln: dict) -> str:
    db = vuln.get("database_specific") or {}
    sev = db.get("severity")
    if isinstance(sev, str) and sev.strip():
        return sev.strip()
    parts = []
    for item in vuln.get("severity") or []:
        score = item.get("score") or ""
        kind = item.get("type") or ""
        if score:
            parts.append(f"{kind}:{score}" if kind else score)
    return ";".join(parts)


def fixed_version(vuln: dict, purl: str, pkg_name: str = "", pkg_ecosystem: str = "") -> str:
    fixed: list[str] = []
    target = purl_parts(purl) if purl else None
    for aff in vuln.get("affected") or []:
        pkg = aff.get("package") or {}
        match = False
        aff_purl = pkg.get("purl") or ""
        aff_parts = purl_parts(aff_purl) if aff_purl else None
        if target and aff_parts:
            if (target[0] == aff_parts[0]
                    and target[1].lower() == aff_parts[1].lower()):
                match = True
        if not match and pkg_name and pkg_ecosystem:
            if (str(pkg.get("name", "")).lower() == pkg_name.lower()
                    and str(pkg.get("ecosystem", "")) == pkg_ecosystem):
                match = True
        if not match:
            continue
        for rng in aff.get("ranges") or []:
            for event in rng.get("events") or []:
                val = event.get("fixed")
                if val is not None and val not in fixed:
                    fixed.append(val)
    return ";".join(fixed)


def parse_osv_results(data: dict) -> list[dict]:
    rows = []
    seen = set()
    for result in data.get("results") or []:
        for entry in result.get("packages") or []:
            pkg = entry.get("package") or {}
            purl = pkg.get("purl") or ""
            name = pkg.get("name") or ""
            ecos = pkg.get("ecosystem") or ""
            for vuln in entry.get("vulnerabilities") or []:
                osv_id = vuln.get("id") or ""
                key = (purl, osv_id)
                if key in seen:
                    continue
                seen.add(key)
                rows.append({
                    "purl": purl,
                    "osv_id": osv_id,
                    "aliases": ";".join(vuln.get("aliases") or []),
                    "severity_as_reported": severity_as_reported(vuln),
                    "fixed_version": fixed_version(vuln, purl, name, ecos),
                })
    return rows


def main() -> int:
    sample_rows = read_csv(SAMPLE)
    manifest = load_manifest()
    tool_versions = manifest.get("tool_versions") or {}
    tool_versions_json = json.dumps(tool_versions, sort_keys=True) if tool_versions else ""

    repos: "OrderedDict[str, str]" = OrderedDict()
    allowed_by_repo: dict[str, set[str]] = {}
    for row in sample_rows:
        repo, sha, ecos = row["repo"], row["commit_sha"], row["ecosystem"]
        if repo in repos and repos[repo] != sha:
            raise SystemExit(f"sample.csv: {repo} has two different SHAs")
        repos[repo] = sha
        allowed_by_repo.setdefault(repo, set()).add(ecos)

    project_rows = []
    check_rows = []
    package_rows = []
    vuln_rows = []

    for repo, sha in repos.items():
        slug = repo_slug(repo)
        sc_path = RAW / "scorecard" / f"{slug}.json"
        sc_data = None
        if sc_path.exists():
            try:
                sc_data = json.loads(sc_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                sc_data = None
        score = ""
        scan_time = ""
        if isinstance(sc_data, dict):
            raw_score = sc_data.get("score")
            if isinstance(raw_score, (int, float)) and raw_score >= 0:
                score = raw_score
            scan_time = sc_data.get("date", "") or ""
            check_rows.extend(parse_scorecard_checks(sc_data, repo))

        for row in sample_rows:
            if row["repo"] != repo:
                continue
            project_rows.append({
                "repo": repo,
                "ecosystem": row["ecosystem"],
                "commit_sha": sha,
                "scorecard_overall": score,
                "scan_time": scan_time,
                "tool_versions": tool_versions_json,
            })

        cdx_path = RAW / "sboms" / f"{slug}.cdx.json"
        if cdx_path.exists():
            try:
                cdx_data = json.loads(cdx_path.read_text(encoding="utf-8"))
                package_rows.extend(parse_cyclonedx_packages(
                    cdx_data, repo, allowed_by_repo.get(repo)))
            except json.JSONDecodeError:
                pass

        osv_path = RAW / "osv" / f"{slug}.osv.json"
        if osv_path.exists():
            try:
                osv_data = json.loads(osv_path.read_text(encoding="utf-8"))
                vuln_rows.extend(parse_osv_results(osv_data))
            except json.JSONDecodeError:
                pass

    project_rows.sort(key=lambda r: (r["repo"], r["ecosystem"]))
    check_rows.sort(key=lambda r: (r["repo"], r["check_name"]))
    package_rows.sort(key=lambda r: (
        r["repo"], r["ecosystem"], r["name"], r["version"], r["purl"]))
    # Deduplicate vulnerabilities by (purl, osv_id) across repos.
    deduped_vulns = {}
    for row in vuln_rows:
        deduped_vulns.setdefault((row["purl"], row["osv_id"]), row)
    vuln_rows = sorted(deduped_vulns.values(), key=lambda r: (r["purl"], r["osv_id"]))

    write_csv(PROCESSED / "projects.csv", [
        "repo", "ecosystem", "commit_sha", "scorecard_overall", "scan_time", "tool_versions",
    ], project_rows)
    write_csv(PROCESSED / "scorecard_checks.csv", [
        "repo", "check_name", "score", "status", "reason",
    ], check_rows)
    write_csv(PROCESSED / "packages.csv", [
        "repo", "purl", "name", "version", "ecosystem",
        "direct_or_transitive", "depth",
    ], package_rows)
    write_csv(PROCESSED / "vulns.csv", [
        "purl", "osv_id", "aliases", "severity_as_reported", "fixed_version",
    ], vuln_rows)

    print(f"[normalize] projects={len(project_rows)} checks={len(check_rows)} "
          f"packages={len(package_rows)} vulns={len(vuln_rows)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
