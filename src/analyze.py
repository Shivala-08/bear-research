#!/usr/bin/env python3
"""Produce RQ1, RQ2 and RQ3 tables from processed CSVs only.

Outputs in reports/:
  rq1_checks.csv       per-check pass/fail/not_evaluated counts by ecosystem
  rq2_thresholds.csv   well-scored projects vs low-scoring/vulnerable dependencies
  rq3_packages.csv     ranked packages by distinct sampled projects, with findings
  rq2_by_dep_type.csv  RQ2 counts split by DIRECT / INDIRECT / UNKNOWN dependency
                       (only written when data/processed/dep_edges.csv exists)
  rq3_by_dep_type.csv  RQ3 packages with per-relation project counts
  dep_graph_coverage.csv  per-repo relation coverage from dep_edges.csv

Rules:
  * RQ1 keeps not_evaluated separate from fail.
  * pass = score >= 7, fail = 0 <= score < 7 (same assumption as normalize.py).
  * RQ2 thresholds: project overall >= 7, >= 8, >= 9. A dependency is
    "low-scoring" when its Scorecard overall is below the same threshold.
    A missing dependency Scorecard result is NOT low-scoring.
  * A dependency is "vulnerable" when its PURL has at least one OSV record
    for that exact version in vulns.csv. No OSV record means "no public record
    found", not "safe".
  * Coverage is printed next to every share.
  * Aggregates only; no maintainer names.
"""
from __future__ import annotations

import csv
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROCESSED = ROOT / "data" / "processed"
RAW = ROOT / "data" / "raw"
REPORTS = ROOT / "reports"
SAMPLE = ROOT / "sample.csv"
EDGES = PROCESSED / "dep_edges.csv"
DIAGNOSTICS = PROCESSED / "dep_graph_diagnostics.csv"
RELATIONS = ("DIRECT", "INDIRECT", "UNKNOWN")

THRESHOLDS = (7, 8, 9)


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


def to_float(value) -> float | None:
    try:
        if value is None or value == "":
            return None
        return float(value)
    except (TypeError, ValueError):
        return None


def repo_slug(repo: str) -> str:
    return repo.replace("/", "__")


def osv_purls_for_repo(repo: str) -> set[str]:
    path = RAW / "osv" / f"{repo_slug(repo)}.osv.json"
    purls: set[str] = set()
    if not path.exists():
        return purls
    import json
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return purls
    for result in (data.get("results") or []) if isinstance(data, dict) else []:
        for entry in result.get("packages") or []:
            purl = ((entry.get("package") or {}).get("purl") or "")
            if purl:
                purls.add(purl)
    return purls


def build_rq1(projects: list[dict], checks: list[dict]) -> list[dict]:
    repo_ecosystems: dict[str, set[str]] = defaultdict(set)
    for row in projects:
        repo_ecosystems[row["repo"]].add(row["ecosystem"])

    counts: dict[tuple[str, str], Counter] = defaultdict(Counter)
    for check in checks:
        for ecos in sorted(repo_ecosystems.get(check["repo"], set())):
            counts[(ecos, check["check_name"])][check["status"]] += 1

    rows = []
    for (ecos, check_name), counter in counts.items():
        total = counter["pass"] + counter["fail"] + counter["not_evaluated"]
        repos_in_ecosystem = len({r for r, es in repo_ecosystems.items() if ecos in es})
        rows.append({
            "ecosystem": ecos,
            "check_name": check_name,
            "pass": counter["pass"],
            "fail": counter["fail"],
            "not_evaluated": counter["not_evaluated"],
            "total": total,
            "repos": repos_in_ecosystem,
        })
    eco_order = {"npm": 0, "PyPI": 1}
    rows.sort(key=lambda r: (eco_order.get(r["ecosystem"], 9), r["ecosystem"],
                             -r["fail"], -r["not_evaluated"], r["check_name"]))
    return rows


def build_rq2(projects: list[dict], packages: list[dict], dep_map: list[dict],
              vulns: list[dict], sample_rows: list[dict]) -> list[dict]:
    repos_order: list[str] = []
    for row in sample_rows:
        if row["repo"] not in repos_order:
            repos_order.append(row["repo"])

    project_score: dict[str, float | None] = {}
    for row in projects:
        score = to_float(row.get("scorecard_overall"))
        if row["repo"] not in project_score or score is not None:
            project_score[row["repo"]] = score

    map_by_purl = {row["purl"]: row for row in dep_map}
    vuln_purls = {row["purl"] for row in vulns if row.get("purl")}

    pkgs_by_repo: dict[str, dict[str, dict]] = defaultdict(dict)
    for pkg in packages:
        purl = pkg.get("purl") or ""
        if purl:
            pkgs_by_repo[pkg["repo"]][purl] = pkg

    rows = []
    for threshold in THRESHOLDS:
        well_scored: list[str] = []
        with_low = with_vuln = with_either = 0
        deps_total = deps_with_scorecard = deps_with_osv = 0

        for repo in repos_order:
            score = project_score.get(repo)
            if score is None or score < threshold:
                continue
            well_scored.append(repo)
            repo_deps = pkgs_by_repo.get(repo, {})
            osv_purls = osv_purls_for_repo(repo)
            has_low = False
            has_vuln = False
            for purl in repo_deps:
                deps_total += 1
                dep = map_by_purl.get(purl, {})
                dep_score = to_float(dep.get("scorecard_overall"))
                if dep_score is not None:
                    deps_with_scorecard += 1
                    if dep_score < threshold:
                        has_low = True
                if purl in osv_purls:
                    deps_with_osv += 1
                if purl in vuln_purls:
                    has_vuln = True
            if has_low:
                with_low += 1
            if has_vuln:
                with_vuln += 1
            if has_low or has_vuln:
                with_either += 1

        denom = len(well_scored)

        def share(n: int) -> str:
            return f"{(n / denom):.3f}" if denom else ""

        rows.append({
            "threshold": threshold,
            "projects_total": len(repos_order),
            "projects_scored": sum(1 for r in repos_order if project_score.get(r) is not None),
            "well_scored_projects": denom,
            "well_scored_with_low_scoring_dep": with_low,
            "well_scored_with_vulnerable_dep": with_vuln,
            "well_scored_with_either": with_either,
            "share_with_low_scoring_dep": share(with_low),
            "share_with_vulnerable_dep": share(with_vuln),
            "share_with_either": share(with_either),
            "well_scored_deps_total": deps_total,
            "well_scored_deps_with_scorecard": deps_with_scorecard,
            "well_scored_deps_with_osv_result": deps_with_osv,
        })
    return rows


def build_rq3(packages: list[dict], dep_map: list[dict], vulns: list[dict],
              sample_rows: list[dict]) -> list[dict]:
    repos_order: list[str] = []
    for row in sample_rows:
        if row["repo"] not in repos_order:
            repos_order.append(row["repo"])
    osv_by_repo = {repo: osv_purls_for_repo(repo) for repo in repos_order}

    by_purl: dict[str, dict] = {}
    for pkg in packages:
        purl = pkg.get("purl") or ""
        if not purl:
            continue
        entry = by_purl.setdefault(purl, {
            "purl": purl,
            "name": pkg.get("name", ""),
            "version": pkg.get("version", ""),
            "ecosystem": pkg.get("ecosystem", ""),
            "projects": set(),
            "osv_projects": set(),
        })
        entry["projects"].add(pkg["repo"])
        if purl in osv_by_repo.get(pkg["repo"], set()):
            entry["osv_projects"].add(pkg["repo"])

    map_by_purl = {row["purl"]: row for row in dep_map}
    vulns_by_purl: dict[str, set[str]] = defaultdict(set)
    for vuln in vulns:
        if vuln.get("purl") and vuln.get("osv_id"):
            vulns_by_purl[vuln["purl"]].add(vuln["osv_id"])

    rows = []
    for purl, entry in by_purl.items():
        dep = map_by_purl.get(purl, {})
        ids = sorted(vulns_by_purl.get(purl, set()))
        rows.append({
            "purl": purl,
            "name": entry["name"],
            "version": entry["version"],
            "ecosystem": entry["ecosystem"],
            "projects_count": len(entry["projects"]),
            "projects_with_osv_result": len(entry["osv_projects"]),
            "vuln_count": len(ids),
            "vuln_ids": ";".join(ids),
            "scorecard_overall": dep.get("scorecard_overall", ""),
            "scorecard_status": dep.get("scorecard_status", ""),
            "map_status": dep.get("map_status", ""),
        })
    def score_sort(row: dict) -> tuple:
        score = to_float(row.get("scorecard_overall"))
        return (0, score) if score is not None else (1, 0.0)

    # Primary rank: number of distinct sampled projects. Ties: more OSV records,
    # then lower mapped Scorecard score, then PURL for a deterministic order.
    rows.sort(key=lambda r: (-r["projects_count"], -r["vuln_count"],
                             score_sort(r), r["purl"]))
    for i, row in enumerate(rows, start=1):
        row["rank"] = i
    return rows


def load_edges() -> dict[tuple[str, str], str]:
    """(repo, purl) -> DIRECT | INDIRECT | UNKNOWN from dep_edges.csv."""
    if not EDGES.exists():
        return {}
    return {(row["repo"], row["purl"]): row["relation"] for row in read_csv(EDGES)}


def relation_of(edges: dict[tuple[str, str], str], repo: str, purl: str) -> str:
    return edges.get((repo, purl), "UNKNOWN")


def build_rq2_by_dep_type(projects: list[dict], packages: list[dict],
                          dep_map: list[dict], vulns: list[dict],
                          sample_rows: list[dict],
                          edges: dict[tuple[str, str], str]) -> list[dict]:
    """Split the RQ2 dependency counts by direct / transitive / unknown relation."""
    repos_order: list[str] = []
    for row in sample_rows:
        if row["repo"] not in repos_order:
            repos_order.append(row["repo"])

    project_score: dict[str, float | None] = {}
    for row in projects:
        score = to_float(row.get("scorecard_overall"))
        if row["repo"] not in project_score or score is not None:
            project_score[row["repo"]] = score

    map_by_purl = {row["purl"]: row for row in dep_map}
    vuln_purls = {row["purl"] for row in vulns if row.get("purl")}
    pkgs_by_repo: dict[str, dict[str, dict]] = defaultdict(dict)
    for pkg in packages:
        purl = pkg.get("purl") or ""
        if purl:
            pkgs_by_repo[pkg["repo"]][purl] = pkg

    rows = []
    for threshold in THRESHOLDS:
        well_scored = [
            repo for repo in repos_order
            if (project_score.get(repo) is not None
                and project_score[repo] >= threshold)
        ]
        for relation in RELATIONS:
            deps_total = with_scorecard = with_osv = 0
            low = vuln = 0
            projects_low = set()
            projects_vuln = set()
            for repo in well_scored:
                osv_purls = osv_purls_for_repo(repo)
                for purl in pkgs_by_repo.get(repo, {}):
                    if relation_of(edges, repo, purl) != relation:
                        continue
                    deps_total += 1
                    dep_score = to_float(map_by_purl.get(purl, {}).get("scorecard_overall"))
                    if dep_score is not None:
                        with_scorecard += 1
                        if dep_score < threshold:
                            low += 1
                            projects_low.add(repo)
                    if purl in osv_purls:
                        with_osv += 1
                    if purl in vuln_purls:
                        vuln += 1
                        projects_vuln.add(repo)

            def share(n: int) -> str:
                return f"{(n / deps_total):.3f}" if deps_total else ""

            rows.append({
                "threshold": threshold,
                "dependency_type": relation,
                "well_scored_projects": len(well_scored),
                "deps_total": deps_total,
                "deps_with_scorecard": with_scorecard,
                "deps_with_osv_result": with_osv,
                "deps_low_scoring": low,
                "deps_vulnerable": vuln,
                "share_low_scoring": share(low),
                "share_vulnerable": share(vuln),
                "projects_with_low_scoring_dep": len(projects_low),
                "projects_with_vulnerable_dep": len(projects_vuln),
            })
    return rows


def build_rq3_by_dep_type(packages: list[dict], dep_map: list[dict],
                          vulns: list[dict], sample_rows: list[dict],
                          edges: dict[tuple[str, str], str]) -> list[dict]:
    """RQ3 packages with the number of projects where the package is direct."""
    base = build_rq3(packages, dep_map, vulns, sample_rows)
    per_purl: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    for pkg in packages:
        purl = pkg.get("purl") or ""
        if purl:
            per_purl[purl][relation_of(edges, pkg["repo"], purl)].add(pkg["repo"])
    rows = []
    for row in base:
        counts = per_purl.get(row["purl"], {})
        rows.append({
            "rank": row["rank"],
            "purl": row["purl"],
            "ecosystem": row["ecosystem"],
            "projects_count": row["projects_count"],
            "projects_direct": len(counts.get("DIRECT", set())),
            "projects_indirect": len(counts.get("INDIRECT", set())),
            "projects_unknown": len(counts.get("UNKNOWN", set())),
            "vuln_count": row["vuln_count"],
            "scorecard_overall": row["scorecard_overall"],
            "map_status": row["map_status"],
        })
    return rows


def build_dep_graph_coverage(sample_rows: list[dict], packages: list[dict],
                             edges: dict[tuple[str, str], str]) -> list[dict]:
    """Per-repo relation coverage, so every RQ2/RQ3 relation share has a denominator."""
    diag = {}
    if DIAGNOSTICS.exists():
        diag = {row["repo"]: row for row in read_csv(DIAGNOSTICS)}
    repos_order: list[str] = []
    for row in sample_rows:
        if row["repo"] not in repos_order:
            repos_order.append(row["repo"])
    counts: dict[str, dict[str, int]] = defaultdict(lambda: {r: 0 for r in RELATIONS})
    for pkg in packages:
        purl = pkg.get("purl") or ""
        if purl:
            counts[pkg["repo"]][relation_of(edges, pkg["repo"], purl)] += 1
    rows = []
    for repo in repos_order:
        c = counts.get(repo, {r: 0 for r in RELATIONS})
        total = sum(c.values())
        d = diag.get(repo, {})
        rows.append({
            "repo": repo,
            "package_rows": total,
            "direct": c["DIRECT"],
            "indirect": c["INDIRECT"],
            "unknown": c["UNKNOWN"],
            "resolved_share": f"{((c['DIRECT'] + c['INDIRECT']) / total):.3f}" if total else "",
            "root_rule": d.get("root_rule", ""),
            "root_ref": d.get("root_ref", ""),
            "status": d.get("status", ""),
            "note": d.get("note", ""),
        })
    return rows


def main() -> int:
    projects = read_csv(PROCESSED / "projects.csv")
    checks = read_csv(PROCESSED / "scorecard_checks.csv")
    packages = read_csv(PROCESSED / "packages.csv")
    vulns = read_csv(PROCESSED / "vulns.csv")
    dep_map = read_csv(PROCESSED / "dep_repo_map.csv")
    sample_rows = read_csv(SAMPLE)

    rq1 = build_rq1(projects, checks)
    write_csv(REPORTS / "rq1_checks.csv", [
        "ecosystem", "check_name", "pass", "fail", "not_evaluated", "total", "repos",
    ], rq1)

    rq2 = build_rq2(projects, packages, dep_map, vulns, sample_rows)
    write_csv(REPORTS / "rq2_thresholds.csv", [
        "threshold", "projects_total", "projects_scored", "well_scored_projects",
        "well_scored_with_low_scoring_dep", "well_scored_with_vulnerable_dep",
        "well_scored_with_either", "share_with_low_scoring_dep",
        "share_with_vulnerable_dep", "share_with_either",
        "well_scored_deps_total", "well_scored_deps_with_scorecard",
        "well_scored_deps_with_osv_result",
    ], rq2)

    rq3 = build_rq3(packages, dep_map, vulns, sample_rows)
    write_csv(REPORTS / "rq3_packages.csv", [
        "rank", "purl", "name", "version", "ecosystem", "projects_count",
        "projects_with_osv_result", "vuln_count", "vuln_ids",
        "scorecard_overall", "scorecard_status", "map_status",
    ], rq3)

    edges = load_edges()
    if edges:
        rq2_type = build_rq2_by_dep_type(projects, packages, dep_map, vulns,
                                         sample_rows, edges)
        write_csv(REPORTS / "rq2_by_dep_type.csv", [
            "threshold", "dependency_type", "well_scored_projects", "deps_total",
            "deps_with_scorecard", "deps_with_osv_result", "deps_low_scoring",
            "deps_vulnerable", "share_low_scoring", "share_vulnerable",
            "projects_with_low_scoring_dep", "projects_with_vulnerable_dep",
        ], rq2_type)

        rq3_type = build_rq3_by_dep_type(packages, dep_map, vulns, sample_rows, edges)
        write_csv(REPORTS / "rq3_by_dep_type.csv", [
            "rank", "purl", "ecosystem", "projects_count", "projects_direct",
            "projects_indirect", "projects_unknown", "vuln_count",
            "scorecard_overall", "map_status",
        ], rq3_type)

        coverage = build_dep_graph_coverage(sample_rows, packages, edges)
        write_csv(REPORTS / "dep_graph_coverage.csv", [
            "repo", "package_rows", "direct", "indirect", "unknown",
            "resolved_share", "root_rule", "root_ref", "status", "note",
        ], coverage)
        resolved = sum(1 for row in coverage if row["status"] == "resolved")
        print(f"[analyze] relation tables written; {resolved}/{len(coverage)} "
              f"repositories have an identified dependency root")
    else:
        print("[analyze] data/processed/dep_edges.csv missing; "
              "relation tables skipped (run src/dep_graph.py)")

    print(f"[analyze] RQ1 rows={len(rq1)} RQ2 rows={len(rq2)} RQ3 packages={len(rq3)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
