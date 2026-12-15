#!/usr/bin/env python3
"""Render Markdown tables and generate README.md from saved CSV and JSON files.

Inputs:
  reports/rq1_checks.csv, rq2_thresholds.csv, rq3_packages.csv
  data/processed/coverage.csv
  sample.csv
  data/raw/run_manifest.json
  data/raw/deps/map_manifest.json
  README.template.md

Outputs:
  reports/rq1_checks.md, rq2_thresholds.md, rq3_packages.md, coverage.md
  README.md (generated; edit README.template.md, then run `make analyze`)

Every table cell comes from a saved file. This script adds no numbers of its own.
"""
from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROCESSED = ROOT / "data" / "processed"
RAW = ROOT / "data" / "raw"
REPORTS = ROOT / "reports"
SAMPLE = ROOT / "sample.csv"
TEMPLATE = ROOT / "README.template.md"
README = ROOT / "README.md"

RQ3_TOP_N = 30


def read_csv(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def md_escape(value) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ").strip()


def md_table(headers: list[str], rows: list[list]) -> str:
    lines = ["| " + " | ".join(headers) + " |",
             "| " + " | ".join("---" for _ in headers) + " |"]
    for row in rows:
        lines.append("| " + " | ".join(md_escape(c) for c in row) + " |")
    return "\n".join(lines)


def sample_table() -> str:
    rows = read_csv(SAMPLE)
    return md_table(
        ["Repo", "Ecosystem", "Pinned commit SHA"],
        [[r["repo"], r["ecosystem"], r["commit_sha"]] for r in rows],
    )


def sample_size() -> tuple[int, int, int]:
    rows = read_csv(SAMPLE)
    return len({r["repo"] for r in rows}), len(rows), len({r["ecosystem"] for r in rows})


def sample_summary() -> str:
    repos, rows, ecos = sample_size()
    return (
        f"This is a **pilot**, not a finished study. It uses {repos} repositories "
        f"({rows} repo-ecosystem rows) in {ecos} ecosystems. It cannot answer "
        "BEAR's questions for whole ecosystems, and it does not claim statistical "
        "representativeness."
    )


def sample_size_text() -> str:
    repos, rows, _ecos = sample_size()
    return f"{repos} repositories ({rows} repo-ecosystem rows)"


def tool_versions_table() -> str:
    manifest = load_json(RAW / "run_manifest.json")
    versions = (manifest or {}).get("tool_versions") or {}
    order = ["scorecard", "syft", "osv-scanner"]
    rows = [[name, versions.get(name, "unknown")] for name in order]
    return md_table(["Tool", "Pinned version recorded in run_manifest.json"], rows)


def scan_status_table() -> str:
    manifest = load_json(RAW / "run_manifest.json")
    if not manifest:
        return "_run_manifest.json is missing._"
    repos: list[str] = []
    status: dict[str, dict[str, str]] = {}
    for run in manifest.get("runs") or []:
        repo = run.get("repo", "")
        if repo not in repos:
            repos.append(repo)
        status.setdefault(repo, {})[run.get("step", "")] = run.get("status", "")
    rows = []
    for repo in repos:
        s = status.get(repo, {})
        rows.append([
            repo,
            s.get("scorecard", "not run"),
            s.get("syft", "not run"),
            s.get("osv", "not run"),
        ])
    return md_table(["Repo", "Scorecard", "Syft", "OSV-Scanner"], rows)


def map_summary() -> str:
    manifest = load_json(RAW / "deps" / "map_manifest.json")
    if not manifest:
        return "Mapping summary is missing."
    counts = manifest.get("map_status_counts") or {}
    parts = [f"`{k}`: {v}" for k, v in sorted(counts.items())]
    return (f"Unique PURLs mapped: **{manifest.get('unique_purls', 0)}**. "
            f"Status counts: " + ", ".join(parts) + ".")


def load_json(path: Path):
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None


def rq2_summary() -> str:
    rows = read_csv(REPORTS / "rq2_thresholds.csv")
    if not rows:
        return "_No RQ2 rows._"
    if all(str(r.get("well_scored_projects", "0")) == "0" for r in rows):
        thresholds = ", ".join(r["threshold"] for r in rows)
        return (
            f"**The denominator is 0 at every threshold ({thresholds}).** No sampled "
            "project reached the lowest Scorecard overall threshold, so RQ2 shares "
            "cannot be computed for this snapshot. This is a limitation of the "
            "sample, not evidence that well-scored projects have no weak dependencies. "
            "I did not add repositories after seeing scores, to avoid cherry-picking."
        )
    parts = []
    for r in rows:
        denom = r["well_scored_projects"]
        share = r["share_with_either"]
        pct = f" ({float(share) * 100:.1f}%)" if share and denom != "0" else ""
        parts.append(
            f"threshold {r['threshold']}: {r['well_scored_with_either']}/{denom} "
            f"well-scored projects{pct}"
        )
    return "Generated summary: " + "; ".join(parts) + "."


def rq2_limitation() -> str:
    rows = read_csv(REPORTS / "rq2_thresholds.csv")
    if not rows:
        return "_No RQ2 rows._"
    if all(str(r.get("well_scored_projects", "0")) == "0" for r in rows):
        return (
            "**RQ2 could not be answered with this sample.** Both external "
            "projects scored below the lowest RQ2 threshold, so the RQ2 "
            "denominator is zero (see the RQ2 table). The method and table are in "
            "place; a larger pre-registered external sample is needed before "
            "making any RQ2 claim."
        )
    counts = "; ".join(
        f"threshold {r['threshold']}: {r['well_scored_projects']} well-scored "
        f"project(s)" for r in rows
    )
    return (
        "Small denominator: " + counts + ". The extra external repositories "
        "were added as a fixed pre-registered batch after the first two external "
        "projects scored below the lowest threshold; all were kept regardless of "
        "their scores. Treat shares as preliminary and read the denominator and "
        "coverage next to every share."
    )


def key_observations() -> str:
    lines = []
    manifest = load_json(RAW / "deps" / "map_manifest.json")
    if manifest:
        counts = manifest.get("map_status_counts") or {}
        lines.append(
            f"- Dependency mapping: {manifest.get('unique_purls', 0)} unique PURLs; "
            + ", ".join(f"{k}: {v}" for k, v in sorted(counts.items()))
            + "."
        )
    rq3 = read_csv(REPORTS / "rq3_packages.csv")
    if rq3:
        vuln_rows = [r for r in rq3 if int(r.get("vuln_count") or 0) > 0]
        lines.append(
            f"- OSV findings: {len(vuln_rows)} of {len(rq3)} unique PURLs have at "
            "least one OSV record for that exact version."
        )
        top = rq3[0]
        score = top.get("scorecard_overall") or "no score"
        lines.append(
            f"- Most shared PURL: {top.get('name')} {top.get('version')} "
            f"({top.get('ecosystem')}), in {top.get('projects_count')} sampled "
            f"projects; mapped Scorecard overall: {score}."
        )
        if vuln_rows:
            v = vuln_rows[0]
            vscore = v.get("scorecard_overall") or "no score"
            lines.append(
                f"- Most shared PURL with an OSV record: {v.get('name')} "
                f"{v.get('version')} ({v.get('ecosystem')}), in "
                f"{v.get('projects_count')} sampled projects, {v.get('vuln_count')} "
                f"OSV records; mapped Scorecard overall: {vscore}."
            )
    coverage_path = PROCESSED / "coverage.csv"
    if coverage_path.exists():
        cov = read_csv(coverage_path)
        if cov:
            total = sum(int(r["deps_total"]) for r in cov)
            sc = sum(int(r["deps_with_scorecard"]) for r in cov)
            repo = sum(int(r["deps_with_repo"]) for r in cov)
            osv = sum(int(r["deps_with_osv_result"]) for r in cov)
            lines.append(
                f"- Coverage totals across {len(cov)} repos: {total} dependency "
                f"rows; {repo} with a source repo, {sc} with a Scorecard result, "
                f"{osv} with an OSV result."
            )
    return "\n".join(lines) if lines else "_No observations generated._"


def render_rq1() -> tuple[str, str]:
    rows = read_csv(REPORTS / "rq1_checks.csv")
    table = md_table(
        ["Ecosystem", "Check", "Pass", "Fail", "Not evaluated", "Total", "Repos"],
        [[r["ecosystem"], r["check_name"], r["pass"], r["fail"],
          r["not_evaluated"], r["total"], r["repos"]] for r in rows],
    )
    note = (
        "Assumption: pass = Scorecard check score >= 7, fail = score 0-6, "
        "not_evaluated = score -1 or missing. Scorecard does not define a binary "
        "pass/fail, so this threshold is an explicit pilot choice. Repos with two "
        "ecosystems (`codebase-chunker`, `viswarupam-slm`) appear in both ecosystem "
        "columns; `Repos` is the number of repo-ecosystem observations in that ecosystem."
    )
    md = "# RQ1: Scorecard check outcomes by ecosystem\n\n" + table + "\n\n" + note + "\n"
    return table, md


def render_rq2() -> tuple[str, str]:
    rows = read_csv(REPORTS / "rq2_thresholds.csv")
    table_rows = []
    for r in rows:
        denom = r["well_scored_projects"]
        either = r["well_scored_with_either"]
        share = f"{either}/{denom}"
        if denom not in ("", "0"):
            share += f" ({float(r['share_with_either']) * 100:.1f}%)"
        deps_total = r["well_scored_deps_total"]
        cov_sc = r["well_scored_deps_with_scorecard"]
        cov_osv = r["well_scored_deps_with_osv_result"]
        table_rows.append([
            r["threshold"], denom, r["well_scored_with_low_scoring_dep"],
            r["well_scored_with_vulnerable_dep"], either, share,
            f"{cov_sc}/{deps_total}", f"{cov_osv}/{deps_total}",
        ])
    table = md_table(
        ["Project threshold", "Well-scored projects (denominator)",
         "With low-scoring dep", "With vulnerable dep", "With either",
         "Share with either", "Deps with Scorecard / total", "Deps with OSV result / total"],
        table_rows,
    )
    note = (
        "Definitions: a project is well-scored when its overall Scorecard score >= "
        "the threshold. A dependency is low-scoring when its mapped Scorecard "
        "overall is below the same threshold. A dependency is vulnerable when its "
        "exact PURL appears in `vulns.csv` (OSV record for that version). A missing "
        "dependency Scorecard result is never counted as low-scoring. Coverage "
        "columns cover dependencies of the well-scored projects only, counted as "
        "unique PURLs. Thresholds 7, 8 and 9 are exploratory, not established definitions."
    )
    md = "# RQ2: Well-scored projects with weak dependencies\n\n" + table + "\n\n" + note + "\n"
    return table, md


def render_rq3() -> tuple[str, str]:
    rows = read_csv(REPORTS / "rq3_packages.csv")
    top = rows[:RQ3_TOP_N]
    table = md_table(
        ["Rank", "Package", "Version", "Ecosystem", "Projects",
         "Projects with OSV result", "OSV vulns", "Scorecard overall", "Map status"],
        [[r["rank"], r["name"], r["version"], r["ecosystem"], r["projects_count"],
          r["projects_with_osv_result"], r["vuln_count"],
          r["scorecard_overall"] if r["scorecard_overall"] != "" else "no score",
          r["map_status"]] for r in top],
    )
    note = (
        f"Top {min(RQ3_TOP_N, len(rows))} of {len(rows)} unique PURLs, ranked by the "
        "number of distinct sampled projects that depend on that exact PURL. "
        "`Projects with OSV result` is the number of those projects where the OSV "
        "scan returned a package result for the PURL. `OSV vulns` is the count of "
        "distinct OSV IDs in `vulns.csv` for the PURL (version-specific). A blank "
        "Scorecard score means no score was found, not a low score. Full list: "
        "`reports/rq3_packages.csv`. Aggregates only; no maintainers are named."
    )
    md = "# RQ3: Packages shared across sampled projects\n\n" + table + "\n\n" + note + "\n"
    return table, md


def render_coverage() -> tuple[str, str]:
    rows = read_csv(PROCESSED / "coverage.csv")
    table = md_table(
        ["Repo", "Deps total", "With valid PURL", "With source repo",
         "With Scorecard result", "With OSV result"],
        [[r["repo"], r["deps_total"], r["deps_with_purl"], r["deps_with_repo"],
          r["deps_with_scorecard"], r["deps_with_osv_result"]] for r in rows],
    )
    note = (
        "`With source repo` counts `mapped_scored` plus `mapped_no_score`. "
        "`With Scorecard result` counts `mapped_scored` only. `With OSV result` "
        "means the PURL appears in the saved OSV output (`--all-packages`), not "
        "that it has a vulnerability. Repos with zero packages (for example an "
        "unpinned Python requirements file that Syft cannot resolve) show zero counts."
    )
    md = "# Coverage table\n\n" + table + "\n\n" + note + "\n"
    return table, md


def main() -> int:
    REPORTS.mkdir(parents=True, exist_ok=True)
    rq1_table, rq1_md = render_rq1()
    rq2_table, rq2_md = render_rq2()
    rq3_table, rq3_md = render_rq3()
    cov_table, cov_md = render_coverage()

    (REPORTS / "rq1_checks.md").write_text(rq1_md, encoding="utf-8")
    (REPORTS / "rq2_thresholds.md").write_text(rq2_md, encoding="utf-8")
    (REPORTS / "rq3_packages.md").write_text(rq3_md, encoding="utf-8")
    (REPORTS / "coverage.md").write_text(cov_md, encoding="utf-8")

    if not TEMPLATE.exists():
        print("[report] README.template.md missing; wrote reports only")
        return 0

    manifest = load_json(RAW / "run_manifest.json") or {}
    replacements = {
        "{{SAMPLE_TABLE}}": sample_table(),
        "{{SAMPLE_SUMMARY}}": sample_summary(),
        "{{SAMPLE_SIZE}}": sample_size_text(),
        "{{SCAN_STATUS_TABLE}}": scan_status_table(),
        "{{TOOL_VERSIONS}}": tool_versions_table(),
        "{{MAP_SUMMARY}}": map_summary(),
        "{{COVERAGE_TABLE}}": cov_table,
        "{{RQ1_TABLE}}": rq1_table,
        "{{RQ2_TABLE}}": rq2_table,
        "{{RQ2_SUMMARY}}": rq2_summary(),
        "{{RQ2_LIMITATION}}": rq2_limitation(),
        "{{RQ3_TABLE}}": rq3_table,
        "{{KEY_OBSERVATIONS}}": key_observations(),
        "{{GENERATED_AT}}": manifest.get("generated_at", "unknown"),
    }
    text = TEMPLATE.read_text(encoding="utf-8")
    for key, value in replacements.items():
        text = text.replace(key, value)
    README.write_text(text, encoding="utf-8")
    print(f"[report] wrote reports/*.md and {README.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
