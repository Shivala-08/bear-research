#!/usr/bin/env python3
"""Ingest saved SBOMs into a local GUAC graph and export dependency relationships.

GUAC (https://guac.sh) is the graph layer in the BEAR design. This module is the
bridge between the pilot's saved raw data and a GUAC GraphQL server, and it is
kept separate from collect/normalize/analyze so the existing pipeline keeps
working when GUAC is not running.

Subcommands
  stage    copy each saved CycloneDX SBOM to data/guac/ingest/ with specVersion
           rewritten to 1.6 (GUAC v1.1.0 vendors cyclonedx-go v0.9.2, which
           cannot decode CycloneDX 1.7). Only $schema and specVersion change.
  ingest   run `guacone collect files` for every staged SBOM.
  depsdev  run `guacone collect deps_dev <purl> --retrieve-dependencies` for the
           PURLs listed in data/guac/depsdev_purls.txt.
  export   query the graph for IsDependency and HasSourceAt edges and write
           data/processed/guac_dep_edges.csv and guac_source_at.csv.
  crosscheck
           compare deps.dev edge sets held by GUAC against the same package's
           direct children in the saved CycloneDX graph, writing
           data/processed/guac_depsdev_crosscheck.csv.
  all      stage, ingest, depsdev, export, crosscheck.

Environment
  GUAC_GQL_ADDR   GraphQL endpoint (default http://localhost:8081/query)
  GUACONE         path to the guacone binary (default .cache/guac/bin/guacone)

Nothing here invents a relationship. When a query returns nothing, the output is
empty and the run says so; when a package has no version (GUAC stores a version-
less package node for deps.dev results), edges are kept with an empty version.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "data" / "raw"
PROCESSED = ROOT / "data" / "processed"
GUAC_DIR = ROOT / "data" / "guac"
INGEST = GUAC_DIR / "ingest"
LOGS = GUAC_DIR / "logs"
STAGE_MANIFEST = GUAC_DIR / "ingest_manifest.json"
RUN_MANIFEST = GUAC_DIR / "guac_manifest.json"
DEPSDEV_PURLS = GUAC_DIR / "depsdev_purls.txt"

GQL_ADDR = os.environ.get("GUAC_GQL_ADDR", "http://localhost:8081/query")
GUACONE = os.environ.get("GUACONE", str(ROOT / ".cache" / "guac" / "bin" / "guacone"))

EDGE_FIELDS = ["subject_purl", "subject_type", "dep_purl", "dep_type",
               "justification", "source"]
SOURCE_FIELDS = ["purl", "source_type", "source_repo", "justification"]
CROSS_FIELDS = ["purl", "cdx_children", "depsdev_deps", "in_both", "only_cdx",
                "only_depsdev", "note"]
SOURCE_CROSS_FIELDS = ["purl", "guac_source_repo", "registry_source_repo",
                       "agreement", "note"]

PKG_FRAGMENT = """
  type
  namespaces { namespace names { name versions { version } } }
"""

IS_DEPENDENCY_QUERY = """
{ IsDependency(isDependencySpec: {}) {
    dependencyType
    justification
    package { %s }
    dependencyPackage { %s }
} }
""" % (PKG_FRAGMENT, PKG_FRAGMENT)

HAS_SOURCE_AT_QUERY = """
{ HasSourceAt(hasSourceAtSpec: {}) {
    justification
    package { %s }
    source { type namespaces { namespace names { name tag commit } } }
} }
""" % PKG_FRAGMENT


# ---------------------------------------------------------------- helpers ---

def write_csv(path: Path, fieldnames: list[str], rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def read_csv(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def repo_slug(repo: str) -> str:
    return repo.replace("/", "__")


def record(entry: dict) -> None:
    """Append one provenance entry to data/guac/guac_manifest.json."""
    existing = []
    if RUN_MANIFEST.exists():
        try:
            existing = json.loads(RUN_MANIFEST.read_text(encoding="utf-8")).get("runs", [])
        except json.JSONDecodeError:
            existing = []
    existing.append(entry)
    RUN_MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    RUN_MANIFEST.write_text(
        json.dumps({
            "pilot": "BEAR Mini Research",
            "note": "GUAC steps. Data source: local GUAC GraphQL server and deps.dev.",
            "graphql_addr": GQL_ADDR,
            "guacone": GUACONE,
            "runs": existing,
        }, indent=2) + "\n",
        encoding="utf-8",
    )


def graphql(query: str, timeout: int = 60) -> dict:
    payload = json.dumps({"query": query}).encode()
    request = urllib.request.Request(
        GQL_ADDR, data=payload, headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        body = json.loads(response.read().decode())
    if "errors" in body:
        raise RuntimeError(body["errors"][0].get("message", "GraphQL error"))
    return body.get("data") or {}


def package_purls(pkg: dict) -> list[str]:
    """Expand a GUAC package node into PURL strings, including version-less nodes."""
    out = []
    for ns in pkg.get("namespaces") or []:
        namespace = ns.get("namespace") or ""
        prefix = f"pkg:{pkg['type']}/{namespace}/" if namespace else f"pkg:{pkg['type']}/"
        for name in ns.get("names") or []:
            versions = name.get("versions") or []
            if not versions:
                out.append(prefix + name["name"])
            for version in versions:
                out.append(f"{prefix}{name['name']}@{version.get('version') or ''}")
    return out


def run_command(cmd: list[str], log_name: str) -> dict:
    LOGS.mkdir(parents=True, exist_ok=True)
    log_path = LOGS / log_name
    started = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    start = time.time()
    with log_path.open("w", encoding="utf-8") as log:
        proc = subprocess.run(cmd, stdout=log, stderr=subprocess.STDOUT, text=True)
    entry = {
        "command": " ".join(cmd),
        "started_at": started,
        "duration_seconds": round(time.time() - start, 1),
        "exit_code": proc.returncode,
        "status": "ok" if proc.returncode == 0 else "failed",
        "log": str(log_path.relative_to(ROOT)),
    }
    record(entry)
    return entry


# ------------------------------------------------------------- subcommands ---

def cmd_stage(args) -> int:
    """Copy saved CycloneDX SBOMs to data/guac/ingest with specVersion 1.6."""
    INGEST.mkdir(parents=True, exist_ok=True)
    sample = read_csv(ROOT / "sample.csv")
    repos = list(dict.fromkeys(row["repo"] for row in sample))
    staged, skipped = [], []
    for repo in repos:
        src = RAW / "sboms" / f"{repo_slug(repo)}.cdx.json"
        if not src.exists():
            skipped.append({"repo": repo, "reason": "no saved CycloneDX SBOM"})
            continue
        data = json.loads(src.read_text(encoding="utf-8"))
        original = data.get("specVersion", "")
        changed = []
        if original != "1.6":
            data["specVersion"] = "1.6"
            data["$schema"] = "http://cyclonedx.org/schema/bom-1.6.schema.json"
            changed = ["specVersion", "$schema"]
        dst = INGEST / src.name
        dst.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
        staged.append({
            "repo": repo,
            "source": str(src.relative_to(ROOT)),
            "staged": str(dst.relative_to(ROOT)),
            "original_spec_version": original,
            "fields_rewritten": changed,
            "transform": "specVersion down-converted for GUAC's cyclonedx-go v0.9.2"
                         if changed else "none",
        })
    STAGE_MANIFEST.write_text(json.dumps({
        "note": "Staged copies for GUAC ingestion. Only specVersion and $schema are "
                "rewritten; components and dependency edges are unchanged.",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "staged": staged,
        "skipped": skipped,
    }, indent=2) + "\n", encoding="utf-8")
    print(f"staged {len(staged)} SBOM(s) in {INGEST.relative_to(ROOT)}; "
          f"skipped {len(skipped)}")
    for entry in staged:
        print(f"  {entry['repo']:34} {entry['original_spec_version']} -> 1.6 "
              f"({', '.join(entry['fields_rewritten']) or 'no change'})")
    return 0 if not skipped else 0


def cmd_ingest(args) -> int:
    if not INGEST.exists() or not any(INGEST.glob("*.cdx.json")):
        print("no staged SBOMs; run `src/guac.py stage` first", file=sys.stderr)
        return 1
    failures = 0
    for path in sorted(INGEST.glob("*.cdx.json")):
        entry = run_command(
            [GUACONE, "collect", "files", str(path), "--gql-addr", GQL_ADDR],
            f"ingest-{path.name.replace('.cdx.json', '')}.log",
        )
        print(f"  {path.stem:36} exit={entry['exit_code']} "
              f"{entry['duration_seconds']}s")
        if entry["exit_code"] != 0:
            failures += 1
    return 0 if failures == 0 else 1


def cmd_depsdev(args) -> int:
    if not DEPSDEV_PURLS.exists():
        print(f"missing {DEPSDEV_PURLS.relative_to(ROOT)}", file=sys.stderr)
        return 1
    purls = [line.strip() for line in DEPSDEV_PURLS.read_text().splitlines()
             if line.strip() and not line.startswith("#")]
    failures = 0
    for purl in purls:
        safe = purl.replace("/", "_").replace(":", "_").replace("@", "-")
        entry = run_command(
            [GUACONE, "collect", "deps_dev", purl, "--retrieve-dependencies",
             "--use-csub=false", "--gql-addr", GQL_ADDR],
            f"depsdev-{safe}.log",
        )
        print(f"  {purl:44} exit={entry['exit_code']}")
        if entry["exit_code"] != 0:
            failures += 1
    return 0 if failures == 0 else 1


def cmd_export(args) -> int:
    data = graphql(IS_DEPENDENCY_QUERY)
    edges = []
    for row in data.get("IsDependency") or []:
        justification = row.get("justification") or ""
        source = ("deps.dev" if "deps.dev" in justification
                  else "sbom" if "CDX" in justification
                  else "guac_heuristic")
        dep_type = row.get("dependencyType") or "UNKNOWN"
        for subject in package_purls(row["package"]):
            for dep in package_purls(row["dependencyPackage"]):
                edges.append({
                    "subject_purl": subject,
                    "subject_type": row["package"]["type"],
                    "dep_purl": dep,
                    "dep_type": dep_type,
                    "justification": justification,
                    "source": source,
                })
    write_csv(PROCESSED / "guac_dep_edges.csv", EDGE_FIELDS, edges)

    source_rows = []
    source_data = graphql(HAS_SOURCE_AT_QUERY)
    for row in source_data.get("HasSourceAt") or []:
        source = row.get("source") or {}
        repo = ""
        for ns in source.get("namespaces") or []:
            for name in ns.get("names") or []:
                repo = f"{ns.get('namespace')}/{name.get('name')}".strip("/")
        for purl in package_purls(row["package"]):
            source_rows.append({
                "purl": purl,
                "source_type": source.get("type", ""),
                "source_repo": repo,
                "justification": row.get("justification", ""),
            })
    write_csv(PROCESSED / "guac_source_at.csv", SOURCE_FIELDS, source_rows)

    by_source: dict[str, int] = {}
    for edge in edges:
        by_source[edge["source"]] = by_source.get(edge["source"], 0) + 1
    print(f"exported {len(edges)} IsDependency edges {by_source}")
    print(f"exported {len(source_rows)} HasSourceAt rows")
    return 0


def cdx_children() -> dict[str, set[str]]:
    """Map purl -> direct children purls from every saved CycloneDX graph."""
    out: dict[str, set[str]] = {}
    for path in sorted((RAW / "sboms").glob("*.cdx.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        for entry in data.get("dependencies") or []:
            ref = (entry.get("ref") or "").split("?", 1)[0]
            if not ref.startswith("pkg:"):
                continue
            targets = {(t or "").split("?", 1)[0] for t in entry.get("dependsOn") or []}
            out.setdefault(ref, set()).update(t for t in targets if t.startswith("pkg:"))
    return out


def cmd_crosscheck(args) -> int:
    edges_path = PROCESSED / "guac_dep_edges.csv"
    if not edges_path.exists():
        print("run the export step first", file=sys.stderr)
        return 1
    depsdev: dict[str, set[str]] = {}
    for row in read_csv(edges_path):
        if row["source"] == "deps.dev":
            depsdev.setdefault(row["subject_purl"], set()).add(row["dep_purl"])
    children = cdx_children()

    rows = []
    for purl in sorted(depsdev):
        base = purl.split("@", 1)[0]
        cdx = set()
        for candidate in [purl] + [k for k in children if k.split("@", 1)[0] == base]:
            cdx |= children.get(candidate, set())
        dd = depsdev[purl]
        both = cdx & dd
        if not cdx and not dd:
            continue
        note = ""
        if not cdx:
            note = "package has no node in the sampled CDX graphs"
        elif not dd:
            note = "GUAC holds no deps.dev edge for this package"
        rows.append({
            "purl": purl,
            "cdx_children": len(cdx),
            "depsdev_deps": len(dd),
            "in_both": len(both),
            "only_cdx": len(cdx - dd),
            "only_depsdev": len(dd - cdx),
            "note": note,
        })
    write_csv(PROCESSED / "guac_depsdev_crosscheck.csv", CROSS_FIELDS, rows)
    print(f"crosscheck rows: {len(rows)} "
          f"(packages with deps.dev edges: {len(depsdev)})")
    return 0


def normalize_repo(value: str) -> str:
    """Reduce a source-repo string to lowercase owner/name."""
    text = (value or "").strip().lower()
    for prefix in ("https://", "http://", "git://", "ssh://"):
        if text.startswith(prefix):
            text = text[len(prefix):]
    if text.startswith("github.com/"):
        text = text[len("github.com/"):]
    text = text.split("#", 1)[0].split("?", 1)[0]
    if text.endswith(".git"):
        text = text[:-4]
    parts = [p for p in text.split("/") if p]
    return "/".join(parts[:2])


def cmd_source_crosscheck(args) -> int:
    """Compare GUAC/deps.dev source repositories with the registry-based mapping."""
    guac_path = PROCESSED / "guac_source_at.csv"
    if not guac_path.exists():
        print("run the export step first", file=sys.stderr)
        return 1
    registry: dict[str, str] = {}
    registry_by_base: dict[str, str] = {}
    dep_map_path = PROCESSED / "dep_repo_map.csv"
    if dep_map_path.exists():
        for row in read_csv(dep_map_path):
            repo = row.get("source_repo", "")
            registry[row["purl"]] = repo
            base = row["purl"].split("@", 1)[0]
            if repo and not registry_by_base.get(base):
                registry_by_base[base] = repo

    rows = []
    for row in read_csv(guac_path):
        purl = row["purl"]
        base = purl.split("@", 1)[0]
        ours = registry.get(purl) or registry.get(base) or registry_by_base.get(base, "")
        theirs = normalize_repo(row["source_repo"])
        mine = normalize_repo(ours)
        if not ours:
            agreement = "missing_in_registry_map"
        elif not mine:
            agreement = "registry_map_has_no_repo"
        elif mine == theirs:
            agreement = "agree"
        else:
            agreement = "disagree"
        rows.append({
            "purl": purl,
            "guac_source_repo": theirs,
            "registry_source_repo": mine,
            "agreement": agreement,
            "note": "" if agreement == "agree" else "recorded, not corrected",
        })
    write_csv(PROCESSED / "guac_source_crosscheck.csv", SOURCE_CROSS_FIELDS, rows)
    counts: dict[str, int] = {}
    for row in rows:
        counts[row["agreement"]] = counts.get(row["agreement"], 0) + 1
    print(f"source crosscheck rows: {len(rows)} {counts}")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name, func, help_text in (
        ("stage", cmd_stage, "stage CycloneDX 1.6 copies of the saved SBOMs"),
        ("ingest", cmd_ingest, "ingest staged SBOMs into GUAC"),
        ("depsdev", cmd_depsdev, "enrich packages with deps.dev dependency data"),
        ("export", cmd_export, "export IsDependency and HasSourceAt edges"),
        ("crosscheck", cmd_crosscheck, "compare deps.dev edges with SBOM edges"),
        ("source-crosscheck", cmd_source_crosscheck,
         "compare deps.dev source repos with the registry mapping"),
        ("all", None, "stage, ingest, depsdev, export, crosscheck"),
    ):
        handler = sub.add_parser(name, help=help_text)
        handler.set_defaults(func=func)
    args = parser.parse_args(argv)

    if args.cmd == "all":
        for func in (cmd_stage, cmd_ingest, cmd_depsdev, cmd_export, cmd_crosscheck,
                     cmd_source_crosscheck):
            code = func(args)
            if code != 0:
                print(f"{func.__name__} failed with exit code {code}",
                      file=sys.stderr)
                return code
        return 0
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
