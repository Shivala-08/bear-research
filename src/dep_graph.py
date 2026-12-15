#!/usr/bin/env python3
"""Resolve direct vs transitive dependency relationships from saved SBOM graphs.

Syft's CycloneDX output includes a `dependencies` graph (ref -> dependsOn). This
module walks that graph breadth-first from each repository's own root node and
labels every package with the relationship vocabulary GUAC uses for
IsDependency:

  DIRECT   depth 1  - the package is depended on by the project itself
  INDIRECT depth >=2 - the package is only reachable through another package
  UNKNOWN  - present in the SBOM but not reachable from an identified root

Nothing is guessed. When the root cannot be identified the row keeps UNKNOWN and
`note` says why, and the candidate roots are written to the diagnostics file.

Outputs (data/processed/):
  dep_edges.csv             repo, purl, relation, depth, root_ref, root_rule,
                            relation_source, note
  dep_graph_diagnostics.csv  per repo: graph size, root decision, relation counts

Root decision rules, in order (first match wins):
  R0 explicit override from data/roots_override.csv (repo, root_ref, evidence).
     Used only where a rule cannot identify the root; the evidence column must
     name the file or node that proves the choice. Several roots per repo are
     allowed, and depth is then the minimum distance to any root.
  R1 a single non-PURL node with in-degree 0 and outgoing edges that reaches at
     least one cataloged package (a CycloneDX component ref, e.g. the scanned
     project component)
  R2 a single PURL node with in-degree 0 whose unscoped package name equals the
     repository name (e.g. axios/axios -> pkg:npm/axios@1.22.0)
  R3 a single PURL node with in-degree 0 overall that has outgoing edges
  R4 no rule matched -> UNKNOWN for every package ("root_ambiguous" or
     "graph_missing")

Usage:
  python3 src/dep_graph.py
"""
from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "data" / "raw"
PROCESSED = ROOT / "data" / "processed"
SAMPLE = ROOT / "sample.csv"
OVERRIDES = ROOT / "data" / "roots_override.csv"

DIRECT = "DIRECT"
INDIRECT = "INDIRECT"
UNKNOWN = "UNKNOWN"

EDGE_FIELDS = [
    "repo", "purl", "relation", "depth", "root_ref", "root_rule",
    "relation_source", "note",
]
DIAG_FIELDS = [
    "repo", "graph_nodes", "graph_edges", "root_ref", "root_rule",
    "root_candidates", "direct", "indirect", "unknown", "relations_written",
    "status", "note",
]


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


def repo_slug(repo: str) -> str:
    return repo.replace("/", "__")


def normalize_ref(ref: str) -> str:
    """Strip CycloneDX query/fragment decorations from a ref or PURL."""
    if not ref:
        return ""
    return ref.split("?", 1)[0].split("#", 1)[0]


def purl_name(purl: str) -> tuple[str, str]:
    """Return (unscoped_name, namespace) for a PURL; ('', '') when unparseable."""
    if not purl.startswith("pkg:"):
        return "", ""
    rest = normalize_ref(purl)[4:]
    parts = rest.split("/")
    if len(parts) < 2:
        return "", ""
    body = "/".join(parts[1:])
    if not body:
        return "", ""
    name = body.split("@", 1)[0]
    namespace = "/".join(name.split("/")[:-1])
    unscoped = name.split("/")[-1]
    return unscoped, namespace


def name_key(value: str) -> str:
    return "".join(ch for ch in value.lower() if ch.isalnum())


def load_graph(path: Path) -> tuple[dict[str, list[str]], list[dict]]:
    """Return (graph, components) from a CycloneDX file."""
    data = json.loads(path.read_text(encoding="utf-8"))
    graph: dict[str, list[str]] = {}
    for entry in data.get("dependencies") or []:
        ref = entry.get("ref")
        if not ref:
            continue
        targets = [normalize_ref(t) for t in entry.get("dependsOn") or []]
        graph[normalize_ref(ref)] = targets
    components = data.get("components") or []
    meta = (data.get("metadata") or {}).get("component") or {}
    if meta:
        components = components + [meta]
    return graph, components


def indegrees(graph: dict[str, list[str]]) -> dict[str, int]:
    indeg = {ref: 0 for ref in graph}
    for ref, targets in graph.items():
        for target in targets:
            if target in indeg:
                indeg[target] += 1
            else:
                indeg[target] = 1
    return indeg


def load_overrides() -> dict[str, list[str]]:
    """Map repo -> list of human-verified root refs from data/roots_override.csv."""
    if not OVERRIDES.exists():
        return {}
    out: dict[str, list[str]] = {}
    for row in read_csv(OVERRIDES):
        repo = (row.get("repo") or "").strip()
        ref = normalize_ref((row.get("root_ref") or "").strip())
        if repo and ref:
            out.setdefault(repo, []).append(ref)
    return out


def find_roots(
    repo: str, graph: dict[str, list[str]], cataloged: set[str]
) -> tuple[list[str], str, list[str]]:
    """Return (roots, rule, candidates). Empty roots when nothing matched."""
    if not graph:
        return [], "graph_missing", []

    indeg = indegrees(graph)
    zero = sorted(ref for ref, count in indeg.items() if count == 0)
    override = load_overrides().get(repo, [])
    present = [ref for ref in override if ref in graph]
    if present:
        return present, "R0_override", present

    # R1: a non-PURL component ref with outgoing edges that reaches real packages.
    non_purl = [
        ref for ref in zero
        if not ref.startswith("pkg:") and graph.get(ref)
        and any(t in cataloged for t in bfs_depths(graph, ref))
    ]
    if len(non_purl) == 1:
        return non_purl, "R1_component_ref", non_purl

    # R2: an unscoped package name equal to the repository name.
    repo_name = name_key(repo.split("/")[-1])
    matches = []
    for ref in zero:
        unscoped, namespace = purl_name(ref)
        if namespace or not unscoped:
            continue
        if name_key(unscoped) == repo_name:
            matches.append(ref)
    if len(matches) == 1:
        return matches, "R2a_zero_indegree_name", matches

    # R2b: the repository's own package can be referenced by a workspace node,
    # so accept a unique name match with outgoing edges even at in-degree > 0.
    named = [
        ref for ref in sorted(graph)
        if graph.get(ref)
        and purl_name(ref)[1] == ""
        and name_key(purl_name(ref)[0] or "") == repo_name
    ]
    if len(named) == 1:
        return named, "R2b_named_node", named

    # R3: a single zero-in-degree node with outgoing edges.
    with_edges = [ref for ref in zero if graph.get(ref)]
    if len(with_edges) == 1:
        return with_edges, "R3_single_zero_indegree", zero

    return [], "R4_ambiguous", zero


def bfs_depths(graph: dict[str, list[str]], root: str) -> dict[str, int]:
    depths = {root: 0}
    frontier = [root]
    while frontier:
        nxt = []
        for ref in frontier:
            for target in graph.get(ref, []):
                if target in depths:
                    continue
                depths[target] = depths[ref] + 1
                nxt.append(target)
        frontier = nxt
    return depths


def multi_root_depths(
    graph: dict[str, list[str]], roots: list[str]
) -> dict[str, int]:
    """Minimum distance from any root, so multi-root repos stay DIRECT at depth 1."""
    depths: dict[str, int] = {}
    for root in roots:
        for ref, depth in bfs_depths(graph, root).items():
            if ref not in depths or depth < depths[ref]:
                depths[ref] = depth
    return depths


def relation_for(depth: int | None) -> str:
    """A project's own package (depth 0) is not a dependency of itself."""
    if depth is None or depth == 0:
        return UNKNOWN
    return DIRECT if depth == 1 else INDIRECT


def build_repo(
    repo: str, packages: list[dict]
) -> tuple[list[dict], dict]:
    """Build edge rows and one diagnostics row for a repository."""
    path = RAW / "sboms" / f"{repo_slug(repo)}.cdx.json"
    edges_in_graph = 0
    if path.exists():
        graph, _components = load_graph(path)
        edges_in_graph = sum(len(v) for v in graph.values())
    else:
        graph = {}

    cataloged = {normalize_ref(p.get("purl", "")) for p in packages}
    roots, rule, candidates = find_roots(repo, graph, cataloged)
    root = ";".join(roots)
    depths = multi_root_depths(graph, roots) if roots else {}

    rows: list[dict] = []
    counts = {DIRECT: 0, INDIRECT: 0, UNKNOWN: 0}
    for pkg in packages:
        purl = normalize_ref(pkg.get("purl", ""))
        depth = depths.get(purl)
        relation = relation_for(depth)
        note = ""
        if relation == UNKNOWN:
            if depth == 0:
                note = "root_package"
            elif not graph:
                note = "sbom_has_no_dependency_graph"
            elif not root:
                note = "root_ambiguous"
            else:
                note = "unreachable_from_root"
        counts[relation] += 1
        rows.append({
            "repo": repo,
            "purl": purl,
            "relation": relation,
            "depth": "" if depth is None else depth,
            "root_ref": root,
            "root_rule": rule,
            "relation_source": "sbom_cyclonedx_dependencies" if root else "",
            "note": note,
        })

    diag = {
        "repo": repo,
        "graph_nodes": len(graph),
        "graph_edges": edges_in_graph,
        "root_ref": root,
        "root_rule": rule,
        "root_candidates": ";".join(candidates[:8]),
        "direct": counts[DIRECT],
        "indirect": counts[INDIRECT],
        "unknown": counts[UNKNOWN],
        "relations_written": len(rows),
        "status": "resolved" if root else "unresolved",
        "note": "" if root else (
            "no dependencies graph in the saved SBOM" if not graph
            else "more than one candidate root; relations recorded as UNKNOWN"
        ),
    }
    return rows, diag


def main() -> int:
    sample = read_csv(SAMPLE)
    packages_path = PROCESSED / "packages.csv"
    if not packages_path.exists():
        print("packages.csv missing; run src/normalize.py first", file=sys.stderr)
        return 1
    packages = read_csv(packages_path)

    by_repo: dict[str, list[dict]] = {}
    for row in packages:
        by_repo.setdefault(row["repo"], []).append(row)

    repos = list(dict.fromkeys(row["repo"] for row in sample))
    all_edges: list[dict] = []
    diags: list[dict] = []
    for repo in repos:
        edges, diag = build_repo(repo, by_repo.get(repo, []))
        all_edges.extend(edges)
        diags.append(diag)
        print(
            f"{repo:34} {diag['root_rule']:22} "
            f"direct={diag['direct']:5} indirect={diag['indirect']:5} "
            f"unknown={diag['unknown']:5}"
        )

    write_csv(PROCESSED / "dep_edges.csv", EDGE_FIELDS, all_edges)
    write_csv(PROCESSED / "dep_graph_diagnostics.csv", DIAG_FIELDS, diags)
    resolved = sum(1 for d in diags if d["status"] == "resolved")
    print(
        f"\n{resolved}/{len(diags)} repositories resolved to a root; "
        f"{len(all_edges)} package rows written to data/processed/dep_edges.csv"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
