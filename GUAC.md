# GUAC layer: setup, ingestion and findings

This document records the GUAC (Graph for Understanding Artifact Composition) part
of the pilot: how the graph was built without Docker, exactly what was ingested,
what the graph contains, and which questions it answered and did not answer.

GUAC is the graph layer in BEAR's design. In this repository it is optional
enrichment around the existing pipeline: `src/collect.py`, `src/normalize.py`,
`src/map_deps.py` and `src/analyze.py` all keep working with no GUAC installed.

## Why source build instead of Docker

The GUAC quickstart is a Docker Compose bundle. Docker was unavailable on the
machine used for this snapshot, so the two binaries the pilot needs were built
from source with the local Go toolchain:

```bash
mkdir -p .cache/guac/bin
GOBIN=$PWD/.cache/guac/bin go install github.com/guacsec/guac/cmd/guacone@latest
GOBIN=$PWD/.cache/guac/bin go install github.com/guacsec/guac/cmd/guacgql@latest
```

Both binaries come from `github.com/guacsec/guac` **v1.1.0** (the version Go
resolved at build time). `.cache/` is gitignored, so the binaries are not
committed.

## Running the graph without Docker

`guacgql` serves the GraphQL API and, with the default `keyvalue` backend and the
`memmap` store, keeps the whole graph in memory. No database server is required:

```bash
.cache/guac/bin/guacgql \
  --gql-backend keyvalue --kv-store memmap \
  --gql-listen-port 8081 --gql-debug
```

The endpoint used by every later step is `http://localhost:8081/query`
(override with `GUAC_GQL_ADDR`). The in-memory store means the graph is empty
after a restart and must be re-ingested; that is why every derived table is
exported to CSV rather than queried live.

## Ingestion steps

```bash
make guac-stage   # stage CycloneDX copies (see the CycloneDX 1.7 note below)
make guac         # stage + ingest + deps.dev + export + crosschecks
```

or step by step:

```bash
python3 src/guac.py stage
python3 src/guac.py ingest
python3 src/guac.py depsdev
python3 src/guac.py export
python3 src/guac.py crosscheck
python3 src/guac.py source-crosscheck
```

### CycloneDX 1.7 is down-converted to 1.6

Syft 1.57.2 writes CycloneDX 1.7. GUAC v1.1.0 vendors `cyclonedx-go` v0.9.2,
which supports spec versions up to 1.6 and cannot decode a 1.7 document, so
`guacone collect files` fails with:

```
no document processor registered for type: UNKNOWN, format: JSON, document: UNKNOWN
```

`src/guac.py stage` therefore writes copies to `data/guac/ingest/` with
`specVersion` set to `1.6` and `$schema` pointed at the 1.6 schema. **No other
field is touched** — components and dependency edges are byte-identical in
meaning. The rewrite is recorded per file in `data/guac/ingest_manifest.json`.
The saved raw files in `data/raw/sboms/` are never modified.

## What is in the graph (this snapshot)

| Item | Value | Source |
| --- | --- | --- |
| SBOMs staged and ingested | 11 of 11 (all exit code 0) | `data/guac/guac_manifest.json` |
| Package versions in the graph | 2,476 | GraphQL `packages` |
| ... by type | npm 1,789, PyPI 432, cargo 98, GitHub 72, guac 85 | GraphQL `packages` |
| `IsDependency` edges | 6,803 across 1,020 distinct subject PURLs | GraphQL `IsDependency` |
| ... from SBOM CDX edges | 3,828 | `data/processed/guac_dep_edges.csv` |
| ... from GUAC's root heuristic | 2,930 | same |
| ... from deps.dev | 45 | same |
| `HasSourceAt` rows (package → source repo) | 36 | `data/processed/guac_source_at.csv` |
| PURLs enriched through deps.dev | 5 | `data/guac/depsdev_purls.txt` |

Per-command provenance (command, timestamps, duration, exit code, log path) is in
`data/guac/guac_manifest.json`; raw CLI output is in `data/guac/logs/`.

## What GUAC answered

1. **Package inventory.** Every cataloged package from all 11 SBOMs landed in the
   graph and is queryable by PURL, namespace and version.
2. **Declared dependency edges.** The CycloneDX `dependencies` graph is ingested
   as `IsDependency` with justification `CDX BOM Dependency`.
3. **Source repository mapping through deps.dev.** `HasSourceAt` resolves
   package → repository without using the npm/PyPI registry at all, which gives an
   independent cross-check on `data/processed/dep_repo_map.csv`.
4. **A way to compare two dependency sources.** deps.dev's published dependency
   list can be compared with the edges captured from the lockfile.

## Findings that matter for the research

### 1. GUAC records every deps.dev edge as `DIRECT`

GUAC's dependency vocabulary is `DIRECT | INDIRECT | UNKNOWN`, and deps.dev
itself distinguishes direct from indirect relations. The v1.1.0 deps.dev
collector flattens that: every edge ingested through `guacone collect deps_dev`,
including transitive ones, is stored as `DIRECT`
(`pkg/ingestor/parser/deps_dev` emits `model.DependencyTypeDirect`).

Consequence: **GUAC's `dependencyType` cannot be used as "direct vs transitive"
for the consuming project.** It describes the edge as declared by the source
document. That is why `src/dep_graph.py` computes depth from the project's own
root in the SBOM graph instead, and uses GUAC only for enrichment and
cross-checks.

### 2. Lockfile edges and deps.dev edges disagree, and both are right

`data/processed/guac_depsdev_crosscheck.csv` compares, for the same package, the
children in the saved CDX graph with the dependencies deps.dev reports:

| Package | CDX children | deps.dev deps | in both | only CDX | only deps.dev |
| --- | --- | --- | --- | --- | --- |
| `sharp@0.34.5` | 5 | 27 | 1 | 4 | 26 |
| `cross-spawn@7.0.6` | 6 | 3 | 3 | 3 | 0 |
| `debug@4.4.3` | 2 | 1 | 1 | 1 | 0 |
| `which@2.0.2` | 3 | 1 | 1 | 2 | 0 |

`sharp` lists optional platform packages (`@img/sharp-*`) that deps.dev knows in
full but a lockfile only records for the platform installed. The lockfile view is
"what this project actually installs"; the deps.dev view is "what the package can
depend on anywhere". Neither is a substitute for the other, and the pilot records
the gap rather than picking a winner.

### 3. Source-repo mapping agrees for 9 of 10 comparable packages

`data/processed/guac_source_crosscheck.csv` compares the deps.dev repo with the
registry-derived repo for every `HasSourceAt` row:

- 9 `agree` (for example `picocolors` → `alexeyraspopov/picocolors`)
- 1 `disagree`: `filelock` → deps.dev says `tox-dev/py-filelock`, PyPI metadata
  says `tox-dev/filelock`
- 26 `missing_in_registry_map`: the PURL (mostly platform-specific optional
  packages and version-less nodes) is not in the sampled package table

The disagreement is recorded, not corrected. It is a concrete example of the
package-to-repository mapping problem described in the README limitations.

## What GUAC did not do here

- No GUAC deployment with persistent storage, CollectSub, NATS or blob store: the
  in-memory keyvalue backend is used, so the graph is rebuilt from the saved SBOMs
  each time.
- No OSV, Scorecard or ClearlyDefined certifiers inside GUAC. Vulnerabilities still
  come from the saved OSV-Scanner output and repository scores from the Scorecard
  runs and API cache, as before.
- No GUAC-derived tables in RQ1, RQ2 or RQ3. GUAC output is exported to separate
  CSVs and compared against the existing data; it does not silently change a
  published result.
- GUAC's root heuristic edges (`top-level package GUAC heuristic connecting to
  each file/package`, 2,930 of them) connect a synthetic `guac/cdx/<path>` package
  to every cataloged package. They are exported with `source=guac_heuristic` and
  are **not** used as dependency relationships.

## Reproducing this snapshot

1. Build `guacone` and `guacgql` as shown above (Go 1.25 was used here).
2. Start `guacgql` on port 8081 with the keyvalue/memmap backend.
3. `make guac` with the saved `data/raw/sboms/` files and network access for
   deps.dev. Without network access, run `make guac-stage` and then
   `python3 src/guac.py ingest export crosscheck source-crosscheck` separately —
   the `depsdev` step is the only one that needs the internet.
4. Compare your numbers with the tables above. deps.dev content changes over time,
   and the graph is empty after each restart, so treat the counts as a snapshot of
   the day you run it.
