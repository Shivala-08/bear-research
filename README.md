# BEAR Mini Research — Exploring Inherited Software Supply Chain Risk

## A. Hero

**Tagline:** A small, reproducible pilot that compares repository-level OpenSSF Scorecard results with dependency-level SBOM and OSV risk signals.

[![Python](https://img.shields.io/badge/Python-3-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![OpenSSF Scorecard](https://img.shields.io/badge/OpenSSF-Scorecard%20v5.7.0-4B8BBE)](https://github.com/ossf/scorecard)
[![Syft](https://img.shields.io/badge/Syft-1.57.2-2F6FED)](https://github.com/anchore/syft)
[![OSV-Scanner](https://img.shields.io/badge/OSV-Scanner-2.7.1-1F883D)](https://github.com/google/osv-scanner)
[![SPDX](https://img.shields.io/badge/SBOM-SPDX-555555)](https://spdx.dev/)
[![CycloneDX](https://img.shields.io/badge/SBOM-CycloneDX-555555)](https://cyclonedx.org/)

BEAR Mini Research is an independent exploratory research prototype inspired by the OpenSSF BEAR (Beyond Ecosystem Artifact Risk) mentorship project. It asks a small, testable version of BEAR's central question:

> **"Do projects with good repository-level security practices still inherit risk from weakly maintained or vulnerable dependencies?"**

The pilot collects OpenSSF Scorecard results, Syft SBOMs, and OSV-Scanner findings for a convenience sample of 11 public repositories across npm and PyPI. It normalizes the raw outputs into CSV files, maps package PURLs to source repositories and cached Scorecard results, and generates three preliminary research tables with explicit coverage and missing-data handling.

This is an independent experiment. It is **not** an official OpenSSF project, an official BEAR deliverable, or an implementation endorsed by the BEAR mentors. The snapshot in this repository was collected on **2026-12-15** and covers a small, non-representative sample.

## Contents

| Section | What it covers |
| --- | --- |
| [A. Hero](#a-hero) | One-paragraph description, tool versions, and the scope disclaimer |
| [B. The problem](#b-the-problem) | Why repository scores and dependency risk are different signals |
| [C. Research objectives](#c-research-objectives) | RQ1, RQ2, RQ3, required data, outputs, and pilot definitions |
| [D. Architecture](#d-architecture) | Component diagram plus what is implemented and what is not |
| [E. Technology stack](#e-technology-stack) | Each tool: purpose, use here, and current status |
| [F. Repository structure](#f-repository-structure) | File tree and purpose of every path |
| [G. Getting started](#g-getting-started) | Prerequisites, installation, environment variables, commands, outputs |
| [H. Experimental methodology](#h-experimental-methodology) | Sampling, collection, SBOM, OSV, mapping, processing, and RQ evaluation |
| [I. Results and observations](#i-results-and-observations) | Coverage summary, project scores, RQ1, RQ2, RQ3, and what remains open |
| [J. Data quality and limitations](#j-data-quality-and-limitations) | Sixteen numbered limitations |
| [K. Reproducibility](#k-reproducibility) | Provenance, schemas, and step-by-step reproduction |
| [L. Roadmap](#l-roadmap) | Completed, in progress, and planned work |
| [M. Relationship to OpenSSF BEAR](#m-relationship-to-openssf-bear) | Scope of this pilot against BEAR's design, with references |
| [N. Author](#n-author) | Author, contact, and transparency note |
| [O. License and citation](#o-license-and-citation) | Licensing of code, docs, and data, plus how to cite |

A separate [GUAC.md](GUAC.md) documents the GUAC graph layer: source build, ingestion, and the cross-checks it produced.

## B. The problem

Repository-level security tools and dependency-level security tools observe different things:

- **OpenSSF Scorecard** evaluates repository practices and configuration on GitHub, such as branch protection, code review, pinned dependencies, security policy, fuzzing, and CI tests.
- **Syft SBOMs** describe which packages are present in a checkout. They do not, by themselves, say whether a package is well maintained or vulnerable.
- **OSV** reports publicly disclosed vulnerabilities for package versions. No OSV match means no public record was found, not that the package is safe.

A project can therefore have good repository hygiene and still depend on a package whose source repository has weak practices or whose exact version has public vulnerability records. For example:

1. **Project A** has branch protection, code review, a security policy, and a high OpenSSF Scorecard overall score.
2. Project A depends on **Package B**.
3. Package B is published from a repository with weak review practices, or Package B at the resolved version has public OSV records.

That is **inherited supply-chain risk**: the consumer project inherits exposure from a dependency it does not fully control. A weak dependency score does not prove that an exploitable vulnerability exists, and a vulnerable dependency does not prove that Project A is exploitable in practice. The purpose of this pilot is to measure how often dependencies with weak repository signals or public vulnerability records appear in the SBOMs of sampled projects, with coverage shown next to every result.

## C. Research objectives

| ID | Research question | Data required | Pilot output |
| --- | --- | --- | --- |
| **RQ1 — Common Security Gaps** | Which Scorecard checks fail most frequently, and how do these patterns differ across ecosystems? | Per-repository Scorecard check results; repository-to-ecosystem mapping; explicit rules for pass, fail, and not evaluated | `reports/rq1_checks.csv`, `reports/rq1_checks.md` |
| **RQ2 — Hidden Dependency Risk** | How frequently do projects with good Scorecard scores depend on packages with weak security practices or publicly disclosed vulnerabilities? | Project Scorecard overall scores; SBOM packages; package-to-source-repo mapping; dependency Scorecard scores; exact-PURL OSV findings; defined score thresholds and coverage | `reports/rq2_thresholds.csv`, `reports/rq2_thresholds.md` |
| **RQ3 — Shared Weak Points** | Do multiple projects depend on the same weak or vulnerable packages? | Package identities across projects (PURLs including version); distinct project counts; OSV findings; mapped Scorecard scores | `reports/rq3_packages.csv`, `reports/rq3_packages.md` |

**Pilot definitions used in the tables:**

- RQ1 uses a binary convenience cutoff: `pass` = Scorecard check score >= 7; `fail` = 0–6; `not_evaluated` = -1 or missing. Scorecard does not define this binary cutoff; it is a pilot assumption, and `not_evaluated` is kept separate from `fail`.
- RQ2 evaluates project thresholds 7, 8, and 9. A project is well-scored when its overall Scorecard score is at least the threshold. A dependency is low-scoring when its mapped source-repository Scorecard overall is below the same threshold. A missing dependency score is never counted as low-scoring. A dependency is counted as vulnerable when its exact PURL appears in `vulns.csv`.
- RQ3 groups by the full PURL, which includes package name and version, and counts distinct sampled projects. It does not count downloads or ecosystem-wide dependents.

## D. Architecture

The diagram shows the components that exist in this repository. GUAC is implemented as an optional layer: `src/guac.py` stages the saved SBOMs, ingests them into a local GUAC GraphQL server, enriches selected packages through deps.dev, and exports the resulting edges to CSV. Direct versus transitive classification comes from `src/dep_graph.py`, which walks the saved CycloneDX dependency graph from each project's own root.

```mermaid
flowchart TD
  classDef implemented fill:#eef6ff,stroke:#1f6feb,color:#111
  classDef data fill:#f6f8fa,stroke:#57606a,color:#111
  classDef planned fill:#fafafa,stroke:#888888,stroke-dasharray: 5 5,color:#555

  subgraph IMP["Implemented in this repository"]
    GH["GitHub repositories<br/>sample.csv: 11 repos, pinned SHAs"]
    CLONE["git clone/fetch at pinned SHA<br/>src/collect.py"]
    SC["OpenSSF Scorecard v5.7.0<br/>remote default branch"]
    SY["Syft 1.57.2<br/>scan local checkout"]
    SBOM["SPDX JSON + CycloneDX JSON<br/>data/raw/sboms/"]
    PKG["CycloneDX library components<br/>PURL extraction in src/normalize.py"]
    OSV["OSV-Scanner 2.7.1<br/>CycloneDX SBOM, --all-packages"]
    RAW["Raw snapshots + logs<br/>data/raw/ + run_manifest.json"]
    PROC["Processed CSVs<br/>projects, checks, packages, vulns"]
    MAP["src/map_deps.py<br/>npm/PyPI registry to source repo<br/>to public Scorecard API cache"]
    COV["dep_repo_map.csv + coverage.csv"]
    DG["src/dep_graph.py<br/>CycloneDX dependency graph walk<br/>DIRECT / INDIRECT / UNKNOWN"]
    GUACIN["src/guac.py stage + ingest<br/>CycloneDX 1.6 copies"]
    GQL["GUAC GraphQL server (guacgql)<br/>keyvalue + memmap backend"]
    DD["guacone collect deps_dev<br/>--retrieve-dependencies"]
    GEX["src/guac.py export<br/>IsDependency + HasSourceAt CSV"]
    AN["src/analyze.py<br/>RQ1, RQ2, RQ3 + relation tables"]
    REP["reports/*.csv + reports/*.md<br/>src/report.py"]
    OUT["README.md + GUAC.md"]

    GH --> CLONE
    GH -.->|remote default branch| SC
    CLONE --> SY --> SBOM
    SBOM --> PKG --> PROC
    SBOM --> OSV --> RAW
    SY --> RAW
    SC --> RAW
    RAW --> PROC
    PROC --> MAP --> COV
    PROC --> DG
    PROC --> GUACIN --> GQL
    DD --> GQL
    GQL --> GEX
    PROC --> AN
    COV --> AN
    DG --> AN
    GEX --> AN
    AN --> REP --> OUT
  end

  subgraph PLAN["Planned, not implemented"]
    STORE["Persistent GUAC deployment<br/>CollectSub, NATS, blob store, database"]
  end

  class GH,CLONE,SC,SY,PKG,OSV,MAP,DG,GUACIN,GQL,DD,GEX,AN,REP implemented
  class SBOM,RAW,PROC,COV,OUT data
  class STORE planned
```

**Implementation status by component:**

| Component | Status in this repository | Evidence / boundary |
| --- | --- | --- |
| Pinned checkout + scan collection | Implemented | `src/collect.py`; 11/11 clone runs and 33/33 scan runs succeeded in `run_manifest.json` |
| OpenSSF Scorecard collection | Implemented | 11 JSON result files; fresh `scorecard` CLI runs in `data/raw/scorecard/` |
| Syft SBOM generation | Implemented | 11 SPDX JSON and 11 CycloneDX JSON files in `data/raw/sboms/` |
| OSV-Scanner matching | Implemented | 11 JSON result files in `data/raw/osv/`; `--all-packages` used |
| Package extraction / PURL normalization | Implemented | `src/normalize.py`; CycloneDX `library` components only |
| Package-to-repo mapping + Scorecard API lookup | Implemented | `src/map_deps.py`; cached registry and Scorecard API responses under `data/raw/deps/` |
| RQ1, RQ2, RQ3 tables | Implemented | `src/analyze.py`; CSV and Markdown outputs in `reports/` |
| Parser, analysis, dependency-graph and GUAC tests | Implemented | `tests/`; 39 unit tests pass with `make test` |
| GUAC ingestion and enrichment | Implemented (local, in-memory) | `src/guac.py`; 11/11 SBOMs ingested, 6,803 `IsDependency` edges and 36 `HasSourceAt` rows exported; see [GUAC.md](GUAC.md) |
| Direct vs transitive dependency resolution | Implemented for 8 of 11 repositories | `src/dep_graph.py`; see `reports/dep_graph_coverage.csv`. The 3 remaining repositories have no identifiable root and keep `UNKNOWN` with a recorded reason |
| Persistent GUAC deployment (CollectSub, NATS, DB) | **Not implemented** | GUAC runs from source with the in-memory keyvalue backend; the graph is rebuilt on each start |
| Dashboard, charts, statistical tests | **Not implemented** | No dashboard or statistical-test code in the repository |

## E. Technology stack

| Technology | What it does | Why it is relevant | How this project uses it | Current status |
| --- | --- | --- | --- | --- |
| **Python** | Data collection, file processing, mapping, analysis, and reporting | Keeps the pipeline readable, reproducible, and easy to audit | All scripts in `src/` use the Python standard library; `certifi` is an optional TLS fallback in `map_deps.py` | Implemented; 39 `unittest` tests pass |
| **OpenSSF Scorecard** (v5.7.0) | Assesses repository security practices and produces check-level and overall scores | Measures the repository-level side of the question | Runs `scorecard --repo github.com/OWNER/REPO --format json --show-details` for each sampled project; stores fresh project scores; also uses the public Scorecard API for dependency source repositories | Implemented for project scans and API lookups |
| **Syft** (1.57.2) | Generates SBOMs from local files and lockfiles | Turns a checkout into a package inventory | Scans each pinned local checkout and writes SPDX JSON and CycloneDX JSON to `data/raw/sboms/` | Implemented |
| **OSV / OSV-Scanner** (OSV-Scanner 2.7.1) | Queries the OSV public vulnerability database for package versions | Adds publicly disclosed vulnerability context to packages | Runs `osv-scanner scan source -L <CycloneDX SBOM> --all-packages --format json --output-file ...` per repository; exit code 1 with valid JSON is accepted as a result | Implemented via OSV-Scanner CLI; direct OSV API usage is not implemented |
| **GUAC** (v1.1.0, built from source) | Supply-chain metadata ingestion and dependency-graph analysis | Graph layer of BEAR's design: relates projects, packages, source repositories and dependencies | `src/guac.py` stages CycloneDX 1.6 copies, runs `guacone collect files` and `guacone collect deps_dev --retrieve-dependencies` against a local `guacgql` server, then exports `IsDependency` and `HasSourceAt` to CSV and crosschecks them | Implemented locally without Docker; in-memory backend, no persistent deployment |
| **deps.dev** (via GUAC, plus direct REST probes) | Package metadata, source repository and dependency data | Independent source for repository mapping and dependency lists | GUAC's deps.dev collector supplies source repositories and dependency edges; the same public API was used to verify the relation vocabulary (`DIRECT`/`INDIRECT`) | Implemented as enrichment and cross-check |
| **SPDX** | Standard SBOM format | Interoperable SBOM output | Syft writes one SPDX JSON file per repository; the current normalization code does **not** read SPDX files | Generated and saved; not parsed |
| **CycloneDX** | Standard SBOM format | Interoperable SBOM input for package extraction and OSV scanning | Syft writes one CycloneDX JSON file per repository; `normalize.py` reads its `library` components; OSV-Scanner uses this file as input | Implemented for parsing and OSV input |

**Versions recorded in `data/raw/run_manifest.json`:**

| Tool | Recorded version | Where recorded |
| --- | --- | --- |
| git | 2.51.0 | `tool_version` in clone entries (`git version 2.51.0`) |
| OpenSSF Scorecard | v5.7.0 | Top-level `tool_versions.scorecard` |
| Syft | 1.57.2 | Top-level `tool_versions.syft` |
| OSV-Scanner | 2.7.1 | Top-level `tool_versions.osv-scanner` |
| Python | 3.13.6 | Environment used for processing and test runs; not recorded in `run_manifest.json` |

## F. Repository structure

The actual repository layout is shown below. Counts in parentheses are from the saved snapshot; `data/raw/deps/` caches contain public metadata only.

```text
bear-mini-research/
├── README.md
├── README.template.md
├── LICENSE
├── sample.csv
├── data_notes.md
├── Makefile
├── .gitignore
├── src/
│   ├── __init__.py
│   ├── collect.py
│   ├── normalize.py
│   ├── map_deps.py
│   ├── dep_graph.py                   # CycloneDX dependency graph -> DIRECT/INDIRECT
│   ├── guac.py                        # GUAC stage/ingest/depsdev/export/crosscheck
│   ├── analyze.py
│   └── report.py
├── tests/
│   ├── fixtures/
│   │   ├── scorecard_sample.json
│   │   ├── cyclonedx_sample.json
│   │   └── osv_sample.json
│   ├── test_normalize.py
│   ├── test_map_deps.py
│   ├── test_dep_graph.py
│   ├── test_guac.py
│   └── test_analyze.py
├── data/
│   ├── raw/
│   │   ├── run_manifest.json
│   │   ├── scorecard/                 # 11 JSON results + 11 logs
│   │   ├── sboms/                     # 11 SPDX JSON + 11 CycloneDX JSON + 11 logs
│   │   ├── osv/                       # 11 JSON results + 11 logs
│   │   └── deps/
│   │       ├── map_manifest.json
│   │       ├── registry/              # cached npm and PyPI metadata
│   │       ├── scorecard_cache/       # cached public Scorecard API lookups
│   │       └── logs/                  # 11 git clone logs
│   ├── guac/
│   │   ├── ingest/                    # CycloneDX 1.6 staged copies for GUAC
│   │   ├── logs/                      # guacone output per command
│   │   ├── ingest_manifest.json       # what was rewritten per SBOM
│   │   ├── guac_manifest.json         # GUAC command provenance
│   │   └── depsdev_purls.txt          # PURLs enriched through deps.dev
│   └── processed/
│       ├── projects.csv
│       ├── scorecard_checks.csv
│       ├── packages.csv
│       ├── vulns.csv
│       ├── dep_repo_map.csv
│       ├── coverage.csv
│       ├── dep_edges.csv              # purl -> DIRECT/INDIRECT/UNKNOWN + depth
│       ├── dep_graph_diagnostics.csv  # per-repo root decision
│       ├── guac_dep_edges.csv         # IsDependency edges held by GUAC
│       ├── guac_source_at.csv         # HasSourceAt (deps.dev) package -> repo
│       ├── guac_depsdev_crosscheck.csv
│       └── guac_source_crosscheck.csv
├── GUAC.md                            # GUAC layer: setup, ingestion, findings
├── data/roots_override.csv            # human-verified roots with evidence
├── reports/
│   ├── coverage.md
│   ├── dep_graph_coverage.csv
│   ├── rq2_by_dep_type.csv
│   ├── rq3_by_dep_type.csv
│   ├── rq1_checks.csv
│   ├── rq1_checks.md
│   ├── rq2_thresholds.csv
│   ├── rq2_thresholds.md
│   ├── rq3_packages.csv
│   └── rq3_packages.md
└── .cache/                            # local git checkouts; gitignored
```

| Path | Purpose |
| --- | --- |
| `README.md` | Project documentation. `src/report.py` can regenerate this file from `README.template.md`; this version was written as a standalone review document. Running `make analyze` or `make all` will overwrite it with the template-rendered version. |
| `README.template.md` | Template used by `src/report.py` to generate the pipeline README. |
| `LICENSE` | MIT License for the code, plus the CC BY 4.0 notice for documentation, reports, and processed tables. |
| `sample.csv` | Input sample: repository, ecosystem, and pinned commit SHA for each repo-ecosystem row. |
| `data_notes.md` | Inspection notes written before running security tools: candidate repos, lockfiles, and selection decisions. |
| `Makefile` | Entry points: `collect`, `process`, `analyze`, `all`, `test`. |
| `src/collect.py` | Clones pinned commits, runs Scorecard/Syft/OSV-Scanner, writes raw files, logs, and `run_manifest.json`. |
| `src/normalize.py` | Parses raw JSON into processed CSVs; handles Scorecard check statuses, PURL parsing, package extraction, and vulnerability extraction. |
| `src/map_deps.py` | Maps PURLs to GitHub source repositories through registry metadata, looks up cached Scorecard API scores, and writes `dep_repo_map.csv` and `coverage.csv`. |
| `src/dep_graph.py` | Walks each saved CycloneDX `dependencies` graph from the project root and labels every package `DIRECT`, `INDIRECT` or `UNKNOWN` with a depth. Root rules and their evidence are written to `dep_graph_diagnostics.csv`. |
| `src/guac.py` | GUAC bridge: stages CycloneDX 1.6 copies, ingests them with `guacone`, enriches PURLs through deps.dev, exports `IsDependency`/`HasSourceAt` to CSV, and writes both crosscheck tables. |
| `GUAC.md` | How the GUAC graph was built without Docker, what it contains, and the findings it produced. |
| `data/roots_override.csv` | Two human-verified dependency roots with the evidence that justifies them, used only where the automatic rules cannot decide. |
| `src/analyze.py` | Builds RQ1, RQ2, and RQ3 tables from processed CSVs only. |
| `src/report.py` | Renders Markdown reports and regenerates `README.md` from `README.template.md`; adds no numerical values beyond those in saved files. |
| `data/raw/` | Saved snapshots from the tools, raw logs, and manifests. |
| `data/raw/deps/` | Registry metadata cache, Scorecard API cache, mapping manifest, and git clone logs. |
| `data/processed/` | Normalized CSVs consumed by analysis. |
| `reports/` | RQ CSV tables, Markdown tables, and `coverage.md`. |
| `tests/` | Parser and analysis tests with one small fixture per tool. |
| `.cache/` | Local shallow clones at pinned SHAs; gitignored and not part of the committed dataset. |

## G. Getting started

### Prerequisites

- Git (the snapshot used git 2.51.0).
- Python 3 (the snapshot used Python 3.13.6). The scripts use only the Python standard library; `certifi` is optional if TLS certificate validation fails on your Python installation.
- OpenSSF Scorecard v5.7.0, Syft 1.57.2, and OSV-Scanner 2.7.1 to reproduce the scan environment.
- A GitHub token for fresh Scorecard scans. No token is required to inspect or rebuild from the saved raw files and caches.

### Installation

```bash
# Clone the repository after it is published to GitHub
git clone https://github.com/Shivala-08/bear-research.git
cd bear-research

# Python has no required third-party dependencies.
# Optional TLS fallback on Python installations with missing CA certificates:
python3 -m pip install certifi

# One observed installation method on macOS; use the official installation
# instructions for your platform if Homebrew is not available.
brew install scorecard syft osv-scanner

# Check the installed CLI tools
scorecard version
syft version
osv-scanner --version
```

Official tool documentation: [OpenSSF Scorecard](https://github.com/ossf/scorecard), [Syft](https://github.com/anchore/syft), [OSV-Scanner](https://github.com/google/osv-scanner), [OSV](https://osv.dev/).

### Environment variables

| Variable | Required? | Purpose |
| --- | --- | --- |
| `GITHUB_AUTH_TOKEN` | Required for fresh Scorecard scans (`make collect`); not required for offline rebuilds | Passed to the `scorecard` process. The collector records whether the variable was set and never writes its value to logs, manifests, or CSVs. |
| `BEAR_OFFLINE` | Optional | Set to `1` to make `src/map_deps.py` use only cached registry and Scorecard API responses and make no network requests. |

```bash
# Option A: use an existing gh CLI login (token is exported only in this shell)
export GITHUB_AUTH_TOKEN="$(gh auth token)"

# Option B: use a placeholder that you replace locally; never commit a real token
export GITHUB_AUTH_TOKEN="<YOUR_GITHUB_TOKEN>"
```

No `.env` loader is implemented. The repository contains no credentials or API tokens.

### Execution commands

```bash
# Refresh raw scans from the network. Needs git, the three CLI tools,
# GITHUB_AUTH_TOKEN for Scorecard, and network access. This overwrites
# data/raw/ and run_manifest.json with a new snapshot.
make collect

# Rebuild processed CSVs and the dependency map from saved raw files.
# Uses caches when present; the first run may need network access.
make process

# Same mapping step with no network requests; requires existing caches.
BEAR_OFFLINE=1 make process

# Rebuild RQ tables and Markdown reports.
# WARNING: this runs src/report.py, which rewrites README.md from README.template.md.
make analyze

# Rebuild processed data, dependency mapping, package relations, reports, and
# README from saved raw files. Does not re-run Scorecard, Syft, or OSV-Scanner.
make all
BEAR_OFFLINE=1 make all

# GUAC layer (needs guacone and a running guacgql server, see GUAC.md)
make guac-stage        # CycloneDX 1.6 staged copies in data/guac/ingest/
make guac              # stage + ingest + deps.dev + export + crosschecks

# Run the 39 parser, analysis, dependency-graph and GUAC unit tests.
make test
```

**Important README note:** this `README.md` is a hand-written review document. `make analyze` and `make all` invoke `src/report.py`, which replaces `README.md` with the version rendered from `README.template.md`. Save or restore this file if you want to keep it while regenerating reports.

### Expected output locations

| Output | Location |
| --- | --- |
| Scan manifest and command provenance | `data/raw/run_manifest.json` |
| Raw Scorecard results and logs | `data/raw/scorecard/` |
| Raw SPDX and CycloneDX SBOMs and logs | `data/raw/sboms/` |
| Raw OSV-Scanner results and logs | `data/raw/osv/` |
| Registry and Scorecard API caches, mapping manifest | `data/raw/deps/` |
| Normalized data tables | `data/processed/*.csv` |
| Research tables and coverage report | `reports/` |
| Dependency relation tables | `data/processed/dep_edges.csv`, `reports/dep_graph_coverage.csv`, `reports/rq2_by_dep_type.csv` |
| GUAC exports and crosschecks | `data/processed/guac_dep_edges.csv`, `guac_source_at.csv`, `guac_depsdev_crosscheck.csv`, `guac_source_crosscheck.csv` |
| GUAC provenance and logs | `data/guac/guac_manifest.json`, `data/guac/ingest_manifest.json`, `data/guac/logs/` |
| Generated documentation (when `make analyze` runs) | `README.md` |

## H. Experimental methodology

### 1. Repository selection

The sample is a **convenience sample**, not a random or representative sample. Selection required a public repository, a default branch that could be named, and a lockfile or pinned manifest where possible. `data_notes.md` records the inspection notes from before the security tools were run.

- **Own repositories (5):** `Shivala-08/deploy-forge`, `Shivala-08/cinevault`, `Shivala-08/context-shifter`, `Shivala-08/codebase-chunker`, `Shivala-08/viswarupam-slm`. These are public student repositories, mostly solo projects.
- **External repositories (6):** `axios/axios` (npm), `pallets/flask` (PyPI), `vuejs/core` (npm), `sveltejs/svelte` (npm), `fastapi/fastapi` (PyPI), and `pydantic/pydantic` (PyPI).
- The first external pair (`axios/axios`, `pallets/flask`) was chosen before running tools and scored below the lowest RQ2 threshold. A fixed batch of four additional external repositories with root lockfiles was then pre-registered and added to test RQ2 with a non-zero denominator. All four were kept regardless of their scores. `data_notes.md` records this decision.
- `codebase-chunker` and `viswarupam-slm` have both npm and PyPI dependencies, so each appears twice in `sample.csv`. They count in both ecosystems for RQ1 and once as a project for RQ2 and RQ3.
- The final sample has **11 repositories**, **13 repo-ecosystem rows**, and **2 ecosystems** (npm and PyPI).

### 2. Scorecard result collection

`src/collect.py` checks out each repository at the commit SHA in `sample.csv` and runs:

```bash
scorecard --repo github.com/OWNER/REPO --format json --show-details
```

Scorecard scans the remote default branch through the GitHub API, not the local checkout. The manifest records both the pinned SHA and the SHA reported by Scorecard. In this snapshot all 11 Scorecard scans reported a scanned commit SHA equal to the pinned SHA in `sample.csv`, but this equality is an observation, not a guarantee for future scans. Scorecard check scores of -1 or missing are mapped to `not_evaluated`; scores 0–6 are mapped to `fail`, and scores >= 7 to `pass` for RQ1 only.

### 3. SBOM generation

`src/collect.py` runs Syft on the pinned local checkout:

```bash
syft scan dir:<pinned-checkout> -o spdx-json=<file>.spdx.json -o cyclonedx-json=<file>.cdx.json
```

Both SPDX and CycloneDX JSON files are saved. `src/normalize.py` reads only the CycloneDX file and keeps `library` components (skipping Syft `file` components). It filters components whose PURL ecosystem is not allowed for that repository by `sample.csv`; components with no PURL are still retained with an empty ecosystem. For example, the snapshot includes two such non-target rows: `pydantic-core` (Rust crate component without a PURL) for `pydantic/pydantic`, and a GitHub Actions workflow component for `vuejs/core`.

The quality of the SBOM depends heavily on manifest files:

- `Shivala-08/context-shifter` has its lockfile under `cli/`; Syft scanned the whole repository, but the resulting normalized package table has only one npm row: the project's own `context-shifter@0.1.1`. Its lockfile dev entries were not cataloged by Syft in this snapshot.
- `Shivala-08/codebase-chunker` has an npm lockfile, but its Python `backend/requirements.txt` uses only `>=` lower bounds. The normalized PyPI contribution for that repository is zero packages.
- `pallets/flask`, `fastapi/fastapi`, `pydantic/pydantic`, and `viswarupam-slm` provide `uv.lock` files; `vuejs/core` and `sveltejs/svelte` provide `pnpm-lock.yaml`; other npm repositories use `package-lock.json`.

### 4. Package identification and normalization

`src/normalize.py` parses PURLs into ecosystem type, package name, and version, including URL-encoded scoped npm names such as `pkg:npm/%40auth/core@0.41.2`. The display ecosystem maps `pypi` to `PyPI` and keeps `npm` as `npm`. Duplicate components within a repository are deduplicated by `(purl, name, version)`.

Package identity for mapping, OSV matching, and RQ3 is the **full PURL including version**. The snapshot contains 2,633 package rows, 2,631 rows with a non-empty PURL, and 2,210 unique PURLs. The two rows without a PURL are retained in `packages.csv` with ecosystem `""` but are not mapped or matched.

The CycloneDX output does not label which edge is the project's direct dependency, so `packages.csv` keeps `direct_or_transitive` and `depth` as `unknown`: that file is the untouched normalization output. The relation is computed separately by `src/dep_graph.py` into `data/processed/dep_edges.csv`, which carries `relation` (`DIRECT`, `INDIRECT`, `UNKNOWN`), `depth`, the chosen `root_ref`, the rule that chose it and a note when the relation is unknown. Section H.7 describes the rules.

### 5. Vulnerability matching using OSV-Scanner

`src/collect.py` runs OSV-Scanner on the CycloneDX SBOM:

```bash
osv-scanner scan source -L <CycloneDX SBOM> --all-packages --format json --output-file <file>.osv.json
```

`--all-packages` makes OSV-Scanner return a package entry for every package it can query, not only packages with vulnerabilities. Exit code 0 is accepted as success; exit code 1 is accepted as a valid result only when the output JSON parses, because OSV-Scanner exits 1 when it finds vulnerabilities. Raw OSV JSON and logs are saved in `data/raw/osv/`.

`src/normalize.py` extracts `(purl, osv_id)` rows from the saved JSON, deduplicates them across repositories, and records aliases, reported severity, and fixed versions using simple heuristics:

- `severity_as_reported` uses OSV `database_specific.severity` when present; otherwise it joins the first available CVSS vector/type strings from OSV `severity`.
- `fixed_version` collects fixed event values from matching OSV affected ranges and joins multiple values with `;`; it is a best-effort summary, not a complete range model.
- OSV output is not filtered by the repository's allowed ecosystems in `normalize.py`; therefore `vulns.csv` contains 79 distinct PURLs, while only 77 of the 2,210 PURLs in `packages.csv` appear in `vulns.csv`. The two extra PURLs are `pkg:cargo/serde_json@1.0.154` and `pkg:github/pypa/gh-action-pypi-publish@v1.14.2`, which were reported by OSV-Scanner for non-target-ecosystem components.

### 6. Dependency relationship analysis

Two layers are used, and they answer different questions.

**Layer 1 - declared dependency graph from the SBOM (`src/dep_graph.py`).** Syft's
CycloneDX output contains a `dependencies` graph of `ref -> dependsOn` edges. The
module loads that graph, picks a root, and computes breadth-first depth from it:
depth 1 is `DIRECT`, depth 2 or more is `INDIRECT`, and anything unreachable from
the root is `UNKNOWN`. Root rules, in order, with the first match winning:

| Rule | Condition | Repositories matched |
| --- | --- | --- |
| R0 | an entry in `data/roots_override.csv` (human-verified, with evidence) | 2 (`cinevault`, `viswarupam-slm`) |
| R1 | a single non-PURL component ref with in-degree 0 whose subtree reaches a cataloged package | 0 |
| R2a | a single zero-in-degree package whose unscoped name equals the repository name | 4 (`deploy-forge`, `axios`, `flask`, `fastapi`) |
| R2b | a single named package node that a workspace references (in-degree > 0) | 1 (`pydantic`) |
| R3 | a single zero-in-degree node with outgoing edges | 1 (`codebase-chunker`) |
| R4 | no rule matched | 3 (`context-shifter`, `vuejs/core`, `sveltejs/svelte`) |

Where no rule matches, every package keeps `UNKNOWN` with the reason recorded
(`graph_missing`, `root_ambiguous`, `unreachable_from_root`, `root_package`). The
candidate roots for the ambiguous repositories are kept in
`dep_graph_diagnostics.csv` so the decision is auditable. Nothing is guessed, and
two overrides required a note in the pinned checkout (`package.json` name and
version) to justify them.

**Layer 2 - BEAR's graph layer (`src/guac.py`).** The same SBOMs are ingested into
a local GUAC GraphQL server, selected packages are enriched through deps.dev, and
`IsDependency`/`HasSourceAt` edges are exported to CSV for comparison. GUAC's own
`dependencyType` is **not** used for direct-versus-transitive, because GUAC v1.1.0
stores every deps.dev edge as `DIRECT`; see [GUAC.md](GUAC.md).

Package-to-source-repository mapping (used for dependency Scorecard scores) is
unchanged and remains **package occurrences plus source-repository mapping**:

1. For every unique PURL in `packages.csv` that has a valid npm or PyPI PURL, `src/map_deps.py` reads registry metadata:
   - npm: `https://registry.npmjs.org/<name>/latest`, using `repository` and then `homepage`.
   - PyPI: `https://pypi.org/pypi/<name>/json`, using source-like `project_urls` keys, then homepage/home keys, then `home_page`.
2. Only GitHub URLs and `owner/repo` shorthands are normalized to lowercase `owner/repo`. A single distinct candidate becomes `source_repo`.
3. The mapper looks up the public Scorecard API at `https://api.securityscorecards.dev/projects/github.com/OWNER/REPO`, with cached responses and retry handling for HTTP 429.
4. Mapping statuses are `mapped_scored`, `mapped_no_score`, `unmapped`, and `ambiguous`. In this snapshot there are 1,519 `mapped_scored`, 642 `mapped_no_score`, 49 `unmapped`, and 0 `ambiguous` unique PURLs.

The pilot does **not** run Scorecard on dependency repositories itself; dependency scores come from the public Scorecard API cache. A package published from a monorepo inherits the Scorecard of the whole source repository, not a package-specific score.

`coverage.csv` counts per repository: total package rows, rows with a valid PURL, rows with an identifiable source repository (`mapped_scored` or `mapped_no_score`), rows with a Scorecard result (`mapped_scored` only), and rows whose PURL appears in that repository's saved OSV result.

### 7. Data processing

The pipeline stages are:

```text
data/raw/*.json
  -> src/normalize.py
       projects.csv, scorecard_checks.csv, packages.csv, vulns.csv
  -> src/map_deps.py
       dep_repo_map.csv, coverage.csv
       caches under data/raw/deps/
  -> src/analyze.py
       reports/rq1_checks.csv, rq2_thresholds.csv, rq3_packages.csv
  -> src/report.py
       reports/*.md and README.md (from README.template.md)
```

Missing raw files are tolerated by `normalize.py`: a missing SBOM results in no package rows, and a missing Scorecard file results in no score rather than a crash. This means coverage columns must be read with results.

### 8. Research question evaluation

- **RQ1:** `build_rq1()` maps each repository to the ecosystems listed in `sample.csv`, then counts `pass`, `fail`, and `not_evaluated` for every check name and ecosystem. Mixed-ecosystem repos count in both ecosystem columns. Rows are sorted by ecosystem, then fail count, not-evaluated count, and check name.
- **RQ2:** `build_rq2()` loops over thresholds 7, 8, and 9. For each project with a non-missing overall score >= threshold, it scans the project's package PURLs. It counts a project as having a low-scoring dependency if any mapped dependency Scorecard overall is below the threshold; it counts a project as having a vulnerable dependency if any exact PURL is in `vulns.csv`. A project is in `well_scored_with_either` if it meets either condition. Shares are computed only when the denominator is non-zero. Coverage columns count dependencies of the well-scored projects only.
- **RQ3:** `build_rq3()` groups packages by full PURL, adds distinct sampled project names, counts projects whose saved OSV output contains that PURL, counts distinct OSV IDs in `vulns.csv`, and joins the mapped dependency Scorecard result. Rows are ranked by project count descending, OSV ID count descending, mapped Scorecard score ascending (missing scores last), and PURL for determinism. Markdown shows the top 30; the CSV has all 2,210 PURLs.

## I. Results and observations

All figures below come from the saved snapshot and generated CSV files. The collection manifest generated at `2026-12-15T10:25:42+00:00` records 44 successful commands out of 44: 11 clone, 11 Scorecard, 11 Syft, and 11 OSV-Scanner runs.

### Collection and sample summary

| Metric | Observed value | Source |
| --- | --- | --- |
| Repositories examined | 11 | `sample.csv` |
| Repo-ecosystem rows | 13 (8 npm, 5 PyPI) | `sample.csv`, `projects.csv` |
| Ecosystems represented | 2 (npm, PyPI) | `sample.csv` |
| Scorecard result files / check rows | 11 / 198 | `data/raw/scorecard/`, `scorecard_checks.csv` |
| Syft SBOMs generated | 11 SPDX JSON + 11 CycloneDX JSON | `data/raw/sboms/` |
| OSV-Scanner result files | 11 JSON | `data/raw/osv/` |
| Raw command runs successful | 44 / 44 | `run_manifest.json` |
| Package records | 2,633 | `packages.csv` |
| Package records with non-empty PURL | 2,631 | `packages.csv` / `coverage.csv` |
| Unique PURLs (full PURL including version) | 2,210 | `map_manifest.json` / `dep_repo_map.csv` |
| Unique PURLs with a Scorecard result | 1,519 `mapped_scored` | `map_manifest.json` |
| Unique PURLs with source repo but no Scorecard score | 642 `mapped_no_score` | `map_manifest.json` |
| Unique PURLs unmapped / ambiguous | 49 / 0 | `map_manifest.json` |
| Dependency rows with identifiable source repo | 2,579 of 2,633 | `coverage.csv` sum |
| Dependency rows with Scorecard result | 1,842 of 2,633 | `coverage.csv` sum |
| Dependency rows with OSV package result | 2,629 of 2,633 | `coverage.csv` sum |
| Vulnerability rows `(purl, osv_id)` | 482 | `vulns.csv` |
| Distinct OSV IDs | 364 | `vulns.csv` |
| PURLs in `packages.csv` with at least one OSV record | 77 of 2,210 | `reports/rq3_packages.csv` |
| Distinct PURLs in `vulns.csv` | 79 (includes two non-target PURLs) | `vulns.csv` |
| Unit tests | 39 tests in 5 modules; all pass | `make test` |

### Sampled projects and project-level Scorecard overall

The table shows the 11 repositories and their pinned commits. Mixed-ecosystem repositories have one overall project score and count once for RQ2/RQ3.

| Repository | Ecosystem(s) | Scorecard overall | Pinned commit SHA |
| --- | --- | --- | --- |
| `Shivala-08/deploy-forge` | npm | 2.6 | `f221d9e0b63ba8cff3f3fd4990414c3ce3b5d75c` |
| `Shivala-08/cinevault` | npm | 2.2 | `276364f85cab63df35bc4a4f9efdd3629f8dafa0` |
| `Shivala-08/context-shifter` | npm | 3.9 | `cc78f2bfaeb84732cc9932fb176785d29651180b` |
| `Shivala-08/codebase-chunker` | npm, PyPI | 1.0 | `768a7346369afacf681c0dd72e43e169f7b886c9` |
| `Shivala-08/viswarupam-slm` | npm, PyPI | 2.0 | `293706f8d3b83282dc54a3beed0f3e51f0403c0d` |
| `axios/axios` | npm | 6.8 | `26fd9fd43a0c8690341a4254abcd60649c27e9c2` |
| `pallets/flask` | PyPI | 6.8 | `49943b5a94413a530761350f04e896f76e8d620e` |
| `vuejs/core` | npm | 6.2 | `c38f697f17840716c2ce6cdaba26ed7853b1c1e3` |
| `sveltejs/svelte` | npm | 7.2 | `9aa1a82c3c3264611b8fa366ebd593a0d113cb93` |
| `fastapi/fastapi` | PyPI | 7.5 | `96e1f9f35bb940b5ad94d107c924403e29ff1553` |
| `pydantic/pydantic` | PyPI | 6.4 | `42b926def1c5980216035d0144c5f365fbd8791b` |

Only two projects reached the lowest RQ2 threshold of 7: `fastapi/fastapi` (7.5) and `sveltejs/svelte` (7.2). All five own student repositories scored below 7. The per-repository package coverage table is in `reports/coverage.md` and `data/processed/coverage.csv`.

### RQ1 — Common security gaps in this sample

RQ1 counts Scorecard check outcomes by ecosystem. The full table has 36 rows (18 checks for each of npm and PyPI). Selected checks that fail often in this sample:

| Scorecard check | npm: pass / fail / not evaluated (n=8) | PyPI: pass / fail / not evaluated (n=5) |
| --- | --- | --- |
| Branch-Protection | 0 / 8 / 0 | 0 / 5 / 0 |
| CII-Best-Practices | 0 / 8 / 0 | 0 / 5 / 0 |
| Code-Review | 2 / 6 / 0 | 0 / 5 / 0 |
| Pinned-Dependencies | 2 / 6 / 0 | 1 / 4 / 0 |
| SAST | 0 / 8 / 0 | 1 / 4 / 0 |
| Vulnerabilities | 1 / 7 / 0 | 1 / 4 / 0 |
| Fuzzing | 0 / 8 / 0 | 2 / 3 / 0 |

`n` is the number of repo-ecosystem observations in that ecosystem. These are patterns in this small convenience sample, not ecosystem-wide estimates. Full outcomes, including checks with many `not_evaluated` results such as `Signed-Releases`, `Packaging`, and `CI-Tests`, are in `reports/rq1_checks.md` and `reports/rq1_checks.csv`.

### RQ2 — Well-scored projects and dependency risk

| Project threshold | Well-scored projects (denominator) | With low-scoring dep | With vulnerable dep | With either | Share with either | Deps with Scorecard / total | Deps with OSV result / total |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 7 | 2 | 2 | 2 | 2 | 2/2 (100.0%) | 404 / 617 | 617 / 617 |
| 8 | 0 | 0 | 0 | 0 | 0/0 | 0 / 0 | 0 / 0 |
| 9 | 0 | 0 | 0 | 0 | 0/0 | 0 / 0 | 0 / 0 |

At threshold 7, the denominator is 2 projects: `fastapi/fastapi` (7.5) and `sveltejs/svelte` (7.2). Both projects had at least one dependency with a mapped Scorecard overall below 7 and at least one dependency whose exact PURL appeared in `vulns.csv`. This is a two-project result, not evidence about well-scored projects in general. Thresholds 8 and 9 have zero well-scored projects, so no share exists there. The table uses the project-level and dependency-level definitions in Section C; a missing dependency Scorecard score is not treated as low.

### Dependency relationships (DIRECT / INDIRECT / UNKNOWN)

`src/dep_graph.py` resolved a dependency root for **8 of 11** repositories and
assigned a relation to their packages from the saved SBOM graphs:

| Repository | Package rows | DIRECT | INDIRECT | UNKNOWN | Resolved share | Root rule |
| --- | --- | --- | --- | --- | --- | --- |
| `Shivala-08/deploy-forge` | 197 | 30 | 128 | 39 | 0.802 | R2a repository name |
| `Shivala-08/cinevault` | 468 | 14 | 412 | 42 | 0.910 | R0 override |
| `Shivala-08/context-shifter` | 1 | 0 | 0 | 1 | 0.000 | no dependency graph |
| `Shivala-08/codebase-chunker` | 43 | 3 | 39 | 1 | 0.977 | R3 single zero in-degree |
| `Shivala-08/viswarupam-slm` | 162 | 8 | 16 | 138 | 0.148 | R0 override |
| `axios/axios` | 215 | 3 | 23 | 189 | 0.121 | R2a repository name |
| `pallets/flask` | 100 | 8 | 1 | 91 | 0.090 | R2a repository name |
| `vuejs/core` | 627 | 0 | 0 | 627 | 0.000 | R4 ambiguous root |
| `sveltejs/svelte` | 450 | 0 | 0 | 450 | 0.000 | R4 ambiguous root |
| `fastapi/fastapi` | 167 | 21 | 45 | 101 | 0.395 | R2a repository name |
| `pydantic/pydantic` | 201 | 6 | 3 | 192 | 0.045 | R2b workspace node |
| **Total** | **2,631** | **93** | **667** | **1,871** | **0.289** | |

The unresolved share is not evenly spread: `axios`, `flask` and `pydantic` have
resolvable roots but most of their cataloged packages sit outside the reachable
subtree (development dependencies and workspace packages that the lockfile records
without an edge from the root). `vuejs/core` and `sveltejs/svelte` are monorepos
whose project root is not a node in the SBOM graph at all.

With the relation attached, RQ2 can be split by dependency type:

| Threshold 7 | Dependencies | With Scorecard | Low-scoring | Vulnerable | Share low-scoring | Projects with a low-scoring dep |
| --- | --- | --- | --- | --- | --- | --- |
| DIRECT | 21 | 10 | 6 | 0 | 0.286 | 1 of 2 |
| INDIRECT | 45 | 33 | 20 | 0 | 0.444 | 1 of 2 |
| UNKNOWN | 551 | 361 | 275 | 18 | 0.499 | 2 of 2 |

At threshold 7 the two well-scored projects have comparable low-scoring shares for
their direct and transitive dependencies. All public vulnerability records in this
slice sit in the `UNKNOWN` bucket, which is exactly the bucket whose resolution is
weakest — a reason to treat the split as preliminary rather than as evidence that
direct dependencies are safer. Full table: `reports/rq2_by_dep_type.csv`;
per-package direct/indirect/unknown counts: `reports/rq3_by_dep_type.csv`.

### GUAC cross-checks of the dependency data

GUAC ingested all 11 SBOMs and the deps.dev enrichment for five PURLs, producing
6,803 `IsDependency` edges and 36 `HasSourceAt` rows (see [GUAC.md](GUAC.md)).
Two cross-checks are recorded rather than resolved:

- **Dependencies per package.** For `sharp@0.34.5` the lockfile graph has 5
  children while deps.dev reports 27; the 26 extra edges are optional
  platform-specific packages. For `cross-spawn@7.0.6` the lockfile has 6 children
  and deps.dev reports 3, of which 3 overlap. Both sources describe different
  things (what this project installs versus what the package may depend on), and
  neither is treated as authoritative.
- **Source repositories.** For the 36 packages with a deps.dev source repo, 9
  agree with the registry-derived mapping in `dep_repo_map.csv`, 1 disagrees
  (`filelock`: `tox-dev/py-filelock` versus `tox-dev/filelock`) and 26 are not in
  the sampled package table at all. Nothing was corrected by hand.

### RQ3 — Shared packages and vulnerabilities in this sample

The table shows the top shared PURLs and selected shared PURLs with OSV records. All rows shown have mapping status `mapped_scored`. Full ranking: `reports/rq3_packages.md` (top 30) and `reports/rq3_packages.csv` (all 2,210 PURLs).

| Rank | Package@version | Ecosystem | Projects | Projects with OSV result | Distinct OSV IDs | Mapped Scorecard |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `picocolors@1.1.1` | npm | 6 | 6 | 0 | 3.2 |
| 2 | `debug@4.4.3` | npm | 5 | 5 | 0 | 2.8 |
| 3 | `fsevents@2.3.3` | npm | 5 | 5 | 0 | 3.1 |
| 4 | `ms@2.1.3` | npm | 5 | 5 | 0 | 5 |
| 17 | `cross-spawn@7.0.6` | npm | 3 | 3 | 3 | 3.6 |
| 57 | `postcss@8.4.31` | npm | 2 | 2 | 4 | 7.6 |
| 58 | `sharp@0.34.5` | npm | 2 | 2 | 3 | 6.7 |

`picocolors@1.1.1` is the most widely shared exact PURL in this sample (6 distinct projects) and has no OSV record for that version. `cross-spawn@7.0.6` is the most shared PURL with OSV records (3 projects and 3 distinct OSV IDs). OSV ID counts are raw counts of records matching the exact PURL, not a severity-weighted or exploitability score; one PyPI PURL in this snapshot (`filelock@3.32.2`, one project) has 39 OSV IDs. The mapped Scorecard value belongs to the source repository of the package, not to the package itself.

### Observed, preliminary, and open

- **Observed (direct from saved files):** 44/44 collection commands succeeded; 11 repositories across 2 ecosystems were scanned; all 11 Scorecard result files, 11 SPDX SBOMs, 11 CycloneDX SBOMs, and 11 OSV result files were saved. The processed data has 2,633 package rows and 2,210 unique PURLs. In RQ1, Branch-Protection and CII-Best-Practices fail in every sampled repo-ecosystem observation. In RQ2, the threshold-7 denominator is 2 and both projects have a dependency with low mapped Scorecard or an OSV record. In RQ3, `picocolors@1.1.1` appears in 6 projects.
- **Preliminary observations (sample-bound):** In this small sample, high repository scores co-occurred with at least one low-scoring or publicly vulnerable dependency. Common repository-level gaps include branch protection, code review, SAST, pinned dependencies, and vulnerability practices. Some popular packages appear across many sampled projects, including packages with low source-repository scores. These patterns cannot be generalized to npm, PyPI, or open source as a whole.
- **Observed in the dependency layer:** A dependency root was identified for 8 of 11 repositories, covering 760 of 2,631 package rows (0.289). GUAC ingested all 11 SBOMs and enriched 5 PURLs through deps.dev, exporting 6,803 `IsDependency` edges and 36 `HasSourceAt` rows. At threshold 7 direct and transitive dependencies show similar low-scoring shares (0.286 and 0.444), and every public vulnerability record in that slice is in the unresolved bucket.
- **Hypotheses for future tests:** Larger, pre-registered samples with balanced ecosystems may show whether the RQ2 pattern persists. Direct dependencies may show a different relationship than transitive or development dependencies. Explicit dependency graphs may change which packages are considered inherited risk. Improving root identification for lockfiles and monorepos should move most of the `UNKNOWN` bucket into `DIRECT`/`INDIRECT` and would test whether the vulnerability concentration seen in `UNKNOWN` is an artefact of missing edges.
- **Unanswered questions:** Are the RQ1 patterns due to the sample's many solo student repositories? What are the shares at thresholds 8 and 9 with a larger sample? How far do the direct-versus-transitive shares move once the 1,871 unresolved rows get a relation? How should Scorecard check outcomes be weighted for dependency risk? Does a persistent GUAC deployment with OSV and Scorecard certifiers change the ranking? Are OSV record counts associated with exploitability or severity? No causal claim is made.

## J. Data quality and limitations

1. **Small, non-representative sample.** The 11 repositories are a convenience sample: five own student repositories and six external projects. The sample is not statistically representative. Most own repositories are solo projects and score low on branch protection, code review, and security policy. The fixed external batch added after the initial RQ2 denominator was zero keeps all four added repositories, but the well-scored count is only 2 at threshold 7 and 0 at thresholds 8 and 9.
2. **Missing Scorecard results are not low scores.** For dependency mapping, 642 of 2,210 unique PURLs are `mapped_no_score` (source repository identified but no public Scorecard API score), 49 are `unmapped`, and 0 are `ambiguous`. Missing dependency Scorecard results are excluded from `deps_with_scorecard` and are never counted as low-scoring. At row level, 1,842 of 2,633 package rows have a Scorecard result.
3. **Incomplete SBOMs.** SBOM completeness depends on lockfiles and Syft catalogers. `Shivala-08/codebase-chunker` has an unpinned `backend/requirements.txt` (`>=` only), so its PyPI package count is zero even though the repository is listed for PyPI. `Shivala-08/context-shifter` has only one normalized npm row: the repository's own package `context-shifter@0.1.1`; its dev-only lockfile entries were not cataloged. Small lockfiles or missing dev entries undercount packages and affect all three RQs.
4. **Non-target components and package filters.** `packages.csv` keeps two library components without a PURL (ecosystem `""`): a Rust crate component in `pydantic/pydantic` and a GitHub Actions workflow file in `vuejs/core`. `vulns.csv` is not ecosystem-filtered, so it contains 79 distinct PURLs while only 77 of the 2,210 PURLs in `packages.csv` have an OSV record. Two OSV PURLs (`pkg:cargo/serde_json@1.0.154` and `pkg:github/pypa/gh-action-pypi-publish@v1.14.2`) are outside the npm/PyPI package table.
5. **Package identities and missing metadata.** PURL parsing handles URL-encoded names and uses full PURL including version, but 2 package rows have no PURL. Different versions of the same package are separate PURLs. Missing PURLs and missing source repositories are kept visible in coverage rather than silently dropped.
6. **Package-to-repository mapping is noisy.** Registry metadata comes from the package's current `latest` metadata (npm) or current PyPI JSON, not necessarily from the exact historical version in the SBOM. Metadata can point to a monorepo, a documentation site, a fork, a moved repository, or multiple candidates. Only one distinct GitHub candidate is used; more than one would be marked `ambiguous` and excluded from mapped counts (0 in this snapshot). Package-level risk is represented by the Scorecard of the whole source repository, which is a proxy, not a package-specific security assessment.
7. **Dependency depth is only partly resolved.** `packages.csv` still carries `direct_or_transitive = unknown` and `depth = unknown` for all rows, because it is the untouched normalization output. Relations live in `dep_edges.csv`: 93 rows are `DIRECT`, 667 `INDIRECT` and **1,871 of 2,631 rows (71%) remain `UNKNOWN`**. A root was found for 8 of 11 repositories; `vuejs/core` and `sveltejs/svelte` are monorepos whose root is not a node in the SBOM graph, and `context-shifter` has no `dependencies` graph at all. Root choice for two repositories (`cinevault`, `viswarupam-slm`) rests on a recorded human override, not on a rule. Because the unresolved share is uneven across repositories, per-relation shares in `reports/rq2_by_dep_type.csv` describe different subsets of packages, and the `UNKNOWN` bucket is not a random sample of them.
8. **GUAC's dependency type is not a depth measure.** GUAC v1.1.0 stores every deps.dev edge as `DIRECT`, including transitively discovered ones, so its `dependencyType` describes the edge as declared by the source document and cannot be used for direct-versus-transitive analysis. For the same reason the 2,930 GUAC root-heuristic edges are exported with `source=guac_heuristic` and are not used as dependency relationships.
9. **The GUAC graph is rebuilt from scratch on every start.** The local deployment uses the in-memory keyvalue backend (no CollectSub, NATS, blob store or database), so the graph is empty after a restart and every derived table must come from the exported CSVs. The saved SBOMs are CycloneDX 1.7 and are staged as 1.6 copies for ingestion; only `specVersion` and `$schema` change, and the change is recorded per file in `data/guac/ingest_manifest.json`.
10. **deps.dev and the lockfile disagree, and the pilot records both.** For `sharp@0.34.5` the lockfile holds 5 child edges and deps.dev 27; for `cross-spawn@7.0.6` the lockfile holds 6 and deps.dev 3. Source-repository mapping agrees for 9 of 10 comparable packages and disagrees for `filelock`. No disagreement was resolved by hand, so a package's dependency set depends on which source you read.
11. **OSV coverage and automated matching.** OSV-Scanner queries publicly disclosed records. No OSV match means no public record was found for that exact PURL, not proof of safety. 2,629 of 2,633 dependency rows have an OSV package result; four rows lack one (two without PURLs and two npm rows in `axios/axios`). OSV records can be version-specific and can include multiple IDs for one package. Vulnerability rows are counted as distinct `(purl, osv_id)` pairs; they are not severity-weighted, deduplicated across aliases/CVEs, or manually reviewed for applicability or exploitability. `fixed_version` and `severity_as_reported` are heuristic summaries.
12. **Missing data can bias results.** If packages or lockfiles are missing, vulnerable or weak dependencies may be missing from the counts. If Scorecard API lookups fail or return no score, the dependency is `mapped_no_score`; treating that as safe or weak would be wrong. Coverage columns are part of the result, not an appendix.
13. **Ecosystem differences.** npm and PyPI have different manifest formats, registry metadata shapes, and package naming conventions. The sample is unbalanced (8 npm observations, 5 PyPI observations), and mixed-ecosystem repositories contribute to both sides in RQ1. Cross-ecosystem comparisons are descriptive only.
14. **Time sensitivity and mixed score snapshots.** Scorecard and OSV data are snapshots collected on 2026-12-15. Project Scorecard scores come from fresh CLI runs; dependency Scorecard scores come from the public API cache, whose data may be older and from a different date. Registry metadata and OSV records change over time. Re-running `make collect` or clearing caches can change numbers. The raw collection manifest timestamp is `2026-12-15T10:25:42+00:00`; the current `map_manifest.json` records an offline rebuild at `2026-12-15T10:29:43+00:00`.
15. **Scorecard is a heuristic and the pass cutoff is a pilot choice.** Scorecard measures repository practices and configuration, not package vulnerability status. It scans the remote default branch rather than the pinned commit; in this snapshot all 11 reported scanned SHAs matched the pinned SHAs, but future scans can differ. The RQ1 binary pass/fail threshold (>= 7) and the RQ2 thresholds (7, 8, 9) are exploratory, not established definitions. Scorecard checks can have false positives and false negatives, and overall scores hide check-level details.
16. **No causal or generalizable claims.** Correlations in this small convenience sample do not show that repository scores cause dependency vulnerabilities, or that a weak dependency is exploitable in the consuming project. Statistical testing, severity weighting, threshold sensitivity analysis, and manual package audit are not implemented, and the GUAC layer is a local, in-memory enrichment rather than a deployed service.

## K. Reproducibility

### Snapshot metadata and provenance

| Item | Value / location |
| --- | --- |
| Collection date | 2026-12-15 (UTC in manifest timestamps) |
| Collection manifest | `data/raw/run_manifest.json`; `generated_at` = `2026-12-15T10:25:42+00:00` |
| Collection commands | 44 entries: 11 clone, 11 scorecard, 11 syft, 11 osv; all status `ok` |
| Mapping manifest | `data/raw/deps/map_manifest.json`; `generated_at` = `2026-12-15T10:29:43+00:00`, `offline: true` (last offline rebuild) |
| Pinned repository commits | `sample.csv`, `data/raw/run_manifest.json`, `data/processed/projects.csv`; all 11 full SHAs shown in Section I |
| Tool versions | Scorecard v5.7.0, Syft 1.57.2, OSV-Scanner 2.7.1, git 2.51.0 (manifest); Python 3.13.6 (environment) |
| Token handling | Token read only from `GITHUB_AUTH_TOKEN`; never written to logs, manifest, or CSV |
| Raw data sources | GitHub repositories; public npm and PyPI metadata APIs; public Scorecard API; OSV public database via OSV-Scanner |

Each `run_manifest.json` entry records repo, step, tool, tool version, command, pinned commit SHA, scanned commit SHA, start/finish timestamps, exit code, status, notes, data source, output paths, and log path. Each raw file has a matching log file under the corresponding `data/raw/` subdirectory.

### Input files and schemas

Inputs:

- `sample.csv`: `repo, ecosystem, commit_sha`
- Raw `data/raw/scorecard/*.json`, `data/raw/sboms/*.spdx.json`, `data/raw/sboms/*.cdx.json`, `data/raw/osv/*.osv.json`
- Cached metadata under `data/raw/deps/registry/` and `data/raw/deps/scorecard_cache/`
- `data/raw/deps/map_manifest.json` for mapping status counts

Processed CSV schemas:

| File | Columns |
| --- | --- |
| `data/processed/projects.csv` | `repo, ecosystem, commit_sha, scorecard_overall, scan_time, tool_versions` |
| `data/processed/scorecard_checks.csv` | `repo, check_name, score, status, reason` |
| `data/processed/packages.csv` | `repo, purl, name, version, ecosystem, direct_or_transitive, depth` |
| `data/processed/vulns.csv` | `purl, osv_id, aliases, severity_as_reported, fixed_version` |
| `data/processed/dep_repo_map.csv` | `purl, source_repo, map_status, scorecard_overall, scorecard_status` |
| `data/processed/coverage.csv` | `repo, deps_total, deps_with_purl, deps_with_repo, deps_with_scorecard, deps_with_osv_result` |
| `data/processed/dep_edges.csv` | `repo, purl, relation, depth, root_ref, root_rule, relation_source, note` |
| `data/processed/dep_graph_diagnostics.csv` | `repo, graph_nodes, graph_edges, root_ref, root_rule, root_candidates, direct, indirect, unknown, relations_written, status, note` |
| `data/processed/guac_dep_edges.csv` | `subject_purl, subject_type, dep_purl, dep_type, justification, source` |
| `data/processed/guac_source_at.csv` | `purl, source_type, source_repo, justification` |
| `data/processed/guac_depsdev_crosscheck.csv` | `purl, cdx_children, depsdev_deps, in_both, only_cdx, only_depsdev, note` |
| `data/processed/guac_source_crosscheck.csv` | `purl, guac_source_repo, registry_source_repo, agreement, note` |
| `data/roots_override.csv` (input) | `repo, root_ref, evidence` |

Report outputs: `reports/rq1_checks.csv`, `reports/rq2_thresholds.csv`, `reports/rq3_packages.csv`, corresponding `.md` files, `reports/coverage.md`, and the relation tables `reports/rq2_by_dep_type.csv`, `reports/rq3_by_dep_type.csv` and `reports/dep_graph_coverage.csv`.

### How another developer can reproduce the experiment

1. Install git, Python 3, OpenSSF Scorecard v5.7.0, Syft 1.57.2, and OSV-Scanner 2.7.1. Optional: install `certifi` if Python TLS validation fails.
2. Clone or unpack the repository. Keep the saved `data/raw/` files and caches to reproduce the exact snapshot.
3. For an offline rebuild from saved raw files and caches, run:

   ```bash
   BEAR_OFFLINE=1 make all
   make test
   ```

   This rebuilds `data/processed/*.csv`, `reports/*.csv`, `reports/*.md`, and `README.md` (from `README.template.md`) without calling the scanners or network APIs. If you want to preserve this hand-written README, save a copy first; `make all` overwrites it.
4. For a fresh collection, export `GITHUB_AUTH_TOKEN` and run `make collect`, then `make process` and `make analyze`. This replaces the saved snapshot and may produce different numbers because Scorecard, OSV, and registry metadata change over time.
5. Check `data/raw/run_manifest.json` for tool versions, commands, timestamps, and SHA provenance, and `data/raw/deps/map_manifest.json` for mapping counts and data sources. `make test` runs 39 unit tests; no code-coverage tool is configured and no coverage percentage is reported.
6. To rebuild the GUAC layer: build `guacone` and `guacgql` from source (Go), start `guacgql` with the in-memory keyvalue backend, then run `make guac`. Every command's exit code, duration and log path lands in `data/guac/guac_manifest.json`. Without a GUAC server, only the `depsdev` and `export` steps are unavailable; `dep_edges.csv` and the relation reports are produced offline by `make process`.

## L. Roadmap

### Completed

- Defined a convenience sample in `sample.csv` with pinned commit SHAs and recorded pre-tool inspection notes in `data_notes.md`.
- Implemented collection with OpenSSF Scorecard, Syft (SPDX and CycloneDX), and OSV-Scanner, with per-command raw files, logs, and `run_manifest.json`.
- Implemented normalization into `projects.csv`, `scorecard_checks.csv`, `packages.csv`, and `vulns.csv`.
- Implemented PURL-to-source-repository mapping with npm/PyPI registry metadata, cached public Scorecard API lookups, and `coverage.csv`.
- Implemented RQ1, RQ2, and RQ3 CSV and Markdown report generation in `src/analyze.py` and `src/report.py`.
- Implemented a reproducible offline processing path (`BEAR_OFFLINE=1 make all`) from saved raw files and caches.
- Implemented direct-versus-transitive resolution from the saved CycloneDX dependency graphs (`src/dep_graph.py`): a root for 8 of 11 repositories, 760 of 2,631 package rows labelled `DIRECT` or `INDIRECT`, every unresolved row kept `UNKNOWN` with a recorded reason.
- Integrated GUAC (`src/guac.py`): 11 SBOMs staged and ingested into a locally built GUAC v1.1.0 GraphQL server, 5 PURLs enriched through deps.dev, 6,803 `IsDependency` edges and 36 `HasSourceAt` rows exported, plus two crosscheck tables against the lockfile graph and the registry mapping.
- Added 39 unit tests covering Scorecard parsing, CycloneDX package parsing, OSV parsing, repository metadata normalization, RQ aggregation rules, dependency-root rules and depth computation, and the GUAC staging/export helpers.

### In progress

- Reducing the 1,871 unresolved (`UNKNOWN`) package rows: reading workspace metadata from the pinned checkouts to identify roots for `vuejs/core` and `sveltejs/svelte`, and recovering root edges that Syft did not emit for some lockfiles. The research definitions (thresholds, pass cutoff, mapping rules) remain exploratory.

### Planned

- Expand and pre-register a larger, ecosystem-balanced sample before running tools; keep all selected repositories regardless of results.
- Improve PURL normalization and package-to-repository mapping, including historical-version metadata, monorepo handling, and manual validation of a sample of mappings.
- Replace the two human-verified entries in `data/roots_override.csv` with an automated, evidence-backed root detector so no override is needed.
- Move GUAC from a local in-memory graph to a persistent deployment (CollectSub, blob store, database) and ingest the existing OSV-Scanner and Scorecard output through GUAC's own certifiers instead of keeping those sources outside the graph.
- Add automated data validation for schema checks, duplicate rows, ecosystem filtering, and OSV input/output consistency.
- Add threshold sensitivity analysis, severity-aware summaries, and statistical tests appropriate for a defined sampling design.
- Generate research visualizations and a documented, versioned dataset release if the sample is expanded.
- Update the README template or reporting path so generated documentation and review documentation do not overwrite each other unexpectedly.

## M. Relationship to OpenSSF BEAR

The OpenSSF BEAR mentorship project explores measuring inherited supply-chain risk across open-source ecosystems. Its design combines repository practice signals from OpenSSF Scorecard with package inventories from Syft, graph/metadata modeling associated with GUAC, and public vulnerability data from OSV, to study whether projects with good repository security practices still depend on weak or vulnerable packages.

This repository is an **independent learning and research prototype inspired by BEAR**. It was built to understand the tools, practice a reproducible data pipeline, test the research questions on a small sample, and expose open design questions such as missing dependency Scorecard scores, package-to-repository matching, unpinned manifests, and dependency depth.

It is **not** an official OpenSSF project, is not part of the BEAR mentorship deliverables, and is not endorsed or reviewed by BEAR mentors. It does not implement BEAR's full scope: GUAC is integrated only as a local in-memory graph used for enrichment and cross-checks, the sample is small and non-representative, and no statistical or causal claims are made.

Background reading and references:

- OpenSSF Scorecard: <https://github.com/ossf/scorecard>
- Syft: <https://github.com/anchore/syft>
- GUAC: <https://guac.sh/>
- OSV and OSV-Scanner: <https://osv.dev/>, <https://github.com/google/osv-scanner>
- N. Zahan et al., "OpenSSF Scorecard: On the Path Toward Ecosystem-Wide Automated Security Metrics" (arXiv:2208.03412): <https://arxiv.org/abs/2208.03412>
- N. Zahan et al., "Do Software Security Practices Yield Fewer Vulnerabilities?" (arXiv:2210.14884): <https://arxiv.org/abs/2210.14884>

## N. Author

**Pallav Dholariya**

GitHub: <https://github.com/Shivala-08>

This is an independent exploration of software supply-chain security, data engineering, and open-source research methodology.

*Transparency note: AI coding assistance was used during the pilot's implementation. The repository's results are produced by scripts from saved raw data; this README documents the implementation as found in the repository and distinguishes completed components from planned ones.*

## O. License and citation

### License

| Material | Location | License |
| --- | --- | --- |
| Pipeline code, `Makefile`, and tests | `src/`, `tests/`, `Makefile` | MIT License; see [`LICENSE`](LICENSE) |
| Documentation, reports, and processed tables | `README.md`, `README.template.md`, `data_notes.md`, `reports/`, `data/processed/` | Creative Commons Attribution 4.0 International (CC BY 4.0) |
| Raw third-party snapshots | `data/raw/` | Not relicensed here. These files are copies of output from GitHub repositories, the npm and PyPI registries, the public OpenSSF Scorecard API, and the OSV database, and remain subject to those sources' own terms. |

If you reuse the tables or findings, attribute the author and cite the repository as shown below, and keep the coverage and limitation notes next to any number you quote.

### Citation

```bibtex
@misc{dholariya2026bearmini,
  author       = {Dholariya, Pallav},
  title        = {BEAR Mini Research: Exploring Inherited Software Supply Chain Risk},
  year         = {2026},
  month        = {12},
  howpublished = {GitHub repository},
  url          = {https://github.com/Shivala-08/bear-research},
  note         = {Exploratory pilot: OpenSSF Scorecard, Syft SBOMs and OSV-Scanner data for 11 repositories}
}
```

Plain-text form: Dholariya, P. (2026). *BEAR Mini Research: Exploring Inherited Software Supply Chain Risk* [Computer software]. <https://github.com/Shivala-08/bear-research>

This pilot is not an OpenSSF or BEAR deliverable, so it should not be cited as a BEAR result. Cite the BEAR project itself for BEAR's method.
