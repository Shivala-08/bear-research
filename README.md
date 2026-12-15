# BEAR Mini-Research: Inherited Supply Chain Risk Pilot

A small, reproducible pilot for my LFX application to OpenSSF's **BEAR** project
("Measuring Inherited Supply Chain Risk Across Open Source Ecosystems").

The pilot asks a small version of BEAR's question: **do projects with good OpenSSF
Scorecard scores still depend on weak or vulnerable packages?** It collects
Scorecard results, Syft SBOMs and OSV vulnerability data for a convenience sample
of public repositories, normalizes them into CSVs, maps dependencies to source
repositories, and generates three preliminary tables with coverage and limitations
next to every result.

This is a **pilot**, not a finished study. It uses 11 repositories (13 repo-ecosystem rows) in 2 ecosystems. It cannot answer BEAR's questions for whole ecosystems, and it does not claim statistical representativeness.

## Research questions

| ID | Question | Pilot output |
| --- | --- | --- |
| RQ1 | Which Scorecard checks fail most often, and does this differ between npm and PyPI? | Per-check pass / fail / not-evaluated counts by ecosystem (`reports/rq1_checks.csv`, `reports/rq1_checks.md`) |
| RQ2 | How often do well-scored projects depend on low-scoring or vulnerable packages? | Shares at project score thresholds 7, 8 and 9 with coverage (`reports/rq2_thresholds.csv`, `reports/rq2_thresholds.md`) |
| RQ3 | Do many projects rely on the same few weak packages? | Ranked PURLs by distinct sampled projects, with OSV and Scorecard findings (`reports/rq3_packages.csv`, `reports/rq3_packages.md`) |

## Method

```
sample.csv (repo, ecosystem, pinned commit SHA)
   |
   +--> clone/fetch at pinned SHA
   |       |
   |       +--> Syft --> SPDX JSON + CycloneDX JSON SBOM
   |       |                  |
   |       |                  +--> OSV-Scanner (CycloneDX SBOM, --all-packages) --> OSV JSON
   |       |
   |       +--> OpenSSF Scorecard (project repo) --> JSON
   |
   +--> normalize.py --> projects.csv, scorecard_checks.csv, packages.csv, vulns.csv
   |
   +--> map_deps.py --> registry metadata --> source repo --> public Scorecard API
   |                 --> dep_repo_map.csv, coverage.csv
   |
   +--> analyze.py --> RQ1, RQ2, RQ3 CSV tables
   |
   +--> report.py --> Markdown tables and this README
```

### Tools, versions and data sources

| Tool | Pinned version recorded in run_manifest.json |
| --- | --- |
| scorecard | v5.7.0 |
| syft | 1.57.2 |
| osv-scanner | 2.7.1 |

- **OpenSSF Scorecard** scans the remote default branch of each project through
  the GitHub API. It does not scan the pinned commit. The manifest records both
  the pinned SHA and the SHA that Scorecard reported. Compare them in
  `data/raw/run_manifest.json`.
- **Syft** scans the local checkout at the pinned SHA and writes SPDX and
  CycloneDX JSON SBOMs. Only CycloneDX `library` components are used as packages.
- **OSV-Scanner** queries OSV.dev using the CycloneDX SBOM with `--all-packages`.
  This gives a result entry for every package, not only vulnerable ones. Exit
  code 1 means vulnerabilities were found and is a valid result; raw JSON is
  still saved.
- **Dependency source repos** come from npm registry metadata (`repository`, then
  `homepage`) and PyPI metadata (`project_urls` source-like keys, then
  `Homepage`/`home`, then `home_page`). GitHub URLs and `owner/repo` shorthands are
  normalized to `owner/repo`.
- **Dependency Scorecard scores** come from the public Scorecard API
  (`https://api.securityscorecards.dev/projects/github.com/OWNER/REPO`), cached on
  disk. The pilot does **not** run Scorecard on every dependency. A missing API
  result is never treated as a low score.

### Raw data and reproducibility

- Every scan writes a raw file under `data/raw/{scorecard,sboms,osv}/` and an entry
  in `data/raw/run_manifest.json` with repo, step, tool, tool version, command,
  pinned commit SHA, scanned commit SHA, start/finish time, exit code, status,
  data source, output paths and log path.
- The GitHub token is read only from the `GITHUB_AUTH_TOKEN` environment variable.
  It is never written to a log, manifest or CSV.
- Scorecard and OSV data change over time. Saved raw files are snapshots. Re-running
  `make collect` later can produce different numbers. Pin the tool versions shown
  above when reproducing this snapshot.
- Registry metadata and Scorecard API lookups are cached under `data/raw/deps/`.
  `BEAR_OFFLINE=1 make process` rebuilds processed CSVs from those caches without
  network requests.
- `make all` rebuilds `data/processed/*.csv`, `reports/*.csv`, `reports/*.md` and
  this README from the saved raw files. It does not re-run the scanners.

| Repo | Scorecard | Syft | OSV-Scanner |
| --- | --- | --- | --- |
| Shivala-08/deploy-forge | ok | ok | ok |
| Shivala-08/cinevault | ok | ok | ok |
| Shivala-08/context-shifter | ok | ok | ok |
| Shivala-08/codebase-chunker | ok | ok | ok |
| Shivala-08/viswarupam-slm | ok | ok | ok |
| axios/axios | ok | ok | ok |
| pallets/flask | ok | ok | ok |
| vuejs/core | ok | ok | ok |
| sveltejs/svelte | ok | ok | ok |
| fastapi/fastapi | ok | ok | ok |
| pydantic/pydantic | ok | ok | ok |

## Sample

Selection rules (written before looking at results): public repo, a default branch
we could name, and a lockfile or pinned manifest. The sample is a **convenience
sample** and is not representative.

| Repo | Ecosystem | Pinned commit SHA |
| --- | --- | --- |
| Shivala-08/deploy-forge | npm | f221d9e0b63ba8cff3f3fd4990414c3ce3b5d75c |
| Shivala-08/cinevault | npm | 276364f85cab63df35bc4a4f9efdd3629f8dafa0 |
| Shivala-08/context-shifter | npm | cc78f2bfaeb84732cc9932fb176785d29651180b |
| Shivala-08/codebase-chunker | npm | 768a7346369afacf681c0dd72e43e169f7b886c9 |
| Shivala-08/codebase-chunker | PyPI | 768a7346369afacf681c0dd72e43e169f7b886c9 |
| Shivala-08/viswarupam-slm | PyPI | 293706f8d3b83282dc54a3beed0f3e51f0403c0d |
| Shivala-08/viswarupam-slm | npm | 293706f8d3b83282dc54a3beed0f3e51f0403c0d |
| axios/axios | npm | 26fd9fd43a0c8690341a4254abcd60649c27e9c2 |
| pallets/flask | PyPI | 49943b5a94413a530761350f04e896f76e8d620e |
| vuejs/core | npm | c38f697f17840716c2ce6cdaba26ed7853b1c1e3 |
| sveltejs/svelte | npm | 9aa1a82c3c3264611b8fa366ebd593a0d113cb93 |
| fastapi/fastapi | PyPI | 96e1f9f35bb940b5ad94d107c924403e29ff1553 |
| pydantic/pydantic | PyPI | 42b926def1c5980216035d0144c5f365fbd8791b |

- `Shivala-08/*` are my own public student repositories (solo projects). They are
  expected to score low on practices such as branch protection, code review and
  security policy.
- `axios/axios` and `pallets/flask` were the first well-maintained external
  projects added to give RQ2 a chance to include well-scored projects. Both
  scored below the lowest RQ2 threshold in this snapshot, so I added a fixed
  pre-registered batch of more external projects with root lockfiles:
  `vuejs/core`, `sveltejs/svelte`, `fastapi/fastapi` and `pydantic/pydantic`.
  They were chosen before running Scorecard on them and kept regardless of their
  scores.
- `codebase-chunker` and `viswarupam-slm` each have npm and PyPI dependencies, so
  each appears twice in `sample.csv`. For RQ1 they are counted in both ecosystems
  (the RQ1 table states the repo count per ecosystem). For RQ2 and RQ3 a project
  is counted once.
- `context-shifter` has its lockfile under `cli/`; Syft scans the whole repo
  recursively. `viswarupam-slm` is built on Himanshu Mohanty's Viśvarūpa graph, so
  its Scorecard result describes the `Shivala-08/viswarupam-slm` repository
  settings, not the upstream project.
- `data_notes.md` records the M0 inspection: candidate list, SHAs, dependency files
  found, weak SBOM risks and skipped repos.

## Commands

```bash
# Tools (versions used for this snapshot are above)
brew install scorecard syft osv-scanner

# Python 3.9+; scripts use only the standard library.
# If urllib TLS fails on your Python, install certifi: pip install certifi

# GitHub token: read from gh CLI, exported only in your shell
export GITHUB_AUTH_TOKEN="$(gh auth token)"

# 1. Run Scorecard, Syft and OSV-Scanner for every repo at its pinned SHA.
#    Writes data/raw/ and data/raw/run_manifest.json. Slow; uses network.
make collect

# 2. Rebuild processed CSVs, dependency map and coverage from raw files.
#    Uses cached registry and Scorecard lookups; first run needs network.
make process

# 3. Rebuild RQ tables, Markdown reports and README.md from processed CSVs.
make analyze

# One command to rebuild processed data and reports from saved raw files:
make all

# Parser and analysis tests
make test
```

`make collect` skips failed commands and records them; it does not crash the loop.
If a tool fails, check the log path in `run_manifest.json` and the raw log file.

## Coverage

| Repo | Deps total | With valid PURL | With source repo | With Scorecard result | With OSV result |
| --- | --- | --- | --- | --- | --- |
| Shivala-08/deploy-forge | 197 | 197 | 192 | 136 | 197 |
| Shivala-08/cinevault | 468 | 468 | 463 | 328 | 468 |
| Shivala-08/context-shifter | 1 | 1 | 1 | 0 | 1 |
| Shivala-08/codebase-chunker | 43 | 43 | 42 | 35 | 43 |
| Shivala-08/viswarupam-slm | 162 | 162 | 160 | 128 | 162 |
| axios/axios | 215 | 215 | 208 | 170 | 213 |
| pallets/flask | 100 | 100 | 99 | 76 | 100 |
| vuejs/core | 628 | 627 | 618 | 430 | 627 |
| sveltejs/svelte | 450 | 450 | 447 | 307 | 450 |
| fastapi/fastapi | 167 | 167 | 159 | 97 | 167 |
| pydantic/pydantic | 202 | 201 | 190 | 135 | 201 |

Unique PURLs mapped: **2210**. Status counts: `mapped_no_score`: 642, `mapped_scored`: 1519, `unmapped`: 49.

Raw mapping files are in `data/processed/dep_repo_map.csv` (one row per PURL) and
`data/processed/coverage.csv` (one row per repo). `Deps total` includes every
CycloneDX `library` component Syft reports, including components from other
ecosystems (for example a Rust crate or a GitHub Actions workflow) that have no
npm/PyPI PURL; those are counted in `Deps total` and not in `With valid PURL`.
Mapping status values:

- `mapped_scored`: source repo found and public Scorecard API returned a score.
- `mapped_no_score`: source repo found, but no Scorecard score was available
  (for example HTTP 404 or missing score). This is **not** a low score.
- `unmapped`: no GitHub source repo could be identified from registry metadata.
- `ambiguous`: registry metadata pointed to more than one distinct GitHub repo;
  no score lookup is done.

## Results

All numbers below are generated by `src/report.py` from the saved CSV files. Do not
edit these tables by hand. Collection manifest timestamp: `2026-12-15T10:25:42+00:00`.

### RQ1: Which Scorecard checks fail most often?

| Ecosystem | Check | Pass | Fail | Not evaluated | Total | Repos |
| --- | --- | --- | --- | --- | --- | --- |
| npm | Branch-Protection | 0 | 8 | 0 | 8 | 8 |
| npm | CII-Best-Practices | 0 | 8 | 0 | 8 | 8 |
| npm | Fuzzing | 0 | 8 | 0 | 8 | 8 |
| npm | SAST | 0 | 8 | 0 | 8 | 8 |
| npm | Vulnerabilities | 1 | 7 | 0 | 8 | 8 |
| npm | Code-Review | 2 | 6 | 0 | 8 | 8 |
| npm | Pinned-Dependencies | 2 | 6 | 0 | 8 | 8 |
| npm | Contributors | 3 | 5 | 0 | 8 | 8 |
| npm | Dependency-Update-Tool | 3 | 5 | 0 | 8 | 8 |
| npm | Security-Policy | 3 | 5 | 0 | 8 | 8 |
| npm | Token-Permissions | 2 | 4 | 2 | 8 | 8 |
| npm | Maintained | 4 | 4 | 0 | 8 | 8 |
| npm | Signed-Releases | 0 | 1 | 7 | 8 | 8 |
| npm | CI-Tests | 2 | 1 | 5 | 8 | 8 |
| npm | License | 7 | 1 | 0 | 8 | 8 |
| npm | Packaging | 2 | 0 | 6 | 8 | 8 |
| npm | Dangerous-Workflow | 6 | 0 | 2 | 8 | 8 |
| npm | Binary-Artifacts | 8 | 0 | 0 | 8 | 8 |
| PyPI | Branch-Protection | 0 | 5 | 0 | 5 | 5 |
| PyPI | CII-Best-Practices | 0 | 5 | 0 | 5 | 5 |
| PyPI | Code-Review | 0 | 5 | 0 | 5 | 5 |
| PyPI | Pinned-Dependencies | 1 | 4 | 0 | 5 | 5 |
| PyPI | SAST | 1 | 4 | 0 | 5 | 5 |
| PyPI | Vulnerabilities | 1 | 4 | 0 | 5 | 5 |
| PyPI | Fuzzing | 2 | 3 | 0 | 5 | 5 |
| PyPI | Contributors | 3 | 2 | 0 | 5 | 5 |
| PyPI | Dependency-Update-Tool | 3 | 2 | 0 | 5 | 5 |
| PyPI | Maintained | 3 | 2 | 0 | 5 | 5 |
| PyPI | Security-Policy | 3 | 2 | 0 | 5 | 5 |
| PyPI | Signed-Releases | 0 | 1 | 4 | 5 | 5 |
| PyPI | Token-Permissions | 2 | 1 | 2 | 5 | 5 |
| PyPI | License | 4 | 1 | 0 | 5 | 5 |
| PyPI | Packaging | 0 | 0 | 5 | 5 | 5 |
| PyPI | CI-Tests | 3 | 0 | 2 | 5 | 5 |
| PyPI | Dangerous-Workflow | 3 | 0 | 2 | 5 | 5 |
| PyPI | Binary-Artifacts | 5 | 0 | 0 | 5 | 5 |

Full table: `reports/rq1_checks.csv`. Markdown with notes: `reports/rq1_checks.md`.

Assumption: pass = check score >= 7, fail = score 0-6, not evaluated = -1 or
missing. Scorecard does not define a binary pass/fail, so this cutoff is a pilot
choice. `not_evaluated` is kept separate from `fail` and is not merged into it.

### RQ2: Do well-scored projects depend on weak or vulnerable packages?

| Project threshold | Well-scored projects (denominator) | With low-scoring dep | With vulnerable dep | With either | Share with either | Deps with Scorecard / total | Deps with OSV result / total |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 7 | 2 | 2 | 2 | 2 | 2/2 (100.0%) | 404/617 | 617/617 |
| 8 | 0 | 0 | 0 | 0 | 0/0 | 0/0 | 0/0 |
| 9 | 0 | 0 | 0 | 0 | 0/0 | 0/0 | 0/0 |

Full table: `reports/rq2_thresholds.csv`. Markdown with notes:
`reports/rq2_thresholds.md`.

Generated summary: threshold 7: 2/2 well-scored projects (100.0%); threshold 8: 0/0 well-scored projects; threshold 9: 0/0 well-scored projects.

Definitions: a project is well-scored when its own Scorecard overall is at least
the threshold (7, 8 or 9). A dependency is low-scoring when its mapped Scorecard
overall is below the same threshold. A dependency is vulnerable when its exact PURL
appears in `vulns.csv`. These thresholds are exploratory, not established
definitions. The denominator and coverage are next to every share. A missing
dependency Scorecard result is never counted as low-scoring.

### RQ3: Do many projects rely on the same few weak packages?

| Rank | Package | Version | Ecosystem | Projects | Projects with OSV result | OSV vulns | Scorecard overall | Map status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | picocolors | 1.1.1 | npm | 6 | 6 | 0 | 3.2 | mapped_scored |
| 2 | debug | 4.4.3 | npm | 5 | 5 | 0 | 2.8 | mapped_scored |
| 3 | fsevents | 2.3.3 | npm | 5 | 5 | 0 | 3.1 | mapped_scored |
| 4 | ms | 2.1.3 | npm | 5 | 5 | 0 | 5 | mapped_scored |
| 5 | shebang-command | 2.0.0 | npm | 4 | 4 | 0 | 3.1 | mapped_scored |
| 6 | fdir | 6.5.0 | npm | 4 | 4 | 0 | 3.3 | mapped_scored |
| 7 | shebang-regex | 3.0.0 | npm | 4 | 4 | 0 | 3.5 | mapped_scored |
| 8 | path-key | 3.1.1 | npm | 4 | 4 | 0 | 3.6 | mapped_scored |
| 9 | convert-source-map | 2.0.0 | npm | 4 | 4 | 0 | 3.9 | mapped_scored |
| 10 | colorama | 0.4.6 | PyPI | 4 | 4 | 0 | 4.1 | mapped_scored |
| 11 | isexe | 2.0.0 | npm | 4 | 4 | 0 | 4.5 | mapped_scored |
| 12 | which | 2.0.2 | npm | 4 | 4 | 0 | 5.5 | mapped_scored |
| 13 | typing-extensions | 4.16.0 | PyPI | 4 | 4 | 0 | 8.7 | mapped_scored |
| 14 | @jridgewell/remapping | 2.3.5 | npm | 4 | 4 | 0 | no score | mapped_no_score |
| 15 | @jridgewell/trace-mapping | 0.3.31 | npm | 4 | 4 | 0 | no score | mapped_no_score |
| 16 | function-bind | 1.1.2 | npm | 4 | 4 | 0 | no score | mapped_no_score |
| 17 | cross-spawn | 7.0.6 | npm | 3 | 3 | 3 | 3.6 | mapped_scored |
| 18 | cssesc | 3.0.0 | npm | 3 | 3 | 0 | 2 | mapped_scored |
| 19 | immediate | 3.0.6 | npm | 3 | 3 | 0 | 2.1 | mapped_scored |
| 20 | is-number | 7.0.0 | npm | 3 | 3 | 0 | 2.1 | mapped_scored |
| 21 | fast-deep-equal | 3.1.3 | npm | 3 | 3 | 0 | 2.3 | mapped_scored |
| 22 | require-from-string | 2.0.2 | npm | 3 | 3 | 0 | 2.3 | mapped_scored |
| 23 | escalade | 3.2.0 | npm | 3 | 3 | 0 | 2.9 | mapped_scored |
| 24 | clsx | 2.1.1 | npm | 3 | 3 | 0 | 3 | mapped_scored |
| 25 | is-extglob | 2.1.1 | npm | 3 | 3 | 0 | 3 | mapped_scored |
| 26 | to-regex-range | 5.0.1 | npm | 3 | 3 | 0 | 3 | mapped_scored |
| 27 | js-tokens | 4.0.0 | npm | 3 | 3 | 0 | 3.2 | mapped_scored |
| 28 | fill-range | 7.1.1 | npm | 3 | 3 | 0 | 3.3 | mapped_scored |
| 29 | mdurl | 0.1.2 | PyPI | 3 | 3 | 0 | 3.4 | mapped_scored |
| 30 | object-assign | 4.1.1 | npm | 3 | 3 | 0 | 3.6 | mapped_scored |

Full table: `reports/rq3_packages.csv`. Markdown with notes:
`reports/rq3_packages.md`.

PURLs are grouped by the full PURL (name and version), count distinct sampled
projects, and join OSV findings and the mapped dependency Scorecard score. The
`Projects with OSV result` column shows how many of those projects have an OSV
package result for that PURL. Aggregates only; no maintainers are named.

### Key observations from this snapshot

- Dependency mapping: 2210 unique PURLs; mapped_no_score: 642, mapped_scored: 1519, unmapped: 49.
- OSV findings: 77 of 2210 unique PURLs have at least one OSV record for that exact version.
- Most shared PURL: picocolors 1.1.1 (npm), in 6 sampled projects; mapped Scorecard overall: 3.2.
- Most shared PURL with an OSV record: cross-spawn 7.0.6 (npm), in 3 sampled projects, 3 OSV records; mapped Scorecard overall: 3.6.
- Coverage totals across 11 repos: 2633 dependency rows; 2579 with a source repo, 1842 with a Scorecard result, 2629 with an OSV result.

## Reading before design: what BEAR adds

Earlier work by Zahan et al. evaluated OpenSSF Scorecard across npm and PyPI
packages, found gaps in practices such as Code-Review, Maintained, Branch
Protection, License and Security Policy, and noted that some checks have limited
applicability there (for example, Pinned-Dependencies did not inspect
`package.json` / lockfiles, and Packaging and Signed-Releases often returned
not-evaluated scores). A related study asked whether Scorecard practices predict
vulnerabilities in npm and PyPI packages, but later work describes its
package-level vulnerability data, small dataset size and temporal mismatch as
limits, with low explanatory power. BEAR adds whole dependency trees across
ecosystems, combining Scorecard, SBOMs (Syft), GUAC and OSV to measure **inherited**
risk from dependencies, and asks whether well-scored projects still depend on weak
or vulnerable packages and whether many projects share the same weak packages.

This pilot tests a small version of that method and surfaces the method problems:
missing dependency Scorecard scores, package-to-repo matching, unpinned manifests
and coverage gaps.

Sources:
- LFX Mentorship program listing, "BEAR Mentorship Project: Measuring Inherited
  Supply Chain Risk Across Open Source Ecosystems":
  <https://mentorship.linuxfoundation.org/programs>
- N. Zahan, P. Kanakiya, B. Hambleton, S. Shohan, L. Williams, "OpenSSF Scorecard:
  On the Path Toward Ecosystem-Wide Automated Security Metrics", IEEE Security &
  Privacy, 2023 (arXiv:2208.03412): <https://arxiv.org/abs/2208.03412>
- N. Zahan, S. Shohan, D. Harris, L. Williams, "Do Software Security Practices
  Yield Fewer Vulnerabilities?" (arXiv:2210.14884): <https://arxiv.org/abs/2210.14884>
- "Assumptions to Evidence: Evaluating Security Practices Adoption and Their
  Impact on Outcomes in the npm Ecosystem" (arXiv:2504.14026), which summarises
  the Zahan et al. limits: <https://arxiv.org/html/2504.14026>
- OpenSSF Scorecard documentation and scoring caveats:
  <https://github.com/ossf/scorecard>

## Limitations

1. **Sample size and selection.** 11 repositories (13 repo-ecosystem rows) are a
   convenience sample, chosen before results but mostly solo student projects.
   This is not statistically representative. The external projects are a small
   convenience subset and cannot support ecosystem-wide claims.
2. **Solo-student repos cluster low.** Most own repos score low because solo repos
   usually lack branch protection, review rules and security policies. RQ2
   thresholds 8 and 9 may have a very small denominator (or zero); the table shows
   the denominator next to every share. Do not compare shares across thresholds
   without reading the denominator.
3. **Missing data can bias results.** A missing dependency Scorecard score is
   stored as no score, not as a low score. OSV-Scanner only returns publicly
   disclosed records in OSV; no match means "no public record found", not "safe".
   Some packages cannot be mapped to a GitHub source repo, and some repos have no
   Scorecard score in the public API (for example new or small own repos).
4. **Package-to-repo matching is hard and noisy.** Registry metadata can point to a
   monorepo, a docs site, a fork or a moved repo. A package published from a
   monorepo inherits the Scorecard of the whole repo, not of the package. Multiple
   candidate repos are marked    `ambiguous` and excluded from mapped counts. PyPI
   metadata is inconsistent across projects; npm metadata sometimes lacks a
   repository URL. Registry metadata is fetched from the package's current
   `latest` version (npm) or current PyPI JSON, not from the exact historical
   version in the SBOM, so a repo URL can have moved since that version. Mapping
   was not manually verified for every package.
5. **Unpinned manifests and Syft cataloger limits give weak SBOMs.**
   `codebase-chunker`'s `backend/requirements.txt` uses only `>=` lower bounds, so
   Syft cannot resolve exact versions; such files can produce zero or very few PyPI
   packages. In this snapshot `context-shifter` has only one npm package row:
   its lockfile entries are dev-only (`"dev": true`) and Syft did not catalog
   them; Syft also listed the project's own root package. This undercounts real
   dependencies and affects coverage, RQ2 and RQ3. Small lockfiles in some repos
   also produce very few packages. Treat coverage counts as part of the result.
6. **Dependency graph details are unknown.** Syft's CycloneDX output does not say
   which dependencies are direct or transitive for this input, so
   `direct_or_transitive` and `depth` are stored as `unknown` and not guessed.
   Repeated packages across multiple lockfiles in one repo are deduplicated by
   PURL.
7. **Scorecard is a heuristic snapshot.** Scorecard scans the remote default
   branch, not the pinned SHA; both SHAs are in `run_manifest.json`. Checks have
   false positives and false negatives, and aggregate scores hide which checks
   passed. The binary pass/fail cutoff (>= 7) is a pilot assumption.
8. **RQ2 definitions are exploratory.** Low-scoring uses the same threshold as the
   project score. A vulnerable dependency is defined by an exact PURL match in
   saved OSV output. A dependency with no OSV result is not counted as vulnerable
   or safe. Coverage columns show how many dependencies had a Scorecard score and
   an OSV result.
9. **RQ3 groups by full PURL.** Different versions of the same package are separate
   rows because PURL includes the version. Counts are distinct sampled projects,
   not downloads or dependents across the whole ecosystem. Aggregates only; no
   maintainer is named.
10. **Time and mixed score snapshots.** Project Scorecard scores come from my
    fresh Scorecard runs; dependency Scorecard scores come from the public
    Scorecard API cache, which may be older (the cache stores the API date). A
    dependency's API score can differ from a fresh Scorecard run, so project and
    dependency scores are not guaranteed to be from the same day. OSV records and
    registry metadata also change over time. Registry metadata and Scorecard API
    lookups are cached; deleting caches and re-running later can change mapping
    and results. OSV-Scanner exiting 1 on findings is treated as a valid result
    only when the JSON file parses.
11. **Scope not done.** No GUAC deployment (optional stretch), no dashboard, no
    polished charts, no manual audit of every package, and no statistical tests.
    Raw SBOM/OSV files can be large; the saved files are snapshots, not a live feed.
12. **RQ2 sample limit.** Small denominator: threshold 7: 2 well-scored project(s); threshold 8: 0 well-scored project(s); threshold 9: 0 well-scored project(s). The extra external repositories were added as a fixed pre-registered batch after the first two external projects scored below the lowest threshold; all were kept regardless of their scores. Treat shares as preliminary and read the denominator and coverage next to every share.

## Assumptions

- Ecosystem labels: npm and PyPI (`pypi` PURL type is displayed as `PyPI`).
- Pass threshold for RQ1: Scorecard check score >= 7; fail 0-6; not evaluated -1
  or missing.
- RQ2 thresholds: project score >= 7, >= 8, >= 9; dependency low-scoring if its
  mapped Scorecard overall is below the same threshold.
- Vulnerable dependency: exact PURL appears in `vulns.csv` (OSV record for that
  version).
- `severity_as_reported` uses OSV `database_specific.severity` when present,
  otherwise the first/joined CVSS vector string. `fixed_version` comes from the
  first matching fixed event(s) in OSV affected ranges and may join several values
  with `;`.
- Mapping picks a source repo only when registry metadata yields exactly one
  distinct GitHub repo; more than one is `ambiguous`. Only GitHub repos are looked
  up in the public Scorecard API.
- Scorecard API HTTP 404 or missing score becomes `mapped_no_score`, never a low
  score.
- Direct/transitive and depth are `unknown` because the SBOM does not provide them.
- Mixed-ecosystem repos count in both ecosystems for RQ1, and once per project for
  RQ2 and RQ3.

## Using AI tools

I built this pilot with **Freebuff** (the Buffy coding agent). I ran the commands,
read the raw outputs and tables, and decided what the results mean. Every number in
this README and in `reports/` is computed by a script from files saved in
`data/raw/`. The agent did not invent, estimate or hard-code results, did not
read or commit secrets, and did not treat missing tool output as a low score.
Before submitting an LFX application, I will check the AI-usage policy of the
project I apply to and be ready to explain every decision.

## Repository layout

```
bear-mini-research/
  README.md                  generated by src/report.py from README.template.md
  README.template.md         source of README text; edit this, then `make analyze`
  sample.csv                 repo, ecosystem, pinned commit SHA
  data_notes.md              M0 inspection notes
  Makefile                   collect, process, analyze, all, test
  data/
    raw/
      scorecard/             Scorecard JSON + logs per repo
      sboms/                 SPDX and CycloneDX JSON + logs per repo
      osv/                   OSV-Scanner JSON + logs per repo
      deps/                  cached registry metadata, Scorecard API cache, map_manifest
      run_manifest.json      every clone/scan: tool version, command, SHA, time, status
    processed/
      projects.csv
      scorecard_checks.csv
      packages.csv
      vulns.csv
      dep_repo_map.csv
      coverage.csv
  src/
    collect.py               runs tools, saves raw output + run manifest
    normalize.py             raw -> processed CSVs
    map_deps.py              package -> source repo mapping, Scorecard lookup, coverage
    analyze.py               RQ1, RQ2, RQ3 tables from processed CSVs
    report.py                Markdown reports + README.md
  reports/                   RQ CSV/Markdown tables and coverage.md
  tests/                     parser and analysis tests with one real fixture per tool
```
