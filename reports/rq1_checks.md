# RQ1: Scorecard check outcomes by ecosystem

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

Assumption: pass = Scorecard check score >= 7, fail = score 0-6, not_evaluated = score -1 or missing. Scorecard does not define a binary pass/fail, so this threshold is an explicit pilot choice. Repos with two ecosystems (`codebase-chunker`, `viswarupam-slm`) appear in both ecosystem columns; `Repos` is the number of repo-ecosystem observations in that ecosystem.
