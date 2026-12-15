# M0 data notes (inspection only, no security tools run at this step)

Inspected: 15 Dec 2026. Each candidate was shallow-cloned at its default branch and the commit SHA was recorded. `UNVERIFIED` marks anything not checked.

## Candidate inspection

| Repo | Default branch | Commit SHA | Dependency files / lockfiles found | Expected SBOM quality |
| --- | --- | --- | --- | --- |
| `Shivala-08/deploy-forge` | `main` | `f221d9e0b63ba8cff3f3fd4990414c3ce3b5d75c` | `package-lock.json`, `package.json` | Usable npm lockfile |
| `Shivala-08/cinevault` | `main` | `276364f85cab63df35bc4a4f9efdd3629f8dafa0` | `package-lock.json`, `package.json` | Usable npm lockfile |
| `Shivala-08/context-shifter` | `main` | `cc78f2bfaeb84732cc9932fb176785d29651180b` | `cli/package-lock.json`, `cli/package.json` | Usable npm lockfile in a subfolder |
| `Shivala-08/codebase-chunker` | `main` | `768a7346369afacf681c0dd72e43e169f7b886c9` | `frontend/package-lock.json`, `frontend/package.json`, `backend/requirements.txt` | npm usable; PyPI weak: `requirements.txt` has only lower bounds (`>=`), no pinned versions |
| `Shivala-08/viswarupam-slm` | `main` | `293706f8d3b83282dc54a3beed0f3e51f0403c0d` | `uv.lock`, `pyproject.toml`, `package-lock.json`, `package.json`, `web/pnpm-lock.yaml`, `web/package.json` | Usable PyPI lockfile (`uv.lock`) and npm lockfiles |

## External comparison projects (chosen before running tools)

| Repo | Default branch | Commit SHA | Dependency files / lockfiles found | Expected SBOM quality |
| --- | --- | --- | --- | --- |
| `axios/axios` | `v1.x` | `26fd9fd43a0c8690341a4254abcd60649c27e9c2` | `package-lock.json`, `package.json` | Usable npm lockfile |
| `pallets/flask` | `main` | `49943b5a94413a530761350f04e896f76e8d620e` | `uv.lock`, `pyproject.toml`, example projects under `examples/` | Usable PyPI lockfile (`uv.lock`) |

## Second external batch (added 15 Dec after RQ2 denominator was zero)

The first two external projects both scored below the lowest RQ2 threshold, so no project counted as well-scored. To test RQ2 with a non-zero denominator, I pre-registered a fixed batch of four more well-maintained public projects with a root lockfile, chosen by maintenance and lockfile presence before running Scorecard on them. All four are kept in the sample regardless of their scores, so this is not cherry-picking by result.

| Repo | Default branch | Commit SHA | Dependency files / lockfiles found | Expected SBOM quality |
| --- | --- | --- | --- | --- |
| `vuejs/core` | `main` | `c38f697f17840716c2ce6cdaba26ed7853b1c1e3` | `pnpm-lock.yaml` | Usable npm lockfile |
| `sveltejs/svelte` | `main` | `9aa1a82c3c3264611b8fa366ebd593a0d113cb93` | `pnpm-lock.yaml` | Usable npm lockfile |
| `fastapi/fastapi` | `master` | `96e1f9f35bb940b5ad94d107c924403e29ff1553` | `uv.lock` | Usable PyPI lockfile |
| `pydantic/pydantic` | `main` | `42b926def1c5980216035d0144c5f365fbd8791b` | `uv.lock` | Usable PyPI lockfile |

## Notes and decisions

- The sample is a **convenience sample**, not representative. The first pass had five own repos across npm and PyPI (including an unpinned `requirements.txt`) plus one external npm project and one external PyPI project. A second pre-registered external batch of two npm and two PyPI projects was added later to test RQ2 with a non-zero denominator (see above).
- `codebase-chunker` is included twice (npm and PyPI) because it has both ecosystems. `viswarupam-slm` is included twice (PyPI and npm) for the same reason.
- `viswarupam-slm` is built on Himanshu Mohanty's Viśvarūpa graph. Its Scorecard result describes the `Shivala-08/viswarupam-slm` repository settings, not the upstream project.
- `pgmpy` on the profile is a fork. If it were used, Scorecard would need the upstream repo. It is not in the sample because `codebase-chunker` and `viswarupam-slm` already cover PyPI and `pallets/flask` covers a well-maintained PyPI project.
- Skipped: `nova-ai-chatbot` (no dependency files), `jarvis2.0` (pnpm monorepo), `synapse` (three sub-projects), `unisync` (could not find it under that name; UNVERIFIED whether it is private or renamed).
- Lockfile content and transitive resolution were not verified by hand at M0. The collector and Syft output are the source of truth for packages.
- Commit SHAs above are pinned in `sample.csv`. `collect.py` fetches each repo at the pinned SHA.
