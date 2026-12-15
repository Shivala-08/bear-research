# Coverage table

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

`With source repo` counts `mapped_scored` plus `mapped_no_score`. `With Scorecard result` counts `mapped_scored` only. `With OSV result` means the PURL appears in the saved OSV output (`--all-packages`), not that it has a vulnerability. Repos with zero packages (for example an unpinned Python requirements file that Syft cannot resolve) show zero counts.
