# RQ2: Well-scored projects with weak dependencies

| Project threshold | Well-scored projects (denominator) | With low-scoring dep | With vulnerable dep | With either | Share with either | Deps with Scorecard / total | Deps with OSV result / total |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 7 | 2 | 2 | 2 | 2 | 2/2 (100.0%) | 404/617 | 617/617 |
| 8 | 0 | 0 | 0 | 0 | 0/0 | 0/0 | 0/0 |
| 9 | 0 | 0 | 0 | 0 | 0/0 | 0/0 | 0/0 |

Definitions: a project is well-scored when its overall Scorecard score >= the threshold. A dependency is low-scoring when its mapped Scorecard overall is below the same threshold. A dependency is vulnerable when its exact PURL appears in `vulns.csv` (OSV record for that version). A missing dependency Scorecard result is never counted as low-scoring. Coverage columns cover dependencies of the well-scored projects only, counted as unique PURLs. Thresholds 7, 8 and 9 are exploratory, not established definitions.
