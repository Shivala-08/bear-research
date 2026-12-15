PYTHON ?= python3

.PHONY: all collect process analyze guac guac-stage guac-export test

# Rebuild processed CSVs, dependency mapping/relations, analysis tables and README
# from the saved raw files. No security scan is re-run.
all: process analyze

# Refresh raw data from the network. Needs GITHUB_AUTH_TOKEN in the environment.
collect:
	$(PYTHON) src/collect.py

# raw -> processed CSVs -> dependency mapping, coverage and package relations.
# Uses cached registry and Scorecard lookups where available.
# dep_graph.py reads only saved SBOMs, so it never needs the network.
process:
	$(PYTHON) src/normalize.py
	$(PYTHON) src/map_deps.py
	$(PYTHON) src/dep_graph.py

# processed CSVs -> RQ tables -> Markdown reports and README.md
analyze:
	$(PYTHON) src/analyze.py
	$(PYTHON) src/report.py

# GUAC layer: stage SBOMs, ingest them into a running GUAC GraphQL server,
# enrich with deps.dev, export relationships and crosscheck them.
# Needs guacone plus a server, e.g.
#   .cache/guac/bin/guacgql --gql-backend keyvalue --kv-store memmap --gql-listen-port 8081
# Endpoint defaults to http://localhost:8081/query (override with GUAC_GQL_ADDR).
guac:
	$(PYTHON) src/guac.py all

# Steps that need no running server.
guac-stage:
	$(PYTHON) src/guac.py stage

guac-export:
	$(PYTHON) src/guac.py export

test:
	$(PYTHON) -m unittest discover -s tests -v
