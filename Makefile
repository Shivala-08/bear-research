PYTHON ?= python3

.PHONY: all collect process analyze test

# Rebuild processed CSVs, dependency mapping, analysis tables and README
# from the saved raw files. No security scan is re-run.
all: process analyze

# Refresh raw data from the network. Needs GITHUB_AUTH_TOKEN in the environment.
collect:
	$(PYTHON) src/collect.py

# raw -> processed CSVs -> dependency mapping and coverage.
# Uses cached registry and Scorecard lookups where available.
process:
	$(PYTHON) src/normalize.py
	$(PYTHON) src/map_deps.py

# processed CSVs -> RQ tables -> Markdown reports and README.md
analyze:
	$(PYTHON) src/analyze.py
	$(PYTHON) src/report.py

test:
	$(PYTHON) -m unittest discover -s tests -v
