# Test, seed and live targets for microsoft-graph-api-security-v2.
#   make test                                  offline pytest with a coverage gate (no tenant)
#   make seed INSTANCE=<alias> GRAPH_SECURITY_PROTECTED_PREFIXES=<prefixes>
#                                              read-only: resolves the EICAR test incident and alert into scratch/seed.json
#   make live INSTANCE=<alias>                 live run on one box (instance is required)
#   make ingestion-setup INSTANCE=<alias>      set up the Data Ingestion Wizard (schedule left DISABLED)
#   make ingestion INSTANCE=<alias>            live proof of the ingestion playbooks
# Credentials for the app registration load from an envrun file (never printed):
#   make live INSTANCE=<alias> LIVE_ENV=~/path/to/.env.m365
# The live targets need the pyfsr checkout that carries pyfsr.connector_live:
#   make setup PYFSR=~/path/to/pyfsr
# Setup: see README "Setting up a test environment".

VENV ?= .venv
PY ?= python3
PYTHON := $(VENV)/bin/python
PYFSR ?=
COV_MIN ?= 80
INSTANCE ?=
LIVE_ENV ?=
GRAPH_SECURITY_PROTECTED_PREFIXES ?=

ENVRUN := $(if $(LIVE_ENV),envrun $(LIVE_ENV) --,)

.PHONY: setup test seed live check-harness ingestion-setup ingestion

setup: $(VENV)/.installed

$(VENV)/.installed: requirements-dev.txt
	$(PY) -m venv $(VENV)
	$(PYTHON) -m ensurepip >/dev/null
	$(PYTHON) -m pip install -q -r requirements-dev.txt pytest-cov $(if $(PYFSR),$(PYFSR))
	@touch $@

test: setup
	$(PYTHON) -m pytest -q --cov=. --cov-config=.coveragerc --cov-report=term --cov-fail-under=$(COV_MIN)

seed: setup
	@test -n "$(INSTANCE)" || { echo "usage: make seed INSTANCE=<pyfsr-alias>" >&2; exit 2; }
	$(ENVRUN) env PYFSR_INSTANCE=$(INSTANCE) GRAPH_SECURITY_PROTECTED_PREFIXES="$(GRAPH_SECURITY_PROTECTED_PREFIXES)" \
		$(PYTHON) tools/seed_graph_security.py --instance $(INSTANCE)

check-harness: setup
	@$(PYTHON) -c "import pyfsr.connector_live" 2>/dev/null || { echo "pyfsr.connector_live is missing: run make setup PYFSR=<pyfsr checkout>" >&2; exit 2; }

live: setup check-harness
	@test -n "$(INSTANCE)" || { echo "usage: make live INSTANCE=<pyfsr-alias>" >&2; exit 2; }
	$(ENVRUN) $(PYTHON) -m pyfsr.connector_live --instance $(INSTANCE)

ingestion-setup: setup
	@test -n "$(INSTANCE)" || { echo "usage: make ingestion-setup INSTANCE=<pyfsr-alias>" >&2; exit 2; }
	$(ENVRUN) env PYFSR_INSTANCE=$(INSTANCE) $(PYTHON) tools/ingestion_setup.py

ingestion: setup
	@test -n "$(INSTANCE)" || { echo "usage: make ingestion INSTANCE=<pyfsr-alias>" >&2; exit 2; }
	$(ENVRUN) env PYFSR_INSTANCE=$(INSTANCE) $(PYTHON) tools/live_ingestion.py
