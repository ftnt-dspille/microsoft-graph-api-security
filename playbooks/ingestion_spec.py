#!/usr/bin/env python3
"""Generate playbooks/ingestion.yaml: the Data Ingestion Wizard collection for Microsoft Graph security alerts.

Built from fsr_playbooks.ingestion_template (the framework's three-playbook chain: Init Macros, Fetch, Ingest).
The template's Fetch step is a Utilities REST stand-in; this script swaps that one step for the connector's own
``get_security_alerts`` operation (alerts_v2) and keeps the step name, so the template's wiring (watermark,
lagged window, cap, Save Result, Create Record upsert) stays as shipped.

Alerts land in the FortiSOAR ``alerts`` module, keyed on the Graph alert ``id`` (the sourceId). The window
start is computed in the template's own Set Time Configuration step, which reads the watermark macro
directly, so no separate window step is needed.

Regenerate with the framework's interpreter (it owns the template):

    PYTHONPATH=<framework checkout>:<pyfsr checkout>/src ~/PycharmProjects/fsr-playbook-framework/.venv/bin/python \\
        playbooks/ingestion_spec.py

Then run ``python3 playbooks/build.py`` to compile both YAML sources into playbooks.json.
"""
from __future__ import annotations

import json
import pathlib
import sys

import yaml
from fsr_playbooks.ingestion_template import IngestionSpec, _Dumper, ingestion_template

HERE = pathlib.Path(__file__).resolve().parent
OUT = HERE / "ingestion.yaml"
INFO = HERE.parent / "info.json"
CONNECTOR = "microsoft-graph-api-security-v2"
LABEL = "Microsoft Graph API Security v2"
VERSION = json.loads(INFO.read_text(encoding="utf-8"))["version"]
FETCH_NAME = f"> {LABEL} > Fetch"

# Synthetic record: the Data Mapping preview and the offline mock both read it. No nulls or booleans (Jinja
# would render them wrong inside the preview's literal). The id is a placeholder, not a tenant alert.
SAMPLE_ALERT = {
    "id": "00000000-0000-0000-0000-000000000001",
    "title": "Sample alert (preview)",
    "severity": "medium",
    "status": "new",
    "serviceSource": "microsoftDefenderForEndpoint",
    "category": "Sample",
    "createdDateTime": "2026-01-01T00:00:00Z",
    "lastUpdateDateTime": "2026-01-01T00:00:00Z",
    "description": "Representative alert for the Data Mapping preview.",
}

FETCH_COMMENT = (
    "Graph security alerts (alerts_v2) updated since the watermark. get_security_alerts follows @odata.nextLink "
    "(getAllRecords) and filters on lastUpdateDateTime, so a re-read window returns changed alerts too; Create "
    "Record upserts on the alert id. Status and state are create-only, so an analyst's triage in FortiSOAR is never "
    "reset by a later pull. The window has no upper bound: the watermark is the lagged clock read before the fetch, "
    "so nothing updated after it is skipped."
)


def build_spec() -> IngestionSpec:
    return IngestionSpec(
        slug=CONNECTOR,
        label=LABEL,
        # Stand-in URL: replaced by the connector step below. Kept so the template validates.
        url="https://unused.invalid/",
        module="alerts",
        source_id_field="id",
        records_path="value",
        name_template="{{ vars.item.title | default('Untitled alert') | truncate(250) }}",
        description_template=(
            "Microsoft Graph security alert {{ vars.item.id | default('unknown') | e }} from "
            "{{ vars.item.serviceSource | default('unknown') | e }}, vendor status "
            "{{ vars.item.status | default('unknown') | e }}."
        ),
        severity_field="severity",
        severity_map={"informational": "Low", "low": "Low", "medium": "Medium", "high": "High"},
        default_severity="Medium",
        # The category is a MITRE stage name (Persistence, CredentialAccess seen); Malware
        # routes onto its own AlertType item, the stage names onto the generic MITRE ATT&CK
        # item, anything else onto the platform default (Other / Unknown).
        type_field="category",
        type_map={"malware": "Malware", "persistence": "MITRE ATT&CK",
                  "credentialaccess": "MITRE ATT&CK"},
        # The Graph alert lifecycle moves (new, inProgress, resolved); status follows it on
        # update and the analyst state stays create-only, so triage is never reset.
        status_field="status",
        status_map={"new": "Open", "inprogress": "Investigating", "resolved": "Closed"},
        # graphsec- keeps these sourceIds distinct from the other Graph-alert-sourced
        # connectors (FortiSOAR alerts.sourceId is unique across sources).
        source_id_prefix="graphsec-",
        sample_record=SAMPLE_ALERT,
        backfill_days=7,
        max_items=500,
        lag_seconds=60,
        version=VERSION,
        # Distinct from the shipped sample collection: both are installed from one playbooks.json.
        collection=f"Sample - {LABEL} Ingestion - {VERSION}",
    )


def connector_fetch(doc: dict) -> dict:
    """Replace the template's REST stand-in in the Fetch playbook with get_security_alerts."""
    fetch_pb = next(p for p in doc["playbooks"] if p["name"] == FETCH_NAME)
    steps = fetch_pb["steps"]
    idx = next(i for i, s in enumerate(steps) if s["name"] == "Fetch")
    mock = {"operation": "get_security_alerts",
            "data": {"@odata.context": "https://graph.microsoft.com/v1.0/$metadata#Collection(alert)",
                     "value": [SAMPLE_ALERT]}}
    steps[idx] = {
        "name": "Fetch",
        "type": "connector",
        "connector": CONNECTOR,
        "operation": "get_security_alerts",
        "config": "",
        "comment": FETCH_COMMENT,
        "params": {
            "filter": "lastUpdateDateTime ge {{ vars.window_from }}",
            "getAllRecords": True,
        },
        "mock_result": mock,
        "next": "Within Cap",
    }
    return doc


def render() -> str:
    """The ingestion collection as YAML text (what ingestion.yaml holds)."""
    doc = connector_fetch(ingestion_template(build_spec()))
    header = (
        f"# Data ingestion playbooks for {LABEL} ({CONNECTOR}).\n"
        "# Generated by playbooks/ingestion_spec.py from fsr_playbooks.ingestion_template.\n"
        "# Fetch is the connector's get_security_alerts operation; Create Record upserts alerts on the alert id.\n\n"
    )
    return header + yaml.dump(doc, Dumper=_Dumper, sort_keys=False, allow_unicode=True, width=100)


def main() -> int:
    OUT.write_text(render(), encoding="utf-8")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
