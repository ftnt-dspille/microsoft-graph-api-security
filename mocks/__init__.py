"""Mock fixtures for the microsoft-graph-api-security-v2 connector (2.0.0).

A connector step's ``mock_result`` is returned verbatim under ``--mock``, so
each success fixture is the op's raw return payload (the Graph JSON body, or
the value the operation returns), never an envelope.

Success fixtures are live captures from the tenant, sanitised by
``tools/capture_graph_security.py`` (tenant and client ids, UPNs, IPv4 addresses,
host names, analyst comments and timestamp dates are replaced). Error fixtures
record their provenance in ``_provenance``: live where the tenant produced the
error, synthetic where no live trigger was available (429 throttling, a
rejected token mid-flight, an unknown app).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

_MOCKS_DIR = Path(__file__).resolve().parent

#: op -> fixture path (relative to this directory).
MOCK_FIXTURES: dict[str, str] = {
    "get_security_incidents": "microsoft_graph_api_security/get_security_incidents.json",
    "get_security_incident": "microsoft_graph_api_security/get_security_incident.json",
    "update_security_incident": "microsoft_graph_api_security/update_security_incident.json",
    "get_security_alerts": "microsoft_graph_api_security/get_security_alerts.json",
    "get_security_alert": "microsoft_graph_api_security/get_security_alert.json",
    "update_security_alert": "microsoft_graph_api_security/update_security_alert.json",
    "add_alert_comment": "microsoft_graph_api_security/add_alert_comment.json",
    "run_advanced_hunting": "microsoft_graph_api_security/run_advanced_hunting.json",
    "execute_api_request": "microsoft_graph_api_security/execute_api_request.json",
    "list_incident_choices": "microsoft_graph_api_security/list_incident_choices.json",
    "list_alert_choices": "microsoft_graph_api_security/list_alert_choices.json",
    "list_assignable_users": "microsoft_graph_api_security/list_assignable_users.json",
}

#: Graph error envelopes, keyed by the status they represent.
ERROR_FIXTURES: dict[str, str] = {
    "graph-400-hunting-table": "errors/graph-400-hunting-table.json",
    "graph-401-invalid-token": "errors/graph-401-invalid-token.json",
    "graph-403-forbidden": "errors/graph-403-forbidden.json",
    "graph-404-not-found": "errors/graph-404-not-found.json",
    "graph-429-throttled": "errors/graph-429-throttled.json",
    "aadsts-7000215-invalid-secret": "errors/aadsts-7000215-invalid-secret.json",
    "aadsts-700016-app-not-found": "errors/aadsts-700016-app-not-found.json",
}


def load_mock(op: str) -> Any:
    """Load one op's success fixture."""
    try:
        rel = MOCK_FIXTURES[op]
    except KeyError:
        raise KeyError(f"no mock fixture for {op}; known ops: {sorted(MOCK_FIXTURES)}") from None
    return json.loads((_MOCKS_DIR / rel).read_text())


def mock_result_json(op: str) -> str:
    """The fixture as the exact JSON text for a step's ``mock_result`` block."""
    return json.dumps(load_mock(op))


def load_error_fixture(key: str) -> dict[str, Any]:
    """Load one error envelope (``_provenance`` and ``_status`` included)."""
    try:
        rel = ERROR_FIXTURES[key]
    except KeyError:
        raise KeyError(f"no error fixture {key}; known: {sorted(ERROR_FIXTURES)}") from None
    return json.loads((_MOCKS_DIR / rel).read_text())
