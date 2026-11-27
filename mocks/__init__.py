"""Mock fixtures for the microsoft-graph-api-security connector.

A connector step's ``mock_result`` is returned verbatim under ``--mock``, so
each fixture is the op's raw return payload (the Graph JSON body, or the
value the operation returns), never an envelope. Every fixture is synthetic:
the tenant id is ``00000000-0000-0000-0000-000000000000``, users are
``@contoso.example``, and addresses come from RFC 5737 documentation ranges.
Provenance: source-derived (operations.py v1.0.0), live-capture pending.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

_MOCKS_DIR = Path(__file__).resolve().parent

#: op -> fixture path (relative to this directory).
MOCK_FIXTURES: dict[str, str] = {
    "get_security_incidents": "microsoft_graph_api_security/get_security_incidents.json",
    "get_security_alerts": "microsoft_graph_api_security/get_security_alerts.json",
    "get_security_alert": "microsoft_graph_api_security/get_security_alert.json",
    "update_security_incident": "microsoft_graph_api_security/update_security_incident.json",
    "run_advanced_hunting": "microsoft_graph_api_security/run_advanced_hunting.json",
}

#: Shared Graph error envelopes (the same bodies the connector raises as
#: ``Microsoft Graph Error | Status=... | Code=... | Message=...``).
ERROR_FIXTURES: dict[str, str] = {
    "graph-401-invalid-token": "errors/graph-401-invalid-token.json",
    "graph-403-forbidden": "errors/graph-403-forbidden.json",
    "graph-404-not-found": "errors/graph-404-not-found.json",
    "graph-429-throttled": "errors/graph-429-throttled.json",
    "aadsts-7000215-invalid-secret": "errors/aadsts-7000215-invalid-secret.json",
    "aadsts-700016-app-not-found": "errors/aadsts-700016-app-not-found.json",
}


def load_mock(op: str) -> Any:
    """Load one op's mock fixture (a dict, or ``True`` for the 204 quirk)."""
    try:
        rel = MOCK_FIXTURES[op]
    except KeyError:
        raise KeyError(
            f"no mock fixture for {op}; known ops: {sorted(MOCK_FIXTURES)}"
        ) from None
    parsed: Any = json.loads((_MOCKS_DIR / rel).read_text())
    return parsed


def mock_result_json(op: str) -> str:
    """The fixture as the exact JSON text for a step's ``mock_result`` block."""
    return json.dumps(load_mock(op))


def load_error_fixture(key: str) -> dict[str, Any]:
    """Load one shared error envelope as a dict."""
    try:
        rel = ERROR_FIXTURES[key]
    except KeyError:
        raise KeyError(
            f"no error fixture {key!r}; known: {sorted(ERROR_FIXTURES)}"
        ) from None
    parsed: dict[str, Any] = json.loads((_MOCKS_DIR / rel).read_text())
    return parsed


__all__ = [
    "MOCK_FIXTURES",
    "ERROR_FIXTURES",
    "load_mock",
    "mock_result_json",
    "load_error_fixture",
]
