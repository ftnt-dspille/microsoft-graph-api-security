"""Live-capture Graph security fixtures for microsoft-graph-api-security-v2 (2.0.0).

Runs the connector's real operation code (loaded by path through
``tools/sdk_stubs.py``) against the tenant, one call per operation plus the
error cases, and writes:

- raw captures to ``scratch/captures/`` (gitignored, never committed), and
- sanitised fixtures to ``mocks/microsoft_graph_api_security/<op>.json`` and
  ``mocks/errors/<name>.json``, after ``sanitize()`` has removed tenant ids,
  client ids, user principal names, IPv4 addresses and host names.

Read-only except for two echo updates: ``update_security_alert`` and
``update_security_incident`` send the status the record already has, so the
tenant state does not change.

Usage (repo root, credentials injected by envrun, never printed)::

    envrun <path>/.env.m365 -- .venv/bin/python tools/capture_graph_security.py

Env: ``M365_TENANT_ID``, ``M365_CLIENT_ID``, ``M365_CLIENT_SECRET``, and
optionally ``M365_TEST_USER_UPN`` (its domain is sanitised too).
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "tools"))

import sdk_stubs  # noqa: E402

SCRATCH = REPO / "scratch" / "captures"
MOCKS = REPO / "mocks"
OP_MOCKS = MOCKS / "microsoft_graph_api_security"
ERR_MOCKS = MOCKS / "errors"

AUTH_APP = "Without a User - Application Permission"
ALERT_STATUS_BACK = {"new": "New", "inProgress": "In Progress", "resolved": "Resolved"}
INCIDENT_STATUS_BACK = {"active": "Active", "inProgress": "InProgress", "resolved": "Resolved"}
ALERT_CLASS_BACK = {"unknown": "Unknown", "truePositive": "True Positive",
                    "informationalExpectedActivity": "Informational Expected Activity",
                    "falsePositive": "False Positive"}
PLACEHOLDER_IP = "192.0.2.10"
PLACEHOLDER_HOST = "host01.contoso.example"
PLACEHOLDER_USER = "user@contoso.example"
PLACEHOLDER_GUID = "00000000-0000-0000-0000-000000000000"
ZERO_ID = "0" * 40


def _env(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        raise SystemExit("missing env var " + name)
    return value


def config(secret: str | None = None) -> dict[str, Any]:
    return {
        "auth_type": AUTH_APP,
        "resource": "https://graph.microsoft.com",
        "tenant_id": _env("M365_TENANT_ID"),
        "client_id": _env("M365_CLIENT_ID"),
        "client_secret": secret if secret is not None else _env("M365_CLIENT_SECRET"),
        "verify_ssl": True,
        "config_id": "capture",
    }


def sensitive_literals() -> list[str]:
    """Strings that must never reach a tracked file."""
    out = [os.environ.get("M365_TENANT_ID", ""), os.environ.get("M365_CLIENT_ID", "")]
    upn = os.environ.get("M365_TEST_USER_UPN", "")
    if "@" in upn:
        out.append(upn.split("@", 1)[1])
    out.append(upn)
    return [s for s in out if s and len(s) > 3]


_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_UPN = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_ONMS = re.compile(r"[A-Za-z0-9-]+\.onmicrosoft\.com", re.IGNORECASE)
_HOST_KEYS = {"computerDnsName", "deviceName", "displayName_host", "hostName"}
#: Free-text the tenant's own playbooks wrote into analyst comments. Not identity, but lab wording.
_FREE_TEXT_KEYS = {"comments", "comment", "resolvingComment"}
_TIMESTAMP = re.compile(r"\b\d{4}-\d{2}-\d{2}T")
_APP_LABEL = "fortisoar-lab"


def sanitize(value: Any) -> Any:
    """Recursively replace identity-bearing strings with placeholders.

    Also normalises every timestamp date to one fixed sample day, so a mock does
    not reveal when it was captured, and replaces analyst comments wholesale.
    """
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if k in _HOST_KEYS and isinstance(v, str):
                out[k] = PLACEHOLDER_HOST
            elif k in _FREE_TEXT_KEYS and v not in (None, "", [], {}):
                out[k] = "Analyst comment (sanitised)" if isinstance(v, str) else sanitize(
                    [{**c, "comment": "Analyst comment (sanitised)"} if isinstance(c, dict) and "comment" in c else c
                     for c in v] if isinstance(v, list) else v)
            else:
                out[k] = sanitize(v)
        return out
    if isinstance(value, list):
        return [sanitize(v) for v in value]
    if isinstance(value, str):
        text = value
        for literal in sensitive_literals():
            if literal in text:
                text = text.replace(literal, PLACEHOLDER_GUID if literal.count("-") == 4 else "contoso.example")
        text = _UPN.sub(PLACEHOLDER_USER, text)
        text = _ONMS.sub("contoso.example", text)
        text = _IPV4.sub(PLACEHOLDER_IP, text)
        text = text.replace(_APP_LABEL, "soc-analyst")
        text = _TIMESTAMP.sub("2026-01-15T", text)
        return text
    return value


def assert_clean(payload: str) -> None:
    for literal in sensitive_literals():
        if literal in payload:
            raise SystemExit("sanitiser left a sensitive literal behind; refusing to write")


def write_json(path: Path, value: Any, tracked: bool = True) -> None:
    """Write JSON. Tracked (mocks/) files must be clean; scratch captures are local and may hold identifiers."""
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(value, indent=2, ensure_ascii=False) + "\n"
    if tracked:
        assert_clean(text)
    path.write_text(text)


def error_envelope(message: str) -> dict[str, Any]:
    """Turn the connector's error string into the Graph error body it came from."""
    code = re.search(r"Code=([^|]+)", message)
    text = re.search(r"Message=(.*)$", message, re.S)
    if code and text:
        body = {"error": {"code": code.group(1).strip(), "message": text.group(1).strip()}}
    else:
        body = {"error": {"code": "AuthenticationFailed", "message": message}}
    return body


def run_cases(ops, connector_info) -> dict[str, Any]:
    results: dict[str, Any] = {}
    alerts = ops.get_security_alerts(config(), {"top": 3}, connector_info)
    alert = alerts["value"][0]
    alert_id = alert["id"]
    incidents = ops.get_security_incidents(config(), {"top": 3, "expandAlerts": True}, connector_info)
    incident = incidents["value"][0]
    incident_id = incident["id"]

    results["get_security_alerts"] = alerts
    results["get_security_alert"] = ops.get_security_alert(config(), {"alertID": alert_id}, connector_info)
    results["get_security_incidents"] = incidents
    results["get_security_incident"] = ops.get_security_incident(
        config(), {"incidentID": incident_id, "expandAlerts": True}, connector_info)

    status_back = ALERT_STATUS_BACK.get(alert.get("status"))
    class_back = ALERT_CLASS_BACK.get(alert.get("classification"))
    alert_params = {"alertID": alert_id}
    if status_back:
        alert_params["status"] = status_back
    elif class_back:
        alert_params["classification"] = class_back
    results["update_security_alert"] = ops.update_security_alert(config(), alert_params, connector_info)

    inc_params = {"incidentID": incident_id}
    inc_status = INCIDENT_STATUS_BACK.get(incident.get("status"))
    if inc_status:
        inc_params["status"] = inc_status
    if incident.get("assignedTo"):
        inc_params["assignedTo"] = incident["assignedTo"]
    results["update_security_incident"] = ops.update_security_incident(config(), inc_params, connector_info)

    results["run_advanced_hunting"] = ops.run_advanced_hunting(
        config(), {"query": "AlertInfo | take 3"}, connector_info)
    results["execute_api_request"] = ops.execute_api_request(
        config(), {"method": "GET", "endpoint": "/v1.0/security/alerts_v2", "params": {"$top": "1"}},
        connector_info)
    return results


def run_errors(ops, connector_info, errors: dict[str, str]) -> None:
    """Live error cases. Each records the Graph message or the auth failure."""
    cases = {
        "graph-404-not-found": lambda: ops.get_security_incident(
            config(), {"incidentID": "0000000000"}, connector_info),
        "graph-403-forbidden": lambda: ops.execute_api_request(
            config(), {"method": "GET", "endpoint": "/v1.0/deviceManagement/managedDevices"}, connector_info),
        "graph-400-hunting-table": lambda: ops.run_advanced_hunting(
            config(), {"query": "DeviceInfo | take 1"}, connector_info),
        "aadsts-7000215-invalid-secret": lambda: ops.get_security_alerts(
            config(secret="not-the-secret"), {"top": 1}, connector_info),
    }
    for name, call in cases.items():
        try:
            call()
            raise SystemExit("error case {0} unexpectedly succeeded".format(name))
        except sdk_stubs.ConnectorError as err:
            errors[name] = str(err)
            print("error case {0}: captured".format(name))


def main() -> int:
    pkg = sdk_stubs.install()  # noqa: F841
    ops = sdk_stubs.module("operations")
    connector_info = {"connector_name": "microsoft-graph-api-security-v2", "connector_version": "3.0.0",
                      "config_id": "capture"}
    results = run_cases(ops, connector_info)
    errors: dict[str, str] = {}
    run_errors(ops, connector_info, errors)

    for op, raw in results.items():
        write_json(SCRATCH / (op + ".json"), raw, tracked=False)
        write_json(OP_MOCKS / (op + ".json"), sanitize(raw))
        print("captured {0}".format(op))

    # Error envelopes: the status is kept in the file name, the body is the Graph error.
    error_status = {
        "graph-404-not-found": 404, "graph-403-forbidden": 403,
        "graph-400-hunting-table": 400, "aadsts-7000215-invalid-secret": 401,
    }
    for name, message in errors.items():
        body = sanitize(error_envelope(message))
        write_json(SCRATCH / ("error-" + name + ".json"), {"message": message}, tracked=False)
        write_json(ERR_MOCKS / (name + ".json"), {
            "_provenance": "live-captured (sanitised) on the 2.0.0 tenant",
            "_status": error_status[name], **body})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
