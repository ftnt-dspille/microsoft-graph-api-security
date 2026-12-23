"""Regenerate info.json's ``operations`` block from the typed input models.

The parameter list of every operation is derived from its pydantic input model
in ``typed/microsoft_graph_api_security.py``, so the FortiSOAR form cannot drift
from what the code validates. The ``configuration`` block, the connector
metadata and the icon fields are kept from the existing info.json.

Usage (repo root)::

    .venv/bin/python scripts/gen_info.py          # rewrite info.json
    .venv/bin/python scripts/gen_info.py --check  # exit 1 if info.json is stale
"""
from __future__ import annotations

import argparse
import json
import sys
import types
import typing
from pathlib import Path
from typing import Any, Literal, Union, get_args, get_origin

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from typed.microsoft_graph_api_security import OPERATION_MODELS  # noqa: E402

INFO = REPO / "info.json"
VERSION = "4.0.6"
NAME = "microsoft-graph-api-security-v2"
LABEL = "Microsoft Graph API Security v2"

#: op -> (title, description, category)
OPS: dict[str, tuple[str, str, str]] = {
    "get_security_incidents": ("Get Security Incidents", "Lists security incidents from Microsoft Graph, with optional OData filter, paging and alerts.", "investigation"),
    "get_security_incident": ("Get Security Incident", "Fetches one security incident by ID, with its alerts expanded.", "investigation"),
    "update_security_incident": ("Update Security Incident", "Updates the owner, status, classification, determination, tags or resolving comment of an incident.", "investigation"),
    "get_security_alerts": ("Get Security Alerts", "Lists alerts (alerts_v2) from Microsoft Graph, with optional OData filter and paging.", "investigation"),
    "get_security_alert": ("Get Security Alert", "Fetches one alert (alerts_v2) by ID.", "investigation"),
    "update_security_alert": ("Update Security Alert", "Updates the status, owner, classification or determination of an alert (alerts_v2).", "investigation"),
    "add_alert_comment": ("Add Alert Comment", "Adds a comment to an alert (alerts_v2) in Microsoft Defender XDR. Ported from microsoft-graph_dev add_comment_on_security_alert.", "investigation"),
    "run_advanced_hunting": ("Run Advanced Hunting Query", "Runs a KQL advanced hunting query through Microsoft Graph (v1.0 runHuntingQuery). Requires the ThreatHunting.Read.All application permission.", "investigation"),
    "execute_api_request": ("Execute Graph API Request", "Calls any Microsoft Graph v1.0 or beta path with the connector's own authentication. Use for endpoints that have no dedicated operation.", "investigation"),
    "list_incident_choices": ("List Incident Choices", "Lists the most recently updated incidents as 'Name [id]' for the incident dropdowns.", "investigation"),
    "list_alert_choices": ("List Alert Choices", "Lists the first page of alerts as 'Title [id]' for the alert dropdowns.", "investigation"),
    "list_assignable_users": ("List Assignable Users", "Lists the tenant's user principal names for the Assigned To dropdowns.", "investigation"),
}

#: Dropdown sources: hidden from the playbook palette, called by the form (apiOperation).
HIDDEN = {"list_incident_choices", "list_alert_choices", "list_assignable_users"}

#: (operation, parameter) -> the dropdown source that fills it.
DYNAMIC: dict[tuple[str, str], str] = {
    ("get_security_incident", "incidentID"): "list_incident_choices",
    ("update_security_incident", "incidentID"): "list_incident_choices",
    ("update_security_incident", "assignedTo"): "list_assignable_users",
    ("get_security_alert", "alertID"): "list_alert_choices",
    ("update_security_alert", "alertID"): "list_alert_choices",
    ("update_security_alert", "assignedTo"): "list_assignable_users",
    ("add_alert_comment", "alertID"): "list_alert_choices",
}

#: (operation, parent parameter) -> {parent value: [child parameters shown for that value]}.
#: A child moves out of the flat list into the parent's onchange block.
CONDITIONAL: dict[tuple[str, str], dict[str, list[str]]] = {
    ("get_security_incidents", "getAllRecords"): {"false": ["top"]},
    ("get_security_alerts", "getAllRecords"): {"false": ["top"]},
    ("update_security_incident", "status"): {"Resolved": ["resolvingComment"]},
}

_SCALAR = {str: "text", int: "number", bool: "checkbox"}


def _unwrap_optional(annotation: Any) -> tuple[Any, bool]:
    origin = get_origin(annotation)
    if origin in (Union, types.UnionType):
        args = [a for a in get_args(annotation) if a is not type(None)]
        if len(args) == 1:
            return args[0], True
    return annotation, False


def _parameter(name: str, field: Any) -> dict[str, Any]:
    annotation, optional = _unwrap_optional(field.annotation)
    required = field.is_required() and not optional
    base = {
        "title": name,
        "name": name,
        "required": required,
        "visible": True,
        "editable": True,
        "value": None,
        "tooltip": (field.description or name),
    }
    if get_origin(annotation) is Literal:
        base["type"] = "select"
        base["options"] = list(get_args(annotation))
    elif annotation in _SCALAR:
        base["type"] = _SCALAR[annotation]
    elif get_origin(annotation) is typing.Annotated:
        base["type"] = "text"
    else:
        base["type"] = "textarea"
    base["title"] = _TITLES.get(name, name)
    return base


_TITLES = {
    "incidentID": "Incident ID", "alertID": "Alert ID", "assignedTo": "Assigned To",
    "customTags": "Custom Tags", "resolvingComment": "Resolving Comment", "expandAlerts": "Expand Alerts",
    "includeCount": "Include Count", "getAllRecords": "Get All Records", "orderBy": "Order By",
    "top": "Top", "skip": "Skip", "filter": "Filter", "query": "Query", "timespan": "Timespan",
    "method": "Method", "endpoint": "Endpoint", "params": "Query Parameters", "body": "Body",
    "comment": "Comment", "status": "Status", "classification": "Classification", "determination": "Determination",
}


def _parameters(op: str, inp: type) -> list[dict[str, Any]]:
    params = [_parameter(n, f) for n, f in inp.model_fields.items()]
    for prm in params:
        source = DYNAMIC.get((op, prm["name"]))
        if source:
            prm["type"] = "select"
            prm["apiOperation"] = source
            prm["value"] = ""
    for (cop, parent), branches in CONDITIONAL.items():
        if cop != op:
            continue
        owner = next(prm for prm in params if prm["name"] == parent)
        onchange: dict[str, list[dict[str, Any]]] = {}
        for value, children in branches.items():
            shown = []
            for child in children:
                found = next(prm for prm in params if prm["name"] == child)
                params.remove(found)
                shown.append(found)
            onchange[value] = shown
        owner["onchange"] = onchange
    return params


#: Sanitised live-capture responses, one per operation (mocks/<name>.json). Their
#: structure is turned into each operation's output_schema so the FortiSOAR field
#: picker can map a step's result; keeping them here means the schema never drifts
#: from the recorded response the tests run against.
MOCKS = REPO / "mocks" / "microsoft_graph_api_security"


def _schema_skeleton(value: Any) -> Any:
    """A response sample reduced to its shape: scalars blanked by type, one sample
    element kept per array. This is the output_schema format the field picker reads."""
    if isinstance(value, dict):
        return {k: _schema_skeleton(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_schema_skeleton(value[0])] if value else []
    if isinstance(value, bool):
        return False
    if isinstance(value, (int, float)):
        return 0
    return ""


def _output_schema(op: str) -> Any | None:
    mock = MOCKS / (op + ".json")
    if not mock.exists():
        return None
    return _schema_skeleton(json.loads(mock.read_text()))


def build_operations() -> list[dict[str, Any]]:
    ops = []
    for op, (inp, _out) in OPERATION_MODELS.items():
        if op not in OPS:
            raise SystemExit("no title for operation " + op)
        title, description, category = OPS[op]
        entry: dict[str, Any] = {
            "title": title,
            "description": description,
            "operation": op,
            "category": category,
            "annotation": op,
            "parameters": _parameters(op, inp),
            "open": False,
        }
        schema = _output_schema(op)
        if schema is not None:
            entry["output_schema"] = schema
        if op in HIDDEN:
            entry["visible"] = False
        ops.append(entry)
    return ops


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="fail if info.json is stale")
    args = parser.parse_args(argv)
    info = json.loads(INFO.read_text())
    info["name"] = NAME
    info["label"] = LABEL
    info["version"] = VERSION
    info["operations"] = build_operations()
    rendered = json.dumps(info, indent=2, ensure_ascii=False) + "\n"
    if args.check:
        if INFO.read_text() != rendered:
            print("info.json is stale: run scripts/gen_info.py", file=sys.stderr)
            return 1
        return 0
    INFO.write_text(rendered)
    print("wrote {0} operations to info.json".format(len(info["operations"])))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
