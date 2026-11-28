"""Typed input and output models for the microsoft-graph-api-security-v2 connector (2.0.0).

``OPERATION_MODELS`` maps every registered operation to ``(input, output)``,
the tuple form ``fsr_playbooks.connectors.contract.load_operation_models``
accepts. Input models validate the operation's parameters before any network
call; output models describe the Graph payload. Extra keys are allowed so a
Graph field added later does not break a playbook.

Graph surface (all v1.0): ``/security/alerts_v2``, ``/security/incidents`` and
``/security/runHuntingQuery``. The beta advanced-hunting path and the
``/security/tiIndicators`` submit endpoint are not used: Microsoft retired the
tiIndicators API in April 2026, and indicator submission now lives on the
Defender for Endpoint indicators API (microsoft-365-defender-v2 ``submit_indicator``).
"""
from __future__ import annotations

import re
from typing import Annotated, Any, Literal, Optional

from pydantic import (BaseModel, BeforeValidator, ConfigDict, Field, RootModel, StringConstraints,
                      model_validator)

_PICK_ID = re.compile(r"\[([^\[\]\s]+)\]\s*$")


def _pick_id(value: Any) -> Any:
    """The incident and alert dropdowns submit 'Name [id]'; a bare id (what playbooks pass) is kept."""
    if isinstance(value, str):
        found = _PICK_ID.search(value.strip())
        if found:
            return found.group(1)
    return value


# A Graph entity id, safe to splice into a URL path (no slash, no dot segments). A dropdown value
# 'Name [id]' is reduced to the id first.
EntityId = Annotated[str, BeforeValidator(_pick_id),
                     StringConstraints(pattern=r"^[A-Za-z0-9_\-]{1,160}$")]
GraphPath = Annotated[str, StringConstraints(pattern=r"^/(v1\.0|beta)/[A-Za-z0-9_\-/.$=(),'\"%:+ ]*$",
                                              max_length=2000)]


class _Out(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)


class _In(BaseModel):
    """Input base: blank strings and nulls from the FortiSOAR form mean "not set"."""

    model_config = ConfigDict(extra="ignore", populate_by_name=True, coerce_numbers_to_str=True)

    @model_validator(mode="before")
    @classmethod
    def _drop_blanks(cls, data: Any) -> Any:
        if isinstance(data, dict):
            return {k: v for k, v in data.items() if v not in ("", None)}
        return data


# ---------------------------------------------------------------------------
# Shared output shapes
# ---------------------------------------------------------------------------

class Alert(_Out):
    id: Optional[str] = None
    title: Optional[str] = None
    description: Optional[str] = None
    severity: Optional[str] = None
    status: Optional[str] = None
    classification: Optional[str] = None
    determination: Optional[str] = None
    assignedTo: Optional[str] = None
    category: Optional[str] = None
    serviceSource: Optional[str] = None
    detectionSource: Optional[str] = None
    providerAlertId: Optional[str] = None
    incidentId: Optional[str] = None
    createdDateTime: Optional[str] = None
    lastUpdateDateTime: Optional[str] = None
    firstActivityDateTime: Optional[str] = None
    lastActivityDateTime: Optional[str] = None


class Incident(_Out):
    id: Optional[str] = None
    displayName: Optional[str] = None
    status: Optional[str] = None
    severity: Optional[str] = None
    classification: Optional[str] = None
    determination: Optional[str] = None
    assignedTo: Optional[str] = None
    customTags: list[str] = []
    createdDateTime: Optional[str] = None
    lastUpdateDateTime: Optional[str] = None
    resolvedTime: Optional[str] = None
    incidentWebUrl: Optional[str] = None
    alertCount: Optional[int] = None
    alerts: Optional[list[Alert]] = None


class IncidentsPage(_Out):
    context: Optional[str] = Field(None, alias="@odata.context")
    count: Optional[int] = Field(None, alias="@odata.count")
    value: list[Incident] = []


class AlertsPage(_Out):
    context: Optional[str] = Field(None, alias="@odata.context")
    count: Optional[int] = Field(None, alias="@odata.count")
    value: list[Alert] = []


class HuntingResult(_Out):
    """runHuntingQuery returns the KQL columns in ``schema`` and the rows in ``results``."""

    schema_: Optional[list[dict[str, Any]]] = Field(None, alias="schema")
    results: list[dict[str, Any]] = []


class AlertComment(_Out):
    """One comment on an alert, as listed in the comments collection."""

    comment: Optional[str] = None
    createdByDisplayName: Optional[str] = None
    createdDateTime: Optional[str] = None


class AlertCommentsPage(_Out):
    """POST .../alerts_v2/{id}/comments answers with the alert's comment collection (not a single entity)."""

    context: Optional[str] = Field(None, alias="@odata.context")
    value: list[AlertComment] = []


class NoContent(RootModel[Any]):
    """A PATCH that answers 204 yields ``True`` from the connector; a 200 echoes the entity."""


class GenericResponse(RootModel[Any]):
    """Pass-through for execute_api_request: whatever Graph returned (object, list or True)."""


# ---------------------------------------------------------------------------
# Input models (one per operation)
# ---------------------------------------------------------------------------

IncidentStatus = Literal["Active", "InProgress", "Resolved"]
IncidentClassification = Literal["Unknown", "True Positive", "Informational Expected Activity",
                                 "False Positive", "Unknown Future Value"]
IncidentDetermination = Literal[
    "Multistage attack", "Malicious user activity", "Compromised account", "Malware", "Phishing",
    "Unwanted software", "Other", "Security test", "Line-of-business application",
    "Confirmed user activity", "Not malicious", "Not enough data to validate",
    "Unknown future value", "Apt", "Unknown", "Security personnel"]
AlertStatus = Literal["New", "In Progress", "Resolved"]
AlertClassification = Literal["Unknown", "True Positive", "Informational Expected Activity",
                              "False Positive"]
HuntingTimespan = Literal["Last 1 Hour", "Last 6 Hours", "Last 12 Hours", "Last 24 Hours",
                          "Last 7 Days", "Last 30 Days", "Last 90 Days"]
HttpMethod = Literal["GET", "POST", "PATCH", "PUT", "DELETE"]


class NoIn(_In):
    """Dropdown sources take no input from the playbook."""


class ChoiceList(RootModel[list[str]]):
    """What a dropdown source returns: the values the form offers, as plain strings."""


class GetIncidentsIn(_In):
    top: Optional[int] = Field(None, ge=1)
    skip: Optional[int] = Field(None, ge=0)
    filter: Optional[str] = Field(None, max_length=2000)
    orderBy: Optional[str] = Field(None, max_length=200)
    expandAlerts: bool = False
    includeCount: bool = False
    getAllRecords: bool = False


class GetIncidentIn(_In):
    incidentID: EntityId
    expandAlerts: bool = True


class UpdateIncidentIn(_In):
    incidentID: EntityId
    status: Optional[IncidentStatus] = None
    assignedTo: Optional[str] = Field(None, max_length=320)
    classification: Optional[IncidentClassification] = None
    determination: Optional[IncidentDetermination] = None
    customTags: Optional[str] = Field(None, max_length=2000)
    resolvingComment: Optional[str] = Field(None, max_length=2000)


class GetAlertsIn(_In):
    top: Optional[int] = Field(None, ge=1)
    skip: Optional[int] = Field(None, ge=0)
    filter: Optional[str] = Field(None, max_length=2000)
    includeCount: bool = False
    getAllRecords: bool = False


class GetAlertIn(_In):
    alertID: EntityId


class UpdateAlertIn(_In):
    alertID: EntityId
    status: Optional[AlertStatus] = None
    assignedTo: Optional[str] = Field(None, max_length=320)
    classification: Optional[AlertClassification] = None
    determination: Optional[IncidentDetermination] = None


class AddAlertCommentIn(_In):
    alertID: EntityId
    comment: str = Field(..., min_length=1, max_length=2000)


class RunHuntingIn(_In):
    query: str = Field(..., min_length=1, max_length=30000)


class ExecuteApiRequestIn(_In):
    method: HttpMethod = "GET"
    endpoint: GraphPath
    params: Optional[dict[str, Any]] = None
    body: Optional[Any] = None


# ---------------------------------------------------------------------------
# Op -> (input, output) registry (the contract the framework loads)
# ---------------------------------------------------------------------------

OPERATION_MODELS: dict[str, tuple[type[BaseModel], type[Any]]] = {
    "get_security_incidents": (GetIncidentsIn, IncidentsPage),
    "get_security_incident": (GetIncidentIn, Incident),
    "update_security_incident": (UpdateIncidentIn, NoContent),
    "get_security_alerts": (GetAlertsIn, AlertsPage),
    "get_security_alert": (GetAlertIn, Alert),
    "update_security_alert": (UpdateAlertIn, NoContent),
    "add_alert_comment": (AddAlertCommentIn, AlertCommentsPage),
    "run_advanced_hunting": (RunHuntingIn, HuntingResult),
    "execute_api_request": (ExecuteApiRequestIn, GenericResponse),
    # Dropdown sources (hidden from the palette): the values the form offers.
    "list_incident_choices": (NoIn, ChoiceList),
    "list_alert_choices": (NoIn, ChoiceList),
    "list_assignable_users": (NoIn, ChoiceList),
}

__all__ = [
    "OPERATION_MODELS",
    "Alert", "AlertComment", "AlertCommentsPage", "Incident", "IncidentsPage", "AlertsPage", "HuntingResult",
    "NoContent", "GenericResponse",
    "GetIncidentsIn", "GetIncidentIn", "UpdateIncidentIn", "GetAlertsIn", "GetAlertIn",
    "UpdateAlertIn", "AddAlertCommentIn", "RunHuntingIn", "ExecuteApiRequestIn", "NoIn", "ChoiceList",
]
