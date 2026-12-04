# Release notes

## 4.0.5

- New sample playbook "Acknowledge and Investigate Graph Security Alert": the alert-surface companion of Triage Graph Security Incident and the natural pair of the ingestion chain (which writes one FortiSOAR alert per alerts_v2 item). Given an alert id, it reads the alert (a resolved alert stops the run with nothing changed), acknowledges an open alert to In Progress with the analyst as owner, leaves an audit comment naming the analyst, and runs an advanced hunting query for corroborating evidence. Five reachable branches: alert_not_found, alert_already_resolved, acknowledged_with_evidence, acknowledged_no_hits, acknowledged_hunt_failed; live.yaml declares live branch rows for each of them.

## 4.0.4

- A 403 that says the app lacks application roles ("Missing application roles") is also retried once with a fresh token, the same as the other missing-scope 403s.

## 4.0.3

- A 403 that names missing scopes or roles (a token obtained before a consent change) refreshes the access token once and retries once. A 403 without that reason is not retried.

## 4.0.2

- Data Ingestion Wizard (scheduled): `ingestion_supported` is true. The collection "Sample - Microsoft Graph API Security v2 Ingestion - 4.0.2" pulls alerts with `get_security_alerts` (alerts_v2, `lastUpdateDateTime` filter, all pages) and writes each one as a FortiSOAR alert keyed on the Graph alert id. The watermark moves only after the alerts are written, and a window of 500 or more alerts fails the run. Status and state are create-only, so triage in FortiSOAR is kept; the description carries the vendor status, so a later refresh shows Defender's change. Severity maps informational and low to Low, medium to Medium, high to High, anything else to Medium. The schedule is created disabled.
- No change to the operations, their parameters or their outputs.

## 4.0.1

- Dropdowns from the tenant: the incident ID fields list the most recently updated incidents, the alert ID fields list the first page of alerts (both as Name [id]), and the Assigned To fields list the tenant's users. Fed by the hidden operations List Incident Choices, List Alert Choices and List Assignable Users.
- A dropdown value 'Name [id]' is reduced to the id before the request; a bare id from a playbook works as before.
- Conditional fields: Top is shown only when Get All Records is off, and Resolving Comment only when Status is Resolved.
- Status, Classification and Determination are fixed-choice selects (unchanged).

# Release notes

## 4.0.5

- New sample playbook "Acknowledge and Investigate Graph Security Alert": the alert-surface companion of Triage Graph Security Incident and the natural pair of the ingestion chain (which writes one FortiSOAR alert per alerts_v2 item). Given an alert id, it reads the alert (a resolved alert stops the run with nothing changed), acknowledges an open alert to InProgress with the analyst as owner, leaves an audit comment naming the analyst, and runs an advanced hunting query for corroborating evidence. Five reachable branches: alert_not_found, already_resolved, acknowledged_with_evidence, acknowledged_no_hits, acknowledged_hunt_failed.

## 4.0.4
## 4.0.0

- New operation: Add Alert Comment (`add_alert_comment`) on alerts_v2 (`POST /v1.0/security/alerts_v2/{id}/comments`). Ported from microsoft-graph_dev `add_comment_on_security_alert`, which called the same endpoint. Graph answers with the alert's comment collection (`value`), not a single entity, and the output model follows that shape.
- Parity check against microsoft-graph_dev: alert get, list and update already used alerts_v2 here; incident list, advanced hunting (v1.0 runHuntingQuery) and the generic request are the same surface. Only the comment operation was missing. The legacy v1 `/security/alerts` path is not ported.
- Operation parameters, output models and mocks are generated and checked as before.

## 3.0.0

- Renamed the connector to `microsoft-graph-api-security-v2` (label "Microsoft Graph API Security v2"). It was `microsoft-graph-api-security`. Install `microsoft-graph-api-security-v2` alongside `microsoft-graph-api-security`: this is a separate connector, not an upgrade in place, and `microsoft-graph-api-security` and its configurations are left as they are.
- Sample playbooks moved to the collection "rosoft Graph Security v2 - 3.0.0", so they do not overwrite the `microsoft-graph-api-security` playbooks.

## 2.0.1

- Fixed: numeric ids (FortiSOAR renders "1" as the integer 1) were rejected with "Input should be a valid string". Id inputs now accept numbers. Found in a live playbook run.

## 2.0.0

- Advanced hunting moved from the beta path to the supported v1.0 `runHuntingQuery` endpoint. Requires the ThreatHunting.Read.All application permission. The `timespan` parameter is removed: the v1.0 request body takes only the query.
- New operations: Get Security Incident (with alerts expanded), Update Security Alert (alerts_v2 status, owner, classification, determination), and Execute Graph API Request (any v1.0 or beta path with the connector's auth).
- Every operation validates its parameters before any network call. Errors name the field, never the value.
- Paging links must stay on the configured Graph host; the bearer token is never sent elsewhere.
- Graph 404 is raised as an error. Earlier versions returned the raw response object.
- 401 refreshes the access token once; 429 is retried up to five times, honouring Retry-After.
- The `tiIndicators` submit operation is not included: Microsoft retired the tiIndicators API. Indicator submission is in microsoft-365-defender (Submit Indicator).
- Operation parameters are generated from the typed input models (scripts/gen_info.py); the mocks are sanitised live captures.
