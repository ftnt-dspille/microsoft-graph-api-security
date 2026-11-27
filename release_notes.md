# Release notes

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
