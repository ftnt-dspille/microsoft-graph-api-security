---
title: 'Field mapping: graph-api-security ingestion to SOAR alerts'
category: connectors
status: reference
source: hand-written
topics:
- field-mapping
- ingestion
- data-ingestion
- alerts
- graph-api-security
summary: 'What the graph-api-security ingestion playbook maps into the FortiSOAR alerts
  module: mapped fields with the approved type/status maps and sourceId prefixes,
  the full unmapped vendor-field inventory preserved in sourcedata, and the mapping
  decisions.'
---

# Field mapping: Microsoft Graph API Security v2 → SOAR alerts

What the data-ingestion playbook maps from Microsoft Graph `alerts_v2` into the
FortiSOAR `alerts` module, what it deliberately does not map, and where everything
else lives. Evidence basis: every alert's stored `sourcedata` on a live 8.0.1
appliance (37 alerts, 114 distinct keys); the ingestion spec is
`playbooks/ingestion_spec.py`, rendered by `fsr_playbooks.ingestion_template`.

## Mapped fields

| SOAR field | Vendor source | Notes |
|---|---|---|
| `name` | `title` | truncated to 250 chars; "Untitled alert" when absent |
| `sourceId` | `id` | natural upsert key with an explicit `graphsec-` prefix (bare Graph alert ids collide with the same ids landing from other Graph-alert-sourced connectors) |
| `source` | connector label | "Microsoft Graph API Security v2" |
| `severity` | `severity` | resolveRange picklist map: `informational→Low, low→Low, medium→Medium, high→High`; unmapped values → Medium |
| `description` | composed | alert id, `serviceSource`, vendor `status` |
| `sourcedata` | full alert JSON | the complete vendor payload: the authoritative record of everything below |
| `state` | (none) | create-only `New` (AlertState); never reset on update, so analyst triage survives re-pulls |
| `status` | `status` | resolveRange picklist map: `new→Open, inProgress→Investigating, resolved→Closed`; unmapped values → Open. In `__fieldsToUpdate`, so every re-pull refreshes it |
| `type` | `category` | resolveRange picklist map: `malware→Malware, persistence→MITRE ATT&CK, credentialaccess→MITRE ATT&CK`; unmapped values → "Other / Unknown" |

## Unmapped vendor fields (all preserved in `sourcedata`)

- **Vendor lifecycle**: `classification` (None / falsePositive / informationalExpectedActivity), `determination`, `remediationStatus`, `remediationStatusDetails`, `resolvedDateTime`, `assignedTo`, `comments[]`. `status` is mapped (see above); the rest stay here
- **Entities / evidence**: `evidence[]`: per-entity `fileDetails` (`fileName`, `filePublisher`, `sha1`, `sha256`, `md5`, `signer`), `ipAddress`/`lastIpAddress`/`lastExternalIpAddress`, `userAccount` (`accountName`, `userPrincipalName`, `userSid`, `azureAdUserId`), `hostName`/`deviceDnsName`/`azureAdDeviceId`/`vmMetadata`, `countryLetterCode`, `roles[]`, `detailedRoles[]`
- **ATT&CK**: `mitreTechniques[]`
- **Graph/Sentinel detection metadata**: `serviceSource`, `detectionSource`, `detectionStatus`, `detectorId`, `providerAlertId`, `SystemAlertId`, `Intent`, `categories[]`, `category`, `systemTags[]`, `tags[]`, `customDetails`, `additionalData`
- **Navigation / context**: `alertWebUrl`, `incidentWebUrl`, `incidentId`, `tenantId`, `WorkspaceId`/`WorkspaceName`, analytic-rule provenance (`Analytic Rule Name/Ids`, `Query`, `Query Period`, `Trigger Operator/Threshold`)
- **Timing**: `createdDateTime`, `firstActivityDateTime`, `lastActivityDateTime`, `lastUpdateDateTime`
- **Recommended actions**: `recommendedActions`

The alerts module on this schema has no columns for any of these; they ride in
`sourcedata` verbatim. Surfacing them (evidence summary, ATT&CK techniques, links)
into `description` belongs to the enrichment-before-create direction, not to this
mapping.

## Mapping decisions (approved 2026-12-03)

1. **`type`** maps from `category`: `Malware` → the `Malware` AlertType item; the
   MITRE stage names (`Persistence` (24 seen), `CredentialAccess` (12)) → the
   generic `MITRE ATT&CK` item; anything else → the platform default
   `Other / Unknown`. Implemented as `type_field="category"` + `type_map` in the
   spec; `type` is in `__fieldsToUpdate`, so re-pulls refresh it.
2. **`status`** follows the vendor Graph lifecycle (`new`, `inProgress`, `resolved`
   seen): `new→Open`, `inProgress→Investigating`, `resolved→Closed`, refreshed on
   every re-pull. Analyst `state` stays create-only, so triage is never reset.
   Implemented as `status_field="status"` + `status_map`.
3. **`sourceId` prefix**: `graphsec-`, via the template's first-class
   `source_id_prefix` spec field (entra's `entra-` and MDO's `mdo-` moved onto it
   from their `extra_fields` workarounds). Stored alerts whose sourceId is still
   the bare Graph id are migrated in place on the appliance; the next ingest run
   upserts on the prefixed key instead of duplicating them.
