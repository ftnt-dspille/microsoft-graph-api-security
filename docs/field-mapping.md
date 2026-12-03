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
| `sourceId` | `id` | natural upsert key. **No source prefix**: bare Graph alert id; a `source_id_prefix` template field is pending (entra uses `entra-`, MDO uses `mdo-`) |
| `source` | connector label | "Microsoft Graph API Security v2" |
| `severity` | `severity` | resolveRange picklist map: `informational→Low, low→Low, medium→Medium, high→High`; unmapped values → Medium |
| `description` | composed | alert id, `serviceSource`, vendor `status` |
| `sourcedata` | full alert JSON | the complete vendor payload: the authoritative record of everything below |
| `state` | (none) | create-only `New` (AlertState); never reset on update, so analyst triage survives re-pulls |
| `status` | (none) | create-only `Open` (AlertStatus). **Vendor `status` is NOT mapped**: see decisions |
| `type` | (none) | **NOT mapped**: lands on the platform default "Other / Unknown". See decisions |

## Unmapped vendor fields (all preserved in `sourcedata`)

- **Vendor lifecycle**: `status`, `classification` (None / falsePositive / informationalExpectedActivity), `determination`, `remediationStatus`, `remediationStatusDetails`, `resolvedDateTime`, `assignedTo`, `comments[]`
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

## Decisions pending

1. **`type`**: real `category` values seen are Persistence (24), CredentialAccess (12),
   Malware (1): MITRE-stage names. `Malware` maps to the AlertType item directly;
   Persistence/CredentialAccess have no clean equivalent (candidates: map to the
   generic `MITRE ATT&CK` item, or fall back to Other / Unknown).
2. **`status`**: vendor status moves (Graph lifecycle) while SOAR alerts stay Open.
   Mapping `status` would propagate vendor closures; analyst `state` stays
   create-only either way.
3. **`sourceId` prefix**: bare ids today; the first-class `source_id_prefix` template
   field would make them collision-proof across sources.
