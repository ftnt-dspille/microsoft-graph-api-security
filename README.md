# Microsoft Graph API Security v2 - FortiSOAR connector

Microsoft Graph security API for Microsoft Defender XDR: security incidents, alerts, advanced hunting,
and a read-only generic Graph call for security resources. Application permissions only.

## Setting up a test environment

1. Tenant and licences. Security incidents and alerts come from Defender products, so the tenant needs
   Defender XDR coverage. The lab used a Microsoft 365 E5 trial with Defender for Office 365 and Defender
   for Endpoint on. Without an alert source, the alert and incident operations have nothing to return.
2. Entra ID > App registrations > New registration (single tenant). Certificates & secrets > New client
   secret.
3. API permissions > Microsoft Graph > Application permissions, then Grant admin consent:
   - `ThreatHunting.Read.All` for advanced hunting.
   - `SecurityIncident.ReadWrite.All` for incidents.
   - `SecurityAlert.ReadWrite.All` for alerts, including updating an alert and adding a comment.
   Graph names the missing role in a 403, so add roles from that message.
   Do not use the `tiIndicators` endpoints for testing: on the lab tenant they return 400 "Resource not
   found", so the connector no longer calls them.
4. Configure the connector: Get Access Token `Without a User - Application Permission`, Verify SSL on.
   Run Health Check.
5. Seed alerts. Send the standard GTUBE and EICAR test messages to a test mailbox, which Defender for Office
   365 flags within minutes (see the `mail` option of `tools/live_sweep.py` in the Defender for Office 365
   connector, or `tools/seed_mailboxes.py` in microsoft-graph-mail). For endpoint alerts, use the Defender
   EICAR step in the microsoft-365-defender README.
6. Offline tests: `make test`. The suite runs against a loopback Graph fake and checks models, mocks and
   playbooks, without a tenant.
7. Live runs: `make live` runs `live.yaml` through the shared live-test harness and writes
   `docs/live-record.json`. The playbook "Triage Graph Security Incident" has five branches, all in
   `live.yaml`; `docs/scenarios.md` lists them. `tools/capture_graph_security.py` captures the fixtures in
   `mocks/` through the installed connector.
8. Known limits. The "hunt failed" and "incident not found" branches end `finished with error` by design:
   their hunt and Get Incident steps are ignore_errors. `live.yaml` expects that status and checks the end
   step. Advanced hunting over device tables returned "Failed to resolve table" in the lab (see the
   microsoft-365-defender README for the licence note).

## Data ingestion (Data Ingestion Wizard)

`playbooks/ingestion.yaml` is the wizard collection "Sample - Microsoft Graph API Security v2 Ingestion - 4.0.5". It
pulls Graph security alerts with `get_security_alerts` (alerts_v2, `lastUpdateDateTime` filter, all pages) and writes
each one as a FortiSOAR alert keyed on the Graph alert `id` (the sourceId):

- the watermark (last pull time) advances only after the alerts are written, and a window of 500 or more alerts
  fails the run instead of skipping records;
- an alert updated later changes its record in place (no duplicate); status and state are set on create and never
  reset by a later pull, so analyst triage is kept. The description carries the vendor status, so a refresh shows
  the change Defender made;
- severity maps informational and low to Low, medium to Medium, high to High; anything else is Medium;
- the schedule is created disabled.

The collection is generated, not hand-edited: `playbooks/ingestion_spec.py` builds it from
`fsr_playbooks.ingestion_template` in the framework repo, replacing the template's REST stand-in Fetch step with the
`get_security_alerts` operation. Regenerate with the framework's interpreter, then `python3 playbooks/build.py`, which
compiles both YAML sources into `playbooks/playbooks.json` and pins the connector's steps to `info.json`'s version
with no box configuration IDs (`pyfsr.connector_live.pin_own_connector` and `strip_box_config_ids`).

Setup on a box (idempotent, schedule left disabled): `make ingestion-setup INSTANCE=<alias> LIVE_ENV=<envrun file>`.
Enable the schedule in the Data Ingestion screen when a poller is wanted. The live proof: `make ingestion INSTANCE=<alias>
LIVE_ENV=<envrun file>` (first pull, re-pull, an in-place vendor status change, and the mapping preview).

### Make targets

- `make test`: offline suite with the coverage gate (`COV_MIN`, default 80). No tenant call.
- `make seed INSTANCE=<alias> GRAPH_SECURITY_PROTECTED_PREFIXES=<prefixes> LIVE_ENV=<envrun file>`: read-only. Resolves the EICAR test alert, its incident,
  the first alert of that incident and a resolved incident into `scratch/seed.json` (gitignored). It records the
  incident's original status and owner once, so a re-run never stores a reopened state as the original. It
  refuses a protected analyst prefix. `GRAPH_SECURITY_PROTECTED_PREFIXES` is required (the comma-separated prefixes of the accounts that are never written to).
- `make live INSTANCE=<alias> LIVE_ENV=<envrun file>`: runs `live.yaml`. Each branch that claims the test
  incident reopens it first and restores the alert, owner and status afterwards, even when the branch fails.
  Needs the playbook reference catalog copy at `.cache/fsr_reference.db` (gitignored; a copy made with
  `fsrpb warmup`).
- `make setup PYFSR=<pyfsr checkout>`: installs the pyfsr checkout that carries `pyfsr.connector_live` (on the first
  setup, or after deleting `.venv/.installed`). The
  live targets stop with a message if it is missing.

The live record (`docs/live-record.json`) holds no timestamps, box names, object ids or secrets.

If the framework pin in `requirements-dev.txt` cannot be fetched from git (the pinned `fsrpb` line failed in our check), install the other requirements, then the framework package from a local checkout: `uv pip install --python .venv/bin/python <framework-checkout>/packaging/fsr_playbooks`.
