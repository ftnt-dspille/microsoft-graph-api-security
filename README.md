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
6. Offline tests: `python3 -m venv .venv`, `uv pip install --python .venv/bin/python -r requirements-dev.txt`,
   then `.venv/bin/python -m pytest -q`. The suite runs against a loopback Graph fake and checks models,
   mocks and playbooks, without a tenant.
7. Live runs: `tools/capture_graph_security.py` captures fixtures through the installed connector;
   `tools/live_sweep.py` runs the operations and records results in `docs/live-record.json`. The
   playbook "Triage Graph Security Incident" has five branches; `docs/scenarios.md` lists them.
8. Known limits. The "hunt failed" and "incident not found" branches recorded `finished with error` and
   need a re-record with step detail before they are trusted. `add_alert_comment` and the 4.0.x changes have
   no live run on record. Advanced hunting over device tables returned "Failed to resolve table" in the lab
   (see the microsoft-365-defender README for the licence note).

If the framework pin in `requirements-dev.txt` cannot be fetched from git (the pinned `fsrpb` line failed in our check), install the other requirements, then the framework package from a local checkout: `uv pip install --python .venv/bin/python <framework-checkout>/packaging/fsr_playbooks`.
