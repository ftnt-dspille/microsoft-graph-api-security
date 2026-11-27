# microsoft-graph-api-security-v2: sample playbooks

`playbooks/playbooks.yaml` (compiled to `playbooks/playbooks.json` by
`playbooks/build.py`) ships one use-case playbook, **Triage Graph Security
Incident**. It reads an incident with its alerts, claims it, runs an advanced
hunting query through Graph v1.0, and escalates the first alert when the hunt
returns rows. Its five branches (incident not found, already resolved,
escalated, no hunt hits, hunt failed) are each selected by the inputs
`incident_id` and `hunt_query`; the YAML header lists the input values that
reach each one.

Every connector step carries a `mock_result` drawn from the sanitised live
captures in `mocks/`, so the playbook also runs offline.
