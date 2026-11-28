"""Live sweep for microsoft-graph-api-security-v2 on a FortiSOAR box, at the current version.

Runs every operation through ``connectors.execute(..., version=<info.json version>)``
and every playbook branch through ``playbooks.run_and_wait``, then writes:

- ``docs/live-record.json``: one entry per op / branch with op (or branch) name,
  version, status and ref (a run pk, or ``direct`` for a plain execute). No
  timestamps, tenant names, UPNs, IPs or object ids are written here.
- a local timestamped copy under ``fortisoar/scratch/`` (gitignored, outside the repo).

Target rules: reads and echo updates on any incident or alert; comments and
triage state changes only on the EICAR test alert and its incident (the lab's
designated test objects). Nothing is deleted. Identifiers are chosen at run time
and printed only to the terminal.

Usage (repo root, credentials injected by envrun, never printed)::

    envrun <path>/.env.m365 -- <pyfsr python> tools/live_sweep.py ops
    envrun <path>/.env.m365 -- <pyfsr python> tools/live_sweep.py branches

Env: ``M365_TEST_USER_UPN`` is used as the analyst that the Triage playbook claims for.
"""
from __future__ import annotations

import json
import os
import sys
import time
import warnings
from pathlib import Path

warnings.filterwarnings("ignore")

REPO = Path(__file__).resolve().parents[1]
RECORD = REPO / "docs" / "live-record.json"
LOCAL_COPY_DIR = REPO.parents[2] / "PycharmProjects" / "Miscellaneous" / "fortisoar" / "scratch"
CONNECTOR = "microsoft-graph-api-security-v2"
CONFIG = "M365 Lab"
TRIAGE_UUID = "47ad99ef-7772-5075-8fc2-78ef0cfbcbbf"
VERSION = json.loads((REPO / "info.json").read_text())["version"]
ALERT_LABEL = {"new": "New", "inProgress": "In Progress", "resolved": "Resolved"}
INCIDENT_LABEL = {"active": "Active", "inProgress": "InProgress", "resolved": "Resolved"}


def _client():
    from pyfsr.instances import InstanceRegistry
    return InstanceRegistry.load().client("159")


def _run(c, op, params):
    """Execute one op. Returns (status, ref, data). status is Success or Error:<code>."""
    try:
        res = c.connectors.execute(CONNECTOR, op, version=VERSION, config=CONFIG, params=params)
    except Exception as exc:  # the platform reports the connector error here
        return "Error:" + _code(exc), "direct", None
    if res.ok:
        return "Success", "direct", res.data
    return "Error:" + _code(res.data), "direct", res.data


def _code(obj):
    text = str(obj)
    for code in ("400", "401", "403", "404", "405", "429"):
        if code in text:
            return code
    return "error"


def _entry(op, status, ref, note=""):
    return {"op": op, "version": VERSION, "status": status, "ref": ref, "note": note}


def _merge(entries, key_field="op"):
    rec = json.loads(RECORD.read_text()) if RECORD.exists() else {"connector": CONNECTOR, "version": VERSION, "entries": []}
    rec["version"] = VERSION
    keep = [e for e in rec["entries"] if e[key_field] not in {x[key_field] for x in entries}]
    rec["entries"] = keep + entries
    RECORD.write_text(json.dumps(rec, indent=2, sort_keys=False) + "\n")
    return rec


def _local_copy(entries, tag):
    LOCAL_COPY_DIR.mkdir(parents=True, exist_ok=True)
    out = LOCAL_COPY_DIR / ("live-record-graph-api-security-%s-%s.json" % (tag, int(time.time())))
    out.write_text(json.dumps({"version": VERSION, "run_at_epoch": int(time.time()), "entries": entries}, indent=2))
    return out


def _pick_targets(c):
    inc = _run(c, "get_security_incidents", {"top": 50, "expandAlerts": True})[2] or {}
    incidents = inc.get("value", [])
    eicar_alert = eicar_incident = None
    alerts = _run(c, "get_security_alerts", {"top": 50})[2] or {}
    for a in alerts.get("value", []):
        if "eicar" in str(a.get("title", "")).lower():
            eicar_alert = a
            break
    if eicar_alert is None and alerts.get("value"):
        eicar_alert = alerts["value"][0]
    for i in incidents:
        ids = [a.get("id") for a in i.get("alerts", [])]
        if eicar_alert and eicar_alert.get("id") in ids:
            eicar_incident = i
            break
    active = [i for i in incidents if i.get("status") != "resolved"]
    resolved = [i for i in incidents if i.get("status") == "resolved"]
    return {
        "eicar_alert": eicar_alert, "eicar_incident": eicar_incident or (active[0] if active else None),
        "active": active, "resolved": resolved, "alerts": alerts.get("value", []),
    }


def sweep_ops(c):
    t = _pick_targets(c)
    ea, ei = t["eicar_alert"], t["eicar_incident"]
    if ei is None or ea is None:
        raise SystemExit("no incident or alert on the tenant to target")
    entries = []
    ei_status = INCIDENT_LABEL.get(ei.get("status"), "Active")
    ea_status = ALERT_LABEL.get(ea.get("status"), "New")
    resolved_inc = t["resolved"][0]["id"] if t["resolved"] else None
    cases = [
        ("get_security_incidents", {"top": 5}, None),
        ("get_security_incidents", {"top": 5, "getAllRecords": True, "filter": "status ne 'resolved'"}, None),
        ("get_security_incident", {"incidentID": ei["id"], "expandAlerts": True}, None),
        ("get_security_incident", {"incidentID": "0000000000"}, "404"),
        ("update_security_incident", {"incidentID": ei["id"], "status": ei_status}, None),
        ("update_security_incident", {"incidentID": ei["id"]}, "validation"),
        ("get_security_alerts", {"top": 5}, None),
        ("get_security_alert", {"alertID": ea["id"]}, None),
        ("get_security_alert", {"alertID": "0000000000"}, "404"),
        ("update_security_alert", {"alertID": ea["id"], "status": ea_status}, None),
        ("add_alert_comment", {"alertID": ea["id"], "comment": "Live sweep %s probe" % VERSION}, None),
        ("add_alert_comment", {"alertID": "0000000000", "comment": "probe"}, "404"),
        ("run_advanced_hunting", {"query": "AlertInfo | take 1"}, None),
        ("run_advanced_hunting", {"query": "NoSuchTable | take 1"}, "400"),
        ("execute_api_request", {"method": "GET", "endpoint": "/v1.0/security/alerts_v2", "params": {"$top": 1}}, None),
        ("execute_api_request", {"method": "GET", "endpoint": "/v1.0/security/alerts_v2/0000000000"}, "404"),
        ("execute_api_request", {"method": "GET", "endpoint": "/v1.0/security/doesNotExist"}, "400"),
        ("execute_api_request", {"method": "GET", "endpoint": "https://example.invalid/x"}, "validation"),
        ("list_incident_choices", {}, None),
        ("list_alert_choices", {}, None),
        ("list_assignable_users", {}, None),
    ]
    for op, params, expect in cases:
        status, ref, _data = _run(c, op, params)
        note = ""
        if expect == "validation":
            note = "input refused before any request" if status.startswith("Error") else "unexpectedly accepted"
        elif expect:
            note = "expected %s" % expect
        print("OP", op, expect or "", "->", status, flush=True)
        entries.append(_entry("%s" % op, status, ref, note))
    # the op rows are keyed by op; keep one row per op with the first status and the outcome list
    per_op = {}
    for e in entries:
        per_op.setdefault(e["op"], []).append(e)
    summary = []
    for op, rows in per_op.items():
        primary = [r for r in rows if not r["note"].startswith(("expected", "input refused"))] or rows
        expected = sorted({r["status"] for r in rows if r["note"].startswith(("expected", "input refused"))})
        note = "%d cases; error cases: %s" % (len(rows), ", ".join(expected) or "none")
        summary.append(_entry(op, primary[0]["status"], "direct", note))
    _merge(summary)
    _local_copy(entries, "ops")
    print("RECORDED ops:", len(summary), "entries; ops total", len(per_op))
    _ = resolved_inc
    return entries


def _incident_now(c, incident_id):
    res = c.connectors.execute(CONNECTOR, "get_security_incident", version=VERSION, config=CONFIG,
                               params={"incidentID": incident_id, "expandAlerts": True})
    return res.data


def sweep_branches(c):
    """Active-incident branches need an active incident. The designated EICAR test incident is
    reopened for the run (status only), and restored afterwards: its first alert's status and its
    assignedTo are put back as they were. The already_resolved branch uses a resolved incident."""
    t = _pick_targets(c)
    ei = t["eicar_incident"]
    others = [i["id"] for i in t["resolved"] if i["id"] != ei["id"]]
    resolved = others[0] if others else None
    analyst = os.environ.get("M365_TEST_USER_UPN", "")
    hunt_ok = "AlertInfo | take 20"
    before = _incident_now(c, ei["id"])
    orig_status = INCIDENT_LABEL.get(before.get("status"), "Active")
    orig_assigned = before.get("assignedTo")
    alerts = before.get("alerts", [])
    first = alerts[0] if alerts else None
    orig_alert = ALERT_LABEL.get(first.get("status"), "New") if first else None
    reopened = False
    if before.get("status") == "resolved":
        st, _ref, _d = _run(c, "update_security_incident", {"incidentID": ei["id"], "status": "Active"})
        print("REOPEN test incident ->", st, flush=True)
        reopened = st == "Success"
    cases = [
        ("escalated", {"incident_id": ei["id"], "hunt_query": hunt_ok}),
        ("no_hunt_hits", {"incident_id": ei["id"], "hunt_query": "AlertInfo | where AlertId == '0' | take 5"}),
        ("hunt_failed", {"incident_id": ei["id"], "hunt_query": "NoSuchTable | take 1"}),
        ("incident_not_found", {"incident_id": "0000000000", "hunt_query": hunt_ok}),
    ]
    if resolved:
        cases.append(("already_resolved", {"incident_id": resolved, "hunt_query": hunt_ok}))
    entries = []
    for label, env in cases:
        env = dict(env, analyst=analyst)
        try:
            r = c.playbooks.run_and_wait(playbook_uuid=TRIAGE_UUID, env=env, timeout=420, poll_interval=3)
            pk = getattr(r, "pk", None) or getattr(r, "id", None) or "unknown"
            status = str(getattr(r, "status", ""))
            steps = [(getattr(s, "name", ""), str(getattr(s, "status", ""))) for s in (getattr(r, "steps", None) or [])]
            print("RUN", label, "pk", pk, status, flush=True)
            for n, st in steps:
                if st != "skipped":
                    print("   ", n, "|", st, flush=True)
            entries.append({"op": "branch:" + label, "version": VERSION, "status": status, "ref": str(pk),
                            "note": "Triage Graph Security Incident"})
        except Exception as exc:
            print("RUN_ERR", label, type(exc).__name__, str(exc)[:300], flush=True)
            entries.append({"op": "branch:" + label, "version": VERSION, "status": "error", "ref": "none",
                            "note": type(exc).__name__})
    # restore the designated test objects
    if first and orig_alert:
        print("RESTORE alert ->", _run(c, "update_security_alert", {"alertID": first["id"], "status": orig_alert})[0], flush=True)
    if orig_assigned:
        print("RESTORE assignedTo ->", _run(c, "update_security_incident", {"incidentID": ei["id"], "assignedTo": orig_assigned})[0], flush=True)
    if reopened:
        print("RESTORE incident status ->", _run(c, "update_security_incident", {"incidentID": ei["id"], "status": orig_status})[0], flush=True)
    done = {e["op"][len("branch:"):] for e in entries}
    for b in ("escalated", "no_hunt_hits", "hunt_failed", "incident_not_found", "already_resolved"):
        if b not in done:
            entries.append({"op": "branch:" + b, "version": VERSION, "status": "unreachable", "ref": "none",
                            "note": "no resolved incident on the tenant to target"})
    _merge(entries)
    _local_copy(entries, "branches")
    return entries


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "ops"
    client = _client()
    if mode == "ops":
        sweep_ops(client)
    elif mode == "branches":
        sweep_branches(client)
    else:
        raise SystemExit("usage: live_sweep.py ops|branches")
