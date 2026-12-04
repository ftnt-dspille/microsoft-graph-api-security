#!/usr/bin/env python3
"""Seed the Graph Security live test: resolve the designated EICAR test incident and alert, the first alert of
that incident, a resolved incident for the already-resolved branch, and the original state the branches restore.

Writes scratch/seed.json (gitignored) for the live harness. The file holds tenant object IDs and names, so it
never goes into tracked files. The seed is read-only: it changes nothing on the tenant. Re-running it refreshes
the IDs, but it keeps the original state it already recorded (the "eicar_orig_*" keys), so a run that stopped
mid-branch cannot record a reopened incident as the original. Delete scratch/seed.json to capture them again.

Usage (through make, which loads the app credentials with envrun):
    make seed INSTANCE=<pyfsr-alias> LIVE_ENV=<envrun file>

Environment:
    PYFSR_INSTANCE / --instance         box alias (required; no default)
    M365_TEST_USER_UPN                  analyst the triage playbook claims the incident for (the live run passes it)
    GRAPH_SECURITY_PROTECTED_PREFIXES   comma-separated UPN prefixes that are never written to (required)
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SEED = REPO / "scratch" / "seed.json"
CONN = "microsoft-graph-api-security-v2"
CONFIG = "M365 Lab"
ALERT_LABEL = {"new": "New", "inProgress": "In Progress", "resolved": "Resolved"}
INCIDENT_LABEL = {"active": "Active", "inProgress": "InProgress", "resolved": "Resolved"}
ORIGINAL_KEYS = ("eicar_orig_incident_id", "eicar_orig_incident_status", "eicar_orig_assigned_to",
                 "eicar_orig_first_alert_id", "eicar_orig_first_alert_status",
                 "eicar_orig_alert_assigned_to")


def _data(client, op: str, params: dict):
    version = client.connectors.resolve_version(CONN)
    out = client.connectors.execute(CONN, op, version=version, config=CONFIG, params=params)
    status = getattr(out, "status", None)
    if str(status or "Success").lower() != "success":
        raise SystemExit("seed refused: %s returned %s" % (op, getattr(out, "message", None) or status))
    return getattr(out, "data", out) or {}


def _refused(reason: str) -> int:
    print("seed refused: " + reason, file=sys.stderr)
    return 2


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--instance", default=os.environ.get("PYFSR_INSTANCE", ""))
    args = ap.parse_args(argv)
    if not args.instance:
        ap.error("needs --instance or PYFSR_INSTANCE (no default box)")

    protected = [p.strip().lower() for p in os.environ.get("GRAPH_SECURITY_PROTECTED_PREFIXES", "").split(",")
                 if p.strip()]
    if not protected:
        print("seed: set GRAPH_SECURITY_PROTECTED_PREFIXES to the protected account prefixes", file=sys.stderr)
        return 2
    analyst = os.environ.get("M365_TEST_USER_UPN", "")
    if not analyst:
        print("seed: set M365_TEST_USER_UPN (the analyst the playbook claims for)", file=sys.stderr)
        return 2
    if any(analyst.lower().startswith(p) for p in protected):
        return _refused("the analyst account is a protected prefix")

    from pyfsr.instances import InstanceRegistry

    client = InstanceRegistry.load().client(args.instance)

    # The designated test alert: the EICAR alert, else the first alert on the tenant (the sweep's rule).
    alerts = _data(client, "get_security_alerts", {"top": 50}).get("value", [])
    eicar = next((a for a in alerts if "eicar" in str(a.get("title", "")).lower()), None)
    eicar = eicar or (alerts[0] if alerts else None)
    if eicar is None:
        print("seed: no security alert on the tenant to target", file=sys.stderr)
        return 1

    incidents = _data(client, "get_security_incidents", {"top": 50, "expandAlerts": True}).get("value", [])
    inc = next((i for i in incidents if eicar["id"] in [a.get("id") for a in i.get("alerts", [])]), None)
    inc = inc or next((i for i in incidents if i.get("status") != "resolved"), None)
    if inc is None:
        print("seed: no incident on the tenant to target", file=sys.stderr)
        return 1
    full = _data(client, "get_security_incident", {"incidentID": inc["id"], "expandAlerts": True})
    first = (full.get("alerts") or [{}])[0]
    resolved = next((i for i in incidents if i.get("status") == "resolved" and i.get("id") != inc["id"]), None)

    seed = json.loads(SEED.read_text(encoding="utf-8")) if SEED.is_file() else {}
    # Original state is written once per incident: a later seed never overwrites it with a mid-run value.
    if seed.get("eicar_orig_incident_id") != inc["id"]:
        seed.update({
            "eicar_orig_incident_id": inc["id"],
            "eicar_orig_incident_status": INCIDENT_LABEL.get(full.get("status"), "Active"),
            "eicar_orig_assigned_to": full.get("assignedTo") or "",
            "eicar_orig_first_alert_id": first.get("id", ""),
            "eicar_orig_first_alert_status": ALERT_LABEL.get(first.get("status"), "New") if first else "",
            "eicar_orig_alert_assigned_to": (first.get("assignedTo") if first else None) or "",
        })
    # The 4.0.5 ack-loop branches also restore the alert's own owner; backfill the key
    # for seeds recorded before it existed (same original incident and first alert).
    if not seed.get("eicar_orig_alert_assigned_to") and first.get("id") == seed.get("eicar_orig_first_alert_id"):
        seed["eicar_orig_alert_assigned_to"] = (first.get("assignedTo") or "")

    seed.update({
        "eicar_alert_id": eicar["id"],
        "eicar_alert_status": ALERT_LABEL.get(eicar.get("status"), "New"),
        "eicar_incident_id": inc["id"],
        "eicar_incident_status": INCIDENT_LABEL.get(full.get("status"), "Active"),
        "eicar_first_alert_id": first.get("id", ""),
        "eicar_first_alert_status": ALERT_LABEL.get(first.get("status"), "New") if first else "",
        "resolved_incident_id": resolved["id"] if resolved else "",
    })
    SEED.parent.mkdir(parents=True, exist_ok=True)
    SEED.write_text(json.dumps(seed, indent=2) + "\n", encoding="utf-8")
    missing = [k for k in ORIGINAL_KEYS + ("eicar_alert_id", "eicar_incident_id") if not seed.get(k)]
    print("seeded %s (EICAR alert and incident, first alert, resolved incident: %s)" % (
        SEED, "found" if resolved else "none on the tenant"))
    if missing:
        print("seed: empty values: " + ", ".join(missing), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
