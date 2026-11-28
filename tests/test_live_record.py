"""The live record covers every operation and every playbook branch at the current version."""
from __future__ import annotations

import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
RECORD = REPO / "docs" / "live-record.json"
BRANCHES = {"escalated", "no_hunt_hits", "hunt_failed", "incident_not_found", "already_resolved"}


def _info():
    return json.loads((REPO / "info.json").read_text())


def test_every_operation_has_a_live_record_at_the_current_version():
    record = json.loads(RECORD.read_text())
    version = _info()["version"]
    assert record["version"] == version
    by_op = {e["op"]: e for e in record["entries"] if not e["op"].startswith("branch:")}
    ops = {o["operation"] for o in _info()["operations"]}
    assert ops - set(by_op) == set(), "operations without a live record: %s" % sorted(ops - set(by_op))
    for op in ops:
        assert by_op[op]["version"] == version
        assert by_op[op]["status"] == "Success", op


def test_every_triage_branch_ran_live_on_the_current_version():
    record = json.loads(RECORD.read_text())
    version = _info()["version"]
    branches = {e["op"][len("branch:"):]: e for e in record["entries"] if e["op"].startswith("branch:")}
    assert set(branches) == BRANCHES
    for name, entry in branches.items():
        assert entry["version"] == version, name
        assert entry["ref"].isdigit() or entry["status"] == "unreachable", name
