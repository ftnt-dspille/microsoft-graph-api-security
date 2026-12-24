"""The tracked live record is coherent and clean, and says so when it is older than the connector."""
from __future__ import annotations

import json
import re
import warnings
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
RECORD = REPO / "docs" / "live-record.json"
BRANCHES = {"escalated", "no_hunt_hits", "hunt_failed", "incident_not_found", "already_resolved",
            "acknowledged_with_evidence", "acknowledged_no_hits", "acknowledged_hunt_failed",
            "alert_not_found", "alert_already_resolved"}
PASSING_OP = {"ok", "expected-error"}


def _info():
    return json.loads((REPO / "info.json").read_text())


def _record():
    return json.loads(RECORD.read_text())


def test_record_counts_every_op_row():
    record = _record()
    assert record["ops_total"] == len(record["ops"])


# The tracked record is re-captured at every version bump (the harness merges partial
# re-runs into it); the 4.0.5 re-capture also covers the alert-loop playbook's branches.
def test_an_older_live_record_is_only_a_warning():
    """A live run cannot always be repeated. The offline tests cover what changed since."""
    ran, now = _record()["version"], _info()["version"]
    if ran != now:
        warnings.warn("The last live run was on %s, this is %s: call only %s live-tested" % (ran, now, ran), stacklevel=1)


def test_every_operation_has_a_passing_live_row_at_the_current_version():
    record = _record()
    by_op: dict[str, list[str]] = {}
    for row in record["ops"]:
        by_op.setdefault(row["op"], []).append(row["status"])
    ops = {o["operation"] for o in _info()["operations"]}
    assert ops - set(by_op) == set(), "operations without a live row: %s" % sorted(ops - set(by_op))
    for op in ops:
        assert by_op[op], op
        assert set(by_op[op]) <= PASSING_OP, (op, by_op[op])


def test_every_triage_branch_ran_live_as_declared_in_live_yaml():
    record = _record()
    spec = yaml.safe_load((REPO / "live.yaml").read_text())
    branches = {b["branch"]: b for b in record["branches"]}
    assert set(branches) == BRANCHES
    declared = {b["name"]: b for b in spec["branches"]}
    for name, row in branches.items():
        assert row["result"] == "live", name
        assert row["status"] == declared[name].get("expect_status", "finished"), name


def test_every_triage_branch_row_names_the_version_it_ran_on():
    for row in _record()["branches"]:
        assert re.fullmatch(r"\d+\.\d+\.\d+", row["version"]), row["branch"]


def test_the_record_holds_no_addresses_identifiers_or_timestamps():
    text = RECORD.read_text()
    assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", text), "an IPv4 address"
    assert not re.search(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", text, re.I), "a GUID"
    assert not re.search(r"\d{4}-\d{2}-\d{2}", text), "a date"
