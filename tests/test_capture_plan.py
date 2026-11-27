"""Capture driver: static gating of the param sets, plus an offline load of
the repo's connector runtime (SDK stubs, no network)."""
from __future__ import annotations

from pathlib import Path

from tools.capture_graph_security import (
    CONNECTOR_SOURCES,
    MUTATING_VERBS,
    PARAM_SETS,
    SENTINEL_ID,
    _install_sdk_stubs,
    load_connector_package,
)

from typed.microsoft_graph_api_security import OPERATION_MODELS

REPO_ROOT = Path(__file__).resolve().parents[1]
CONNECTOR = "microsoft-graph-api-security"
_ID_PARAMS = {"alertID", "incidentID"}


def test_param_sets_cover_every_registered_op() -> None:
    assert set(PARAM_SETS[CONNECTOR]) == set(OPERATION_MODELS)


def test_mutating_ops_are_flagged_and_sentinel_defaulted() -> None:
    for op, sets in PARAM_SETS[CONNECTOR].items():
        flagged = {ps.mutating for ps in sets}
        if op in MUTATING_VERBS:
            assert flagged == {True}, op
            for ps in sets:
                for key, value in ps.params.items():
                    if key in _ID_PARAMS:
                        assert value == SENTINEL_ID, f"{op}.{key} must default to the sentinel"
        else:
            assert flagged == {False}, f"{op} is read-only but flagged mutating"


def test_connector_runtime_loads_offline_with_all_five_ops() -> None:
    _install_sdk_stubs()
    pkg, info = load_connector_package(CONNECTOR_SOURCES[CONNECTOR], REPO_ROOT)
    assert info["version"] == "1.0.0"
    assert set(pkg.operations.operations) == set(OPERATION_MODELS)
    # the fork's update_security_alert function is not a registered op
    assert "update_security_alert" not in pkg.operations.operations
