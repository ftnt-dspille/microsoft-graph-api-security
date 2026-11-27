"""The fsr-playbooks models contract, checked against this repo.

``load_operation_models`` must load all five operations from the repo's
``typed`` package, and every mock fixture must validate through its op's
output model, as ``check_mock_results`` checks a playbook's connector steps.
"""
from __future__ import annotations

import copy
from pathlib import Path

from fsr_playbooks.connectors.contract import (
    OperationSpec,
    check_mock_results,
    load_operation_models,
)

from mocks import MOCK_FIXTURES, load_mock

REPO_ROOT = Path(__file__).resolve().parents[1]
CONNECTOR = "microsoft-graph-api-security"


def _specs() -> dict[str, OperationSpec]:
    return load_operation_models(REPO_ROOT)


def _doc(data_by_op: dict[str, object]) -> dict:
    steps = [
        {
            "type": "connector",
            "name": op,
            "connector": CONNECTOR,
            "operation": op,
            "mock_result": {"operation": op, "data": data},
        }
        for op, data in data_by_op.items()
    ]
    return {"playbooks": [{"name": "contract-check", "steps": steps}]}


def test_contract_loads_all_five_operations() -> None:
    specs = _specs()
    assert set(specs) == set(MOCK_FIXTURES) == {
        "get_security_incidents", "get_security_alerts", "get_security_alert",
        "update_security_incident", "run_advanced_hunting",
    }
    for op, spec in specs.items():
        assert isinstance(spec, OperationSpec)
        assert spec.input is None, op
        assert spec.output is not None, op


def test_every_mock_file_validates_against_its_output_model() -> None:
    specs = {CONNECTOR: _specs()}
    data = {op: load_mock(op) for op in MOCK_FIXTURES}
    violations, checked = check_mock_results(_doc(data), specs)
    assert violations == []
    assert checked == len(MOCK_FIXTURES) == 5


def test_a_broken_mock_is_reported() -> None:
    specs = {CONNECTOR: _specs()}
    bad = copy.deepcopy(load_mock("get_security_alert"))
    bad["id"] = ["not", "a", "string"]
    violations, checked = check_mock_results(
        _doc({"get_security_alert": bad}), specs)
    assert checked == 1
    assert len(violations) == 1
    assert violations[0].operation == "get_security_alert"
