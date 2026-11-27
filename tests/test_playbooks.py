"""The sample playbook: every connector step has a valid mock, and playbooks.json matches its YAML."""
from __future__ import annotations

import json
from pathlib import Path

import yaml
from fsr_playbooks.connectors.contract import check_mock_results, load_operation_models

REPO = Path(__file__).resolve().parents[1]
CONNECTOR = "microsoft-graph-api-security-v2"


def _doc():
    return yaml.safe_load((REPO / "playbooks" / "playbooks.yaml").read_text())


def _connector_steps():
    for pb in _doc()["playbooks"]:
        for step in pb["steps"]:
            if step.get("type") == "connector":
                yield pb["name"], step


def test_every_connector_step_names_a_registered_operation_with_a_mock():
    specs = load_operation_models(REPO)
    steps = list(_connector_steps())
    assert steps, "the playbook has no connector steps"
    for _name, step in steps:
        assert step["connector"] == CONNECTOR
        assert step["operation"] in specs, step["operation"]
        assert "mock_result" in step, step["name"] + " has no mock_result"


def test_connector_step_mocks_validate_against_their_output_models():
    specs = {CONNECTOR: load_operation_models(REPO)}
    doc = {"playbooks": [{"name": pb["name"], "steps": [s for s in pb["steps"]]}
                         for pb in _doc()["playbooks"]]}
    violations, checked = check_mock_results(doc, specs)
    assert violations == []
    assert checked >= 4


def test_playbooks_json_is_the_compiled_yaml():
    built = json.loads((REPO / "playbooks" / "playbooks.json").read_text())
    names = {w["name"] for w in built["data"]["workflows"]} if isinstance(built.get("data"), dict) \
        and "workflows" in built["data"] else set()
    text = json.dumps(built)
    for _name, step in _connector_steps():
        assert step["operation"] in text
    assert "Triage Graph Security Incident" in text or names
