"""Offline tests for the typed models and mock fixtures of
microsoft-graph-api-security.

- every registered op has an output model and a mock fixture;
- every fixture validates through its model and round-trips exactly;
- shared Graph error envelopes validate through the error models;
- every model carries its provenance line and does not claim live
  verification before a capture has been promoted.

No network and no tenant: this suite runs on any checkout.
"""
from __future__ import annotations

import inspect
from pathlib import Path

import pytest
from pydantic import BaseModel

from typed import graph_common as gc
from typed import microsoft_graph_api_security as sec
from typed.microsoft_graph_api_security import (
    OPERATION_MODELS,
    AdvancedHuntingResult,
    MicrosoftGraphApiSecurityConfig,
    MutationNoContentResult,
)
from typed.graph_common import (
    AadstsTokenError,
    GraphErrorEnvelope,
    TokenResponseErrorText,
    extract_error_body,
    parse_graph_connector_error,
)
from mocks import ERROR_FIXTURES, MOCK_FIXTURES, load_error_fixture, load_mock

REPO_ROOT = Path(__file__).resolve().parents[1]
OPS = {
    "get_security_incidents",
    "get_security_alerts",
    "get_security_alert",
    "update_security_incident",
    "run_advanced_hunting",
}


def test_registry_covers_the_five_registered_ops() -> None:
    assert set(OPERATION_MODELS) == OPS
    assert set(MOCK_FIXTURES) == OPS


@pytest.mark.parametrize("op", sorted(OPS))
def test_fixture_validates_and_roundtrips(op: str) -> None:
    fixture = load_mock(op)
    model = OPERATION_MODELS[op]
    parsed = model.model_validate(fixture)
    assert parsed.model_dump(by_alias=True, exclude_unset=True) == fixture


def test_no_fixture_carries_a_mock_envelope() -> None:
    # a top-level `data` key would flip the fixture into the envelope shape
    for op in OPS:
        fixture = load_mock(op)
        if isinstance(fixture, dict):
            assert "data" not in fixture, f"{op} carries a data envelope"


def test_update_incident_mock_is_the_204_true_quirk() -> None:
    fixture = load_mock("update_security_incident")
    assert fixture is True
    parsed = MutationNoContentResult.model_validate(fixture)
    assert parsed.root is True


def test_advanced_hunting_schema_and_rows() -> None:
    result = AdvancedHuntingResult.model_validate(load_mock("run_advanced_hunting"))
    assert [c.name for c in result.schema_] == [
        "Timestamp", "DeviceName", "InitiatingProcessAccountName"]
    assert result.results[0]["DeviceName"].endswith(".contoso.example")


def test_incident_page_keeps_alerts_as_dicts() -> None:
    page = sec.IncidentsPage.model_validate(load_mock("get_security_incidents"))
    assert page.value and page.value[0].id


@pytest.mark.parametrize("key", sorted(ERROR_FIXTURES))
def test_error_fixture_validates(key: str) -> None:
    fixture = load_error_fixture(key)
    model = AadstsTokenError if key.startswith("aadsts-") else GraphErrorEnvelope
    parsed = model.model_validate(fixture)
    assert parsed.model_dump(by_alias=True, exclude_unset=True) == fixture


def test_throttling_error_carries_graph_code() -> None:
    body = GraphErrorEnvelope.model_validate(load_error_fixture("graph-429-throttled"))
    assert body.error.code == "TooManyRequests"


def test_connector_error_text_parsers() -> None:
    parsed = parse_graph_connector_error(
        "Microsoft Graph Error | Status=403 | Code=Forbidden "
        "| Message=Insufficient privileges to complete the operation.")
    assert parsed is not None
    assert parsed.status == 403 and parsed.code == "Forbidden"

    token = TokenResponseErrorText.parse(
        "Response 401: Unauthorized \n Error Message: AADSTS7000215: "
        "Invalid client secret provided.")
    assert token is not None
    assert token.status == 401 and "7000215" in token.error_message

    assert parse_graph_connector_error("not a connector error") is None
    assert extract_error_body("no json here") is None


def test_sec_config_uses_tenant_id_and_no_api_version() -> None:
    config = MicrosoftGraphApiSecurityConfig.model_validate({
        "auth_type": "Without a User - Application Permission",
        "tenant_id": "00000000-0000-0000-0000-000000000000",
        "client_id": "00000000-0000-0000-0000-000000000aaa",
        "client_secret": "<your-client-secret>",
    })
    assert config.tenant_id and config.resource == "https://graph.microsoft.com"
    assert config.verify_ssl is True
    assert "api_version" not in MicrosoftGraphApiSecurityConfig.model_fields
    with pytest.raises(Exception):
        MicrosoftGraphApiSecurityConfig.model_validate({"tenant": "x", "client_id": "y"})


def test_delegated_branch_validates() -> None:
    config = MicrosoftGraphApiSecurityConfig.model_validate({
        "auth_type": "On behalf of User - Delegated Permission",
        "tenant_id": "00000000-0000-0000-0000-000000000000",
        "client_id": "00000000-0000-0000-0000-000000000aaa",
        "client_secret": "<your-client-secret>",
        "code": "<auth-code>",
        "redirect_url": "https://fortisoar.example.com/callback",
    })
    assert config.code and config.redirect_url


def _public_models(module) -> list[type[BaseModel]]:
    out = []
    for name, obj in vars(module).items():
        if name.startswith("_") or not inspect.isclass(obj):
            continue
        if not issubclass(obj, BaseModel) or obj.__module__ != module.__name__:
            continue
        if "[" in obj.__name__:
            continue  # parametrized alias; the base model carries the doc
        out.append(obj)
    return out


@pytest.mark.parametrize("module", [gc, sec])
def test_every_model_cites_provenance_pending_live_capture(module) -> None:
    models = _public_models(module)
    assert models, module.__name__
    for model in models:
        doc = " ".join((model.__doc__ or "").split())
        assert "Provenance:" in doc, f"{model.__name__} lacks a provenance line"
        assert "live-capture pending" in doc, (
            f"{model.__name__} must not claim live verification before a capture is promoted")
        assert "live-verified" not in doc.lower(), model.__name__


def test_fixture_files_exist_and_are_valid_json() -> None:
    import json

    mocks_dir = REPO_ROOT / "mocks"
    for rel in list(ERROR_FIXTURES.values()) + list(MOCK_FIXTURES.values()):
        path = mocks_dir / rel
        assert path.exists(), rel
        json.loads(path.read_text())
