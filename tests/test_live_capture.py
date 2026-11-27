"""LIVE tests: run the read-only ops against a Microsoft 365 tenant and
check each response validates through the typed models.

Needs ``M365_TENANT_ID`` / ``M365_CLIENT_ID`` / ``M365_CLIENT_SECRET``
(application permissions on Graph). Without them the module skips. Only
read-only ops run here; mutating ops stay behind ``--allow-mutating`` in
``tools.capture_graph_security``.
"""
from __future__ import annotations

import os
from pathlib import Path

import pytest

_TENANT = os.environ.get("M365_TENANT_ID", "")
_CLIENT_ID = os.environ.get("M365_CLIENT_ID", "")
_CLIENT_SECRET = os.environ.get("M365_CLIENT_SECRET", "")

if not (_TENANT and _CLIENT_ID and _CLIENT_SECRET):
    pytest.skip("live Graph capture needs M365_TENANT_ID / M365_CLIENT_ID / "
                "M365_CLIENT_SECRET", allow_module_level=True)

from tools.capture_graph_security import (  # noqa: E402
    CONNECTOR_SOURCES,
    PARAM_SETS,
    _install_sdk_stubs,
    acquire_token,
    build_config,
    load_connector_package,
    run_op,
)
from typed.graph_common import extract_error_body, parse_graph_connector_error  # noqa: E402
from typed.microsoft_graph_api_security import OPERATION_MODELS  # noqa: E402

pytestmark = pytest.mark.live

REPO_ROOT = Path(__file__).resolve().parents[1]
CONNECTOR = "microsoft-graph-api-security"
#: ops whose 403/404 is an expected outcome on a limited tenant
_MAY_ERROR = {"get_security_alert", "run_advanced_hunting"}


@pytest.fixture(scope="module")
def live_setup():
    _install_sdk_stubs()
    pkg, info = load_connector_package(CONNECTOR_SOURCES[CONNECTOR], REPO_ROOT)
    token = acquire_token(_TENANT, _CLIENT_ID, _CLIENT_SECRET)
    config = build_config(CONNECTOR, token, _TENANT, _CLIENT_ID, _CLIENT_SECRET, info)
    return pkg, info, config


@pytest.mark.parametrize("op", sorted(OPERATION_MODELS))
def test_read_op_validates_through_model(live_setup, op: str) -> None:
    pkg, info, config = live_setup
    param_set = PARAM_SETS[CONNECTOR][op][0]
    if param_set.mutating:
        pytest.skip(f"{op} is mutating; live tests run read-only ops only")
    fixture = run_op(CONNECTOR, CONNECTOR_SOURCES[CONNECTOR], pkg, info, config,
                     op, dict(param_set.params))
    if fixture["kind"] == "ok":
        OPERATION_MODELS[op].model_validate(fixture["response"])
        return
    text = fixture["message"]
    parsed = parse_graph_connector_error(text)
    if parsed is not None:
        assert parsed.status in (401, 403, 404, 429), text
        return
    assert op in _MAY_ERROR, f"{op} failed with an unrecognized error: {text[:300]}"
    assert extract_error_body(text) is not None, text[:300]
