"""The connector entry point routes each execute call to its operation and runs the health check."""
from __future__ import annotations

import pytest

from conftest import ConnectorError
from tools import sdk_stubs


def _entry():
    mod = sdk_stubs.module("connector")
    inst = mod.MicrosoftDefender()
    inst._info_json = {"name": "microsoft-graph-api-security-v2", "version": "4.0.1"}
    return inst


def test_execute_routes_a_named_operation_to_its_handler(fake, config):
    _entry().execute(config, "get_security_alerts", {"top": 2})
    assert fake.calls[-1]["url"].endswith("/v1.0/security/alerts_v2")
    assert fake.calls[-1]["params"] == {"$top": 2}


def test_execute_wraps_an_unknown_operation_lookup_failure(config, monkeypatch):
    inst = _entry()
    mod = sdk_stubs.module("connector")

    class Boom(dict):
        def get(self, key, default=None):
            raise KeyError(key)

    monkeypatch.setattr(mod, "operations", Boom())
    with pytest.raises(ConnectorError):
        inst.execute(config, "get_security_alerts", {})


def test_check_health_runs_one_incident_read(fake, config):
    _entry().check_health(config)
    incident_reads = [c for c in fake.calls if c["url"].endswith("/security/incidents")]
    assert incident_reads, "the health check reads one incident"
    assert incident_reads[-1]["params"]["$top"] == 1
