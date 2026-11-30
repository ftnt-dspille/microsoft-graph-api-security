"""Offline behaviour of every operation, over the in-process Graph fake."""
from __future__ import annotations

import pytest

from conftest import ConnectorError
from fake_graph import FakeResponse
from mocks import load_error_fixture, load_mock


def _calls(fake, method):
    return [c for c in fake.calls if c["method"] == method]


# --- validation happens before any network call ------------------------------

@pytest.mark.parametrize("op,params", [
    ("get_security_incident", {"incidentID": "../alerts"}),
    ("get_security_alert", {"alertID": ""}),
    ("update_security_alert", {"alertID": "x", "status": "Closed"}),
    ("run_advanced_hunting", {"query": ""}),
    ("execute_api_request", {"method": "GET", "endpoint": "https://evil.example/v1.0/x"}),
    ("execute_api_request", {"method": "GET", "endpoint": "/v2.0/security"}),
    ("get_security_alerts", {"top": 0}),
    ("add_alert_comment", {"alertID": "../x", "comment": "hi"}),
    ("add_alert_comment", {"alertID": "a1", "comment": ""}),
])
def test_invalid_input_is_refused_before_any_request(fake, config, connector_info, ops, op, params):
    with pytest.raises(ConnectorError, match="Invalid input"):
        getattr(ops, op)(config, params, connector_info)
    assert fake.calls == [] and fake.token_calls == 0


def test_error_message_names_the_field_not_the_value(fake, config, connector_info, ops):
    with pytest.raises(ConnectorError) as err:
        ops.get_security_incident(config, {"incidentID": "evil/../../x"}, connector_info)
    assert "incidentID" in str(err.value) and "evil" not in str(err.value)


def test_blank_form_values_are_treated_as_unset(fake, config, connector_info, ops):
    ops.get_security_alerts(config, {"top": "", "skip": "", "filter": "", "getAllRecords": False},
                            connector_info)
    assert fake.calls[-1]["params"] in (None, {})


# --- incidents ----------------------------------------------------------------

def test_get_incidents_sends_filter_top_and_expand(fake, config, connector_info, ops):
    out = ops.get_security_incidents(config, {"top": 500, "filter": "status eq 'active'",
                                              "expandAlerts": True, "includeCount": True}, connector_info)
    call = fake.calls[-1]
    assert call["url"].endswith("/v1.0/security/incidents")
    assert call["params"]["$top"] == 50, "top is clamped to 50"
    assert call["params"]["$expand"] == "alerts" and call["params"]["$count"] == "true"
    assert call["headers"].get("ConsistencyLevel") == "eventual"
    assert out["value"][0]["displayName"]


def test_get_all_records_follows_nextlinks_and_strips_the_link(fake, config, connector_info, ops):
    out = ops.get_security_incidents(config, {"getAllRecords": True}, connector_info)
    assert len(out["value"]) == 2
    assert "@odata.nextLink" not in out
    assert len([c for c in fake.calls if "skiptoken" in c["url"]]) == 1


def test_paging_link_outside_graph_is_refused(fake, config, connector_info, ops, monkeypatch):
    first = load_mock("get_security_alerts")
    evil = {"value": [], "@odata.nextLink": "https://attacker.example/steal"}

    def hostile(self, method, url, **kw):
        fake.calls.append({"method": method, "url": url, "params": None, "json": None, "headers": {}})
        return FakeResponse(200, {**first, "@odata.nextLink": "https://attacker.example/steal"}) \
            if "alerts_v2" in url and "skiptoken" not in url else FakeResponse(200, evil)

    import requests
    monkeypatch.setattr(requests.Session, "request", hostile)
    with pytest.raises(ConnectorError, match="outside the Graph host"):
        ops.get_security_alerts(config, {"getAllRecords": True}, connector_info)
    assert not any("attacker.example" in c["url"] for c in fake.calls)


def test_get_incident_expands_alerts_by_default(fake, config, connector_info, ops):
    out = ops.get_security_incident(config, {"incidentID": "1"}, connector_info)
    assert fake.calls[-1]["params"] == {"$expand": "alerts"}
    assert out["alerts"], "the expanded alerts come back with the incident"


def test_update_incident_maps_values_and_sends_patch(fake, config, connector_info, ops):
    out = ops.update_security_incident(config, {
        "incidentID": "1", "status": "InProgress", "classification": "True Positive",
        "determination": "Malware", "customTags": "alpha, beta,", "resolvingComment": "closed"},
        connector_info)
    call = fake.calls[-1]
    assert call["method"] == "PATCH"
    assert call["json"] == {"status": "inProgress", "classification": "truePositive",
                            "determination": "malware", "customTags": ["alpha", "beta"],
                            "resolvingComment": "closed"}
    assert out  # 200 with the incident body in the fixture


def test_update_incident_with_nothing_to_change_is_refused(fake, config, connector_info, ops):
    with pytest.raises(ConnectorError, match="Nothing to update"):
        ops.update_security_incident(config, {"incidentID": "1"}, connector_info)
    assert fake.calls == []


# --- alerts -------------------------------------------------------------------

def test_get_alert_and_list_alerts_hit_v1_alerts_v2(fake, config, connector_info, ops):
    ops.get_security_alert(config, {"alertID": "da7_1"}, connector_info)
    assert fake.calls[-1]["url"].endswith("/v1.0/security/alerts_v2/da7_1")
    ops.get_security_alerts(config, {"top": 2, "filter": "severity eq 'high'"}, connector_info)
    assert fake.calls[-1]["url"].endswith("/v1.0/security/alerts_v2")
    assert fake.calls[-1]["params"] == {"$top": 2, "$filter": "severity eq 'high'"}


def test_update_alert_maps_status_and_classification(fake, config, connector_info, ops):
    ops.update_security_alert(config, {"alertID": "a1", "status": "In Progress",
                                       "classification": "False Positive", "assignedTo": "soc@contoso.example"},
                              connector_info)
    call = fake.calls[-1]
    assert call["method"] == "PATCH" and call["url"].endswith("/v1.0/security/alerts_v2/a1")
    assert call["json"] == {"status": "inProgress", "classification": "falsePositive",
                            "assignedTo": "soc@contoso.example"}


# --- alert comments (ported from microsoft-graph_dev add_comment_on_security_alert) ---

def test_add_alert_comment_posts_alertcomment_to_alerts_v2(fake, config, connector_info, ops):
    out = ops.add_alert_comment(config, {"alertID": "da7_1", "comment": "Escalated to tier 2"}, connector_info)
    call = fake.calls[-1]
    assert call["method"] == "POST"
    assert call["url"].endswith("/v1.0/security/alerts_v2/da7_1/comments")
    assert call["json"] == {"@odata.type": "microsoft.graph.security.alertComment",
                            "comment": "Escalated to tier 2"}
    assert out["value"][-1]["comment"]


def test_add_alert_comment_404_is_raised(fake, config, connector_info, ops):
    fake.queue_error("graph-404-not-found", 404)
    with pytest.raises(ConnectorError, match="Status=404"):
        ops.add_alert_comment(config, {"alertID": "missing", "comment": "x"}, connector_info)


def test_add_alert_comment_403_is_raised(fake, config, connector_info, ops):
    fake.queue_error("graph-403-forbidden", 403)
    fake.queue_error("graph-403-forbidden", 403)  # a 403 naming missing roles is retried once with a fresh token
    with pytest.raises(ConnectorError, match="Status=403"):
        ops.add_alert_comment(config, {"alertID": "da7_1", "comment": "x"}, connector_info)


def test_add_alert_comment_429_is_retried(fake, config, connector_info, ops, no_sleep):
    fake.queue_error("graph-429-throttled", 429, headers={"Retry-After": "3"})
    out = ops.add_alert_comment(config, {"alertID": "da7_1", "comment": "x"}, connector_info)
    assert out["value"] and no_sleep == [3]


# --- hunting ------------------------------------------------------------------

def test_hunting_posts_to_v1_run_hunting_query(fake, config, connector_info, ops):
    out = ops.run_advanced_hunting(config, {"query": "AlertInfo | take 3"}, connector_info)
    call = fake.calls[-1]
    assert call["method"] == "POST" and call["url"].endswith("/v1.0/security/runHuntingQuery")
    assert call["json"] == {"Query": "AlertInfo | take 3"}
    assert out["results"] is not None


def test_hunting_table_error_is_surfaced(fake, config, connector_info, ops):
    with pytest.raises(ConnectorError, match="Status=400"):
        ops.run_advanced_hunting(config, {"query": "DeviceInfo | take 1"}, connector_info)


# --- generic request ------------------------------------------------------------

def test_execute_api_request_passes_method_params_and_body(fake, config, connector_info, ops):
    ops.execute_api_request(config, {"method": "PATCH", "endpoint": "/beta/security/alerts_v2/x",
                                     "body": '{"status": "resolved"}'}, connector_info)
    call = fake.calls[-1]
    assert call["method"] == "PATCH" and call["url"].endswith("/beta/security/alerts_v2/x")
    assert call["json"] == {"status": "resolved"}


def test_execute_api_request_rejects_a_non_json_body(fake, config, connector_info, ops):
    with pytest.raises(ConnectorError, match="valid JSON"):
        ops.execute_api_request(config, {"method": "POST", "endpoint": "/v1.0/x", "body": "{nope"},
                                connector_info)


def test_execute_api_request_surfaces_403_from_the_mock(fake, config, connector_info, ops):
    with pytest.raises(ConnectorError, match="Status=403"):
        ops.execute_api_request(config, {"method": "GET", "endpoint": "/v1.0/deviceManagement/managedDevices"},
                                connector_info)


# --- auth and error mapping -----------------------------------------------------

def test_token_is_cached_across_calls(fake, config, connector_info, ops):
    ops.get_security_alert(config, {"alertID": "a"}, connector_info)
    ops.get_security_alert(config, {"alertID": "b"}, connector_info)
    assert fake.token_calls == 1


def test_403_missing_scope_refreshes_the_token_once(fake, config, connector_info, ops):
    # A token obtained before a consent change lacks the new permission: Graph says so with a 403.
    ops.get_security_alert(config, {"alertID": "a"}, connector_info)
    fake.queue(FakeResponse(403, {"error": {"code": "Forbidden", "message": (
        "You cannot perform the requested operation, required scopes are missing in the token.")}}))
    out = ops.get_security_alert(config, {"alertID": "a"}, connector_info)
    assert out["id"]
    assert fake.token_calls == 2


def test_403_missing_application_roles_refreshes_the_token_once(fake, config, connector_info, ops):
    ops.get_security_alert(config, {"alertID": "a"}, connector_info)
    fake.queue(FakeResponse(403, {"error": {"code": "Forbidden", "message": "Missing application roles. API required roles: ThreatHunting.Read.All"}}))
    out = ops.get_security_alert(config, {"alertID": "a"}, connector_info)
    assert out["id"]
    assert fake.token_calls == 2


def test_403_without_a_missing_scope_is_not_retried(fake, config, connector_info, ops):
    fake.queue(FakeResponse(403, {"error": {"code": "Forbidden", "message": "Insufficient privileges to complete the operation."}}))
    with pytest.raises(ConnectorError):
        ops.get_security_alert(config, {"alertID": "a"}, connector_info)
    assert fake.token_calls == 1


def test_401_refreshes_the_token_once_and_retries(fake, config, connector_info, ops):
    ops.get_security_alert(config, {"alertID": "a"}, connector_info)
    fake.queue_error("graph-401-invalid-token", 401)
    out = ops.get_security_alert(config, {"alertID": "a"}, connector_info)
    assert out["id"]
    assert fake.token_calls == 2


def test_persistent_401_is_reported_not_looped(fake, config, connector_info, ops):
    fake.queue_error("graph-401-invalid-token", 401)
    fake.queue_error("graph-401-invalid-token", 401)
    with pytest.raises(ConnectorError, match="Status=401"):
        ops.get_security_alert(config, {"alertID": "a"}, connector_info)


def test_429_is_retried_after_retry_after(fake, config, connector_info, ops, no_sleep):
    fake.queue_error("graph-429-throttled", 429, headers={"Retry-After": "7"})
    out = ops.get_security_alert(config, {"alertID": "a"}, connector_info)
    assert out["id"]
    assert no_sleep == [7]


def test_429_gives_up_after_the_retry_budget(fake, config, connector_info, ops, no_sleep):
    for _ in range(6):
        fake.queue_error("graph-429-throttled", 429)
    with pytest.raises(ConnectorError, match="Status=429"):
        ops.get_security_alert(config, {"alertID": "a"}, connector_info)
    assert len(no_sleep) == 5


def test_404_is_raised_as_a_connector_error(fake, config, connector_info, ops):
    with pytest.raises(ConnectorError) as err:
        ops.get_security_incident(config, {"incidentID": "0000000000"}, connector_info)
    assert "Status=404" in str(err.value) and "ResourceNotFound" in str(err.value)


def test_403_is_raised_with_the_graph_code(fake, config, connector_info, ops):
    fake.queue_error("graph-403-forbidden", 403)
    fake.queue_error("graph-403-forbidden", 403)  # a 403 naming missing roles is retried once with a fresh token
    with pytest.raises(ConnectorError, match="Status=403"):
        ops.get_security_alerts(config, {"top": 1}, connector_info)


def test_rejected_secret_is_reported_without_the_secret(fake, config, connector_info, ops):
    config["client_secret"] = "wrong-secret-value"
    with pytest.raises(ConnectorError) as err:
        ops.get_security_alert(config, {"alertID": "a"}, connector_info)
    assert "AADSTS7000215" in str(err.value)
    assert "wrong-secret-value" not in str(err.value)


def test_the_live_403_fixture_is_the_one_the_fake_serves(fake, config, connector_info, ops):
    fixture = load_error_fixture("graph-403-forbidden")
    assert fixture["_status"] == 403
    fake.queue(FakeResponse(403, {k: v for k, v in fixture.items() if not k.startswith("_")}))
    with pytest.raises(ConnectorError, match="Status=403"):
        ops.get_security_alerts(config, {"top": 1}, connector_info)


# --- 4.0.1: dropdown sources, 'Name [id]' values, conditional fields ----------------------------

def test_incident_choices_are_name_and_id_and_read_the_latest_first(fake, config, connector_info, ops):
    out = ops.list_incident_choices(config, {}, connector_info)
    assert out and all(v.endswith("]") and " [" in v for v in out)
    call = _calls(fake, "GET")[-1]
    assert call["params"]["$top"] == 50 and "lastUpdateDateTime" in call["params"]["$orderby"]


def test_alert_choices_are_title_and_id(fake, config, connector_info, ops):
    out = ops.list_alert_choices(config, {}, connector_info)
    assert out and all(v.endswith("]") and " [" in v for v in out)


def test_assignable_users_are_the_upns_from_the_tenant(fake, config, connector_info, ops):
    assert ops.list_assignable_users(config, {}, connector_info) == load_mock("list_assignable_users")
    assert _calls(fake, "GET")[-1]["params"]["$select"] == "userPrincipalName"


def test_picker_refused_by_graph_is_a_connector_error(fake, config, connector_info, ops):
    fake.queue_error("graph-403-forbidden", 403)
    with pytest.raises(ConnectorError):
        ops.list_assignable_users(config, {}, connector_info)


@pytest.mark.parametrize("op,params,path", [
    ("get_security_incident", {"incidentID": "Admin confirmed [1001]"}, "/v1.0/security/incidents/1001"),
    ("update_security_incident", {"incidentID": "1002 [1002]", "status": "Active"}, "/v1.0/security/incidents/1002"),
    ("get_security_alert", {"alertID": "Some alert [1009]"}, "/v1.0/security/alerts_v2/1009"),
    ("add_alert_comment", {"alertID": "Some alert [1010]", "comment": "note"}, "/v1.0/security/alerts_v2/1010/comments"),
])
def test_dropdown_value_is_reduced_to_the_id_before_the_request(fake, config, connector_info, ops, op, params, path):
    getattr(ops, op)(config, params, connector_info)
    assert fake.calls[-1]["url"].endswith(path)


def test_bare_id_from_a_playbook_still_works(fake, config, connector_info, ops):
    ops.get_security_alert(config, {"alertID": "1009"}, connector_info)
    assert fake.calls[-1]["url"].endswith("/v1.0/security/alerts_v2/1009")


def test_dropdowns_and_conditionals_are_declared_in_info_json():
    from conftest import load_info
    ops = {o["operation"]: o for o in load_info()["operations"]}
    for hidden in ("list_incident_choices", "list_alert_choices", "list_assignable_users"):
        assert ops[hidden]["visible"] is False
    params = {(o, p["name"]): p for o, spec in ops.items() for p in spec["parameters"]}
    assert params[("update_security_incident", "incidentID")]["apiOperation"] == "list_incident_choices"
    assert params[("update_security_alert", "assignedTo")]["apiOperation"] == "list_assignable_users"
    status = params[("update_security_incident", "status")]
    assert [c["name"] for c in status["onchange"]["Resolved"]] == ["resolvingComment"]
    assert ("update_security_incident", "resolvingComment") not in params  # shown only under Resolved
    assert [c["name"] for c in params[("get_security_incidents", "getAllRecords")]["onchange"]["false"]] == ["top"]
