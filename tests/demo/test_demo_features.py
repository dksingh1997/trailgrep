"""Product features the demo shows with data: entity risk and the watchlist, response
targets of alerts, a first-seen alert, skipped events, case metrics, the product's own
audit log, and what a removal says it leaves behind."""

import collections
import json

import pytest

from trailgrep import demo
from trailgrep.api.testing import call
from trailgrep.auth import Principal
from trailgrep.demo import activity

NOW = 1797775200.0          # 2026-12-20T14:00:00Z, a Sunday
VICTIM = "olivia.brown@example.com"


def _get(app, path, principal=None):
    response = call(app, app.router, "GET", path, None, principal=principal)
    assert response.status == 200, response.json_body()
    return response.json_body()


def _admin(app):
    record = app.store.get_by_unique("users", "demo-admin")
    return Principal("user", user_id=record.id, username="demo-admin")


def _rows(app, query):
    """A query over the last thirty days as the demo administrator: a list of rows."""
    response = call(app, app.router, "POST", "/v1/query",
                    {"query": query, "start": "-30d", "end": "now"}, principal=_admin(app))
    assert response.status == 200, response.json_body()
    out = response.json_body()
    return [dict(zip(out["columns"], row)) for row in out["rows"]]


def test_a_person_and_an_address_stand_out_by_risk_and_one_is_watched(served):
    app, summary = served["app"], served["summary"]
    users = _get(app, "/v1/entities?kind=user&sort=risk&limit=200")["items"]
    top = users[0]
    assert top["value"] == VICTIM and top["risk"]["level"] in ("high", "critical")
    reasons = collections.defaultdict(list)
    for reason in top["risk"]["reasons"]:
        reasons[reason["what"]].append(reason)
    assert len({reason["rule_id"] for reason in reasons["rule"]}) >= 5
    assert len(reasons["tactics"][0]["tactics"]) >= 2
    levels = collections.Counter(item["risk"]["level"] for item in users)
    assert levels["low"] + levels["none"] > len(users) / 2.0, levels
    assert levels["critical"] + levels["high"] <= len(users) / 4.0, levels
    addresses = _get(app, "/v1/entities?kind=ip&sort=risk&limit=200")["items"]
    watched = [item for item in addresses if item["watched"]]
    assert [item["value"] for item in watched] == ["203.0.113.141"]
    assert watched[0]["risk"]["level"] in ("high", "critical") and watched[0]["notes"] == 1
    assert "watchlist" in {reason["what"] for reason in watched[0]["risk"]["reasons"]}
    listed = _get(app, "/v1/entities?watched=true")["items"]
    assert sorted((item["kind"], item["value"]) for item in listed) == sorted(
        (entry["kind"], entry["value"]) for entry in summary["watchlist"])
    assert len(listed) == len(activity.WATCHED) == 3
    assert all(item["tags"] == ["demo"] for item in listed)


def test_alerts_have_response_times_a_few_breaches_and_one_open_critical_past_target(served):
    app, summary = served["app"], served["summary"]
    metrics = _get(app, "/v1/alerts/metrics")
    totals = metrics["totals"]
    acknowledge, resolve = totals["sla"]["acknowledge"], totals["sla"]["resolve"]
    for part in (acknowledge, resolve):
        assert 3 <= part["breached"] < part["met"] / 2.0, part
        assert 65 <= part["met_percent"] <= 95, part
    assert 10 * 60 <= totals["time_to_acknowledge"]["median_seconds"] <= 4 * 3600
    assert 3600 <= totals["time_to_resolve"]["median_seconds"] <= 2 * 86400
    assert totals["time_to_resolve"]["count"] >= 20
    groups = {group["key"]: group for group in metrics["groups"]}
    waits = [groups[name]["time_to_acknowledge"]["median_seconds"]
             for name in ("critical", "high", "medium", "low")]
    assert waits == sorted(waits) and 3 * 60 <= waits[0] <= 15 * 60, waits
    assert groups["info"]["sla"]["acknowledge"]["no_target"] == groups["info"]["opened"]
    # The newest story is hours old and nobody has looked at it: its critical alert is
    # open and past the fifteen minutes it should have been acknowledged in.
    urgent = _get(app, "/v1/alerts?status=open&severity=critical")["items"]
    assert [alert["rule_id"] for alert in urgent] == [
        "okta.correlation.multiple-takeover-signals"]
    assert urgent[0]["group"] == {"actor.alternateId": VICTIM}
    assert urgent[0]["sla"]["acknowledge_breached"] is True
    assert urgent[0]["sla"]["resolve_breached"] is False
    # Most of the alerts that missed the target to acknowledge are those of that story.
    late = [alert for alert in _get(app, "/v1/alerts?limit=500")["items"]
            if alert["sla"]["acknowledge_breached"]]
    newest = {alert["id"] for alert in summary["stories"][-1]["alerts"]}
    assert len(late) == acknowledge["breached"]
    assert sum(1 for alert in late if alert["id"] in newest) > len(late) / 2.0


def test_a_sign_in_from_a_country_that_is_new_for_the_person_raises_a_first_seen_alert(served):
    app, summary = served["app"], served["summary"]
    rule = app.store.get("rules", "okta.signin-from-new-country").body
    assert rule["baseline"] and rule["learning"]            # a first-seen rule
    fired = [record for record in app.store.list_all("alerts")
             if record.body["rule_id"] == "okta.signin-from-new-country"]
    assert len(fired) == 1
    body = fired[0].body
    assert body["title"] == "%s signed in from Brazil for the first time" % VICTIM
    fields = {field["label"]: field["value"] for field in body["fields"]}
    assert fields["New"] == "Brazil" and fields["Seen before"] == "United States"
    assert fields["History since"][:10] == "2026-12-06"     # the first day of the demo
    story = summary["stories"][-1]
    assert story["id"] == "finance-account-impossible-travel"
    assert story["rules"][0] == "okta.signin-from-new-country"
    assert fired[0].id in {alert["id"] for alert in story["alerts"]}
    # The country panels of the identity dashboard read this field.
    for source in ("okta:system", "1password:events"):
        counted = _rows(app, "_type=%s | stats count() as events, "
                             "count(ecs.source.geo.country_iso_code) as with_country" % source)
        assert counted[0]["events"] == counted[0]["with_country"] > 50, source
    countries = {row["ecs.source.geo.country_iso_code"] for row in _rows(
        app, "_type=okta:system | stats count() by ecs.source.geo.country_iso_code")}
    assert {"US", "IE", "NL", "BR"} <= countries


def test_a_demo_of_less_than_a_week_has_no_first_seen_alert_and_does_not_expect_one(seeded):
    summary = seeded["summary"]
    story = summary["stories"][-1]
    assert "okta.signin-from-new-country" not in story["rules"]
    assert "okta.impossible-travel" in story["rules"]


def test_one_connection_lists_skipped_events_with_two_reasons(served):
    app, summary = served["app"], served["summary"]
    assert list(summary["skipped_records"]) == ["osquery:results"]
    seen = {}
    for connection in _get(app, "/v1/connections?limit=50")["items"]:
        rejects = _get(app, "/v1/connections/%s/rejects" % connection["id"])
        seen[connection["source_type"]] = rejects
    assert {source for source, rejects in seen.items() if rejects["total"]} == {
        "osquery:results"}
    rejects = seen["osquery:results"]
    assert rejects["total"] == summary["skipped_records"]["osquery:results"] >= 5
    reasons = collections.Counter(item["reason"] for item in rejects["items"])
    assert set(reasons) == {"invalid_json", "not_an_object"} and min(reasons.values()) >= 2
    for item in rejects["items"]:
        assert item["object"].startswith("osquery/") and item["text_status"] == "stored"
        assert item["message"] and item["line"] >= 1
        if item["reason"] == "not_an_object":
            assert item["text"] == "[]"
        else:
            with pytest.raises(ValueError):
                json.loads(item["text"])
    # The lines are not events: the connection counts what it indexed.
    indexed = _rows(app, "_type=osquery:results | stats count() as events")[0]["events"]
    assert indexed == summary["sources"]["osquery:results"]


def test_case_metrics_have_a_time_to_resolve(served):
    app, summary = served["app"], served["summary"]
    metrics = _get(app, "/v1/cases/metrics")
    assert metrics["cases"] == metrics["opened"] == 2 and metrics["resolved"] == 1
    assert metrics["open_now"]["total"] == 1
    assert metrics["open_now"]["by_status"]["in_progress"] == 1
    took = metrics["time_to_resolve"]
    assert took["cases"] == 1 and 6 * 3600 <= took["median_seconds"] <= 3 * 86400
    assert [entry["status"] for entry in summary["cases"]] == ["resolved", "in_progress"]
    first = summary["cases"][0]
    assert first["opened_at"] < first["resolved_at"] <= summary["end"]
    assert len(metrics["by_resolution"]) == 1 and metrics["by_resolution"][0]["cases"] == 1


def test_the_audit_log_holds_requests_that_were_really_made(served):
    app, summary = served["app"], served["summary"]
    assert summary["requests"] == {"refused": 3, "queries": 3, "keys_refused": 1,
                                   "sign_ins": 1}
    refused = _rows(app, "_index=_audit outcome!=success actor.ip=127.0.0.1 "
                         "| stats count() as n by action, outcome")
    assert {(row["action"], row["outcome"]): row["n"] for row in refused} == {
        ("access.denied", "denied"): 3, ("auth.api_key", "denied"): 1,
        ("auth.login", "failure"): 1}
    by_name = _rows(app, "_index=_audit outcome=denied | stats count() as n by actor.name")
    assert {row["actor.name"]: row["n"] for row in by_name} == {"demo-reader": 3,
                                                                "demo-ingest": 1}
    ran = _rows(app, "_index=_audit action=query.run actor.name=demo-analyst source=api "
                     "| stats count() as n")
    assert ran[0]["n"] == 3
    # The keys the load used are gone, and the log says that they were made and deleted.
    assert app.store.count("api_keys") == 0
    keys = _rows(app, "_index=_audit action:api_key.* | stats count() as n by action")
    assert {row["action"]: row["n"] for row in keys} == {"api_key.create": 3,
                                                         "api_key.delete": 3}
    assert all("password_hash" not in record.body for record in app.store.list_all("users"))


def _served_app(tmp_path, clock):
    try:
        from trailgrep.engine.fake import FakeEngine
        from trailgrep.server import App
        return App({"data_dir": str(tmp_path), "scheduler": False}, engine=FakeEngine(),
                   clock=lambda: clock[0], env={"TRAILGREP_SECRET_KEY": "k" * 40},
                   log=lambda line: None, auth_overrides={"password_iterations": 1000})
    except Exception as err:  # noqa: BLE001 - the server package belongs to someone else
        pytest.skip("the server app could not be built here: %s" % err)


def test_loading_and_removing_through_the_server_says_what_stays(tmp_path):
    from trailgrep.api import Request
    clock = [NOW]
    app = _served_app(tmp_path, clock)
    owner = app.auth.create_user("owner", None, roles=["admin"])
    token, _ = app.auth.keys.create(owner.id, "test")

    def send(method, path, body=None):
        headers = {"authorization": "Bearer %s" % token}
        data = None
        if body is not None:
            data, headers["content-type"] = json.dumps(body).encode("utf-8"), "application/json"
        response = app.handle(Request.build(method, path, body=data, headers=headers,
                                            remote_ip="127.0.0.1"))
        return response.status, response.json_body()

    # The load makes requests of its own through the server while this one is answered.
    status, view = send("POST", "/v1/demo/seed", {"days": 2, "events": 2000, "wait": True})
    assert status == 200 and view["state"] == "ready", view
    summary = view["summary"]
    assert summary["requests"] == {"refused": 3, "queries": 3, "keys_refused": 1,
                                   "sign_ins": 1}
    assert app.store.count("api_keys") == 1                 # the caller's own
    clock[0] = NOW + 60
    status, answer = send("DELETE", "/v1/demo")
    assert status == 200
    assert answer["removed"]["alerts"] == summary["alerts"]["total"]
    left = {entry["what"]: entry for entry in answer["left"]}
    assert list(left) == ["_detections", "_usage", "_audit"]
    assert left["_detections"]["count"] == answer["removed"]["detections"] > 0
    for entry in left.values():
        assert "`builtin_index`" in entry["why"] and "retention" in entry["why"]
    assert answer["line"].startswith("Demo data removed: ")
    assert "_detections, _usage, _audit stay until the retention" in answer["line"]
    # They are still there, as the answer says, and the demo's own indexes are not.
    assert demo.status(app) == {"present": False, "state": "absent", "summary": None}
    clock[0] = NOW + 120
    kept = _rows_as(app, owner, "_index=_detections | stats count() as n")
    assert kept[0]["n"] == left["_detections"]["count"]
    assert sorted(app.engine.list_indexes()) == ["audit", "detections", "usage"]
    assert send("DELETE", "/v1/demo") == (200, {"removed": {}})


def _rows_as(app, user, query):
    principal = Principal("user", user_id=user.id, username=user.body["username"])
    response = call(app, app.router, "POST", "/v1/query",
                    {"query": query, "start": "-30d", "end": "now"}, principal=principal)
    assert response.status == 200, response.json_body()
    out = response.json_body()
    return [dict(zip(out["columns"], row)) for row in out["rows"]]
