"""An alert made from a built-in index is for a caller who may read that index.

The built-in indexes (`_audit`, `_usage`, `_detections`) are read with a permission each
(`audit:read`, `usage:read`, `alerts:read`); no index pattern of a role reaches them. A
rule may read one, and its alert then carries what it read: the title, the group values
and the sample events are made from audit events.

Such an alert names the index the way the engine does (`audit`), and under that name the
pattern `*` of a role matched it. So a role with `alerts:read` and `*`, and without
`audit:read`, was refused a search of `_audit` and read the same events in the alert
list. Now the alert is held to the permission, however it was made.

The whole server answers here (every route module, every service), through `App.handle`.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "server"))

from built_in_world import (EVENTS, QUERIES, RULE, WHO, at_ingest, audit_event,  # noqa: E402
                            by_backtest, by_search, opened, people, rule_doc, run, says)
from scope_world import add_role, sign_in, whole_app  # noqa: E402
from server_testlib import Client, Clock  # noqa: E402

from detect_fixtures import T0  # noqa: E402

from trailgrep.detect.alerting import iso  # noqa: E402


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def app(tmp_path, clock):
    made = whole_app(tmp_path, [], clock)
    yield made
    made.close()


@pytest.fixture
def admin(app):
    client = Client(app)
    assert client.setup().status == 201
    return client


@pytest.fixture
def staff(app, admin):
    return people(app, admin)


def shown(who, ids):
    """`(total of the alert list, how many of `ids` answer by id, whether any answer
    holds something of the audit events)` for one caller."""
    listed = who.get("/v1/alerts")
    assert listed.status == 200, listed.data()
    pages = [who.get("/v1/alerts/" + alert_id) for alert_id in ids]
    assert all(page.status in (200, 404) for page in pages)
    return (listed.json_body()["total"], sum(page.status == 200 for page in pages),
            says(listed) or any(says(page) for page in pages))


def held_to_the_permission(staff, admin, ids):
    count = len(ids)
    for name in ("lead", "auditor"):
        assert shown(staff[name], ids) == (count, count, True), name
    assert shown(admin, ids) == (count, count, True)
    assert shown(staff["triage"], ids) == (0, 0, False)


@pytest.mark.parametrize("shape", sorted(QUERIES))
def test_an_alert_a_scheduled_run_made_from_the_audit_log(app, admin, staff, clock, shape):
    ids = by_search(app, admin, clock, shape)
    stored = app.services["detect"].detections.get_alert(ids[0])
    assert "audit" in stored["provenance"]["indexes"]
    held_to_the_permission(staff, admin, ids)


@pytest.mark.parametrize("shape", sorted(QUERIES))
def test_an_alert_counted_from_audit_events_as_they_were_written(app, admin, staff, clock,
                                                                 shape):
    ids = at_ingest(app, admin, clock, shape)
    held_to_the_permission(staff, admin, ids)


@pytest.mark.parametrize("shape", sorted(QUERIES))
def test_an_alert_a_check_of_past_data_opened(app, admin, staff, clock, shape):
    """The check runs as the caller who asks for it, so only one who reads `_audit` can
    open these alerts; who is shown them afterwards is the question."""
    ids = by_backtest(app, staff["lead"], clock, shape)
    held_to_the_permission(staff, admin, ids)


def test_a_check_of_past_data_is_refused_the_audit_log_without_the_permission(
        app, admin, staff, clock):
    clock.now = T0
    assert admin.post("/v1/rules", rule_doc()).status == 201
    app.engine.add("audit", [audit_event(-300 + number, number) for number in range(EVENTS)])
    add_role(admin, "opener", ["rules:read", "rules:write", "alerts:read", "alerts:write",
                               "query:run"], indexes=["*"])
    who = sign_in(app, admin, "opener@example.com", "opener")
    checked = who.post("/v1/rules/backtest", {
        "start": iso(T0 - 3600), "end": iso(T0), "open_alerts": True})
    assert not says(checked)
    assert app.services["detect"].detections.all_alerts() == []


def test_the_usage_index_is_held_to_its_own_permission(app, admin, staff, clock):
    """`lead` holds `usage:read`; the auditor holds `audit:read` and not that."""
    clock.now = T0
    doc = rule_doc("events", query="_index=_usage metric=ingest_bytes user=%s" % WHO)
    assert admin.post("/v1/rules", doc).status == 201
    app.engine.add("usage", [audit_event(-300 + number, number, _type="trailgrep:usage",
                                         metric="ingest_bytes") for number in range(EVENTS)])
    run(app, clock)
    ids = opened(app, clock)
    count = len(ids)
    assert shown(staff["lead"], ids) == (count, count, True)
    assert shown(admin, ids) == (count, count, True)
    assert shown(staff["auditor"], ids) == (0, 0, False)
    assert shown(staff["triage"], ids) == (0, 0, False)


def test_an_alert_made_from_detections_is_for_everyone_who_reads_alerts(app, admin, staff,
                                                                         clock):
    """`_detections` is granted by `alerts:read`, which every reader of the alert list
    holds: nobody who saw such an alert loses it."""
    clock.now = T0
    doc = rule_doc("events", query="_index=_detections severity=high user=%s" % WHO)
    assert admin.post("/v1/rules", doc).status == 201
    app.engine.add("detections", [
        audit_event(-300 + number, number, _type="trailgrep:detection", severity="high")
        for number in range(EVENTS)])
    run(app, clock)
    ids = opened(app, clock)
    count = len(ids)
    for name in ("lead", "auditor", "triage"):
        assert shown(staff[name], ids) == (count, count, True), name
    # A caller whose roles show a part of the data is refused a search of `_detections`,
    # and is not shown what was made from it either.
    add_role(admin, "main-only", ["alerts:read", "query:run"], indexes=["main"])
    assert shown(sign_in(app, admin, "lee@example.com", "main-only"), ids) == (0, 0, False)


def test_the_alerts_of_ordinary_indexes_are_shown_as_before(app, admin, staff, clock):
    """The control: nobody loses an alert that no built-in index made."""
    clock.now = T0
    doc = rule_doc("events", query="action=auth.login_failed", id="main.refused")
    assert admin.post("/v1/rules", doc).status == 201
    app.engine.add("main", [audit_event(-300 + number, number) for number in range(EVENTS)])
    run(app, clock)
    ids = opened(app, clock)
    for name in ("lead", "auditor", "triage"):
        assert shown(staff[name], ids) == (len(ids), len(ids), True), name


def test_a_rule_over_every_index_does_not_read_the_audit_log(app, admin, staff, clock):
    """A query that names no index, or a pattern, reads the ordinary indexes only. Its
    alerts name those, also when a pattern such as `a*` would match the engine's name of
    a built-in index, and stay with everyone who saw them."""
    clock.now = T0
    for number, query in enumerate(("action=auth.login_failed",
                                    "_index=a* action=auth.login_failed",
                                    "_index=* action=auth.login_failed")):
        doc = rule_doc("events", query=query, id="every.refused-%d" % number)
        assert admin.post("/v1/rules", doc).status == 201
    events = [audit_event(-300 + number, number) for number in range(EVENTS)]
    app.engine.add("audit", [dict(event, _id="hidden-" + event["_id"], user="someone-else",
                                  src="192.0.2.200") for event in events])
    app.engine.add("apps", events)
    run(app, clock)
    ids = opened(app, clock)
    assert len(ids) == 3
    for alert in app.services["detect"].detections.all_alerts():
        assert "someone-else" not in repr(alert)
        assert not {"audit", "_audit"} & set(alert["provenance"]["indexes"]), alert["rule_id"]
    for name in ("lead", "auditor", "triage"):
        assert shown(staff[name], ids) == (3, 3, True), name
    evaluator = app.services["detect"].evaluator
    assert evaluator._resolved(["a*"]) == ["apps"]
    assert "audit" not in evaluator._resolved(["*"])
    assert evaluator._resolved(["_audit", "a*"]) == ["_audit", "apps"]


def test_an_alert_that_names_its_rules_indexes_is_held_to_them(app, admin, staff, clock):
    """When what was read does not say where the events came from, the alert names what
    its rule names (`indexes_from: rule`): `_audit`, as the rule writes it."""
    ids = by_search(app, admin, clock)
    store = app.store
    for alert_id in ids:
        body = store.get("alerts", alert_id).body
        origin = dict(body["provenance"], indexes=["_audit"], indexes_from="rule")
        store.patch("alerts", alert_id, {"provenance": origin, "samples": []})
    held_to_the_permission(staff, admin, ids)
    # The rule names `*` beside it (a subquery that names no index): still held to it.
    for alert_id in ids:
        body = store.get("alerts", alert_id).body
        origin = dict(body["provenance"], indexes=["*", "_audit"])
        store.patch("alerts", alert_id, {"provenance": origin})
    held_to_the_permission(staff, admin, ids)


@pytest.mark.parametrize("kept", ["samples", "indexes"])
def test_an_alert_that_says_it_in_one_place_only(app, admin, staff, clock, kept):
    """What an alert stored by an earlier version may look like: the index is on its
    sample events and not among the indexes it names, or the other way round."""
    ids = by_search(app, admin, clock, "events")
    store = app.store
    for alert_id in ids:
        body = store.get("alerts", alert_id).body
        assert body["samples"] and all(sample["_index"] == "audit" for sample in body["samples"])
        if kept == "samples":
            origin = dict(body["provenance"], indexes=["main"])
            origin.pop("indexes_from", None)
            store.patch("alerts", alert_id, {"provenance": origin})
        else:
            store.patch("alerts", alert_id, {"samples": []})
    held_to_the_permission(staff, admin, ids)


def test_a_correlation_of_rules_that_read_the_audit_log(app, admin, staff, clock):
    """A correlation rule reads no events; its alert comes from what its member rules
    read, and names it."""
    clock.now = T0
    assert admin.post("/v1/rules", rule_doc()).status == 201
    made = admin.post("/v1/rules", {
        "id": "audit.refused-again", "type": "correlation",
        "name": "Refused sign-ins keep coming", "severity": "critical", "status": "active",
        "sinks": [], "entity": "user", "within": "1h", "any_of": [RULE]})
    assert made.status == 201, made.data()
    app.engine.add("audit", [audit_event(-300 + number, number) for number in range(EVENTS)])
    service = app.services["detect"]
    run(app, clock)
    run(app, clock, T0 + 600)
    ids = opened(app, clock)
    stored = service.detections.all_alerts()
    both = [alert for alert in stored if alert["rule_id"] == "audit.refused-again"]
    assert both, [alert["rule_id"] for alert in stored]
    assert {"audit", "_audit"} & set(both[0]["provenance"]["indexes"])
    count = len(ids)
    for name in ("lead", "auditor"):
        listed = staff[name].get("/v1/alerts")
        assert listed.json_body()["total"] == count, name
    listed = staff["triage"].get("/v1/alerts")
    assert listed.json_body()["total"] == 0 and not says(listed)
    for alert_id in ids:
        assert staff["triage"].get("/v1/alerts/" + alert_id).status == 404


def test_a_role_that_reads_a_part_of_the_audit_log(app, admin, staff, clock):
    """`audit:read` on a role with a restriction filter or a mask gives a part of
    `_audit`. The alert is then judged as an alert of any index is: by the filter on
    the events it kept, by the mask on the fields its text was made from."""
    ids = by_search(app, admin, clock, "events")
    count = len(ids)
    for name, scope, total in (
            ("passes", {"restriction_filter": "user=%s" % WHO}, count),
            ("hidden", {"restriction_filter": "not user=%s" % WHO}, 0)):
        add_role(admin, name, ["alerts:read", "audit:read", "query:run"], indexes=["*"],
                 **scope)
        who = sign_in(app, admin, "%s@example.com" % name, name)
        listed = who.get("/v1/alerts")
        assert listed.json_body()["total"] == total, name
        assert says(listed) == bool(total), name
    add_role(admin, "masked", ["alerts:read", "audit:read", "query:run"], indexes=["*"],
             masked_fields=["src", "user"])
    who = sign_in(app, admin, "masked@example.com", "masked")
    listed = who.get("/v1/alerts")
    assert listed.json_body()["total"] == count and not says(listed)
    assert "redacted" in who.get("/v1/alerts/" + ids[0]).json_body()


def test_the_change_holds_after_a_restart(tmp_path, clock):
    """Nothing is written when an alert is hidden: the same store, opened again,
    answers the same, and so does one whose alerts were stored before this held."""
    first = whole_app(tmp_path, [], clock)
    try:
        admin = Client(first)
        assert admin.setup().status == 201
        staff = people(first, admin)
        ids = by_search(first, admin, clock)
        before = [first.store.get("alerts", alert_id).body for alert_id in ids]
        assert shown(staff["triage"], ids) == (0, 0, False)
        assert [first.store.get("alerts", alert_id).body for alert_id in ids] == before
    finally:
        first.close()
    again = whole_app(tmp_path, [], clock)
    try:
        for name, told in (("triage", (0, 0, False)),
                           ("auditor", (len(ids), len(ids), True))):
            who = Client(again)
            assert who.login("%s@example.com" % name).status == 200
            assert shown(who, ids) == told, name
    finally:
        again.close()
