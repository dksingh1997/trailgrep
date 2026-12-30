"""The ingest budget: figures, thresholds that fire once a month each, pausing and
resuming connections, daily caps."""

import calendar

import pytest
from lifecycle_testlib import NOW, data, error, stamp

from trailgrep.connections import service as connections_service
from trailgrep.lifecycle.budget import Budget

URL = "/v1/usage/budget"
GB = 1000000000
JANUARY = calendar.timegm((2027, 1, 1, 0, 10, 0))


def ingest(app, gigabytes, when=None, index="main", source="aws:cloudtrail"):
    app.store.add_usage(index=index, source=source, when=stamp(when or app.now()),
                        bytes_ingested=int(gigabytes * GB))


def actions(app, prefix="budget."):
    return [item["action"] for item in app.audit_log if item["action"].startswith(prefix)]


@pytest.fixture
def connections(app):
    """The real connections service, with two active connections and one that somebody
    paused by hand."""
    made = app.services["connections"] = connections_service.create(app)
    create = app.store.create
    ids = [create("connections", {"name": "Trail", "method": "s3", "index": "main",
                                  "source_type": "aws:cloudtrail"}).id,
           create("connections", {"name": "Okta", "method": "pull", "index": "main",
                                  "source_type": "okta:system"}).id,
           create("connections", {"name": "Flow", "method": "s3", "index": "flow",
                                  "source_type": "aws:vpcflow", "status": "paused"}).id]
    made.ids = ids
    return made


def status(app, ident):
    return app.store.get("connections", ident).body.get("status") or "active"


# --------------------------------------------------------------------------- the view


def test_without_a_budget_the_view_still_has_the_figures(api, app):
    ingest(app, 235)
    found = data(api("GET", URL))
    assert found == {"budget": None, "version": 0, "month": "2026-12",
                     "month_to_date_gb": 235.0,
                     # 23.5 of 31 days are over: 235 GB * 31 / 23.5
                     "projected_gb": 310.0, "used_fraction": None, "state": "ok",
                     "thresholds": [], "paused_connections": [], "pause_unavailable": False,
                     "connection_caps": [], "checked_at": stamp(NOW)}


def test_only_this_month_counts(api, app):
    ingest(app, 40, when=NOW - 30 * 86400)        # November
    ingest(app, 10, when=NOW - 20 * 86400)
    ingest(app, 5)
    assert data(api("GET", URL))["month_to_date_gb"] == 15.0


def test_a_budget_is_saved_whole_and_shown_with_its_state(api, app):
    ingest(app, 85)
    response = api("PUT", URL, {"monthly_gb": 100})
    assert response.status == 200, data(response)
    found = data(response)
    assert found["budget"] == {"monthly_gb": 100.0, "warn_at": [0.8, 1.0], "on_exceed": "notify",
                               "budget_sink_id": None, "connection_caps": []}
    assert found["used_fraction"] == 0.85 and found["state"] == "warning"
    assert found["thresholds"] == [
        {"at": 0.8, "gb": 80.0, "crossed": True, "crossed_at": stamp(NOW)},
        {"at": 1.0, "gb": 100.0, "crossed": False, "crossed_at": None}]
    assert data(api("GET", URL)) == found
    ingest(app, 20)
    assert data(api("GET", URL))["state"] == "exceeded"
    # Replaced whole: what is left out goes back to its default.
    api("PUT", URL, {"monthly_gb": 100, "warn_at": [0.5], "on_exceed": "pause"})
    again = data(api("PUT", URL, {"monthly_gb": 500}))["budget"]
    assert again["warn_at"] == [0.8, 1.0] and again["on_exceed"] == "notify"
    record = [item for item in app.audit_log if item["action"] == "budget.update"][-1]
    assert record["detail"]["from"]["monthly_gb"] == 100.0
    assert record["detail"]["to"]["monthly_gb"] == 500.0
    # null removes it.
    assert data(api("PUT", URL, {"monthly_gb": None}))["budget"] is None


@pytest.mark.parametrize("body, field", [
    ({"monthly_gb": 0}, "monthly_gb"),
    ({"monthly_gb": -5}, "monthly_gb"),
    ({"monthly_gb": "100"}, "monthly_gb"),
    ({"monthly_gb": True}, "monthly_gb"),
    ({"monthly_gb": 100, "warn_at": 0.8}, "warn_at"),
    ({"monthly_gb": 100, "warn_at": [0]}, "warn_at"),
    ({"monthly_gb": 100, "warn_at": ["0.8"]}, "warn_at"),
    ({"monthly_gb": 100, "warn_at": [11]}, "warn_at"),
    ({"monthly_gb": 100, "on_exceed": "drop"}, "on_exceed"),
    ({"monthly_gb": 100, "budget_sink_id": "snk_nope"}, "budget_sink_id"),
    ({"monthly_gb": 100, "connection_caps": {"connection_id": "x"}}, "connection_caps"),
    ({"monthly_gb": 100, "connection_caps": [{"connection_id": "con_nope", "daily_gb": 1}]},
     "connection_caps"),
    ({"monthly_gb": 100, "connection_caps": [{"connection_id": "x"}]}, "connection_caps"),
    ({"monthly_gb": 100, "monthly_usd": 50}, "monthly_usd"),
    ({"monthly_gb": 100, "state": "ok"}, "state"),
])
def test_a_budget_that_is_refused_saves_nothing(api, app, body, field):
    refused = api("PUT", URL, body)
    assert refused.status == 400, data(refused)
    assert error(refused)["field"] == field
    assert data(api("GET", URL))["budget"] is None and actions(app) == []


def test_who_may_read_and_who_may_set_the_budget(api, user):
    analyst = user("ann", "analyst")
    nobody = user("pat", permissions=["query:run"])
    assert api("PUT", URL, {"monthly_gb": 100}, principal=analyst).status == 403
    assert api("GET", URL, principal=nobody).status == 403
    admin = user("root", "admin")
    assert api("PUT", URL, {"monthly_gb": 100}, principal=admin).status == 200
    assert api("GET", URL, principal=admin).status == 200


# --------------------------------------------------------------------------- thresholds


def test_each_threshold_fires_once_a_month(api, app, life, clock):
    api("PUT", URL, {"monthly_gb": 100})
    ingest(app, 50)
    assert life.budget.tick() == {"fired": [], "paused": [], "resumed": []}
    assert life.health_items() == []
    ingest(app, 35)
    clock.advance(60)
    assert life.budget.tick()["fired"] == [0.8]
    assert life.budget.tick()["fired"] == []
    [item] = life.health_items()
    assert item["kind"] == "budget_warning" and item["severity"] == "warning"
    assert item["since"] == stamp(NOW + 60) and "85.0 GB of 100.0 GB" in item["detail"]
    ingest(app, 35)
    clock.advance(60)
    assert life.budget.tick()["fired"] == [1.0]
    for _ in range(3):
        clock.advance(60)
        assert life.budget.tick()["fired"] == []
    [item] = life.health_items()
    assert item["kind"] == "budget_exceeded" and item["severity"] == "critical"
    records = [item for item in app.audit_log if item["action"] == "budget.threshold"]
    assert [item["detail"]["threshold"] for item in records] == [0.8, 1.0]
    assert records[1]["detail"]["month_to_date_gb"] == 120.0
    assert records[1]["detail"]["monthly_gb"] == 100.0
    assert records[0]["actor"]["type"] == "system" or records[0]["actor"]["id"] == "system"

    # A new month starts from nothing, and the thresholds can fire again.
    clock.now = float(JANUARY)
    assert life.budget.tick()["fired"] == []
    assert data(api("GET", URL))["state"] == "ok" and life.health_items() == []
    ingest(app, 90)
    assert life.budget.tick()["fired"] == [0.8]
    assert len([item for item in app.audit_log if item["action"] == "budget.threshold"]) == 3


def test_two_thresholds_crossed_between_two_ticks_both_fire(api, app, life):
    api("PUT", URL, {"monthly_gb": 100, "warn_at": [0.5, 0.8, 1.0]})
    ingest(app, 130)
    assert life.budget.tick()["fired"] == [0.5, 0.8, 1.0]
    assert life.budget.tick()["fired"] == []


def test_what_fired_is_remembered_across_a_restart(api, app, life):
    api("PUT", URL, {"monthly_gb": 100})
    ingest(app, 85)
    assert life.budget.tick()["fired"] == [0.8]
    assert Budget(app).tick()["fired"] == []
    assert Budget(app).view()["thresholds"][0]["crossed"] is True


def test_a_threshold_is_sent_through_the_alert_destination(api, app, life):
    sink = app.store.create("sinks", {"name": "Finance", "type": "webhook",
                                      "config": {"url": "https://hooks.example.com/budget"}})
    sent = []
    life.budget.deliver = lambda sink_id, detection: sent.append((sink_id, detection)) or "ok"
    api("PUT", URL, {"monthly_gb": 100, "budget_sink_id": sink.id})
    ingest(app, 101)
    assert life.budget.tick()["fired"] == [0.8, 1.0]
    assert [(sink_id, item["title"]) for sink_id, item in sent] == [
        (sink.id, "Ingest reached 80% of the monthly budget"),
        (sink.id, "Ingest reached 100% of the monthly budget")]
    first = sent[0][1]
    assert first["rule_id"] == "trailgrep.budget" and first["severity"] == "medium"
    assert sent[1][1]["severity"] == "high"
    assert "101.0 GB of the 100.0 GB budget for 2026-12" in first["description"]
    assert first["detection_id"] == "d_budget_202612_80"
    life.budget.tick()
    assert len(sent) == 2


def test_the_default_delivery_uses_the_sink_with_its_configuration(api, app, life, monkeypatch):
    import trailgrep.sinks
    sink = app.store.create("sinks", {"name": "Finance", "type": "webhook",
                                      "config": {"url": "https://hooks.example.com/budget"}})
    seen = []

    def deliver(detection, body, **options):
        seen.append((detection["title"], body["id"], body["type"], options.get("force")))
        return "delivered"
    monkeypatch.setattr(trailgrep.sinks, "deliver", deliver)
    api("PUT", URL, {"monthly_gb": 100, "warn_at": [1.0], "budget_sink_id": sink.id})
    ingest(app, 100)
    life.budget.tick()
    assert seen == [("Ingest reached 100% of the monthly budget", sink.id, "webhook", True)]


def test_a_destination_that_fails_does_not_stop_the_budget(api, app, life, connections):
    sink = app.store.create("sinks", {"name": "Finance", "type": "webhook",
                                      "config": {"url": "https://hooks.example.com/budget"}})

    def broken(sink_id, detection):
        raise RuntimeError("no route")
    life.budget.deliver = broken
    api("PUT", URL, {"monthly_gb": 100, "on_exceed": "pause", "budget_sink_id": sink.id})
    ingest(app, 100)
    found = life.budget.tick()
    assert found["fired"] == [0.8, 1.0] and len(found["paused"]) == 2
    assert any("budget notification was not sent" in line for line in app.logs)
    assert actions(app, "budget.threshold") == ["budget.threshold"] * 2


# --------------------------------------------------------------------------- pausing


def test_notify_never_pauses(api, app, life, connections):
    api("PUT", URL, {"monthly_gb": 100})
    ingest(app, 500)
    assert life.budget.tick()["paused"] == []
    assert [status(app, ident) for ident in connections.ids] == ["active", "active", "paused"]


def test_pause_stops_every_active_connection_until_the_budget_is_raised(api, app, life,
                                                                       connections, clock):
    trail, okta, flow = connections.ids
    api("PUT", URL, {"monthly_gb": 100, "on_exceed": "pause"})
    ingest(app, 99)
    assert life.budget.tick()["paused"] == []
    ingest(app, 1)
    clock.advance(60)
    found = life.budget.tick()
    assert sorted(found["paused"]) == sorted([trail, okta]) and found["fired"] == [1.0]
    assert [status(app, ident) for ident in (trail, okta, flow)] == ["paused"] * 3
    shown = data(api("GET", URL))
    # `flow` was paused by hand before: it is not ours to resume.
    assert shown["paused_connections"] == sorted([trail, okta])
    assert shown["state"] == "exceeded" and shown["pause_unavailable"] is False
    record = [item for item in app.audit_log if item["action"] == "budget.pause"][0]
    assert sorted(record["detail"]["paused"]) == sorted([trail, okta])
    assert "2 connections are paused" in life.health_items()[0]["detail"]
    clock.advance(60)
    assert life.budget.tick() == {"fired": [], "paused": [], "resumed": []}

    # Raising the budget resumes them in the same request.
    raised = data(api("PUT", URL, {"monthly_gb": 200, "on_exceed": "pause"}))
    assert raised["paused_connections"] == [] and raised["state"] == "ok"
    assert [status(app, ident) for ident in (trail, okta, flow)] == ["active", "active",
                                                                     "paused"]
    record = [item for item in app.audit_log if item["action"] == "budget.resume"][0]
    assert sorted(record["detail"]["resumed"]) == sorted([trail, okta])
    # Used up again in the same month: paused again.
    ingest(app, 100)
    assert sorted(life.budget.tick()["paused"]) == sorted([trail, okta])


def test_the_next_month_resumes_what_the_budget_paused(api, app, life, connections, clock):
    trail, okta, flow = connections.ids
    api("PUT", URL, {"monthly_gb": 100, "on_exceed": "pause"})
    ingest(app, 150)
    assert len(life.budget.tick()["paused"]) == 2
    clock.now = float(JANUARY)
    found = life.budget.tick()
    assert sorted(found["resumed"]) == sorted([trail, okta]) and found["paused"] == []
    assert [status(app, ident) for ident in (trail, okta, flow)] == ["active", "active",
                                                                     "paused"]
    assert data(api("GET", URL))["paused_connections"] == []


def test_a_connection_resumed_by_hand_stays_resumed(api, app, life, connections, clock):
    trail, okta, _ = connections.ids
    api("PUT", URL, {"monthly_gb": 100, "on_exceed": "pause"})
    ingest(app, 150)
    life.budget.tick()
    connections.resume(trail)                    # an operator decides this one must run
    clock.advance(60)
    assert life.budget.tick()["paused"] == []
    assert status(app, trail) == "active" and status(app, okta) == "paused"
    clock.now = float(JANUARY)
    assert life.budget.tick()["resumed"] == [okta]


def test_removing_the_budget_resumes_what_it_paused(api, app, life, connections):
    trail, okta, _ = connections.ids
    api("PUT", URL, {"monthly_gb": 100, "on_exceed": "pause"})
    ingest(app, 150)
    life.budget.tick()
    assert data(api("PUT", URL, {"monthly_gb": None}))["paused_connections"] == []
    assert status(app, trail) == "active" and status(app, okta) == "active"


def test_without_a_connections_service_nothing_is_paused_and_it_is_said(api, app, life):
    app.store.create("connections", {"name": "Trail", "method": "s3", "index": "main",
                                     "source_type": "aws:cloudtrail"})
    sink = app.store.create("sinks", {"name": "Finance", "type": "webhook",
                                      "config": {"url": "https://hooks.example.com/budget"}})
    sent = []
    life.budget.deliver = lambda sink_id, detection: sent.append(detection) or "ok"
    api("PUT", URL, {"monthly_gb": 100, "warn_at": [], "on_exceed": "pause",
                     "budget_sink_id": sink.id})
    ingest(app, 150)
    found = life.budget.tick()
    assert found["paused"] == [] and found["fired"] == [1.0]
    shown = data(api("GET", URL))
    assert shown["pause_unavailable"] is True and shown["paused_connections"] == []
    record = [item for item in app.audit_log if item["action"] == "budget.pause"][0]
    assert record["outcome"] == "failure" and record["detail"]["pause_unavailable"] is True
    assert "could not be paused" in life.health_items()[0]["detail"]
    assert "still collecting" in sent[0]["description"]


# --------------------------------------------------------------------------- daily caps


def test_a_daily_cap_pauses_one_connection_for_the_rest_of_the_day(api, app, life,
                                                                  connections, clock):
    trail, okta, _ = connections.ids
    response = api("PUT", URL, {"monthly_gb": None, "connection_caps": [
        {"connection_id": trail, "daily_gb": 2}]})
    assert response.status == 200, data(response)
    ingest(app, 5, when=NOW - 86400)                       # yesterday does not count
    ingest(app, 1.5)
    assert life.budget.tick()["paused"] == []
    ingest(app, 1)
    assert life.budget.tick()["paused"] == [trail]
    assert status(app, trail) == "paused" and status(app, okta) == "active"
    shown = data(api("GET", URL))
    assert shown["connection_caps"] == [{"connection_id": trail, "daily_gb": 2.0,
                                         "today_gb": 2.5, "state": "exceeded", "paused": True}]
    record = [item for item in app.audit_log if item["action"] == "budget.cap"][0]
    assert record["detail"] == {"connection_id": trail, "daily_gb": 2.0, "today_gb": 2.5,
                                "day": "2026-12-24"}
    assert [item["kind"] for item in life.health_items()] == ["connection_cap"]
    assert life.budget.tick()["paused"] == []
    clock.advance(86400)
    assert life.budget.tick()["resumed"] == [trail]
    assert status(app, trail) == "active"


def test_a_cap_on_a_connection_whose_share_cannot_be_told_is_unknown(api, app, life,
                                                                    connections):
    trail = connections.ids[0]
    app.store.create("connections", {"name": "Trail dev", "method": "s3", "index": "main",
                                     "source_type": "aws:cloudtrail"})
    api("PUT", URL, {"monthly_gb": None, "connection_caps": [
        {"connection_id": trail, "daily_gb": 1}]})
    ingest(app, 50)
    assert life.budget.tick()["paused"] == []
    cap = data(api("GET", URL))["connection_caps"][0]
    assert cap["state"] == "unknown" and cap["today_gb"] is None and cap["paused"] is False


def test_two_caps_for_one_connection_are_refused(api, connections):
    trail = connections.ids[0]
    refused = api("PUT", URL, {"monthly_gb": None, "connection_caps": [
        {"connection_id": trail, "daily_gb": 1}, {"connection_id": trail, "daily_gb": 2}]})
    assert refused.status == 400 and error(refused)["field"] == "connection_caps"
