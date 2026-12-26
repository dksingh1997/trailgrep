"""Case changes reach the destinations without the cases code calling anyone: the
store's change hook writes an outbox row inside the change, the scheduler hands it to
the delivery queue, and the sinks send it. The real `cases` and `detect` services run
in the app; the transport is a recorder and nothing touches the network."""

import pytest
from server_testlib import Clock, make_app

from trailgrep.server import casenotify
from trailgrep.sinks.model import Response
from trailgrep.store import Store, ValidationError
from trailgrep.store.outbox import MAX_BODY_BYTES, Outbox

SERVICES = ("trailgrep.detect.service", "trailgrep.cases.service")
HOOK = "https://hooks.example.com/trailgrep"


class Recorder(object):
    def __init__(self, status=200):
        self.requests, self.status = [], status

    def __call__(self, request):
        self.requests.append(request)
        return Response(self.status, {}, b"ok")


def server(tmp_path, clock=None, public_url="https://trailgrep.example.com", **sink):
    config = {"scheduler": False}
    if public_url:
        config["public_url"] = public_url
    app = make_app(tmp_path, clock=clock or Clock(), config=config, service_modules=SERVICES)
    for name in ("detect", "cases"):
        if name not in app.services:
            pytest.skip("the app runs without the %s service here" % name)
    record = {"name": "secops-hook", "type": "webhook", "config": {"url": HOOK}}
    record.update(sink)
    app.store.create("sinks", record, actor="usr_test")
    sent = Recorder()
    deliverer = app.services["detect"].deliverer
    deliverer.transport = sent
    deliverer.sleep = lambda seconds: None
    return app, sent


def flush(app):
    """One round of the scheduler's job, then what the delivery thread would do."""
    moved = casenotify.drain(app)
    app.services["detect"].deliverer.drain()
    return moved


def events(sent):
    return [request.headers["X-Trailgrep-Event"] for request in sent.requests]


@pytest.fixture
def running(tmp_path):
    app, sent = server(tmp_path)
    yield app, sent
    app.close()


def test_opening_a_case_sends_case_created_to_the_sink(running):
    app, sent = running
    case = app.services["cases"].create(
        {"title": "Suspicious key use", "severity": "high", "owner": "ann@example.com",
         "tags": ["aws"]}, actor="root@example.com")
    assert sent.requests == []                                # nothing leaves in the request
    assert casenotify.outbox(app).backlog("case_event") == 1
    assert flush(app) == 1
    assert events(sent) == ["case.created"]
    body = sent.requests[0].json()
    assert (body["kind"], body["event"], body["id"]) == ("case", "case.created", case.id)
    assert body["case"]["owner"] == "ann@example.com" and body["severity"] == "high"
    assert body["url"] == "https://trailgrep.example.com/alerts/cases/%s" % case.id
    assert body["trailgrep"]["case_url"] == body["url"]
    assert casenotify.outbox(app).backlog("case_event") == 0
    assert flush(app) == 0 and len(sent.requests) == 1        # and it is sent once


def test_a_status_change_and_a_new_owner_are_sent_and_other_edits_are_not(running):
    app, sent = running
    cases = app.services["cases"]
    case = cases.create({"title": "Suspicious key use"}, actor="root@example.com")
    flush(app)
    cases.update(case.id, {"title": "Suspicious key use by alice", "tags": ["aws"]},
                 actor="root@example.com")
    cases.add_note(case.id, "Looked at the trail.", actor="root@example.com")
    assert flush(app) == 0
    cases.update(case.id, {"owner": "ann@example.com"}, actor="root@example.com")
    cases.update(case.id, {"status": "in_progress"}, actor="ann@example.com")
    cases.update(case.id, {"status": "resolved", "resolution": "The keys were rotated."},
                 actor="ann@example.com")
    cases.update(case.id, {"owner": None}, actor="ann@example.com")     # cleared: no message
    assert flush(app) == 3
    assert events(sent) == ["case.created", "case.assigned", "case.status_changed",
                            "case.status_changed"]
    last = sent.requests[-1].json()
    assert last["title"] == "Case resolved: Suspicious key use by alice"
    assert last["case"]["previous"] == "in_progress"
    assert "Resolution: The keys were rotated." in last["message"]
    assert sent.requests[1].json()["case"]["changed_by"] == "root@example.com"


def test_one_update_that_changes_owner_and_status_sends_both(running):
    app, sent = running
    cases = app.services["cases"]
    case = cases.create({"title": "Two at once"}, actor="root@example.com")
    cases.update(case.id, {"owner": "ann@example.com", "status": "in_progress"},
                 actor="root@example.com")
    assert flush(app) == 3
    assert sorted(events(sent)) == ["case.assigned", "case.created", "case.status_changed"]


def test_a_change_that_is_refused_sends_nothing(running):
    app, sent = running
    cases = app.services["cases"]
    case = cases.create({"title": "Kept open"}, actor="root@example.com")
    flush(app)
    with pytest.raises(ValidationError):
        cases.update(case.id, {"status": "resolved"}, actor="root@example.com")   # no resolution
    with pytest.raises(Exception):
        with app.store.transaction():
            cases.update(case.id, {"status": "in_progress"}, actor="root@example.com")
            raise RuntimeError("the request failed after the change")
    assert casenotify.outbox(app).backlog("case_event") == 0
    assert flush(app) == 0 and events(sent) == ["case.created"]
    assert app.services["cases"].get(case.id).body["status"] == "open"


def test_a_sinks_own_routing_decides(tmp_path):
    app, sent = server(tmp_path, exclude_rule_ids=["trailgrep.case"])
    try:
        app.services["cases"].create({"title": "Not for this sink", "severity": "critical"},
                                     actor="root@example.com")
        assert flush(app) == 1 and sent.requests == []
        skipped = [row for row in app.store.list_all("deliveries")
                   if row.body.get("rule_id") == "trailgrep.case"]
        assert [row.body["reason"] for row in skipped] == ["rule_excluded"]
    finally:
        app.close()


def test_a_minimum_severity_applies_to_the_severity_of_the_case(tmp_path):
    app, sent = server(tmp_path, min_severity="high")
    try:
        cases = app.services["cases"]
        cases.create({"title": "Low", "severity": "low"}, actor="root@example.com")
        cases.create({"title": "High", "severity": "high"}, actor="root@example.com")
        flush(app)
        assert [request.json()["name"] for request in sent.requests] == ["High"]
    finally:
        app.close()


def test_the_delivery_is_in_the_delivery_log_like_an_alerts(running):
    app, sent = running
    case = app.services["cases"].create({"title": "Logged"}, actor="root@example.com")
    flush(app)
    rows = [row.body for row in app.store.list_all("deliveries")]
    assert len(rows) == 1
    assert (rows[0]["status"], rows[0]["sink_name"], rows[0]["rule_id"]) == (
        "delivered", "secops-hook", "trailgrep.case")
    assert rows[0]["detection_id"].startswith("case_%s_" % case.id)
    assert rows[0]["alert_id"] is None


def test_a_change_made_by_another_process_is_sent_by_the_one_that_does_the_work(tmp_path):
    clock = Clock()
    worker, sent = server(tmp_path, clock)
    other = make_app(tmp_path, clock=clock, config={"scheduler": False},
                     service_modules=("trailgrep.cases.service",))
    try:
        other.services["cases"].create({"title": "Opened on the other node"},
                                       actor="root@example.com")
        assert casenotify.drain(other) == 0                   # it has no delivery queue
        assert flush(worker) == 1
        assert events(sent) == ["case.created"]
        assert sent.requests[0].json()["name"] == "Opened on the other node"
    finally:
        other.close()
        worker.close()


def test_the_scheduler_has_the_job_and_only_the_lease_holder_runs_it(tmp_path):
    clock = Clock()
    worker, sent = server(tmp_path, clock)
    standby = make_app(tmp_path, clock=clock, config={"scheduler": False},
                       service_modules=SERVICES)
    try:
        worker.start()
        standby.start()
        worker.services["detect"].deliverer.stop()            # the test sends, not a thread
        standby.services["cases"].create({"title": "From the standby"},
                                         actor="root@example.com")
        assert "housekeeping.cases" not in standby.scheduler.run_due()
        assert casenotify.outbox(worker).backlog("case_event") == 1
        assert "housekeeping.cases" in worker.scheduler.run_due()
        worker.services["detect"].deliverer.drain()
        assert events(sent) == ["case.created"]
    finally:
        standby.close()
        worker.close()


def test_events_wait_while_no_delivery_queue_exists(tmp_path):
    app = make_app(tmp_path, config={"scheduler": False},
                   service_modules=("trailgrep.cases.service",))
    try:
        app.services["cases"].create({"title": "Waiting"}, actor="root@example.com")
        assert casenotify.drain(app) == 0
        assert casenotify.outbox(app).backlog("case_event") == 1
    finally:
        app.close()


def test_a_full_queue_leaves_the_event_for_the_next_round(running):
    app, sent = running
    app.services["cases"].create({"title": "Held"}, actor="root@example.com")
    deliverer = app.services["detect"].deliverer
    real = deliverer.submit
    deliverer.submit = lambda *args: False
    assert casenotify.drain(app) == 0
    assert casenotify.outbox(app).backlog("case_event") == 1
    deliverer.submit = real
    assert flush(app) == 1 and events(sent) == ["case.created"]


def test_a_listener_that_breaks_never_fails_the_change(tmp_path):
    store = Store(str(tmp_path / "trailgrep.db"), secret_key="k" * 32)
    try:
        seen = []
        store.on_change("cases", lambda change: seen.append(change["op"]))
        store.on_change("cases", lambda change: 1 / 0)
        record = store.create("cases", {"title": "Still saved", "severity": "low",
                                        "status": "open"}, actor="usr_1")
        store.update("cases", record.id, dict(record.body, status="in_progress"), actor="usr_1")
        store.delete("cases", record.id, actor="usr_1")
        assert seen == ["create", "update", "delete"]
        assert store.change_hook_errors == 3
        with pytest.raises(TypeError):
            store.on_change("cases", "not a callable")
        with pytest.raises(Exception):
            store.on_change("no_such_kind", lambda change: None)
    finally:
        store.close()


def test_what_a_listener_writes_is_undone_with_the_change(tmp_path):
    store = Store(str(tmp_path / "trailgrep.db"), secret_key="k" * 32)
    try:
        box = Outbox(store)
        store.on_change("cases", lambda change: box.add("t", {"id": change["id"],
                                                             "op": change["op"]}))
        with pytest.raises(RuntimeError):
            with store.transaction():
                store.create("cases", {"title": "Undone", "severity": "low",
                                       "status": "open"}, actor="usr_1")
                raise RuntimeError("later step failed")
        assert box.backlog() == 0 and store.count("cases") == 0
        kept = store.create("cases", {"title": "Kept", "severity": "low", "status": "open"},
                            actor="usr_1")
        rows = box.take("t")
        assert [row["body"] for row in rows] == [{"id": kept.id, "op": "create"}]
        assert box.ack([row["seq"] for row in rows]) == 1 and box.take("t") == []
    finally:
        store.close()


def test_the_change_a_listener_sees_has_no_secret(tmp_path):
    store = Store(str(tmp_path / "trailgrep.db"), secret_key="k" * 32)
    try:
        seen = []
        store.on_change("sinks", seen.append)
        store.create("sinks", {"name": "hook", "type": "webhook",
                               "config": {"url": "https://example.com/hook",
                                          "secret": "walnut-walnut-walnut"}}, actor="usr_1")
        assert seen[0]["op"] == "create" and seen[0]["before"] is None
        assert seen[0]["actor"]["id"] == "usr_1"
        assert "walnut" not in repr(seen[0]) and "enc:v1:" not in repr(seen[0])
    finally:
        store.close()


def test_the_outbox_takes_json_objects_of_a_sane_size(tmp_path):
    store = Store(str(tmp_path / "trailgrep.db"), secret_key="k" * 32)
    try:
        box = Outbox(store)
        for bad in (None, "text", ["list"]):
            with pytest.raises(ValueError):
                box.add("t", bad)
        with pytest.raises(ValueError):
            box.add("", {})
        with pytest.raises(ValueError):
            box.add("t", {"big": "x" * (MAX_BODY_BYTES + 1)})
        first = box.add("t", {"n": 1})
        second = box.add("u", {"n": 2})
        assert second > first
        assert (box.backlog(), box.backlog("t"), box.backlog("u")) == (2, 1, 1)
        assert [row["body"] for row in box.take("t", 10)] == [{"n": 1}]
        assert box.ack([]) == 0 and box.ack([first, 999999]) == 1
        assert box.backlog() == 1
    finally:
        store.close()
