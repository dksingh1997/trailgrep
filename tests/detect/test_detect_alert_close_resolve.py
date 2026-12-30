"""Closing an alert tells the destinations that have such a notion, once.

What a user lost: the incident a pager opened for the alert stayed open after the
analyst closed the alert, and went on paging and escalating until somebody closed it
there by hand; a machine destination never got `alert.resolved`. Nothing was recorded
either: the delivery log of the alert had the trigger and no second record, not even a
skipped one. The sending side existed (`trailgrep.sinks.resolve`) and nothing called it.

The promise is the section "Resolve notifications" of `docs/site/detections/sinks.md`.

One process, the real routes and the real `detect` service; the transport is a
recorder. Nothing is timed: the delivery queue is drained by hand.
"""

import calendar

import pytest

from trailgrep.api.testing import call
from trailgrep.detect.held import QUEUED
from trailgrep.engine.fake import FakeEngine
from trailgrep.server.app import App
from trailgrep.sinks.model import Response

NOW = calendar.timegm((2026, 12, 24, 10, 0, 0))
DETECTION = {"detection_id": "d_0001", "rule_id": "r1", "rule_name": "Key created",
             "severity": "high", "title": "Access key created for deploy-bot",
             "_time": "2026-12-24T09:00:00.000Z", "group": {"user": "deploy-bot"},
             "dedup_key": "r1:deploy-bot", "count": 1}
HOOK = {"name": "soar-hook", "type": "webhook",
        "config": {"url": "https://hooks.example.com/soar"}}
CHAT = {"name": "secops-chat", "type": "slack",
        "config": {"webhook_url": "env:TRAILGREP_SECRET_CHAT_HOOK"}}
ENV = {"TRAILGREP_SECRET_CHAT_HOOK": "https://hooks.slack.com/services/T000/B000/XXXX"}


class Recorder(object):
    """A transport that answers 200, or what `answers` says first."""

    def __init__(self):
        self.requests = []
        self.answers = []

    def __call__(self, request):
        self.requests.append(request)
        status = self.answers.pop(0) if self.answers else 200
        return Response(status, {}, b"ok")


def server(data_dir, sinks=(HOOK,)):
    app = App({"data_dir": str(data_dir)}, engine=FakeEngine(), clock=lambda: NOW,
              env=dict(ENV), log=lambda message: None)
    if "detect" not in app.services:
        app.close()
        pytest.skip("the app runs without the detect service here")
    names = set(record.body.get("name") for record in app.store.list_all("sinks"))
    for sink in sinks:
        if sink["name"] not in names:
            app.store.create("sinks", dict(sink), actor="usr_test")
    sent = Recorder()
    deliverer = app.services["detect"].deliverer
    deliverer.transport = sent
    deliverer.sleep = lambda seconds: None
    return app, sent


@pytest.fixture
def running(tmp_path):
    app, sent = server(tmp_path / "data")
    yield app, sent
    app.close()


def opened(app, **changes):
    """An alert that was opened and delivered, as the evaluator does it."""
    detect = app.services["detect"]
    detection = dict(DETECTION, **changes)
    alert = detect.detections.add_alerted(dict(detection))
    detect.deliverer.submit(dict(detection, alert_id=alert["id"]), None, alert["id"])
    detect.deliverer.drain()
    return alert["id"]


def everything_sent(app):
    """All that the delivery thread would still do."""
    deliverer = app.services["detect"].deliverer
    deliverer.drain()
    deliverer.flush(force=True)


def patch(app, alert_id, **changes):
    answer = call(app, app.router, "PATCH", "/v1/alerts/%s" % alert_id, changes)
    assert answer.status == 200, answer.json_body()
    return answer.json_body()


def events(sent):
    return [request.headers.get("X-Trailgrep-Event") for request in sent.requests]


def log_of(app, alert_id):
    records = app.services["detect"].detections.list_deliveries(alert_id=alert_id)
    return [(record["sink_name"], record["action"], record["status"], record.get("reason"))
            for record in records]


def test_control_the_alert_itself_reaches_the_destination(running):
    app, sent = running
    alert_id = opened(app)
    assert events(sent) == ["alert.triggered"]
    assert log_of(app, alert_id) == [("soar-hook", "trigger", "delivered", None)]


def test_closing_the_alert_tells_the_destination_that_it_is_resolved(running):
    app, sent = running
    alert_id = opened(app)
    assert patch(app, alert_id, status="closed", resolution="true_positive")["status"] \
        == "closed"
    everything_sent(app)
    assert events(sent) == ["alert.triggered", "alert.resolved"], (
        "the alert was closed (PATCH answered 200, status closed) and the webhook, a "
        "sink that supports it with send_resolved on, received %r; the delivery log of "
        "the alert has %r" % (events(sent), log_of(app, alert_id)))
    assert log_of(app, alert_id) == [("soar-hook", "trigger", "delivered", None),
                                     ("soar-hook", "resolve", "delivered", None)]


def test_the_request_only_queues_it_and_the_worker_sends_it(running):
    """The close is answered before anything is sent: the resolve waits in the queue and
    in the journal like an opened alert, and the worker sends it."""
    app, sent = running
    alert_id = opened(app)
    deliverer = app.services["detect"].deliverer
    patch(app, alert_id, status="closed")
    assert events(sent) == ["alert.triggered"] and deliverer.pending == 1
    waiting = deliverer.journal.rows(QUEUED)
    assert [(row["body"]["action"], row["body"]["alert_id"]) for row in waiting] == [
        ("resolve", alert_id)]
    everything_sent(app)
    assert events(sent) == ["alert.triggered", "alert.resolved"]
    assert deliverer.pending == 0 and deliverer.journal.rows(QUEUED) == []


def test_a_change_that_closes_nothing_tells_nobody(running):
    app, sent = running
    alert_id = opened(app)
    patch(app, alert_id, status="acknowledged")
    patch(app, alert_id, note="looking at it", assignee="alice")
    everything_sent(app)
    assert events(sent) == ["alert.triggered"]
    assert app.services["detect"].deliverer.pending == 0


def test_closing_twice_tells_the_destination_once(running):
    """A second close of a closed alert changes no status. A close after a reopen does,
    and the destination, which was told and never heard of the reopening, is not told
    again."""
    app, sent = running
    alert_id = opened(app)
    patch(app, alert_id, status="closed")
    patch(app, alert_id, status="closed", note="closed again")
    everything_sent(app)
    assert events(sent) == ["alert.triggered", "alert.resolved"]
    patch(app, alert_id, status="open")
    everything_sent(app)
    patch(app, alert_id, status="closed")
    everything_sent(app)
    assert events(sent) == ["alert.triggered", "alert.resolved"]
    assert log_of(app, alert_id) == [("soar-hook", "trigger", "delivered", None),
                                     ("soar-hook", "resolve", "delivered", None)]


def test_a_destination_that_was_down_is_told_by_the_next_close(running):
    """The resolve has the retries of the sink. When they all fail the record says so,
    and a close after a reopen tells the destination then."""
    app, sent = running
    alert_id = opened(app)
    sent.answers = [503, 503, 200]                       # two retries, then it is taken
    patch(app, alert_id, status="closed")
    everything_sent(app)
    assert events(sent) == ["alert.triggered"] + ["alert.resolved"] * 3
    assert log_of(app, alert_id)[-1] == ("soar-hook", "resolve", "delivered", None)

    other = opened(app, detection_id="d_0002", dedup_key="r1:build-bot")
    sent.answers = [503] * 20                            # down for every attempt
    patch(app, other, status="closed")
    everything_sent(app)
    assert log_of(app, other)[-1][1:3] == ("resolve", "failed")
    patch(app, other, status="open")
    before = len(sent.requests)
    sent.answers = []
    patch(app, other, status="closed")
    everything_sent(app)
    assert events(sent)[before:] == ["alert.resolved"]
    assert log_of(app, other)[-1] == ("soar-hook", "resolve", "delivered", None)


def test_closing_several_alerts_at_once_tells_the_destination_of_each(running):
    app, sent = running
    first = opened(app)
    second = opened(app, detection_id="d_0002", dedup_key="r1:build-bot")
    answer = call(app, app.router, "PATCH", "/v1/alerts",
                  {"ids": [first, second, first], "action": "close"})
    assert answer.status == 200, answer.json_body()
    everything_sent(app)
    assert events(sent) == ["alert.triggered"] * 2 + ["alert.resolved"] * 2
    for alert_id in (first, second):
        assert log_of(app, alert_id)[-1] == ("soar-hook", "resolve", "delivered", None)


def test_a_destination_with_no_notion_of_resolving_is_not_called(tmp_path):
    """A chat sink, and a sink with `send_resolved: false`, get the alert and are not
    sent the resolve: each has a skipped record that says why."""
    quiet = dict(HOOK, name="quiet-hook", send_resolved=False,
                 config={"url": "https://hooks.example.com/quiet"})
    app, sent = server(tmp_path / "data", sinks=(CHAT, quiet))
    try:
        alert_id = opened(app)
        triggers = len(sent.requests)
        assert triggers == 2
        patch(app, alert_id, status="closed")
        everything_sent(app)
        assert len(sent.requests) == triggers, [request.url for request in sent.requests]
        assert sorted(log_of(app, alert_id)[2:]) == [
            ("quiet-hook", "resolve", "skipped", "resolve_not_supported"),
            ("secops-chat", "resolve", "skipped", "resolve_not_supported")]
    finally:
        app.close()


def test_an_alert_the_server_closes_itself_tells_the_destination(running):
    """`clear_system` closes the alert of a condition that ended (a source that is
    heard again): the same close, the same resolve."""
    app, sent = running
    detect = app.services["detect"]
    found = detect.raise_system({"detection_id": "sys_0001", "rule_id": "system.quiet-source",
                                 "rule_name": "Source went quiet", "severity": "high",
                                 "title": "No events from fw-1",
                                 "group": {"source": "fw-1"}})
    everything_sent(app)
    assert events(sent) == ["alert.triggered"]
    assert detect.clear_system("system.quiet-source", {"source": "fw-1"}) == 1
    everything_sent(app)
    assert events(sent) == ["alert.triggered", "alert.resolved"]
    assert log_of(app, found["alert_id"])[-1] == ("soar-hook", "resolve", "delivered", None)
    assert detect.clear_system("system.quiet-source", {"source": "fw-1"}) == 0
    everything_sent(app)
    assert events(sent) == ["alert.triggered", "alert.resolved"]


def test_the_close_step_of_a_playbook_tells_the_destination(running):
    from trailgrep.respond import Env, get_action
    app, sent = running
    alert_id = opened(app)
    step = get_action("close_alert")
    scope = {"alert": {"id": alert_id}, "input": {},
             "run": {"id": "run_test", "requested_by": "tomas"},
             "playbook": {"id": "pb_test", "name": "Close what was contained"}}
    env = Env(app, step.check({"resolution": "true_positive"}), scope, None, False, 15,
              "key", None, NOW)
    assert step.run(env) == {"closed": True}
    everything_sent(app)
    assert events(sent) == ["alert.triggered", "alert.resolved"]
    assert step.run(env) == {"already_closed": True}
    everything_sent(app)
    assert events(sent) == ["alert.triggered", "alert.resolved"]


def test_a_close_that_a_killed_process_did_not_send_is_sent_by_the_next_once(tmp_path):
    """Two processes on one data directory. The first closes the alert and is gone
    before its worker sends the resolve; the second takes it up from the journal and
    sends it, although the sink has the record of the trigger. When the first comes to
    its own queue after all, the destination is not told a second time."""
    first, sent_first = server(tmp_path / "data")
    try:
        alert_id = opened(first)
        patch(first, alert_id, status="closed")
        assert events(sent_first) == ["alert.triggered"]
        second, sent_second = server(tmp_path / "data")
        try:
            everything_sent(second)
            assert events(sent_second) == ["alert.resolved"]
            assert log_of(second, alert_id) == [
                ("soar-hook", "trigger", "delivered", None),
                ("soar-hook", "resolve", "delivered", None)]
            everything_sent(first)
            assert events(sent_first) == ["alert.triggered"]
            everything_sent(second)
            assert events(sent_second) == ["alert.resolved"]
            assert len(log_of(second, alert_id)) == 2
        finally:
            second.close()
    finally:
        first.close()
