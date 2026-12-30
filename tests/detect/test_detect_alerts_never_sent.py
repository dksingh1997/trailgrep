"""Alerts that Trailgrep opened and shows as open, and that no destination is ever told
about, with nothing in Trailgrep that says so.

1. The kill one step before the queue. `Evaluator._emit` opened the alert in one
   transaction (`add_alerted`) and only then handed it to the deliverer (`submit`), which
   wrote the journal row. A process that was gone between the two left an open alert
   with no journal row and no delivery record. The window was evaluated again after the
   restart, `add_alerted` answered "this group fired then", and nothing was submitted.
   The alert and its row in the journal are one transaction now (`raise_alert`); the
   tests of that are in test_detect_alert_kill.py, and the two here go through the
   evaluator's tick.

2. The destination deleted while its digest is open, by the process that holds it.
   docs/site/detections/sinks.md: "Alerts that waited for a sink that was deleted in the
   meantime are not sent. Each gets a delivery record with the status `failed` and the
   reason `unknown_sink`." `SinkAdmin.delete` emptied the delivery state and the journal
   of that sink (`DeliveryState.reset`) before `Deliverer._orphans` saw that the sink
   was gone: the alerts kept the delivery status `queued` for ever and nothing was
   recorded. Now what a sink holds is not forgotten when the sink is deleted; the
   deliverer records it and takes it out of the journal.
"""

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(__file__)), "detect"))

from detect_fixtures import T0, engine_with, stamp  # noqa: E402

from trailgrep.detect import Deliverer, Evaluator, StoreDetectionStore  # noqa: E402
from trailgrep.detect.rules import validate_rule  # noqa: E402
from trailgrep.detect.sinkadmin import SinkAdmin  # noqa: E402
from trailgrep.detect.state import DetectState  # noqa: E402
from trailgrep.sinks import DeliveryState, Response  # noqa: E402
from trailgrep.store import Store  # noqa: E402

EVERY = 300
END = T0 + EVERY
KEY = "test-key-not-real-0123456789abcdef"
WINDOW = 60


class Killed(BaseException):
    """The process is gone: nothing after this line runs."""


class Destination(object):
    def __init__(self):
        self.requests = []

    def __call__(self, request):
        self.requests.append(json.loads(request.body.decode("utf-8")))
        return Response(200, {}, b"ok")


def rule():
    return validate_rule({"id": "test.failed-login", "name": "Failed login", "severity": "low",
                          "status": "active",
                          "query": "_index=test _type=app:auth outcome=failure",
                          "window": "5m", "every": "5m", "group_by": []})


def failure(seconds):
    return {"_time": stamp(seconds), "_type": "app:auth", "outcome": "failure", "host": "a"}


def webhook(name, **options):
    out = {"id": "snk_" + name, "name": name, "type": "webhook",
           "config": {"url": "https://hooks.example.test/" + name}}
    out.update(options)
    return out


class Process(object):
    """One server process on the metadata store in `folder`: its evaluator and its
    deliverer. The engine and the detect state outlive it, as the data directory does."""

    def __init__(self, folder, engine, state):
        self.clock = [END]
        self.store = Store(os.path.join(str(folder), "meta.db"))
        self.detections = StoreDetectionStore(self.store)
        self.destination = Destination()
        self.deliverer = Deliverer(self.detections, [webhook("one")],
                                   transport=self.destination, sleep=lambda seconds: None,
                                   now=lambda: self.clock[0])
        self.evaluator = Evaluator([rule()], self.detections, engine, state=state,
                                   mode="scheduled", deliverer=self.deliverer)

    def end(self):
        self.store.close()


def run_and_kill(tmp_path, where):
    """The first process evaluates the window and is killed `where`: `before` the
    deliverer has written the alert down, or `after`. Then a second process starts on
    the same store, takes up what waited, evaluates the window again and the next one,
    and sends what is to be sent. Returns (open alerts, what the destination got)."""
    engine, state = engine_with([failure(10)]), DetectState()
    first = Process(tmp_path, engine, state)
    real = first.deliverer.submit

    def submit(*args, **kwargs):
        if where == "after":
            real(*args, **kwargs)
        raise Killed()

    first.deliverer.submit = submit
    with pytest.raises(Killed):
        first.evaluator.tick(END)
    first.end()

    second = Process(tmp_path, engine, state)
    try:
        second.deliverer.drain()                    # what `start()` does first, by hand
        second.deliverer.flush()
        second.evaluator.tick(END)                  # the window of the kill, again
        second.evaluator.tick(END + EVERY)          # and the next one
        second.deliverer.drain()
        second.deliverer.flush(force=True)
        alerts = second.detections.all_alerts()
        return alerts, second.destination.requests
    finally:
        second.end()


def test_control_an_alert_written_down_before_the_kill_is_sent_after_the_restart(tmp_path):
    alerts, sent = run_and_kill(tmp_path, "after")
    assert len(alerts) == 1
    assert [message.get("rule_id") for message in sent] == ["test.failed-login"]


def test_an_alert_opened_just_before_the_kill_is_sent_after_the_restart(tmp_path):
    """The alert is open in Trailgrep. No destination is ever told."""
    alerts, sent = run_and_kill(tmp_path, "before")
    assert len(alerts) == 1 and alerts[0]["status"] == "open"
    assert [message.get("rule_id") for message in sent] == ["test.failed-login"], (
        "the alert %s is open and was sent to no destination" % alerts[0]["id"])


# --------------------------------------------------------------------------- a deleted sink


def detection(number):
    return {"detection_id": "det_%04d" % number, "rule_id": "rule-one", "rule_name": "Rule one",
            "severity": "medium", "title": "Rule one matched", "tags": ["test"], "count": 1,
            "_time": "2026-12-20T10:00:00.000Z", "alert_id": "alert_%d" % number}


class Server(object):
    """The detection service's delivery side, wired as `DetectService.__init__` wires it:
    one `DeliveryState` shared by the sink administration and the deliverer."""

    def __init__(self, folder):
        self.clock = [T0]
        self.store = Store(os.path.join(str(folder), "meta.db"), secret_key=KEY)
        self.detections = StoreDetectionStore(self.store)
        self.destination = Destination()
        state = DeliveryState()
        now = lambda: self.clock[0]  # noqa: E731
        self.admin = SinkAdmin(self.store, self.detections, self.destination,
                               lambda seconds: None, now, state, None)
        self.deliverer = Deliverer(self.detections, self.admin.revealed, self.destination,
                                   lambda seconds: None, now, state, None)

    def statuses(self):
        return sorted((record["detection_id"], record["status"], record.get("reason"))
                      for record in self.detections.list_deliveries())


@pytest.fixture
def server(tmp_path):
    made = Server(tmp_path)
    yield made
    made.deliverer.stop(timeout=0)
    made.store.close()


def hold_three(server):
    made = server.admin.create({"name": "one", "type": "webhook", "digest_seconds": WINDOW,
                                "config": {"url": "https://hooks.example.test/one"}})
    for number in range(3):
        assert server.deliverer.submit(detection(number), None, "alert_%d" % number)
    server.deliverer.drain()
    assert server.statuses() == [("det_%04d" % n, "queued", "digest") for n in range(3)]
    assert server.deliverer.journal.count("digest") == 3
    return made["id"]


def test_control_the_digest_is_sent_when_the_sink_stays(server):
    hold_three(server)
    server.clock[0] = T0 + WINDOW + 1
    server.deliverer.flush()
    assert len(server.destination.requests) == 1
    assert server.deliverer.journal.count() == 0


def test_alerts_held_for_a_sink_deleted_by_this_process_get_a_failed_record(server):
    """Three alerts wait in the digest of a destination. An administrator deletes the
    destination. The docs say each alert gets a `failed` record with `unknown_sink`;
    instead they stay `queued` for ever and nothing holds them any more."""
    sink_id = hold_three(server)
    assert server.admin.delete(sink_id) is True
    server.clock[0] = T0 + WINDOW + 1
    server.deliverer.flush()
    assert server.destination.requests == []                       # nothing can be sent
    failed = [entry for entry in server.statuses() if entry[1] == "failed"]
    assert failed == [("det_%04d" % n, "failed", "unknown_sink") for n in range(3)], (
        "held for a deleted sink and never recorded: journal rows left %d, records %r"
        % (server.deliverer.journal.count(), server.statuses()))


def failed_of(server):
    return [entry for entry in server.statuses() if entry[1] == "failed"]


THREE_FAILED = [("det_%04d" % n, "failed", "unknown_sink") for n in range(3)]


def test_alerts_held_for_a_deleted_sink_are_recorded_by_the_process_that_starts_next(
        tmp_path):
    """The sink is deleted and the process stops before it looked at what is due."""
    first = Server(tmp_path)
    second = None
    try:
        sink_id = hold_three(first)
        assert first.admin.delete(sink_id) is True
        first.deliverer.stop(timeout=0)
        assert first.statuses() == [("det_%04d" % n, "queued", "digest") for n in range(3)]
        second = Server(tmp_path)
        second.clock[0] = T0 + WINDOW + 1
        second.deliverer.flush()
        assert second.destination.requests == [] and failed_of(second) == THREE_FAILED
        assert second.deliverer.journal.count() == 0
    finally:
        for made in (first, second):
            if made is not None:
                made.deliverer.stop(timeout=0)
                made.store.close()


def test_the_digest_of_a_sink_that_stays_is_sent_when_another_one_is_deleted(server):
    sink_id = hold_three(server)
    server.admin.create({"name": "two", "type": "webhook", "digest_seconds": WINDOW,
                         "config": {"url": "https://hooks.example.test/two"}})
    for number in range(3, 5):
        assert server.deliverer.submit(detection(number), None, "alert_%d" % number)
    server.deliverer.drain()
    assert server.deliverer.journal.count("digest") == 5 + 2    # "one" holds all five
    assert server.admin.delete(sink_id) is True
    server.clock[0] = T0 + WINDOW + 1
    server.deliverer.flush()
    digest, = server.destination.requests
    assert [item["detection_id"] for item in digest["alerts"]] == [
        "det_%04d" % n for n in range(3, 5)]
    assert failed_of(server) == [("det_%04d" % n, "failed", "unknown_sink")
                                 for n in range(5)]
    assert server.deliverer.journal.count() == 0


def test_a_new_sink_of_the_same_name_does_not_get_what_the_deleted_one_held(server):
    sink_id = hold_three(server)
    assert server.admin.delete(sink_id) is True
    again = server.admin.create({"name": "one", "type": "webhook", "digest_seconds": WINDOW,
                                 "config": {"url": "https://hooks.example.test/one"}})
    assert again["id"] != sink_id
    server.clock[0] = T0 + WINDOW + 1
    server.deliverer.flush()
    assert server.destination.requests == [] and failed_of(server) == THREE_FAILED
    assert server.deliverer.journal.count() == 0
    assert server.deliverer.flush(force=True) == []


def test_alerts_held_for_a_sink_that_another_process_deleted_get_a_failed_record(tmp_path):
    """A process that does not deliver deletes the sink. The one that holds the digest
    records its alerts when it next looks at what is due."""
    holder, other = Server(tmp_path), Server(tmp_path)
    try:
        sink_id = hold_three(holder)
        assert other.admin.delete(sink_id) is True
        holder.clock[0] = T0 + WINDOW + 1
        holder.deliverer.flush()
        assert holder.destination.requests == [] and failed_of(holder) == THREE_FAILED
        assert holder.deliverer.journal.count() == 0
    finally:
        for made in (holder, other):
            made.deliverer.stop(timeout=0)
            made.store.close()
