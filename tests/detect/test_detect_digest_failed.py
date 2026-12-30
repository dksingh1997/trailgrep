"""A digest that the destination refuses: what the records say of the alerts in it.

No kill here, only a reported failure: the destination answers 503 to every attempt.
The open digest is taken out of the state before it is sent; when the send fails the
alerts are gone from memory, and the one delivery record that was written was for a
made-up detection `digest_<hash>` with no alert id and no rule id. The records of the
alerts themselves said `queued`, and nothing else, for ever: "held for a digest" for a
digest that never arrived. An alert that is not delivered after its retries is not
sent later, and its records say so; an alert in a digest is no different.

What holds now. Every alert of a digest that was not delivered gets a record `failed`
with the reason `digest_failed`, the sink and the error of the digest, and the same
for an alert a rate limit held back whose summary was not delivered
(`summary_failed`). The digest's own record names no alert: it is the record of none.
A digest of one alert goes out as that alert and is recorded on it. An alert that
fills a digest is said to be held before the record that says what became of that
digest. With the server's store, the records of the alerts, the record of the digest
and the end of the held rows are one transaction.
"""

import json
import os
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from detect_fixtures import T0, Transport, slack_sink  # noqa: E402
from journal_fixtures import WINDOW, alert, restart, sink  # noqa: E402,F401

from trailgrep.detect import DetectionStore, Deliverer  # noqa: E402
from trailgrep.sinks import DeliveryState, Response  # noqa: E402

WAIT = 10.0
# The reasons as the delivery records have them (docs/site/detections/sinks.md).
DIGEST_FAILED, SUMMARY_FAILED = "digest_failed", "summary_failed"


def _detection(number):
    return {"detection_id": "det_%04d" % number, "rule_id": "rule-one", "rule_name": "Rule one",
            "severity": "medium", "title": "Rule one matched",
            "_time": "2026-01-01T00:00:00.000Z", "tags": ["test"], "count": 1}


def _deliverer(store, transport, clock, **options):
    return Deliverer(store, [slack_sink(**options)], transport=transport,
                     sleep=lambda seconds: None, now=lambda: clock["now"],
                     state=DeliveryState())


def _held(deliverer, count, first=0):
    for number in range(first, first + count):
        deliverer.submit(_detection(number), None, "alert_%d" % number)
    return deliverer.drain()


def _of(store, number):
    """The records of one alert, oldest first: status and reason."""
    return [(record["status"], record.get("reason"))
            for record in store.list_deliveries(alert_id="alert_%d" % number)]


def test_the_alerts_of_a_digest_that_failed_are_recorded_as_not_sent():
    store, state = DetectionStore(), DeliveryState()
    transport = Transport(*([503] * 50))             # the destination is down
    clock = {"now": T0}
    deliverer = Deliverer(store, [slack_sink(digest_seconds=300, max_retries=1)],
                          transport=transport, sleep=lambda seconds: None,
                          now=lambda: clock["now"], state=state)
    for number in range(3):
        deliverer.submit(_detection(number), None, "alert_%d" % number)
    assert [r["status"] for r in deliverer.drain()] == ["queued"] * 3

    clock["now"] += 301                              # the window is over
    flushed = deliverer.flush()
    assert [r["status"] for r in flushed] == ["failed"] and len(transport.requests) == 2
    assert state.digests == {}                       # nothing is kept to send later

    clock["now"] += 3600
    assert deliverer.flush(force=True) == [] and len(transport.requests) == 2

    told = {}
    for number in range(3):
        mine = store.list_deliveries(alert_id="alert_%d" % number)
        named = [r for r in store.list_deliveries() if r["status"] == "failed"
                 and "det_%04d" % number in json.dumps(r)]
        told["alert_%d" % number] = ([r["status"] for r in mine], len(named))
    assert all(statuses[-1] != "queued" or named for statuses, named in told.values()), (
        "the digest failed and was thrown away; per alert (its own records, failed "
        "records that name it): %r; the failed record is for %r with alert_id %r"
        % (told, flushed[0]["detection_id"], flushed[0]["alert_id"]))


def test_the_record_of_each_alert_names_the_alert_the_sink_and_the_error_of_the_digest():
    store, clock = DetectionStore(), {"now": T0}
    deliverer = _deliverer(store, Transport(*([503] * 50)), clock, digest_seconds=300,
                           max_retries=1)
    _held(deliverer, 3)
    clock["now"] += 301
    flushed = deliverer.flush()

    assert [(r["status"], r["alert_id"], r["rule_id"]) for r in flushed] == \
        [("failed", None, None)]                     # the digest is the record of no alert
    assert flushed[0]["detection_id"].startswith("digest_") and len(flushed[0]["attempts"]) == 2
    for number in range(3):
        assert _of(store, number) == [("queued", "digest"), ("failed", DIGEST_FAILED)]
        last = store.list_deliveries(alert_id="alert_%d" % number)[-1]
        assert (last["detection_id"], last["rule_id"]) == ("det_%04d" % number, "rule-one")
        assert (last["sink_id"], last["sink_name"], last["sink_type"]) == \
            ("snk_secops-slack", "secops-slack", "slack")
        assert last["http_status"] == 503 and last["attempts"] == []
        assert last["error"] == "The digest with this alert was not delivered: " \
            + flushed[0]["error"]
        assert last["time"] == "2026-12-20T10:05:01.000Z"       # when it failed
    assert len(store.list_deliveries()) == 3 + 1 + 3


def test_a_digest_that_arrives_adds_no_record_to_its_alerts():
    store, clock = DetectionStore(), {"now": T0}
    deliverer = _deliverer(store, Transport(), clock, digest_seconds=300)
    _held(deliverer, 3)
    clock["now"] += 301
    assert [(r["status"], r["alert_id"]) for r in deliverer.flush()] == [("delivered", None)]
    assert [_of(store, number) for number in range(3)] == [[("queued", "digest")]] * 3
    assert len(store.list_deliveries()) == 4


def test_a_digest_of_one_alert_is_recorded_on_that_alert():
    for answers, expected in (([503] * 9, ("failed", "http_503")), ([], ("delivered", None))):
        store, clock = DetectionStore(), {"now": T0}
        transport = Transport(*answers)
        deliverer = _deliverer(store, transport, clock, digest_seconds=300, max_retries=1)
        _held(deliverer, 1)
        clock["now"] += 301
        flushed = deliverer.flush()
        # It went out as the alert itself, so this is the alert's own record: no second
        # one is needed to say what became of it.
        assert [(r["status"], r["alert_id"], r["detection_id"], r["rule_id"])
                for r in flushed] == [(expected[0], "alert_0", "det_0000", "rule-one")]
        assert _of(store, 0) == [("queued", "digest"), expected]
        assert len(store.list_deliveries()) == 2
        assert "alerts" not in transport.requests[0].json()


def test_an_alert_that_fills_a_digest_is_said_to_be_held_before_the_digest_fails():
    store, clock = DetectionStore(), {"now": T0}
    transport = Transport(*([503] * 50))
    deliverer = _deliverer(store, transport, clock, digest_seconds=300, digest_max=3,
                           max_retries=0)
    records = _held(deliverer, 3)
    assert len(transport.requests) == 1              # full: it went out at once
    # What the worker wrote, in its order: the third alert is held, then the digest.
    assert [(r["status"], r["alert_id"]) for r in records] == [
        ("queued", "alert_0"), ("queued", "alert_1"), ("queued", "alert_2"), ("failed", None)]
    for number in range(3):
        assert _of(store, number) == [("queued", "digest"), ("failed", DIGEST_FAILED)], number


def test_a_digest_that_the_next_alert_sends_is_not_recorded_on_that_alert():
    for answers, digest in (([503] * 2, "failed"), ([], "delivered")):
        store, clock = DetectionStore(), {"now": T0}
        deliverer = _deliverer(store, Transport(*answers), clock, digest_seconds=300,
                               max_retries=1)
        _held(deliverer, 2)
        clock["now"] += 301                          # the window of the two is over
        records = _held(deliverer, 1, first=2)       # the third opens a new digest
        assert [(r["status"], r["alert_id"]) for r in records] == [
            (digest, None), ("queued", "alert_2")]
        assert _of(store, 2) == [("queued", "digest")]      # it was not in that digest
        expected = [("queued", "digest")] + ([("failed", DIGEST_FAILED)]
                                              if digest == "failed" else [])
        assert [_of(store, number) for number in range(2)] == [expected, expected]


def test_a_summary_that_failed_is_recorded_on_every_alert_it_named():
    store, clock = DetectionStore(), {"now": T0}
    transport = Transport(200, *([503] * 50))
    deliverer = _deliverer(store, transport, clock, rate_limit_per_minute=1, max_retries=1)
    assert [r["status"] for r in _held(deliverer, 3)] == \
        ["delivered", "rate_limited", "rate_limited"]
    clock["now"] += 61                               # the minute is over
    flushed = deliverer.flush()
    assert [(r["status"], r["alert_id"]) for r in flushed] == [("failed", None)]
    assert flushed[0]["detection_id"].startswith("summary_")
    assert _of(store, 0) == [("delivered", None)]
    for number in (1, 2):
        assert _of(store, number) == [("rate_limited", "rate_limit"),
                                      ("failed", SUMMARY_FAILED)]
        last = store.list_deliveries(alert_id="alert_%d" % number)[-1]
        assert (last["detection_id"], last["rule_id"], last["sink_id"]) == \
            ("det_%04d" % number, "rule-one", "snk_secops-slack")
        assert last["error"].startswith("The rate-limit summary that names this alert was "
                                        "not delivered: ")


def test_what_a_summary_sends_does_not_name_the_alert_in_trailgrep():
    store, clock = DetectionStore(), {"now": T0}
    transport = Transport()
    sinks = [sink("hook", rate_limit_per_minute=1)]
    deliverer = Deliverer(store, sinks, transport=transport, sleep=lambda seconds: None,
                          now=lambda: clock["now"], state=DeliveryState())
    for number in range(3):
        deliverer.submit(alert(number), None, "alert_%d" % number)
    deliverer.drain()
    clock["now"] += 61
    assert [r["status"] for r in deliverer.flush()] == ["delivered"]
    listed = transport.requests[1].json()["alerts"]
    assert [item["detection_id"] for item in listed] == ["det_0001", "det_0002"]
    assert sorted(listed[0]) == ["count", "detection_id", "rule_id", "rule_name", "severity",
                                 "time", "title", "url"]
    assert [_of(store, number) for number in (1, 2)] == [[("rate_limited", "rate_limit")]] * 2


# ------------------------------------------------------------ with the server's store


def _failed(restarted):
    """The failed records: which alert each is of (`-` for the message that stood for
    several) and why."""
    return sorted((record["alert_id"] or "-", record["reason"])
                  for record in restarted.detections.list_deliveries()
                  if record["status"] == "failed")


def test_with_a_journal_a_failed_digest_ends_its_rows_and_records_every_alert(restart):
    first = restart([sink("mail", digest_seconds=WINDOW, max_retries=0)], 503)
    for number in range(3):
        first.deliverer.submit(alert(number), None, "alert_%d" % number)
    first.deliverer.drain()
    assert first.waiting("digest") == 3
    first.clock[0] += WINDOW + 1
    assert [r["status"] for r in first.deliverer.flush()] == ["failed"]
    assert _failed(first) == [("-", "http_503"), ("alert_0", DIGEST_FAILED),
                              ("alert_1", DIGEST_FAILED), ("alert_2", DIGEST_FAILED)]
    assert first.waiting() == 0                      # nothing is held for a second try
    first.clock[0] += 3600
    assert first.deliverer.flush(force=True) == [] and len(first.destination.requests) == 1


def test_with_a_journal_the_records_of_the_alerts_and_the_end_of_the_rows_are_one_step(
        restart):
    sinks = [sink("mail", digest_seconds=WINDOW, max_retries=0)]
    first = restart(sinks, 503)
    for number in range(3):
        first.deliverer.submit(alert(number), None, "alert_%d" % number)
    first.deliverer.drain()
    write, refused = first.detections.record_delivery, []

    def full(record):
        # The store takes the record of the digest and of one alert, and no more.
        if record.get("reason") == DIGEST_FAILED:
            refused.append(record["alert_id"])
            if len(refused) == 2:
                raise OSError("No space left on device")
        return write(record)

    first.detections.record_delivery = full
    first.clock[0] += WINDOW + 1
    flushed = first.deliverer.flush()
    first.detections.record_delivery = write
    assert "No space left on device" in flushed[0]["store_error"]
    # Nothing of it is written: not the digest's record, not the one alert that was
    # taken. The alerts are still held, as they were when they were sent.
    assert _failed(first) == [] and first.waiting("digest") == 3
    assert first.statuses() == ["queued"] * 3

    first.deliverer.stop(timeout=0)                  # it gives back what it holds
    second = restart(sinks, 503, clock=first.clock)
    assert [r["status"] for r in second.deliverer.flush()] == ["failed"]
    assert second.destination.alerts() == ["det_0000", "det_0001", "det_0002"]
    assert _failed(second) == [("-", "http_503"), ("alert_0", DIGEST_FAILED),
                               ("alert_1", DIGEST_FAILED), ("alert_2", DIGEST_FAILED)]
    assert second.waiting() == 0


def test_with_a_journal_a_failed_summary_records_the_alerts_it_had_no_room_to_name(
        restart, monkeypatch):
    monkeypatch.setattr("trailgrep.sinks.delivery.MAX_HELD", 2)
    first = restart([sink("chat", rate_limit_per_minute=1, max_retries=0)], 200, 503)
    for number in range(5):
        first.deliverer.submit(alert(number), None, "alert_%d" % number)
    first.deliverer.drain()
    assert first.waiting("summary") == 4
    first.clock[0] += 61
    assert [r["status"] for r in first.deliverer.flush()] == ["failed"]
    summary = first.destination.requests[1]["body"]
    assert summary["count"] == 4 and len(summary["alerts"]) == 2    # it names two of four
    assert all("alert_id" not in item for item in summary["alerts"])
    assert _failed(first) == [("-", "http_503")] + [
        ("alert_%d" % number, SUMMARY_FAILED) for number in (1, 2, 3, 4)]
    assert first.waiting() == 0


class Slow(object):
    """A destination that keeps the first message it is sent until the test lets go."""

    def __init__(self):
        self.entered, self.release = threading.Event(), threading.Event()
        self.bodies = []

    def __call__(self, request):
        self.bodies.append(json.loads(request.body.decode("utf-8")))
        if len(self.bodies) == 1:
            self.entered.set()
            assert self.release.wait(WAIT), "the test did not let the message go"
        return Response(200, {}, b"ok")


def test_with_a_journal_an_alert_whose_digest_was_on_its_way_at_a_stop_is_not_sent_again(
        restart):
    """The third alert fills the digest, which goes out with it in it. The stop cannot
    wait for that send. The alert is held for the digest all the same, and its record
    says so: whoever delivers next does not put it into another digest."""
    wire = Slow()
    sinks = [sink("mail", digest_seconds=WINDOW, digest_max=3)]
    first = restart(sinks, destination=wire)
    first.deliverer.start()
    for number in range(3):
        assert first.deliverer.submit(alert(number), None, "alert_%d" % number)
    assert wire.entered.wait(WAIT), "the digest was not sent"
    thread = first.deliverer._thread
    first.deliverer.stop(timeout=0)                  # the time is over while it is sent
    wire.release.set()
    thread.join(WAIT)
    assert not thread.is_alive()

    assert [item["detection_id"] for item in wire.bodies[0]["alerts"]] == \
        ["det_0000", "det_0001", "det_0002"]
    records = first.detections.list_deliveries()
    assert sorted((r["status"], r["alert_id"]) for r in records) == [
        ("delivered", None), ("queued", "alert_0"), ("queued", "alert_1"),
        ("queued", "alert_2")]

    second = restart(sinks, clock=first.clock)
    second.deliverer.drain()
    second.clock[0] += WINDOW + 1
    second.deliverer.flush(force=True)
    assert second.destination.requests == [] and len(wire.bodies) == 1
    assert second.waiting() == 0
