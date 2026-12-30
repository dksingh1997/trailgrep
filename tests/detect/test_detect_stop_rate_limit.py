"""Alerts held back by a rate limit when the deliverer stops.

An alert over a sink's `rate_limit_per_minute` gets the delivery record `rate_limited`:
a summary follows. The held alerts live in memory, like an open digest, and a stop
sends every open digest and every rate-limit summary at once, in the time it has. For
what is still held after that time a digest's alerts were recorded as failed deliveries
with the reason `shutdown`, one record per alert. The alerts a rate limit held back
were not looked at: their last record said `rate_limited` for a summary that was never
sent, and nothing counted them.

What holds now. Without a journal (a detection store in memory) every alert a rate
limit held back is recorded with the reason `shutdown` when the stop could not send its
summary, also when the summary was on its way at that moment. With a journal (the
server's store) they stay written down, and whoever delivers next sends the summary;
only an alert the journal could not write is recorded as not sent.

No sockets. Every wait is for an event or for a record, with a deadline that is never
reached when the test passes.
"""

import os
import sys
import threading
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from detect_fixtures import T0, Transport, slack_sink  # noqa: E402
from journal_fixtures import alert, restart, sink, until  # noqa: E402,F401

from trailgrep.detect import DetectionStore, Deliverer  # noqa: E402
from trailgrep.sinks import DeliveryState, Response  # noqa: E402

WAIT = 10.0
NOT_BEGUN = "The server stopped before this alert was sent."
IN_FLIGHT = ("The server stopped while this alert was being sent; it is not known whether "
             "the destination accepted it.")
SUMMARY_STOPPED = "The server stopped before the summary that names this alert was sent."
DIGEST_STOPPED = "The server stopped before the digest with this alert was sent."


def _detection(number):
    return {"detection_id": "det_%04d" % number, "rule_id": "rule-one", "rule_name": "Rule one",
            "severity": "medium", "title": "Rule one matched",
            "_time": "2026-01-01T00:00:00.000Z", "tags": ["test"], "count": 1}


def _run(store, transport, state, count):
    deliverer = Deliverer(store, [slack_sink(rate_limit_per_minute=1)], transport=transport,
                          sleep=lambda seconds: None, now=lambda: T0, state=state)
    deliverer.start()
    for number in range(count):
        assert deliverer.submit(_detection(number), None, "alert_%d" % number)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and len(store.list_deliveries()) < count:
        time.sleep(0.02)
    statuses = [r["status"] for r in store.list_deliveries()]
    assert statuses == ["delivered"] + ["rate_limited"] * (count - 1), statuses
    return deliverer


def _of(store, number):
    """The records of one alert, oldest first: status, reason and what it says."""
    return [(record["status"], record.get("reason"), record.get("error"))
            for record in store.list_deliveries(alert_id="alert_%d" % number)]


def test_a_stop_with_time_left_sends_the_summary():
    """The half that held: with time left the summary goes out at the stop."""
    store, transport, state = DetectionStore(), Transport(), DeliveryState()
    deliverer = _run(store, transport, state, 3)
    deliverer.stop()
    assert len(transport.requests) == 2          # the first alert, then the summary
    assert deliverer.dropped == 0
    assert [r for r in store.list_deliveries() if r.get("reason") == "shutdown"] == []


def test_alerts_held_by_the_rate_limit_when_the_time_of_the_stop_is_over_are_recorded():
    store, transport, state = DetectionStore(), Transport(), DeliveryState()
    deliverer = _run(store, transport, state, 3)
    thread = deliverer._thread
    deliverer.stop(timeout=0)                    # no time left to send anything
    assert not thread.is_alive()                 # nothing is sent after this
    assert len(transport.requests) == 1          # the summary did not go out
    lost = sorted(r["detection_id"] for r in store.list_deliveries()
                  if r.get("reason") == "shutdown")
    last = dict((r["detection_id"], r["status"]) for r in store.list_deliveries())
    assert lost == ["det_0001", "det_0002"], (
        "2 alerts were held for a summary that was never sent; records with the reason "
        "shutdown: %r; the last record of each alert: %r; dropped=%d; still in memory: %d"
        % (lost, last, deliverer.dropped,
           (state.rates.get("snk_secops-slack") or {}).get("held_count", 0)))


def test_the_record_names_the_alert_and_the_sink_and_the_alerts_are_counted():
    store, transport, state = DetectionStore(), Transport(), DeliveryState()
    lines = []
    deliverer = _run(store, transport, state, 4)
    deliverer.log = lines.append
    deliverer.stop(timeout=0)
    assert _of(store, 0) == [("delivered", None, None)]
    for number in (1, 2, 3):
        assert _of(store, number) == [("rate_limited", "rate_limit", None),
                                      ("failed", "shutdown", SUMMARY_STOPPED)]
        last = store.list_deliveries(alert_id="alert_%d" % number)[-1]
        assert (last["detection_id"], last["rule_id"]) == ("det_%04d" % number, "rule-one")
        assert (last["sink_id"], last["sink_name"], last["sink_type"], last["attempts"]) == \
            ("snk_secops-slack", "secops-slack", "slack", [])
    assert deliverer.dropped == 3
    assert any("3 alert(s) not sent" in line for line in lines), lines
    # Nothing of them is left to be sent when the deliverer is started again.
    assert state.rates["snk_secops-slack"]["held_count"] == 0
    assert state.rates["snk_secops-slack"]["held"] == []


def test_alerts_a_summary_does_not_remember_by_name_are_counted_and_said(monkeypatch):
    monkeypatch.setattr("trailgrep.sinks.delivery.MAX_HELD", 2)
    store, transport, state = DetectionStore(), Transport(), DeliveryState()
    lines = []
    deliverer = _run(store, transport, state, 5)
    deliverer.log = lines.append
    deliverer.stop(timeout=0)
    lost = sorted(r["alert_id"] for r in store.list_deliveries()
                  if r.get("reason") == "shutdown")
    assert lost == ["alert_1", "alert_2"]        # the two it remembers by name
    assert deliverer.dropped == 4                # every one is counted
    assert any("4 alert(s) that the rate limit of the sink secops-slack held back were "
               "not sent, and 2 of them have no delivery record" in line
               for line in lines), lines


class Gate(object):
    """A destination that keeps one message, the `hold`-th it is sent, until the test
    lets go. It answers 200, or what it was given, in order."""

    def __init__(self, hold, *answers):
        self.hold, self.answers = hold, list(answers)
        self.entered, self.release = threading.Event(), threading.Event()
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        if len(self.requests) == self.hold:
            self.entered.set()
            assert self.release.wait(WAIT), "the test did not let the message go"
        return Response(int(self.answers.pop(0) if self.answers else 200), {}, b"ok")


def _started(store, gate, clock, **options):
    deliverer = Deliverer(store, [slack_sink(**options)], transport=gate,
                          sleep=lambda seconds: None, now=lambda: clock["now"],
                          state=DeliveryState())
    deliverer.start()
    return deliverer


def _accepted(deliverer, store, numbers):
    """Hand alerts to the worker and wait until each has a record."""
    have = len(store.list_deliveries())
    for number in numbers:
        assert deliverer.submit(_detection(number), None, "alert_%d" % number)
    until(lambda: len(store.list_deliveries()) >= have + len(numbers), WAIT,
          "the worker did not record the alerts")


@pytest.mark.parametrize("answer, after", [(200, ["delivered"]), (503, [])])
def test_a_summary_that_is_on_its_way_at_the_stop_is_recorded_alert_by_alert(answer, after):
    """The minute is over and the next alert sends the summary. The stop cannot wait for
    it. Its alerts are recorded then; the summary's own record follows only when the
    destination took it after all."""
    store, clock = DetectionStore(), {"now": T0}
    gate = Gate(2, 200, answer)                  # the first alert, then the summary
    deliverer = _started(store, gate, clock, rate_limit_per_minute=1, max_retries=0)
    _accepted(deliverer, store, [0, 1, 2])
    clock["now"] += 61
    assert deliverer.submit(_detection(3), None, "alert_3")
    assert gate.entered.wait(WAIT), "the summary was not sent"
    thread = deliverer._thread
    deliverer.stop(timeout=0)

    for number in (1, 2):
        assert _of(store, number) == [("rate_limited", "rate_limit", None),
                                      ("failed", "shutdown", SUMMARY_STOPPED)]
    # The alert that came after them was not begun: the sink was sending the summary.
    assert _of(store, 3) == [("failed", "shutdown", NOT_BEGUN)]
    assert deliverer.dropped == 3

    gate.release.set()
    thread.join(WAIT)
    assert not thread.is_alive()
    assert len(gate.requests) == 2               # the stop began nothing more
    summary = [r["status"] for r in store.list_deliveries()
               if str(r["detection_id"]).startswith("summary_")]
    assert summary == after
    assert [len(_of(store, number)) for number in (1, 2, 3)] == [2, 2, 1]


def test_an_alert_that_filled_a_digest_on_its_way_at_the_stop_has_one_record_for_it():
    store, clock = DetectionStore(), {"now": T0}
    gate = Gate(1)                               # the digest of three
    deliverer = _started(store, gate, clock, digest_seconds=300, digest_max=3)
    for number in range(3):
        assert deliverer.submit(_detection(number), None, "alert_%d" % number)
    assert gate.entered.wait(WAIT), "the digest was not sent"
    thread = deliverer._thread
    deliverer.stop(timeout=0)

    for number in (0, 1):
        assert _of(store, number) == [("queued", "digest", None),
                                      ("failed", "shutdown", DIGEST_STOPPED)]
    # The third is the alert the worker has in its hands, and it is in that digest. The
    # stop says of it once what became of it for this sink.
    assert _of(store, 2) == [("failed", "shutdown", IN_FLIGHT)]
    assert deliverer.dropped == 3

    gate.release.set()
    thread.join(WAIT)
    assert not thread.is_alive()
    assert [(r["status"], r["alert_id"]) for r in store.list_deliveries()][-1] == \
        ("delivered", None)                      # it arrived after all, and that is said
    assert [len(_of(store, number)) for number in range(3)] == [2, 2, 1]


def test_an_alert_that_waits_behind_a_digest_on_its_way_is_said_to_be_not_begun():
    store, clock = DetectionStore(), {"now": T0}
    gate = Gate(1)                               # the digest of the first two
    deliverer = _started(store, gate, clock, digest_seconds=300)
    _accepted(deliverer, store, [0, 1])
    clock["now"] += 301                          # their window is over
    assert deliverer.submit(_detection(2), None, "alert_2")
    assert gate.entered.wait(WAIT), "the digest was not sent"
    thread = deliverer._thread
    deliverer.stop(timeout=0)

    for number in (0, 1):
        assert _of(store, number) == [("queued", "digest", None),
                                      ("failed", "shutdown", DIGEST_STOPPED)]
    assert _of(store, 2) == [("failed", "shutdown", NOT_BEGUN)]
    assert deliverer.dropped == 3
    gate.release.set()
    thread.join(WAIT)
    assert not thread.is_alive() and len(gate.requests) == 1


# ------------------------------------------------------------ with the server's store


def test_with_a_journal_the_held_alerts_stay_and_the_next_deliverer_sends_the_summary(
        restart):
    sinks = [sink("chat", rate_limit_per_minute=1)]
    first = restart(sinks)
    first.deliverer.start()
    for number in range(3):
        assert first.deliverer.submit(alert(number), None, "alert_%d" % number)
    until(lambda: len(first.detections.list_deliveries()) == 3, WAIT,
          "the worker did not record the alerts")
    first.deliverer.stop(timeout=0)

    assert first.statuses() == ["delivered", "rate_limited", "rate_limited"]
    assert first.deliverer.dropped == 0 and first.deliverer.waiting == 2
    assert first.waiting("summary") == 2         # written down, and nobody's now

    second = restart(sinks, clock=first.clock)
    second.clock[0] += 61                        # the minute is over
    assert [r["status"] for r in second.deliverer.flush()] == ["delivered"]
    assert second.destination.alerts() == ["det_0001", "det_0002"]
    assert second.waiting() == 0


def test_with_a_journal_an_alert_it_could_not_write_is_recorded_at_the_stop(restart):
    """The journal refuses the row of an alert that is held back. The alert is counted
    in memory all the same, so that the limit holds; it is in no journal, and a stop
    that cannot send the summary says so."""
    first = restart([sink("chat", rate_limit_per_minute=1)])
    write = first.deliverer.journal.hold_once

    def full(kind, *rest, **more):
        if kind == "summary":
            raise OSError("No space left on device")
        return write(kind, *rest, **more)

    first.deliverer.journal.hold_once = full
    for number in range(3):
        first.deliverer.submit(alert(number), None, "alert_%d" % number)
    assert [r["status"] for r in first.deliverer.drain()] == \
        ["delivered", "rate_limited", "rate_limited"]
    assert first.waiting("summary") == 0         # neither is written down
    first.deliverer.stop(timeout=0)

    lost = sorted((r["alert_id"], r["reason"], r["error"])
                  for r in first.detections.list_deliveries() if r["status"] == "failed")
    assert lost == [("alert_1", "shutdown", SUMMARY_STOPPED),
                    ("alert_2", "shutdown", SUMMARY_STOPPED)]
    assert first.deliverer.dropped == 2 and first.deliverer.waiting == 0
