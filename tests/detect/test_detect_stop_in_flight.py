"""A stop while an alert is on its way: the alert the worker has in its hands.

`Deliverer.stop` says that it "does not drop what `submit` accepted". It recorded what
was still on the queue and what was held for a digest, and nothing for the alert the
worker had taken off the queue: a destination that was down and was being retried when
the time of the stop was over left that alert with no delivery record at all, for the
destination that was retried and for every destination behind it. The process then
ended and took the worker with it.

What holds now. Without a journal (a detection store in memory) every destination the
alert has no outcome for gets a record `failed` with the reason `shutdown`, and the one
that was being tried keeps the attempts that were made. With a journal (the server's
store) nothing is recorded as lost, because nothing is: the alert stays written down,
and whoever delivers next sends it to the destinations that have no record of it. In
both, a wait for the next attempt ends when the time of the stop is over, and no
further attempt is made.

No sockets. Every wait is for an event, with a deadline that is never reached when the
test passes.
"""

import os
import sys
import threading

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from detect_fixtures import T0, Transport, slack_sink  # noqa: E402
from journal_fixtures import alert, restart, sink, until  # noqa: E402,F401

from trailgrep.detect import DetectionStore, Deliverer  # noqa: E402
from trailgrep.sinks import DeliveryState, Response  # noqa: E402

WAIT = 10.0
DOWN = "https://hooks.example.test/down"


def _detection(number):
    return {"detection_id": "det_%04d" % number, "rule_id": "rule-one", "rule_name": "Rule one",
            "severity": "high", "title": "Rule one matched", "_time": "2026-01-01T00:00:00.000Z",
            "tags": ["test"], "count": 1}


class Backoff(object):
    """The `sleep` the deliverer waits with between two attempts. The first wait tells
    the test that the worker is in it, and lasts until the test lets go: the process
    would end while the worker waits."""

    def __init__(self):
        self.entered = threading.Event()
        self.release = threading.Event()

    def __call__(self, seconds):
        self.entered.set()
        self.release.wait(30)


class Wire(object):
    """Every destination of a test: the one whose address is `DOWN` answers 503, any
    other 200. It keeps the addresses it was asked for, in order."""

    def __init__(self):
        self.urls = []

    def __call__(self, request):
        self.urls.append(request.url)
        return Response(503 if request.url == DOWN else 200, {}, b"ok")

    def to(self, name):
        return [url for url in self.urls if url.endswith("/" + name)]


def down(name="pager", **options):
    return sink(name, config={"url": DOWN}, **options)


def ended(deliverer, thread):
    """Let the worker that a stop left in its wait go, and wait until it has ended."""
    until(lambda: not thread.is_alive(), WAIT, "the worker did not end after the stop")


# ----------------------------------------------------------------- the reported shapes


def test_an_alert_in_its_retries_at_the_stop_is_recorded_as_not_sent():
    store, state, wait = DetectionStore(), DeliveryState(), Backoff()
    gone = Transport(*([503] * 50))                 # the destination is down
    said = []
    deliverer = Deliverer(store, [slack_sink(max_retries=3)], transport=gone, sleep=wait,
                          now=lambda: T0, state=state, log=said.append)
    deliverer.start()
    try:
        assert deliverer.submit(_detection(0), None, "alert_0")
        assert wait.entered.wait(WAIT), "the worker never started the delivery"
        assert len(gone.requests) == 1              # one attempt made, 503, now waiting

        deliverer.stop(timeout=0.3)                 # the server stops; the process ends

        records = store.list_deliveries(alert_id="alert_0")
        assert records, (
            "stop() returned; the alert the worker was retrying has %d delivery records "
            "(dropped=%d, queue=%d). The log said: %r"
            % (len(records), deliverer.dropped, deliverer.pending, said))
        assert records[-1]["status"] == "failed"
    finally:
        wait.release.set()


def test_the_other_destinations_of_that_alert_are_recorded_too():
    """Two destinations: the first is down and being retried at the stop, the second is
    healthy. Each of them has a record after the stop."""
    store, state, wait, wire = DetectionStore(), DeliveryState(), Backoff(), Wire()
    deliverer = Deliverer(store, [down(max_retries=3), sink("chat")], transport=wire,
                          sleep=wait, now=lambda: T0, state=state)
    deliverer.start()
    try:
        assert deliverer.submit(_detection(1), None, "alert_1")
        assert wait.entered.wait(WAIT)
        deliverer.stop(timeout=0.3)
        by_sink = sorted((r.get("sink_name"), r["status"], r.get("reason"))
                         for r in store.list_deliveries(alert_id="alert_1"))
        assert [name for name, _, _ in by_sink] == ["chat", "pager"], (
            "after the stop the alert has these delivery records: %r; the healthy "
            "destination was sent %d messages" % (by_sink, len(wire.to("chat"))))
        assert ("pager", "failed", "shutdown") in by_sink
    finally:
        wait.release.set()


# ------------------------------------------------------------------------ more shapes


@pytest.mark.parametrize("action", ["trigger", "resolve"])
def test_the_record_keeps_the_attempt_that_was_made_and_says_why_no_other_followed(action):
    store, wait, wire = DetectionStore(), Backoff(), Wire()
    said = []
    deliverer = Deliverer(store, [down()], transport=wire, sleep=wait, now=lambda: T0,
                          state=DeliveryState(), log=said.append)
    deliverer.start()
    try:
        assert deliverer.submit(_detection(2), None, "alert_2", action=action)
        assert wait.entered.wait(WAIT)
        deliverer.stop(timeout=0.2)
        (record,) = store.list_deliveries(alert_id="alert_2")
        assert (record["status"], record["reason"], record["action"]) == \
            ("failed", "shutdown", action)
        assert (record["sink_name"], record["detection_id"]) == ("pager", "det_0002")
        assert [(attempt["attempt"], attempt["http_status"]) for attempt in
                record["attempts"]] == [(1, 503)]
        assert deliverer.dropped == 1
        assert any("not sent" in line for line in said), said
    finally:
        wait.release.set()


def test_the_worker_that_wakes_after_the_stop_tries_no_more_and_records_no_more():
    store, wait, wire = DetectionStore(), Backoff(), Wire()
    deliverer = Deliverer(store, [down(), sink("chat")], transport=wire, sleep=wait,
                          now=lambda: T0, state=DeliveryState())
    deliverer.start()
    thread = deliverer._thread
    try:
        assert deliverer.submit(_detection(3), None, "alert_3")
        assert wait.entered.wait(WAIT)
        deliverer.stop(timeout=0.2)
        before = [(r["sink_name"], r["status"]) for r in store.list_deliveries()]
        asked = list(wire.urls)
    finally:
        wait.release.set()
    ended(deliverer, thread)
    assert wire.urls == asked and wire.urls.count(DOWN) == 1
    assert [(r["sink_name"], r["status"]) for r in store.list_deliveries()] == before
    assert sorted(name for name, _ in before) == ["chat", "pager"]


def test_a_send_the_destination_accepted_after_the_stop_gave_up_is_recorded_as_delivered():
    """The worker is in the send itself, not between two attempts: when the stop gives
    up, nobody knows whether the destination has the alert. The record of the stop
    says so, and the answer that comes after it is recorded too."""
    store = DetectionStore()
    inside, answer = threading.Event(), threading.Event()

    def slow(request):
        inside.set()
        answer.wait(30)
        return Response(200, {}, b"ok")

    deliverer = Deliverer(store, [sink("pager")], transport=slow, sleep=lambda seconds: None,
                          now=lambda: T0, state=DeliveryState())
    deliverer.start()
    thread = deliverer._thread
    try:
        assert deliverer.submit(_detection(4), None, "alert_4")
        assert inside.wait(WAIT)
        deliverer.stop(timeout=0.2)
        (record,) = store.list_deliveries(alert_id="alert_4")
        assert (record["status"], record["reason"]) == ("failed", "shutdown")
        assert record["attempts"] == [] and "not known" in record["error"]
    finally:
        answer.set()
    ended(deliverer, thread)
    assert [r["status"] for r in store.list_deliveries(alert_id="alert_4")] == \
        ["failed", "delivered"]


def test_a_wait_for_the_next_attempt_ends_when_the_time_of_the_stop_is_over():
    """The real wait, on the real clock: the destination asks for a minute. The stop
    does not wait for it, and neither does the worker."""
    store = DetectionStore()
    asked = threading.Event()

    def busy(request):
        asked.set()
        return Response(429, {"Retry-After": "60"}, b"slow down")

    deliverer = Deliverer(store, [sink("pager")], transport=busy, state=DeliveryState())
    deliverer.start()
    thread = deliverer._thread
    assert deliverer.submit(_detection(5), None, "alert_5")
    assert asked.wait(WAIT)
    deliverer.stop(timeout=0.2)
    ended(deliverer, thread)
    (record,) = store.list_deliveries(alert_id="alert_5")
    assert (record["status"], record["reason"]) == ("failed", "shutdown")
    assert [attempt["http_status"] for attempt in record["attempts"]] == [429]


def test_a_stop_with_time_left_lets_the_retry_finish():
    store, wire = DetectionStore(), Transport(503, 200)
    deliverer = Deliverer(store, [sink("pager")], transport=wire, sleep=lambda seconds: None,
                          now=lambda: T0, state=DeliveryState())
    deliverer.start()
    assert deliverer.submit(_detection(6), None, "alert_6")
    deliverer.stop()
    (record,) = store.list_deliveries(alert_id="alert_6")
    assert record["status"] == "delivered" and len(record["attempts"]) == 2
    assert deliverer.dropped == 0


def test_a_digest_that_is_on_its_way_at_the_stop_is_recorded_alert_by_alert():
    """The window of a digest is over, and the next alert sends it. Its destination is
    down, and the time of the stop is over between two attempts: the alerts of that
    digest are in nobody's list at that moment."""
    store, state, wait, wire = DetectionStore(), DeliveryState(), Backoff(), Wire()
    clock = [T0]
    deliverer = Deliverer(store, [down(digest_seconds=60)], transport=wire, sleep=wait,
                          now=lambda: clock[0], state=state)
    deliverer.start()
    thread = deliverer._thread
    try:
        for number in (7, 8):
            assert deliverer.submit(_detection(number), None, "alert_%d" % number)
        until(lambda: len(store.list_deliveries()) == 2, WAIT, "the alerts were not held")
        assert wire.urls == []
        clock[0] += 61                              # the window is over
        assert deliverer.submit(_detection(9), None, "alert_9")
        assert wait.entered.wait(WAIT)              # refused once, waiting to try again
        deliverer.stop(timeout=0.2)
        lost = [r for r in store.list_deliveries() if r.get("reason") == "shutdown"]
        assert sorted((r["detection_id"], r["alert_id"], r["status"]) for r in lost) == [
            ("det_0007", "alert_7", "failed"), ("det_0008", "alert_8", "failed"),
            ("det_0009", "alert_9", "failed")]
        assert all(r["sink_name"] == "pager" for r in lost if r["alert_id"] != "alert_9")
        assert deliverer.dropped == 3 and state.digests == {}
        count = len(store.list_deliveries())
    finally:
        wait.release.set()
    ended(deliverer, thread)
    assert len(store.list_deliveries()) == count and wire.urls == [DOWN]


# ---------------------------------------------------------------------- with a journal


class Journaled(object):
    """A deliverer on the server's store whose wait between two attempts the test
    holds, and the destinations of the test."""

    def __init__(self, restart, sinks):
        self.wait, self.wire = Backoff(), Wire()
        self.one = restart(sinks, destination=self.wire)
        self.deliverer = self.one.deliverer
        self.deliverer.sleep = self.wait
        self.deliverer.start()
        self.thread = self.deliverer._thread

    def records(self):
        return sorted((r["sink_name"], r["status"], r.get("reason"))
                      for r in self.one.detections.list_deliveries())


@pytest.mark.parametrize("order, again", [(("pager", "chat"), ["chat", "down"]),
                                          (("chat", "pager"), ["down"])])
def test_with_a_journal_the_alert_stays_for_whoever_delivers_next(restart, order, again):
    """Nothing is recorded as lost, because nothing is. The next deliverer sends the
    alert to the destinations that have no record of it, and to no other."""
    sinks = [down() if name == "pager" else sink(name) for name in order]
    first = Journaled(restart, sinks)
    try:
        assert first.deliverer.submit(alert(9), None, "alert_9")
        assert first.wait.entered.wait(WAIT)
        first.deliverer.stop(timeout=0.2)
        assert [reason for _, _, reason in first.records()] == \
            [None] * (len(order) - len(again))
        assert first.one.waiting("queued") == 1
    finally:
        first.wait.release.set()
    ended(first.deliverer, first.thread)
    assert first.one.waiting("queued") == 1 and len(first.wire.to("down")) == 1

    after = restart(sinks, clock=first.one.clock)   # the process that starts next
    after.deliverer.drain()
    assert sorted(request["url"].rsplit("/", 1)[1]
                  for request in after.destination.requests) == again
    assert after.waiting() == 0
    assert sorted((r["sink_name"], r["status"]) for r in
                  after.detections.list_deliveries()) == [("chat", "delivered"),
                                                          ("pager", "delivered")]


def test_with_a_journal_a_worker_that_never_wakes_keeps_the_alert_until_its_claim_ends(
        restart):
    """The process lives on and its worker hangs in the wait. The alert is its own for
    as long as its claim lasts; then another deliverer takes it over and sends it. The
    worker that wakes after that sends nothing and records nothing."""
    first = Journaled(restart, [down()])
    try:
        assert first.deliverer.submit(alert(10), None, "alert_10")
        assert first.wait.entered.wait(WAIT)
        first.deliverer.stop(timeout=0.2)
        assert first.records() == [] and first.one.waiting("queued") == 1

        other = restart([down()], clock=first.one.clock)
        assert other.deliverer.drain() == []        # it is the first one's still
        first.one.clock[0] += first.deliverer.claim_seconds + 1
        assert [r["status"] for r in other.deliverer.drain()] == ["delivered"]
        assert other.waiting() == 0
    finally:
        first.wait.release.set()
    ended(first.deliverer, first.thread)
    assert len(first.wire.to("down")) == 1
    assert [(r["sink_name"], r["status"]) for r in
            other.detections.list_deliveries()] == [("pager", "delivered")]


def test_with_a_journal_a_digest_that_is_on_its_way_at_the_stop_is_sent_by_the_next(restart):
    first = Journaled(restart, [down(digest_seconds=60)])
    try:
        for number in (11, 12):
            assert first.deliverer.submit(alert(number), None, "alert_%d" % number)
        until(lambda: len(first.one.detections.list_deliveries()) == 2, WAIT,
              "the alerts were not held")
        first.one.clock[0] += 61                    # the window is over
        assert first.deliverer.submit(alert(13), None, "alert_13")
        assert first.wait.entered.wait(WAIT)        # refused once, waiting to try again
        first.deliverer.stop(timeout=0.2)
        assert first.one.statuses() == ["queued", "queued"] and first.wire.urls == [DOWN]
        assert (first.one.waiting("digest"), first.one.waiting("queued")) == (2, 1)
    finally:
        first.wait.release.set()
    ended(first.deliverer, first.thread)
    assert first.one.statuses() == ["queued", "queued"] and first.wire.urls == [DOWN]
    assert (first.one.waiting("digest"), first.one.waiting("queued")) == (2, 1)

    after = restart([sink("pager", digest_seconds=60)], clock=first.one.clock)
    assert [r["status"] for r in after.deliverer.flush()] == ["delivered"]
    assert after.destination.sent() == ["det_0011", "det_0012"]     # the same digest
    assert [r["status"] for r in after.deliverer.drain()] == ["queued"]
    assert (after.waiting("digest"), after.waiting("queued")) == (1, 0)
    assert len(after.destination.requests) == 1
