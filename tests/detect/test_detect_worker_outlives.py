"""What is raised in one delivery does not end the thread that sends alerts.

`Deliverer._send` said "the worker must survive anything" and guarded `Exception`. What
is no `Exception` (a `SystemExit` from a transport, as a plugin that calls `sys.exit`
would raise) went through it and ended the one thread: the alert it had in its hands
had no delivery record and, with the server's store, stayed claimed by a deliverer that
no longer sent anything; the alerts behind it stayed queued until something else
happened to start the thread again.

What holds now. On the worker's thread, what a transport raises is a failed delivery of
that alert to that sink, whatever it is, and the alert goes on to its other sinks. What
is raised elsewhere on the way gives the alert one more try and then a failed record.
Any other step that raises is logged and counted, and the worker goes on. A caller that
drains or flushes on its own thread is not shielded: its interrupt is raised, and a
digest that was on its way then is kept and goes out with the next flush.

No sockets. Every wait is for an event or for a record, with a deadline that is never
reached when the test passes.
"""

import os
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from detect_fixtures import T0, Transport, slack_sink  # noqa: E402
from journal_fixtures import alert, restart, sink, until  # noqa: E402,F401

from trailgrep.detect import DetectionStore, Deliverer  # noqa: E402
from trailgrep.sinks import DeliveryState, Response, deliver, flush_due  # noqa: E402

WAIT = 10.0
PAGER = sink("pager")
URL = "https://hooks.example.test/pager"


def _detection(number):
    return {"detection_id": "det_%04d" % number, "rule_id": "rule-one", "rule_name": "Rule one",
            "severity": "critical", "title": "Rule one matched",
            "_time": "2026-12-20T10:00:00.000Z", "tags": ["test"], "count": 1}


class Exits(object):
    """A destination whose first message raises `SystemExit`, as a plugin that calls
    `sys.exit` would. Every later one is accepted."""

    def __init__(self):
        self.sent = []

    def __call__(self, request):
        if not self.sent:
            self.sent.append("exit")
            raise SystemExit(1)
        self.sent.append(request.url)
        return Response(200, {}, b"ok")


def _worker(store, sinks, transport, clock=None, **options):
    lines = []
    deliverer = Deliverer(store, sinks, transport=transport, sleep=lambda seconds: None,
                          now=(lambda: clock["now"]) if clock else (lambda: T0),
                          state=DeliveryState(), log=lines.append, **options)
    return deliverer, lines


def _stopped(deliverer):
    if not deliverer.running:
        deliverer._thread = None
    deliverer.stop(0.5)


def _of(store, number):
    return [(record["status"], record.get("reason"))
            for record in store.list_deliveries(alert_id="alert_%d" % number)]


def test_the_delivery_worker_outlives_a_base_exception_in_one_delivery():
    """`Deliverer._send`: "the worker must survive anything". It guarded `Exception`; a
    `BaseException` (here `SystemExit`, raised once by a transport, as a plugin that
    calls `sys.exit` would) ended the one thread, and the alerts behind it stayed
    queued."""
    sent = []

    def transport(request):
        if not sent:
            sent.append("exit")
            raise SystemExit(1)
        sent.append(request.url)
        return Response(200, {}, b"ok")

    store = DetectionStore()
    deliverer = Deliverer(store, [PAGER], transport=transport, sleep=lambda seconds: None,
                          now=lambda: T0, state=DeliveryState())
    deliverer.start()
    try:
        for number in range(3):
            assert deliverer.submit(_detection(number), None, "alert_%d" % number)
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and len(sent) < 3:
            time.sleep(0.05)
        assert len(sent) == 3 and deliverer.running, (
            "five seconds after three alerts were queued: transport calls=%r, worker "
            "running=%r, still queued=%d, delivery records=%d (the first alert has none)"
            % (sent, deliverer.running, deliverer.pending, len(store.list_deliveries())))
    finally:
        if not deliverer.running:
            deliverer._thread = None
        deliverer.stop(0.5)


def test_the_alert_whose_delivery_raised_has_a_failed_record_with_the_attempt():
    store, wire = DetectionStore(), Exits()
    deliverer, _lines = _worker(store, [PAGER], wire)
    deliverer.start()
    try:
        for number in range(3):
            assert deliverer.submit(_detection(number), None, "alert_%d" % number)
        until(lambda: len(store.list_deliveries()) == 3, WAIT, "three records were not written")
        thread = deliverer._thread
        assert deliverer.running and wire.sent == ["exit", URL, URL]
    finally:
        _stopped(deliverer)
    assert not thread.is_alive()
    first = store.list_deliveries(alert_id="alert_0")
    assert [(r["status"], r["reason"], r["error"]) for r in first] == \
        [("failed", "internal_error", "SystemExit")]
    # One attempt, and it is not repeated: what raised once is not asked again.
    assert [(a["attempt"], a["will_retry"], a["error"]) for a in first[0]["attempts"]] == \
        [(1, False, "SystemExit")]
    assert [_of(store, number) for number in (1, 2)] == [[("delivered", None)]] * 2
    assert deliverer.sent == 3 and deliverer.outlived == 0


def test_an_alert_goes_on_to_its_other_sinks_after_one_of_them_raised():
    store, wire = DetectionStore(), Exits()
    deliverer, _lines = _worker(store, [sink("first"), sink("second"), sink("third")], wire)
    deliverer.start()
    try:
        assert deliverer.submit(_detection(0), None, "alert_0")
        until(lambda: len(store.list_deliveries()) == 3, WAIT, "three records were not written")
    finally:
        _stopped(deliverer)
    assert [(r["sink_name"], r["status"], r["reason"]) for r in store.list_deliveries()] == [
        ("first", "failed", "internal_error"), ("second", "delivered", None),
        ("third", "delivered", None)]
    assert wire.sent == ["exit", "https://hooks.example.test/second",
                         "https://hooks.example.test/third"]


def test_a_digest_whose_send_raised_is_a_failed_digest_and_the_worker_goes_on():
    store, wire, clock = DetectionStore(), Exits(), {"now": T0}
    deliverer, _lines = _worker(store, [slack_sink(digest_seconds=300, digest_max=2)], wire,
                                clock)
    deliverer.start()
    try:
        for number in range(4):                  # two digests of two
            assert deliverer.submit(_detection(number), None, "alert_%d" % number)
        until(lambda: len(wire.sent) == 2 and len(store.list_deliveries()) == 8, WAIT,
              "the two digests were not sent and recorded")
        assert deliverer.running
    finally:
        _stopped(deliverer)
    for number in (0, 1):
        assert _of(store, number) == [("queued", "digest"), ("failed", "digest_failed")]
    assert [_of(store, number) for number in (2, 3)] == [[("queued", "digest")]] * 2
    digests = [(r["status"], r["reason"]) for r in store.list_deliveries()
               if str(r["detection_id"]).startswith("digest_")]
    assert digests == [("failed", "internal_error"), ("delivered", None)]


def test_a_record_that_could_not_be_written_gives_the_alert_one_more_try():
    """Not the transport: the store raises when the outcome is written, and what it
    raises is no `Exception`. Nothing says what became of the alert, so it is taken
    once more, and the worker goes on. The sinks remember what they delivered, so the
    destination is not sent it again: the record says that it has it."""
    store, transport = DetectionStore(), Transport()
    write, raised = store.record_delivery, []

    def once(record):
        if not raised:
            raised.append(record)
            raise SystemExit(3)
        return write(record)

    store.record_delivery = once
    deliverer, lines = _worker(store, [PAGER], transport)
    deliverer.start()
    try:
        for number in range(2):
            assert deliverer.submit(_detection(number), None, "alert_%d" % number)
        until(lambda: len(store.list_deliveries()) == 2, WAIT, "two records were not written")
        assert deliverer.running
    finally:
        _stopped(deliverer)
    assert _of(store, 0) == [("duplicate", "already_delivered")]
    assert _of(store, 1) == [("delivered", None)]
    assert len(transport.requests) == 2          # each of the two went out once
    assert any("delivery of det_0000 failed: SystemExit" in line for line in lines), lines


def test_an_alert_that_fails_twice_on_the_way_is_recorded_and_not_kept_for_a_third():
    calls = []

    def sinks():
        calls.append(1)
        raise SystemExit("the list of sinks cannot be read")

    store, transport = DetectionStore(), Transport()
    deliverer, lines = _worker(store, sinks, transport)
    assert deliverer.submit(_detection(0), None, "alert_0")      # before the worker runs
    deliverer.start()
    try:
        until(lambda: len(store.list_deliveries()) == 1, WAIT, "the alert was not recorded")
        thread = deliverer._thread
        assert deliverer.running                 # every step raises, and it goes on
    finally:
        deliverer.stop(1.0)
    assert not thread.is_alive()                 # and a stop still ends it
    record = store.list_deliveries()[0]
    assert (record["status"], record["reason"], record["error"], record["alert_id"]) == \
        ("failed", "internal_error", "SystemExit", "alert_0")
    assert transport.requests == [] and deliverer.pending == 0
    assert len([line for line in lines if "delivery of det_0000 failed" in line]) == 2
    # The look at what is due raised as well: counted, said, and not the end.
    assert deliverer.outlived >= 1
    assert any("goes on after SystemExit" in line for line in lines), lines


def test_a_caller_that_is_interrupted_keeps_the_digest_that_was_on_its_way():
    """`flush` on a caller's own thread: the interrupt is the caller's, and is raised.
    The digest was taken out of the state to be sent; it goes back, and the next flush
    sends it as it was."""
    store, clock = DetectionStore(), {"now": T0}
    answers = [KeyboardInterrupt()]

    class Wire(Transport):
        def __call__(self, request):
            if answers:
                self.requests.append(request)
                raise answers.pop()
            return Transport.__call__(self, request)

    transport = Wire()
    deliverer, _lines = _worker(store, [slack_sink(digest_seconds=300)], transport, clock)
    for number in range(2):
        deliverer.submit(_detection(number), None, "alert_%d" % number)
    assert [r["status"] for r in deliverer.drain()] == ["queued", "queued"]
    clock["now"] += 301
    with pytest.raises(KeyboardInterrupt):
        deliverer.flush()
    assert len(store.list_deliveries()) == 2     # nothing is said of a digest yet

    assert [r["status"] for r in deliverer.flush()] == ["delivered"]
    assert len(transport.requests) == 2
    assert transport.requests[1].json()["text"].startswith("*2 Trailgrep alerts")
    assert transport.requests[0].body == transport.requests[1].body     # as it was
    assert deliverer.flush(force=True) == []


def test_a_caller_that_drains_on_its_own_thread_is_not_shielded():
    store = DetectionStore()
    deliverer, _lines = _worker(store, [PAGER], Exits())
    deliverer.submit(_detection(0), None, "alert_0")
    with pytest.raises(SystemExit):
        deliverer.drain()
    assert store.list_deliveries() == []


# ---------------------------------------------------------------- the sinks themselves


def test_the_sinks_turn_what_a_transport_raises_into_a_failed_delivery_when_guarded():
    def transport(request):
        raise SystemExit(2)

    result = deliver(_detection(0), PAGER, transport, now=T0, state=DeliveryState(),
                     guard=True)
    assert (result.status, result.reason, result.error) == \
        ("failed", "internal_error", "SystemExit")
    assert len(result.attempts) == 1
    with pytest.raises(SystemExit):
        deliver(_detection(0), PAGER, transport, now=T0, state=DeliveryState())


def test_a_guarded_flush_reports_a_digest_whose_send_raised_as_failed():
    def transport(request):
        raise SystemExit(2)

    state, target = DeliveryState(), sink("mail", digest_seconds=60)
    for number in range(2):
        assert deliver(_detection(number), target, transport, now=T0, state=state,
                       guard=True).status == "queued"
    flushed = flush_due([target], transport, now=T0 + 61, state=state, guard=True)
    assert [(r.status, r.reason, r.kind, len(r.alerts)) for r in flushed] == \
        [("failed", "internal_error", "digest", 2)]
    assert state.digests == {} and state.interrupted == {} and state.sending == {}


# ------------------------------------------------------------ with the server's store


def test_with_a_journal_a_step_of_the_worker_that_raises_does_not_end_it(restart):
    """The look into the journal raises once. The thread goes on, looks again and sends
    what was accepted."""
    one = restart([sink("one")], look_seconds=0.2)
    claim, raised = one.deliverer.journal.claim, []

    def once(*arguments, **options):
        if not raised:
            raised.append(1)
            raise SystemExit("the journal could not be read")
        return claim(*arguments, **options)

    one.deliverer.journal.claim = once
    lines = []
    one.deliverer.log = lines.append
    one.deliverer.start()
    assert one.deliverer.submit(alert(0), None, "alert_0")
    until(lambda: one.statuses() == ["delivered"], WAIT, "the alert was not delivered")
    assert one.deliverer.running and one.deliverer.outlived == 1
    assert any("goes on after SystemExit" in line for line in lines), lines
    until(lambda: one.waiting() == 0, WAIT, "the row of the alert was not taken out")


def test_with_a_journal_an_alert_whose_record_could_not_be_written_is_taken_again(restart):
    one = restart([sink("one")], look_seconds=0.2)
    write, raised = one.detections.record_delivery, []

    def once(record):
        if not raised:
            raised.append(record)
            raise SystemExit(3)
        return write(record)

    one.detections.record_delivery = once
    one.deliverer.start()
    assert one.deliverer.submit(alert(0), None, "alert_0")
    # Its row is given back and taken again. The destination has the alert, and the
    # record that is written the second time says so.
    until(lambda: one.statuses() == ["duplicate"], WAIT, "the alert was not recorded")
    until(lambda: one.waiting() == 0, WAIT, "the row of the alert was not taken out")
    assert one.deliverer.running
    assert one.destination.sent() == ["det_0000"]
