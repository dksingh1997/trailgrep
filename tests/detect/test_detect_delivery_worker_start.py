"""The thread that sends alerts, when the system would not start it.

`Deliverer.start` was called once, when the process took up the background work. When
the system gave no thread at that moment ("can't start new thread"), nothing asked
again: `submit` went on accepting alerts for a worker that did not exist, none was
sent, and none had a delivery record. The `stop` that followed raised, because it
waited for a thread that had never started.

What holds now: the deliverer is `expected` and not `running`, and it is asked for
again (`retry`) by the next alert and by whoever keeps the background work going, no
sooner than `TRAILGREP_DETECT_DELIVERY_START_RETRY_SECONDS` after the refused start,
until it runs. A stop after a refused start is a stop like any other.

No sockets. Every wait is for an event, with a deadline that is never reached when the
test passes.
"""

import os
import subprocess
import sys
import threading

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from journal_fixtures import SRC, alert, restart, sink, until  # noqa: E402,F401

from trailgrep.detect import DetectionStore, Deliverer, delivery  # noqa: E402
from trailgrep.sinks import DeliveryState, Response  # noqa: E402

T0 = 1797760800.0
WAIT = 10.0
RETRY = 30.0
NAME = "trailgrep-delivery"
PAGER = {"id": "snk_pager", "name": "pager", "type": "webhook",
         "config": {"url": "https://hooks.example.test/pager"}}


class Refusing(object):
    """Stands where `threading.Thread.start` is. The first `count` starts of the
    delivery thread are refused the way a system out of threads refuses them."""

    def __init__(self, monkeypatch, count):
        self.left = count
        self.asked = 0
        outer = self
        real = threading.Thread.start

        def start(thread):
            if thread.name == NAME:
                outer.asked += 1
                if outer.left > 0:
                    outer.left -= 1
                    raise RuntimeError("can't start new thread")
            return real(thread)
        monkeypatch.setattr(threading.Thread, "start", start)


class Time(object):
    """The clock a refused start is timed with, moved by hand."""

    def __init__(self):
        self.now = 500.0

    def __call__(self):
        return self.now


@pytest.fixture
def passed(monkeypatch):
    found = Time()
    monkeypatch.setattr(delivery, "_clock", found)
    return found


class Arrived(object):
    """A destination that says when it has `count` messages."""

    def __init__(self, count):
        self.count = count
        self.requests = []
        self.all = threading.Event()

    def __call__(self, request):
        self.requests.append(request.url)
        if len(self.requests) >= self.count:
            self.all.set()
        return Response(200, {}, b"ok")


def memory(transport, **options):
    """A deliverer on a detection store in memory: no journal."""
    store = DetectionStore()
    return store, Deliverer(store, [PAGER], transport=transport, sleep=lambda seconds: None,
                            now=lambda: T0, state=DeliveryState(), **options)


def submitted(deliverer, numbers):
    return [deliverer.submit(alert(number), None, "alert_%d" % number) for number in numbers]


# ----------------------------------------------------------------- the reported shape


def test_alerts_are_sent_after_the_delivery_thread_could_not_be_started_once(monkeypatch):
    got = Arrived(3)
    store, deliverer = memory(got)
    deliverer.start_retry_seconds = 0.0         # asked for again by the next alert
    threads = Refusing(monkeypatch, 1)
    with pytest.raises(RuntimeError):
        deliverer.start()                       # what `DetectService.start` does, once
    try:
        assert not deliverer.running
        assert submitted(deliverer, range(3)) == [True, True, True]
        assert got.all.wait(WAIT), (
            "three alerts were accepted after a refused start; %d were sent, %d wait, "
            "worker running=%r, delivery records=%d"
            % (len(got.requests), deliverer.pending, deliverer.running,
               len(store.list_deliveries())))
        assert deliverer.running and threads.asked == 2
        assert (deliverer.start_failures, deliverer.start_refused) == (1, 0)
    finally:
        deliverer.stop(0.5)


# ------------------------------------------------------------------------ more shapes


@pytest.mark.parametrize("refusals", [1, 2, 5])
def test_a_refused_start_is_asked_for_again_at_its_time_until_the_thread_runs(
        monkeypatch, passed, refusals):
    got = Arrived(2)
    logs = []
    _store, deliverer = memory(got, start_retry_seconds=RETRY, log=logs.append)
    threads = Refusing(monkeypatch, refusals)
    with pytest.raises(RuntimeError):
        deliverer.start()
    try:
        assert deliverer.expected and not deliverer.running
        # Before its time nothing asks: not an alert, not the one that keeps it going.
        assert submitted(deliverer, [0]) == [True]
        passed.now += RETRY - 0.5
        assert deliverer.retry() is False and threads.asked == 1
        passed.now += 0.5
        for made in range(1, refusals):
            assert deliverer.retry() is False            # asked, and refused again
            assert threads.asked == made + 1 and deliverer.start_refused == made + 1
            passed.now += RETRY
        assert submitted(deliverer, [1]) == [True]       # the next alert asks
        assert deliverer.running and threads.asked == refusals + 1
        assert got.all.wait(WAIT), "the worker runs and sends nothing"
        assert (deliverer.start_failures, deliverer.start_refused) == (refusals, 0)
        assert deliverer.retry() is True and threads.asked == refusals + 1
        assert len(logs) == refusals + 1 and "(1 in a row)" in logs[0]
        assert logs[-1].endswith("after %d refused starts" % refusals)
        assert "can't start new thread" not in "".join(logs)
    finally:
        deliverer.stop(0.5)


def test_a_stop_after_a_refused_start_raises_nothing_and_records_what_waited(
        monkeypatch, passed):
    got = Arrived(1)
    store, deliverer = memory(got, start_retry_seconds=RETRY)
    threads = Refusing(monkeypatch, 1)
    with pytest.raises(RuntimeError):
        deliverer.start()
    assert submitted(deliverer, range(2)) == [True, True]
    deliverer.stop(0.5)                         # it waited for a thread that never ran
    assert sorted((record["status"], record["reason"], record["alert_id"])
                  for record in store.list_deliveries()) == [
        ("failed", "shutdown", "alert_0"), ("failed", "shutdown", "alert_1")]
    assert deliverer.dropped == 2 and not deliverer.expected and deliverer.pending == 0
    passed.now += 10 * RETRY                    # nothing is asked for after a stop
    assert deliverer.retry() is False and submitted(deliverer, [2]) == [True]
    assert threads.asked == 1 and got.requests == []
    deliverer.stop(0.5)                         # and a second stop is one too


def test_with_a_journal_what_was_accepted_waits_there_until_the_thread_runs(
        restart, monkeypatch, passed):
    one = restart([sink("one")], start_retry_seconds=RETRY)
    threads = Refusing(monkeypatch, 1)
    with pytest.raises(RuntimeError):
        one.deliverer.start()
    assert submitted(one.deliverer, range(3)) == [True, True, True]
    assert one.waiting("queued") == 3 and one.destination.requests == []
    assert one.statuses() == [] and threads.asked == 1
    passed.now += RETRY
    assert one.deliverer.retry() is True
    until(lambda: len(one.destination.requests) == 3, what="the worker sent nothing")
    until(lambda: one.waiting() == 0, what="the alerts were not taken out of the journal")
    assert sorted(one.destination.sent()) == ["det_0000", "det_0001", "det_0002"]
    assert one.statuses() == ["delivered"] * 3


def test_with_a_journal_a_stop_after_a_refused_start_leaves_the_alerts_for_the_next_one(
        restart, monkeypatch):
    one = restart([sink("one")])
    Refusing(monkeypatch, 1)
    with pytest.raises(RuntimeError):
        one.deliverer.start()
    assert submitted(one.deliverer, range(2)) == [True, True]
    one.deliverer.stop(0.5)
    assert one.waiting("queued") == 2 and one.statuses() == []
    assert one.deliverer.waiting == 0 and one.deliverer.dropped == 0
    after = restart([sink("one")])
    assert [record["status"] for record in after.deliverer.drain()] == ["delivered"] * 2
    assert after.waiting() == 0


def test_a_start_while_the_worker_runs_starts_no_second_thread(monkeypatch):
    got = Arrived(1)
    _store, deliverer = memory(got)
    threads = Refusing(monkeypatch, 0)
    deliverer.start()
    try:
        first = deliverer._thread
        deliverer.start()
        assert deliverer.retry() is True
        assert threads.asked == 1 and deliverer._thread is first
        assert submitted(deliverer, [0]) == [True] and got.all.wait(WAIT)
        assert threads.asked == 1
    finally:
        deliverer.stop(0.5)


def test_a_worker_thread_that_ended_is_started_again_by_the_next_alert(monkeypatch):
    got = Arrived(1)
    logs = []
    _store, deliverer = memory(got, log=logs.append)
    threads = Refusing(monkeypatch, 0)
    deliverer._work = lambda: None              # a worker that ends at once
    deliverer.start()
    deliverer._thread.join(WAIT)
    assert deliverer.expected and not deliverer.running
    del deliverer._work
    try:
        assert submitted(deliverer, [0]) == [True]
        assert got.all.wait(WAIT), "nothing started the worker again"
        assert deliverer.running and threads.asked == 2 and deliverer.start_failures == 0
        assert logs == ["delivery: the thread that sends alerts had ended and was started "
                        "again"]
    finally:
        deliverer.stop(0.5)


def test_a_deliverer_that_was_never_started_asks_for_no_thread(monkeypatch, passed):
    got = Arrived(1)
    store, deliverer = memory(got)
    threads = Refusing(monkeypatch, 0)
    assert submitted(deliverer, [0]) == [True] and deliverer.retry() is False
    passed.now += 10 * RETRY
    assert deliverer.retry() is False and threads.asked == 0 and not deliverer.expected
    deliverer.stop(0.5)                         # the caller drains: nothing is recorded
    assert store.list_deliveries() == [] and deliverer.pending == 1
    assert [record["status"] for record in deliverer.drain()] == ["delivered"]


# ------------------------------------------------------------------------ the setting

PRINT = "from trailgrep.detect import delivery; print(delivery.START_RETRY_SECONDS)"


@pytest.mark.parametrize("text, expected", [
    (None, 5.0),                # the default
    ("0.5", 0.5),
    ("0.01", 0.1),              # below the range: the least
    ("99999", 3600.0),          # above it: the most
    ("soon", 5.0),              # no number: the default
    ("nan", 5.0),
])
def test_the_time_before_a_new_start_is_read_from_the_environment(text, expected):
    assert delivery.START_RETRY_VARIABLE == "TRAILGREP_DETECT_DELIVERY_START_RETRY_SECONDS"
    env = dict(os.environ, PYTHONPATH=SRC, PYTHONDONTWRITEBYTECODE="1")
    env.pop(delivery.START_RETRY_VARIABLE, None)
    if text is not None:
        env[delivery.START_RETRY_VARIABLE] = text
    done = subprocess.run([sys.executable, "-B", "-c", PRINT], env=env, timeout=60,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    assert done.returncode == 0, done.stdout.decode("utf-8", "replace")
    assert float(done.stdout) == expected


def test_a_deliverer_waits_the_time_of_the_setting_unless_it_is_told_otherwise(monkeypatch):
    monkeypatch.setattr(delivery, "START_RETRY_SECONDS", 7.0)
    assert memory(Arrived(1))[1].start_retry_seconds == 7.0
    assert memory(Arrived(1), start_retry_seconds=2)[1].start_retry_seconds == 2.0
