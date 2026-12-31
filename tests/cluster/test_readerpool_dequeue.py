"""A request that waited in a reader's queue starts under the rules of one that did not.

Pressure, a task that is stuck, the request's own deadline and a caller that has gone
are looked at when a place comes free, and not only when the request arrives.
"""

import threading
import time

import pytest

from trailgrep import searchguard
from trailgrep.cluster import telemetry
from trailgrep.cluster.readerpool import Busy, ReaderPool


class _Switch(object):
    """What `telemetry.pressure()` says, set by the test."""

    def __init__(self):
        self.on = False

    def __call__(self):
        return self.on


@pytest.fixture
def pressure(monkeypatch):
    switch = _Switch()
    monkeypatch.setattr(telemetry, "pressure", switch)
    return switch


@pytest.fixture
def pool(monkeypatch, pressure):
    for name, value in (("MAX_INFLIGHT", "4"), ("QUEUE_SIZE", "4"),
                        ("MAX_INFLIGHT_BYTES", "1000"), ("QUEUE_TIMEOUT_MS", "600")):
        monkeypatch.setenv("TRAILGREP_READER_" + name, value)
    return ReaderPool()


class _Held(object):
    """Requests that hold a place of the pool until they are let go."""

    def __init__(self, pool):
        self.pool = pool
        self.gates = []
        self.threads = []

    def take(self, count):
        for _ in range(count):
            gate, inside = threading.Event(), threading.Event()

            def work(gate=gate, inside=inside):
                with self.pool.request(1):
                    inside.set()
                    gate.wait(10)

            thread = threading.Thread(target=work, daemon=True)
            thread.start()
            assert inside.wait(5), "a request that fits did not start"
            self.gates.append(gate)
            self.threads.append(thread)

    def let_go(self, count=None):
        """End `count` of the held requests (all of them by default)."""
        ending = len(self.gates) if count is None else count
        for _ in range(ending):
            self.gates.pop(0).set()
            self.threads.pop(0).join(5)


class _Waiter(object):
    """One request in a thread of its own: did its work start, and how did it end?"""

    def __init__(self, pool, budget=None, cancelled=None):
        self.started = threading.Event()
        self.gate = threading.Event()
        self.ended = None
        self.peak = None

        def work():
            try:
                if budget is None:
                    self._run(pool)
                else:
                    with searchguard.budget(budget, cancelled):
                        self._run(pool)
                self.ended = "done"
            except Busy:
                self.ended = "busy"
            except searchguard.SearchTimeout:
                self.ended = "timeout"
            except searchguard.SearchCancelled:
                self.ended = "cancelled"

        self.thread = threading.Thread(target=work, daemon=True)
        self.thread.start()

    def _run(self, pool):
        with pool.request(1):
            self.peak = pool.stats()["active"]
            self.started.set()
            self.gate.wait(10)

    def end(self, timeout=5.0):
        self.gate.set()
        self.thread.join(timeout)
        assert not self.thread.is_alive(), "the request never came back"
        return self.ended


def _queued(pool, count=1):
    until = time.monotonic() + 2.0
    while time.monotonic() < until:
        if pool.stats()["queued"] >= count:
            return
        time.sleep(0.005)
    pytest.fail("the request never entered the reader's queue")


def test_a_queued_request_does_not_start_over_the_pressure_limit(pool, pressure):
    """Four run and one waits. Pressure begins, and one of the four ends: three still
    run, which is more than the two a reader under pressure takes, so the one that
    waited is not started. It is told to go elsewhere when its wait is over."""
    held = _Held(pool)
    held.take(4)
    waiter = _Waiter(pool)
    _queued(pool)
    pressure.on = True
    held.let_go(1)
    try:
        assert not waiter.started.wait(0.3), \
            "a queued request took the place over the limit of a reader under pressure"
        assert pool.stats()["active"] == 3
        # A request that arrives now is refused at once: the queue is not a way round.
        with pytest.raises(Busy):
            with pool.request(1):
                pytest.fail("a reader under pressure took new work over its limit")
        assert waiter.end() == "busy"
    finally:
        held.let_go()
    stats = pool.stats()
    assert stats["queued"] == stats["active"] == stats["queued_bytes"] == 0
    assert stats["inflight_bytes"] == 0 and stats["rejected_total"] == 2


def test_a_queued_request_starts_when_the_pressure_limit_allows(pool, pressure):
    """Under pressure the queue still moves, in order, as places under the limit of
    two come free."""
    pool.queue_seconds = 5.0
    held = _Held(pool)
    held.take(4)
    first = _Waiter(pool)
    _queued(pool, 1)
    second = _Waiter(pool)
    _queued(pool, 2)
    pressure.on = True
    held.let_go(2)                         # two run: at the limit, nobody starts
    assert not first.started.wait(0.3) and not second.started.is_set()
    held.let_go(1)                         # one runs: one place under the limit
    assert first.started.wait(2), "the first in the queue was not started"
    assert first.peak == 2
    assert not second.started.wait(0.3), "two were started for one place"
    held.let_go()
    assert first.end() == "done"
    assert second.started.wait(2)
    assert second.end() == "done"
    assert pool.stats()["completed_total"] == 6


def test_a_queued_request_starts_when_pressure_ends(pool, pressure):
    """Nothing ends and nobody is told: the one that waits sees for itself that the
    pressure is over. It is a request as a search node takes it, with a deadline and a
    caller to watch, which is what makes it look again four times a second."""
    pool.queue_seconds = 5.0
    held = _Held(pool)
    held.take(4)
    waiter = _Waiter(pool, budget=5.0, cancelled=lambda: False)
    _queued(pool)
    pressure.on = True
    held.let_go(1)
    assert not waiter.started.wait(0.3)
    pressure.on = False
    assert waiter.started.wait(2), "the request was not started when the pressure ended"
    assert waiter.peak == 4
    held.let_go()
    assert waiter.end() == "done"


def test_a_queued_request_does_not_start_beside_a_task_that_is_stuck(pool, pressure):
    """A task that runs past the task timeout makes a reader refuse new work. A
    request that was already waiting is new work too."""
    held = _Held(pool)
    held.take(4)
    waiter = _Waiter(pool)
    _queued(pool)
    pool.timeout = 0.05                    # the four that run are now past it
    time.sleep(0.06)
    assert not pool.ready()
    held.let_go(1)
    try:
        assert not waiter.started.wait(0.3), "work was started on a reader with a stuck task"
        assert waiter.end() == "busy"
    finally:
        held.let_go()
    assert pool.stats()["active"] == pool.stats()["queued"] == 0


def test_a_request_whose_deadline_passed_in_the_queue_is_not_started(pool, pressure):
    held = _Held(pool)
    held.take(4)
    waiter = _Waiter(pool, budget=0.1)
    _queued(pool)
    time.sleep(0.15)
    held.let_go()                          # every place is free, too late for it
    assert waiter.end() == "timeout"
    assert not waiter.started.is_set()
    stats = pool.stats()
    assert stats["timed_out_total"] == 1 and stats["queued"] == stats["active"] == 0


def test_a_request_whose_caller_left_in_the_queue_is_not_started(pool, pressure):
    gone = threading.Event()
    held = _Held(pool)
    held.take(4)
    waiter = _Waiter(pool, budget=5.0, cancelled=gone.is_set)
    _queued(pool)
    gone.set()
    time.sleep(0.05)
    held.let_go()
    assert waiter.end() == "cancelled"
    assert not waiter.started.is_set()
    stats = pool.stats()
    assert stats["cancelled_total"] == 1 and stats["queued"] == stats["active"] == 0
