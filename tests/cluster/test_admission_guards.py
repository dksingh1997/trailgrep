"""Contention at the planner and the reader. Force the newer waiter to run first."""

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from types import SimpleNamespace

import pytest
from test_cluster_search import KEY, SCAN_PATH, Running, _request, _scan_payload

from trailgrep import searchguard
from trailgrep.api import ApiError
from trailgrep.cluster import readerpool, signing, telemetry, wire
from trailgrep.cluster.readerpool import Busy, ReaderPool
from trailgrep.server.admission import Admission
from trailgrep.server.config import load_config


def planner(**options):
    config = dict(load_config({}), search_max_concurrent=1, search_queue_timeout_ms=5000)
    config.update(options)
    return Admission(config)


def reader(monkeypatch):
    monkeypatch.setenv("TRAILGREP_READER_MAX_INFLIGHT", "1")
    monkeypatch.setenv("TRAILGREP_READER_QUEUE_SIZE", "2")
    monkeypatch.setenv("TRAILGREP_READER_MAX_INFLIGHT_BYTES", "100")
    monkeypatch.setenv("TRAILGREP_READER_QUEUE_TIMEOUT_MS", "5000")
    return ReaderPool()


def hold_first_waiter(monkeypatch, condition, *, overflow=False):
    """Pause a genuine queued worker while the main thread makes the next request.

    The condition is unlocked during the pause, just as in Condition.wait.
    No dependence on a particular scheduler, sleep or order of notify_all.
    """
    queued, resume = threading.Event(), threading.Event()
    main, wait = threading.current_thread(), condition.wait

    def controlled_wait(timeout):
        if threading.current_thread() is main:
            if overflow:
                pytest.fail("a request above the queue limit waited for capacity")
            resume.set()  # The newcomer observed a waiter and yielded the slot.
        elif not queued.is_set():
            queued.set()
            condition.release()
            try:
                assert resume.wait(4)
            finally:
                condition.acquire()
            return True
        return wait(timeout)

    monkeypatch.setattr(condition, "wait", controlled_wait)
    return queued, resume


@pytest.mark.parametrize("side", ["planner", "reader"])
def test_newcomer_cannot_overtake_an_older_waiter(monkeypatch, side):
    monkeypatch.setattr(telemetry, "pressure", lambda: False)
    if side == "planner":
        gate = planner()
        condition = gate.condition
        slot = partial(gate.slot, "text", None)
    else:
        gate = reader(monkeypatch)
        condition = gate._cv
        slot = partial(gate.request, 5)
    queued, resume = hold_first_waiter(monkeypatch, condition)
    order = []

    def older():
        with slot():
            order.append("older")

    with ThreadPoolExecutor(1) as executor:
        try:
            with slot():
                future = executor.submit(older)
                assert queued.wait(2)
            with slot():
                order.append("newer")
        finally:
            resume.set()
        future.result(timeout=2)
    assert order == ["older", "newer"]


def test_planner_queue_limit_rejects_before_wait_with_retry_hint(monkeypatch):
    gate = planner(search_queue_size=1)
    queued, resume = hold_first_waiter(monkeypatch, gate.condition, overflow=True)

    def second():
        with gate.slot("queued", None):
            return "ok"

    with ThreadPoolExecutor(1) as executor:
        try:
            with gate.slot("active", None):
                future = executor.submit(second)
                assert queued.wait(2)
                with pytest.raises(ApiError) as error:
                    with gate.slot("third", None):
                        pytest.fail("planner let a third query through")
                assert error.value.status == 429
                assert error.value.details["retry_after"] == 1
        finally:
            resume.set()
        assert future.result(timeout=2) == "ok"
    assert not gate.queue and not gate.pending_bytes


@pytest.mark.parametrize("query", ["x" * 11, "é" * 6])
def test_planner_enforces_waiting_text_bytes_before_queueing(monkeypatch, query):
    gate = planner(search_max_queue_bytes=10)
    with gate.slot("active", None):
        monkeypatch.setattr(gate.condition, "wait", lambda _: pytest.fail("oversize request queued"))
        with pytest.raises(ApiError) as error:
            with gate.slot(query, None):
                pytest.fail("planner admitted an oversize request")
        assert error.value.status == 429
        assert not gate.queue and not gate.pending_bytes


def test_reader_counts_active_and_waiting_bytes_together(monkeypatch):
    monkeypatch.setattr(telemetry, "pressure", lambda: False)
    gate = reader(monkeypatch)
    queued, resume = hold_first_waiter(monkeypatch, gate._cv, overflow=True)

    def second():
        with gate.request(30):
            return "ok"

    with ThreadPoolExecutor(1) as executor:
        try:
            with gate.request(60):
                future = executor.submit(second)
                assert queued.wait(2)
                assert gate.stats()["queued_bytes"] == 30
                with pytest.raises(Busy):
                    with gate.request(20):
                        pytest.fail("reader exceeded its 100-byte cap")
        finally:
            resume.set()
        assert future.result(timeout=2) == "ok"
    assert not gate.stats()["queued_bytes"] and not gate.stats()["inflight_bytes"]


def test_pressure_halves_planner_capacity_and_release_restores_it(monkeypatch):
    gate = planner(search_max_concurrent=2, search_queue_size=0)
    with gate.slot("first", None):
        monkeypatch.setattr(telemetry, "pressure", lambda: True)
        with pytest.raises(ApiError) as error:
            with gate.slot("second", None):
                pytest.fail("second slot available while under pressure")
        assert gate.active == 1 and error.value.status == 429
        monkeypatch.setattr(telemetry, "pressure", lambda: False)
        with gate.slot("after pressure", None):
            assert gate.active == 2


def test_reader_stops_accepting_work_when_active_task_is_stuck(monkeypatch):
    monkeypatch.setattr(telemetry, "pressure", lambda: False)
    gate = reader(monkeypatch)
    now = [100.0]
    monkeypatch.setattr(readerpool, "time", SimpleNamespace(monotonic=lambda: now[0]))
    with gate.request(2):
        assert gate.ready()
        now[0] += gate.timeout
        assert not gate.ready()
        with pytest.raises(Busy):
            with gate.request(2):
                pytest.fail("a stalled reader must not add to its backlog")
    assert gate.ready()


def test_reader_applies_its_own_timeout_without_planner_header(tmp_path, monkeypatch):
    monkeypatch.setenv("TRAILGREP_READER_TASK_TIMEOUT_SECONDS", "1")
    node = Running(str(tmp_path))
    observed = []

    def blocked(*args):
        remaining = searchguard.remaining()
        observed.append(remaining)
        if remaining is not None and 0 < remaining <= 1:
            time.sleep(remaining + 0.01)
        searchguard.check()
        return b"{}"

    monkeypatch.setattr(node.node, "encoded_answer", blocked)
    try:
        body = wire.dumps(_scan_payload(1))
        headers = dict(signing.sign(KEY, "POST", SCAN_PATH, body))
        assert _request(node, "POST", SCAN_PATH, body, headers)[0] == 504
        assert len(observed) == 1 and 0 < observed[0] <= 1
        stats = node.node.admission.stats()
        assert stats["timed_out_total"] == 1
        assert stats["active"] == stats["inflight_bytes"] == 0
        assert node.node.admission.ready()
    finally:
        node.stop()
