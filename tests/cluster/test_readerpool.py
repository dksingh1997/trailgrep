"""Readers have finite queue, byte and execution budgets under contention."""

import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from trailgrep import searchguard
from trailgrep.cluster import telemetry
from trailgrep.cluster.readerpool import Busy, ReaderPool


@pytest.fixture
def admission(monkeypatch):
    monkeypatch.setenv("TRAILGREP_READER_MAX_INFLIGHT", "1")
    monkeypatch.setenv("TRAILGREP_READER_QUEUE_SIZE", "1")
    monkeypatch.setenv("TRAILGREP_READER_MAX_INFLIGHT_BYTES", "100")
    monkeypatch.setenv("TRAILGREP_READER_QUEUE_TIMEOUT_MS", "2000")
    monkeypatch.setattr(telemetry, "pressure", lambda: False)
    return ReaderPool()


def queued(pool):
    until = time.monotonic() + 1.0
    while time.monotonic() < until:
        if pool.stats()["queued"]:
            return
        time.sleep(0.005)
    pytest.fail("request never entered the reader queue")


def test_fifo_capacity_controls_counts_and_bytes(admission):
    def work():
        with admission.request(40):
            return 42

    with ThreadPoolExecutor(1) as executor:
        with admission.request(60):
            future = executor.submit(work)
            queued(admission)
            stats = admission.stats()
            assert (stats["queued_bytes"], stats["inflight_bytes"]) == (40, 60)
            assert not admission.ready()
            with pytest.raises(Busy):
                with admission.request(0):
                    pytest.fail("queue full")
        assert future.result() == 42
    with pytest.raises(Busy):
        with admission.request(101):
            pytest.fail("oversized")
    stats = admission.stats()
    assert stats["inflight_bytes"] == stats["queued_bytes"] == 0
    assert stats["rejected_total"] == stats["completed_total"] == 2
    assert admission.ready()


def test_queue_timeout_and_cancellation_clear_every_reservation(admission):
    def work():
        with searchguard.budget(0.05), admission.request(40):
            pytest.fail("work must never start")

    with admission.request(60):
        with pytest.raises(searchguard.SearchTimeout):
            work()
        admission.queue_seconds = 0.01
        with pytest.raises(Busy):
            work()
    with pytest.raises(searchguard.SearchCancelled):
        with admission.request(10):
            raise searchguard.SearchCancelled("gone")
    stats = admission.stats()
    assert stats["queued"] == stats["active"] == stats["inflight_bytes"] == 0
    assert stats["timed_out_total"] == stats["cancelled_total"] == stats["rejected_total"] == 1
    assert admission.ready()


def test_drain_releases_queued_work_and_rejects_new_work(admission):
    def rejected():
        with pytest.raises(Busy):
            with admission.request(2):
                pytest.fail("reader closing")

    with ThreadPoolExecutor(1) as executor:
        with admission.request(2):
            future = executor.submit(rejected)
            queued(admission)
            admission.stop(0)
            future.result(timeout=1)
    rejected()
    assert not admission.ready()
    assert admission.stats()["queued"] == admission.stats()["active"] == 0


def test_sustained_pressure_reduces_admission_without_evicting_active_work(admission, monkeypatch):
    admission.capacity = 2
    monkeypatch.setattr(telemetry, "pressure", lambda: True)
    with admission.request(1):
        assert not admission.ready()
        with pytest.raises(Busy):
            with admission.request(1):
                pytest.fail("limited capacity under pressure")
        assert admission.stats()["active"] == 1
    assert admission.ready()


@pytest.mark.parametrize("name,value", [
    ("MAX_INFLIGHT", "0"), ("QUEUE_SIZE", "-1"), ("MAX_INFLIGHT_BYTES", "invalid"),
    ("QUEUE_TIMEOUT_MS", "inf"), ("TASK_TIMEOUT_SECONDS", "3601"),
])
def test_unsafe_reader_settings_fail_at_startup(monkeypatch, name, value):
    monkeypatch.setenv("TRAILGREP_READER_" + name, value)
    with pytest.raises(ValueError, match=name):
        ReaderPool()
