"""The service's own searches share a budget separate from interactive searches."""

import threading
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest
from server_testlib import make_app

from trailgrep import searchguard, searchlimits
from trailgrep.detect.systemquery import system_runner
from trailgrep.query import parse
from trailgrep.server.admission import SystemAdmission


def test_all_scheduled_runners_share_the_server_gate(tmp_path, monkeypatch):
    monkeypatch.setenv("TRAILGREP_SYSTEM_SEARCH_MAX_CONCURRENT", "1")
    monkeypatch.setenv("TRAILGREP_SYSTEM_SEARCH_TIMEOUT_SECONDS", "5")
    app = make_app(tmp_path, config={"search_max_concurrent": 1})
    first, second = system_runner(app), system_runner(app)
    args = parse("*"), app.engine, None, None, 1
    entered, release = threading.Event(), threading.Event()

    def blocking(*args, **kwargs):
        assert 0 < searchguard.remaining() <= 5
        assert searchlimits.active()
        entered.set()
        assert release.wait(5)
        return "complete"

    monkeypatch.setattr("trailgrep.server.scoped.run_scoped", blocking)
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            running = pool.submit(first, *args)
            try:
                assert entered.wait(5)
                waiting = pool.submit(second, *args)
                gate = app.system_search_admission
                with gate.condition:
                    assert gate.condition.wait_for(lambda: len(gate.queue) == 1, timeout=1)
                assert not waiting.done()
                with app.search_admission.slot("interactive", None):
                    assert app.search_admission.active == 1
            finally:
                release.set()
            assert running.result(timeout=5) == "complete"
            assert waiting.result(timeout=5) == "complete"
    finally:
        app.close()


def test_queue_is_bounded_and_clears_expired_and_cancelled_waiters(monkeypatch):
    monkeypatch.setenv("TRAILGREP_SYSTEM_SEARCH_MAX_CONCURRENT", "1")
    gate = SystemAdmission({})
    with gate.slot():
        with searchguard.budget(0.025), pytest.raises(searchguard.SearchTimeout) as late:
            with gate.slot():
                pytest.fail("cannot enter while busy")
        assert late.value.status == 504
        assert not gate.queue and gate.active == 1
        with searchguard.budget(2, cancelled=lambda: bool(gate.queue)):
            with pytest.raises(searchguard.SearchCancelled):
                with gate.slot():
                    pytest.fail("cancelled while waiting")
        assert not gate.queue and gate.active == 1
        monkeypatch.setattr(gate, "max_waiters", 0)
        with pytest.raises(searchguard.SearchBusy) as full:
            with gate.slot():
                pytest.fail("queue cap ignored")
        assert full.value.status == 429
    with gate.slot():
        assert gate.active == 1
    assert not gate.queue and gate.active == 0


def test_late_results_and_memory_limits_release_the_slot(tmp_path, monkeypatch):
    monkeypatch.setenv("TRAILGREP_SYSTEM_SEARCH_MAX_CONCURRENT", "1")
    monkeypatch.setenv("TRAILGREP_SYSTEM_SEARCH_TIMEOUT_SECONDS", "7")
    app = make_app(tmp_path, config={"search_max_buckets": 1})
    run = system_runner(app)
    args = parse("*"), app.engine, None, None, 1
    clock = [0]
    monkeypatch.setattr(searchguard, "time", SimpleNamespace(monotonic=lambda: clock[0]))

    def overrun(*args, **kwargs):
        clock[0] += 7

    def too_many(*args, **kwargs):
        searchlimits.group("a")
        searchlimits.group("b")

    try:
        monkeypatch.setattr("trailgrep.server.scoped.run_scoped", overrun)
        with pytest.raises(searchguard.SearchTimeout) as late:
            run(*args)
        assert late.value.status == 504
        monkeypatch.setattr("trailgrep.server.scoped.run_scoped", too_many)
        with pytest.raises(searchlimits.LimitExceeded):
            run(*args)
        assert searchguard.remaining() is None and not searchlimits.active()
        monkeypatch.setattr("trailgrep.server.scoped.run_scoped", lambda *a, **k: 42)
        assert run(*args) == 42
    finally:
        app.close()


@pytest.mark.parametrize("setting,invalid", [
    ("MAX_CONCURRENT", "0"), ("MAX_CONCURRENT", "257"), ("TIMEOUT_SECONDS", "0"),
    ("TIMEOUT_SECONDS", "3601"), ("TIMEOUT_SECONDS", "slow"),
])
def test_invalid_system_limits_rejected(monkeypatch, setting, invalid):
    name = "TRAILGREP_SYSTEM_SEARCH_" + setting
    monkeypatch.setenv(name, invalid)
    with pytest.raises(ValueError, match=name):
        SystemAdmission({})
