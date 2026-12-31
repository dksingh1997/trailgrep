"""The service's own searches share a budget separate from interactive searches."""

import threading
import time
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


def _within(seconds, call):
    """What `call` returns or raises, run in a thread of its own. A wait that never
    ends is then a test that fails, and not one that hangs."""
    done = []

    def run():
        try:
            done.append((True, call()))
        except BaseException as err:  # noqa: BLE001 - raised again by the test
            done.append((False, err))

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(seconds)
    assert done, "still waiting after %s seconds" % (seconds,)
    finished, value = done[0]
    if not finished:
        raise value
    return value


def test_queue_is_bounded_and_clears_expired_and_cancelled_waiters(monkeypatch):
    monkeypatch.setenv("TRAILGREP_SYSTEM_SEARCH_MAX_CONCURRENT", "1")
    gate = SystemAdmission({})

    def too_late():
        with searchguard.budget(0.025):
            with gate.slot():
                pytest.fail("cannot enter while busy")

    def cancelled():
        with searchguard.budget(2, cancelled=lambda: bool(gate.queue)):
            with gate.slot():
                pytest.fail("cancelled while waiting")

    with gate.slot():
        with pytest.raises(searchguard.SearchTimeout) as late:
            _within(5, too_late)
        assert late.value.status == 504
        assert not gate.queue and gate.active == 1
        with pytest.raises(searchguard.SearchCancelled):
            _within(5, cancelled)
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


def _queued(gate, count, seconds=5.0):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        with gate.condition:
            if len(gate.queue) == count:
                return True
        time.sleep(0.005)
    return False


def test_a_newcomer_waits_behind_a_queued_system_search(monkeypatch):
    monkeypatch.setenv("TRAILGREP_SYSTEM_SEARCH_MAX_CONCURRENT", "1")
    gate = SystemAdmission({})
    order, release = [], threading.Event()

    def queued():
        with gate.slot():
            order.append("queued")
            assert release.wait(5)

    with ThreadPoolExecutor(max_workers=1) as pool:
        holder = gate.slot()
        holder.__enter__()
        try:
            waiting = pool.submit(queued)
            assert _queued(gate, 1)
            with gate.condition:
                # With the lock of the gate held, the queued search cannot wake before
                # the newcomer below has looked at the queue.
                holder.__exit__(None, None, None)
                holder = None
                with searchguard.budget(0.5), pytest.raises(searchguard.SearchTimeout):
                    with gate.slot():
                        pytest.fail("a newcomer overtook a queued system search")
            assert order == ["queued"]
        finally:
            release.set()
            if holder is not None:
                holder.__exit__(None, None, None)
        waiting.result(timeout=5)
    assert not gate.queue and gate.active == 0


def test_a_waiter_enters_only_from_the_head_of_the_queue(monkeypatch):
    monkeypatch.setenv("TRAILGREP_SYSTEM_SEARCH_MAX_CONCURRENT", "1")
    gate = SystemAdmission({})
    ahead, waits = object(), []

    def wait(timeout=None):
        waits.append(gate.active)
        if len(waits) == 1:
            gate.active = 0             # the running search ended; the one ahead has not moved
        else:
            gate.queue.remove(ahead)    # now the search ahead has left the queue
        return True

    gate.active = 1
    gate.queue.append(ahead)
    monkeypatch.setattr(gate.condition, "wait", wait)
    with gate.slot():
        assert len(waits) == 2 and gate.active == 1
    assert gate.active == 0 and not gate.queue


def test_a_waiter_that_gives_up_wakes_the_searches_behind_it(monkeypatch):
    monkeypatch.setenv("TRAILGREP_SYSTEM_SEARCH_MAX_CONCURRENT", "1")
    gate = SystemAdmission({})
    woken, watching = [], threading.Event()

    def behind():
        with gate.condition:
            watching.set()
            woken.append(gate.condition.wait(timeout=3))

    with gate.slot():
        watcher = threading.Thread(target=behind)
        watcher.start()
        assert watching.wait(2)
        with gate.condition:
            pass                        # the watcher is inside wait() now
        with searchguard.budget(0.05), pytest.raises(searchguard.SearchTimeout):
            with gate.slot():
                pytest.fail("cannot enter while busy")
        watcher.join(5)
        assert woken == [True]


def test_waiting_for_a_slot_is_bounded_by_the_system_search_timeout(monkeypatch):
    monkeypatch.setenv("TRAILGREP_SYSTEM_SEARCH_MAX_CONCURRENT", "1")
    monkeypatch.setenv("TRAILGREP_SYSTEM_SEARCH_TIMEOUT_SECONDS", "1")
    gate = SystemAdmission({})

    def attempt():
        with gate.slot():
            return "entered"

    with ThreadPoolExecutor(max_workers=1) as pool:
        with pytest.raises(searchguard.SearchTimeout):      # the holder overruns its second too
            with gate.slot():
                waiting = pool.submit(attempt)
                with pytest.raises(searchguard.SearchTimeout) as late:
                    waiting.result(timeout=4)
                assert late.value.status == 504
    assert not gate.queue and gate.active == 0


def test_the_sixty_fifth_waiting_system_search_is_refused(monkeypatch):
    monkeypatch.setenv("TRAILGREP_SYSTEM_SEARCH_MAX_CONCURRENT", "1")
    gate = SystemAdmission({})

    def attempt():
        with gate.slot():
            return "entered"

    with ThreadPoolExecutor(max_workers=64) as pool:
        with gate.slot():
            waiting = [pool.submit(attempt) for _ in range(64)]
            assert _queued(gate, 64)
            with searchguard.budget(0.5), pytest.raises(searchguard.SearchBusy) as full:
                with gate.slot():
                    pytest.fail("queue cap ignored")
            assert full.value.status == 429
        assert [item.result(timeout=10) for item in waiting] == ["entered"] * 64
    assert not gate.queue and gate.active == 0
