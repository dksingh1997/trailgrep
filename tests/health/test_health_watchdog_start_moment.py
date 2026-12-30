"""A watchdog that is being started is not one that is meant to run and does not.

`PlatformMonitor.start` marked the watchdog as meant to run and then started its
thread. A reader that looked in between found it expected and not running, which is
what the status reports as trouble: a server with nothing wrong read `degraded` for
that moment, and a monitoring system that polled it then raised an alarm.

The watchdog is now marked once the start is over, whichever way it went.
`threading.Thread.start` is made to look at the state just before the thread is
started and just after, the two moments a reader could come in between. Nothing sleeps.
"""

import threading

import pytest

from trailgrep.api.testing import FakeApp
from trailgrep.health.platform import PlatformMonitor

WATCH = "trailgrep-platform-watch"
NOW = 1797854400.0


def looking(monkeypatch, look):
    """`look()` is called just before the watchdog's thread is started and just after,
    on the thread that starts it. Returns the list of what it gave."""
    seen = []
    real = threading.Thread.start

    def start(thread):
        if thread.name != WATCH:
            return real(thread)
        seen.append(look())
        real(thread)
        seen.append(look())

    monkeypatch.setattr(threading.Thread, "start", start)
    return seen


def refuse(monkeypatch, count=1):
    """The first `count` starts of the watchdog's thread fail the way a system out of
    threads fails them. Returns the list the refused starts are noted in."""
    refused = []
    real = threading.Thread.start

    def start(thread):
        if thread.name == WATCH and len(refused) < count:
            refused.append(thread.name)
            raise RuntimeError("can't start new thread")
        return real(thread)

    monkeypatch.setattr(threading.Thread, "start", start)
    return refused


@pytest.fixture
def monitor():
    made = PlatformMonitor(FakeApp(now=lambda: NOW))
    yield made
    made.stop()


def test_while_it_starts_the_watchdog_is_never_found_expected_and_not_running(
        monitor, monkeypatch):
    seen = looking(monkeypatch, lambda: (monitor.wanted, monitor.watching))
    monitor.start()
    assert len(seen) == 2
    assert not [state for state in seen if state == (True, False)], seen
    assert (monitor.wanted, monitor.watching) == (True, True)


def test_a_start_that_is_refused_leaves_the_watchdog_expected_and_not_running(
        monitor, monkeypatch):
    refused = refuse(monkeypatch)
    with pytest.raises(RuntimeError):
        monitor.start()
    assert refused == [WATCH]
    assert monitor.wanted and not monitor.watching and monitor.start_failures == 1
    assert monitor.retry() is False                      # too soon after the refusal


def test_asking_again_while_it_runs_starts_nothing_and_changes_nothing(monitor, monkeypatch):
    monitor.start()
    first = monitor._thread
    seen = looking(monkeypatch, lambda: None)
    monitor.start()
    assert seen == [] and monitor._thread is first
    assert monitor.wanted and monitor.watching


def test_a_watchdog_that_was_stopped_and_is_started_again_is_not_found_so_either(
        monitor, monkeypatch):
    monitor.start()
    monitor.stop()
    assert (monitor.wanted, monitor.watching) == (False, False)
    seen = looking(monkeypatch, lambda: (monitor.wanted, monitor.watching))
    monitor.start()
    assert seen == [(False, False), (False, False)]
    assert (monitor.wanted, monitor.watching) == (True, True)
