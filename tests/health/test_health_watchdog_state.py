"""`GET /v1/health` says whether the platform watchdog runs, and is not `ok` while it
is meant to run and does not.

The watchdog is the thread that reports a scheduler that stopped. When the system
refused its thread, or the thread ended, `GET /v1/status` and the metrics said so and
the health answer did not: it read "All systems normal" with nothing in it about the
watchdog, so whoever polls health for the state of the server saw nothing.

The six checks are stood in for, so that the level they give is known; the thread of
the watchdog is the real one. `threading.Thread.start` is made to refuse it, or to ask
for the health answer while it starts. Nothing sleeps.
"""

import threading

import pytest

from trailgrep.api.testing import FakeApp
from trailgrep.health import HealthService, checks
from trailgrep.health import platform as platform_module
from trailgrep.health import service as service_module

WATCH = "trailgrep-platform-watch"
NOW = 1797854400.0
WAIT = 10.0                     # for a thread that does end; never reached when it passes
IDLE = {"expected": False, "running": False, "start_failures": 0}
RUNNING = {"expected": True, "running": True, "start_failures": 0}
DOWN = "The platform watchdog is not running"


class Parts(object):
    """In the place of the six checks: each says the level it is given here."""

    def __init__(self, monkeypatch):
        self.levels = {}
        self.rounds = 0
        outer = self

        def stand_in(ident):
            def check(app, now):
                if ident == "engine":
                    outer.rounds += 1
                level = outer.levels.get(ident, "ok")
                troubled = level in ("warn", "fail")
                said = "the %s part is %s" % (ident, level)
                return checks.make(ident, ident.title(), level, said.capitalize(),
                                   "Mend the %s part." % ident if troubled else None,
                                   said if troubled else None, "/settings/health")
            return check

        monkeypatch.setattr(service_module, "CHECKS", tuple(
            (ident, stand_in(ident)) for ident, _ in checks.CHECKS))


@pytest.fixture
def parts(monkeypatch):
    return Parts(monkeypatch)


@pytest.fixture
def service(parts):
    made = HealthService(FakeApp(now=lambda: NOW))
    yield made
    made.stop()


class Time(object):
    """The watchdog's `monotonic`, moved by hand."""

    def __init__(self):
        self.now = 500.0

    def __call__(self):
        return self.now


@pytest.fixture
def passed(monkeypatch):
    found = Time()
    monkeypatch.setattr(platform_module, "monotonic", found)
    return found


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


def refused_start(service, monkeypatch):
    refuse(monkeypatch)
    with pytest.raises(RuntimeError):
        service.start()


def end_the_thread(monitor):
    """The watchdog's thread ends, and nobody stopped the watchdog."""
    thread = monitor._thread
    monitor._stop.set()
    thread.join(WAIT)
    assert not thread.is_alive()


# ------------------------------------------------------- what the health answer says


def test_the_platform_part_says_whether_the_watchdog_is_meant_to_run_and_runs(service):
    assert service.overall()["platform"]["watchdog"] == IDLE
    service.start()
    assert service.overall()["platform"]["watchdog"] == RUNNING
    service.stop()
    assert service.overall()["platform"]["watchdog"] == IDLE


def test_the_whole_is_not_ok_while_the_watchdog_is_meant_to_run_and_does_not(
        service, monkeypatch):
    assert service.overall()["level"] == "ok"
    refused_start(service, monkeypatch)
    found = service.overall()
    assert found["platform"]["watchdog"] == {"expected": True, "running": False,
                                             "start_failures": 1}
    assert (found["level"], found["status"]) == ("warn", "degraded")
    assert found["summary"] == found["reason"] == DOWN
    assert found["fix"] == service_module.WATCHDOG_FIX
    assert [part["level"] for part in found["components"]] == ["ok"] * 6


def test_parts_that_could_not_be_checked_do_not_hide_it_either(service, parts, monkeypatch):
    parts.levels = dict.fromkeys(("engine", "ingest", "sources", "rules", "sinks", "storage"),
                                 "unknown")
    refused_start(service, monkeypatch)
    found = service.overall()
    assert (found["level"], found["status"], found["summary"]) == ("warn", "degraded", DOWN)


@pytest.mark.parametrize("level, status", [("warn", "degraded"), ("fail", "down")])
def test_the_watchdog_is_named_after_the_checks_that_have_a_problem(
        service, parts, monkeypatch, level, status):
    parts.levels = {"engine": level}
    refused_start(service, monkeypatch)
    found = service.overall()
    assert (found["level"], found["status"]) == (level, status)
    assert found["summary"] == found["reason"] == (
        "The engine part is %s, the platform watchdog is not running" % level)
    assert found["fix"] == "Mend the engine part."


def test_the_whole_is_ok_again_as_soon_as_the_watchdog_runs(service, parts, monkeypatch,
                                                            passed):
    refused_start(service, monkeypatch)
    assert service.overall()["level"] == "warn"
    assert service.keep() is False                       # too soon after the refusal
    passed.now += platform_module.START_RETRY_SECONDS
    assert service.keep() is True
    found = service.overall()
    assert parts.rounds == 1, "the watchdog is looked at now, not with the next checks"
    assert (found["level"], found["status"], found["summary"]) == (
        "ok", "ok", "All systems normal")
    assert found["fix"] is None
    assert found["platform"]["watchdog"] == {"expected": True, "running": True,
                                             "start_failures": 1}


def test_both_changes_are_in_the_history(service, monkeypatch, passed):
    assert service.overall()["level"] == "ok"
    refused_start(service, monkeypatch)
    assert service.overall()["level"] == "warn"
    passed.now += platform_module.START_RETRY_SECONDS
    assert service.keep() is True
    told = [(entry["level"], entry["previous"], entry["summary"])
            for entry in service.overall()["history"] if entry["id"] == "overall"]
    assert told == [("ok", "warn", "All systems normal"), ("warn", "ok", DOWN)]


def test_a_watchdog_whose_thread_ended_makes_a_reading_that_was_ok_not_ok_at_once(
        service, parts):
    service.start()
    assert service.overall()["level"] == "ok"
    end_the_thread(service.platform)
    found = service.overall()
    assert parts.rounds == 1
    assert found["platform"]["watchdog"] == {"expected": True, "running": False,
                                             "start_failures": 0}
    assert (found["level"], found["summary"]) == ("warn", DOWN)
    assert service.keep() is True                        # started again, as at a renewal
    assert service.overall()["level"] == "ok"


def test_a_process_that_is_not_meant_to_run_the_watchdog_is_not_degraded_by_it(service):
    assert service.overall()["level"] == "ok"            # never started: not the holder
    service.start()
    service.stop()                                       # gave the lease up
    found = service.overall()
    assert found["platform"]["watchdog"] == IDLE
    assert (found["level"], found["summary"]) == ("ok", "All systems normal")
    assert not [entry for entry in found["history"] if entry["id"] == "overall"]


def test_a_reading_that_was_just_made_has_the_watchdog_in_it_as_well(service, monkeypatch):
    """`refresh` gives the overall reading as `overall` does."""
    refused_start(service, monkeypatch)
    assert service.refresh()["summary"] == DOWN
    assert service.refresh()["since"] == service.overall()["since"]


# ---------------------------------------------------------------- while it starts


def looking(monkeypatch, look):
    """`look()` is called just before the watchdog's thread is started and just after,
    on the thread that starts it: the two moments a reader could come in between."""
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


def test_the_health_answer_is_ok_at_every_moment_of_the_start(service, monkeypatch):
    seen = looking(monkeypatch, lambda: service.overall()["level"])
    assert service.overall()["level"] == "ok"
    service.start()
    assert seen == ["ok", "ok"] and service.overall()["level"] == "ok"
    assert not [entry for entry in service.history() if entry["id"] == "overall"]
