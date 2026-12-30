"""The platform watchdog as the routes of a whole server say it.

`GET /v1/health` did not say whether the watchdog runs, and read as it would with one:
`GET /v1/status` was `degraded` with the reason while the health answer of the same
server gave no sign.

`threading.Thread.start` is made to refuse the watchdog's thread, or to let a second
thread ask the route while the first is in the middle of the start. The clocks are
moved by hand. Nothing sleeps, and nothing opens a socket.
"""

import pytest
from server_testlib import Client, make_app
from test_server_scheduler_start_retry import Refusing, Time
from test_server_watchdog_start_moment import asked_meanwhile

from trailgrep.health import platform as platform_module
from trailgrep.server import scheduler as scheduler_module

WATCH = "trailgrep-platform-watch"
RETRY = max(platform_module.START_RETRY_SECONDS, scheduler_module.START_RETRY_SECONDS)
DOWN = "the platform watchdog is not running"


@pytest.fixture
def passed(monkeypatch):
    """The `monotonic` of the watchdog and of the scheduler, moved by hand."""
    found = Time()
    monkeypatch.setattr(platform_module, "monotonic", found)
    monkeypatch.setattr(scheduler_module, "monotonic", found)
    return found


@pytest.fixture
def served(tmp_path, logs, clock):
    """An app with the health service and its routes: the watchdog starts with the
    background work."""
    made = make_app(tmp_path, logs, clock, service_modules=("trailgrep.health.service",),
                    route_modules=("core", "auth", "admin", "health"))
    yield made
    made.coordinator.stop()
    made.close()


@pytest.fixture
def holder(served):
    """The app's coordinator, stepped by hand: `holder.start(threaded=False)` takes the
    lease and starts the background work, `holder.step()` is one renewal."""
    return served.coordinator


@pytest.fixture
def admin(served):
    client = Client(served)
    assert client.setup().status == 201
    return client


# ----------------------------------------------------------------- GET /v1/health


def test_the_health_route_says_that_the_watchdog_does_not_run_and_is_not_ok(
        admin, holder, monkeypatch, passed):
    before = admin.get("/v1/health").json_body()
    assert before["platform"]["watchdog"] == {"expected": False, "running": False,
                                              "start_failures": 0}
    assert DOWN not in before["summary"].lower()

    Refusing(monkeypatch, 1, only=WATCH)
    holder.start(threaded=False)
    during = admin.get("/v1/health").json_body()
    assert during["platform"]["watchdog"] == {"expected": True, "running": False,
                                              "start_failures": 1}
    assert during["level"] in ("warn", "fail") and during["status"] in ("degraded", "down")
    assert DOWN in during["summary"].lower() and during["reason"] == during["summary"]
    assert during["fix"]

    passed.now += RETRY
    holder.step()                                        # the next renewal of the lease
    after = admin.get("/v1/health").json_body()
    assert after["platform"]["watchdog"] == {"expected": True, "running": True,
                                             "start_failures": 1}
    assert DOWN not in after["summary"].lower() and after["level"] == before["level"]


def test_health_and_status_agree_about_the_watchdog(admin, holder, monkeypatch, passed):
    Refusing(monkeypatch, 2, only=WATCH)
    holder.start(threaded=False)
    passed.now += RETRY
    holder.step()                                        # refused a second time
    health = admin.get("/v1/health").json_body()
    status = admin.get("/v1/status").json_body()
    assert health["platform"]["watchdog"] == status["watchdog"] == {
        "expected": True, "running": False, "start_failures": 2}
    assert status["status"] == "degraded" and health["status"] != "ok"


def test_a_process_that_gave_the_lease_up_is_not_degraded_by_a_watchdog_it_does_not_run(
        admin, holder):
    holder.start(threaded=False)
    running = admin.get("/v1/health").json_body()
    assert running["platform"]["watchdog"] == {"expected": True, "running": True,
                                               "start_failures": 0}
    holder.stop()
    stopped = admin.get("/v1/health").json_body()
    assert stopped["platform"]["watchdog"] == {"expected": False, "running": False,
                                               "start_failures": 0}
    assert DOWN not in stopped["summary"].lower() and DOWN not in running["summary"].lower()


# ------------------------------------------------------------- while the server starts


def test_the_health_of_a_server_that_starts_does_not_name_the_watchdog_for_a_moment(
        admin, holder, monkeypatch):
    before = admin.get("/v1/health").json_body()
    seen = asked_meanwhile(monkeypatch, lambda: admin.get("/v1/health").json_body())
    holder.start(threaded=False)
    assert len(seen) == 2
    for answer in seen:
        assert isinstance(answer, dict), answer
        assert DOWN not in answer["summary"].lower() and answer["level"] == before["level"]
    history = admin.get("/v1/health").json_body()["history"]
    assert not [entry for entry in history if DOWN in (entry.get("summary") or "").lower()]
