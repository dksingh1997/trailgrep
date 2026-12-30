"""The status of a server that starts is not `degraded` for the moment in which the
platform watchdog's thread is being started.

The watchdog was marked as meant to run before its thread was started. A request for
`GET /v1/status` that came in between found a watchdog that is expected and does not
run, and answered `degraded` with the reason for it: a server with nothing wrong, read
by a load balancer or a monitoring system at that moment, looked broken.

`threading.Thread.start` is made to let a second thread ask the route while the first
is in the middle of the start: once just before the watchdog's thread is started and
once just after. Nothing sleeps, and nothing opens a socket.
"""

import threading

import pytest
from server_testlib import Client, make_app

WATCH = "trailgrep-platform-watch"
WAIT = 10.0                     # for a request that does come back; never reached when it passes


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
    """The app's coordinator: `holder.start(threaded=False)` takes the lease and starts
    the background work."""
    return served.coordinator


@pytest.fixture
def admin(served):
    client = Client(served)
    assert client.setup().status == 201
    return client


REAL_START = threading.Thread.start


def from_a_second_thread(ask):
    """What `ask()` gives on a thread of its own, as a request that comes in while
    another thread is busy; words when it does not come back."""
    box = []
    reader = threading.Thread(target=lambda: box.append(ask()), daemon=True)
    REAL_START(reader)
    reader.join(WAIT)
    return box[0] if box else "the request did not come back"


def asked_meanwhile(monkeypatch, ask):
    """While the watchdog's thread is being started, a second thread calls `ask()`:
    once just before the thread is started and once just after, the two moments a
    request could come in between. Returns the list the answers are put in."""
    seen = []

    def start(thread):
        if thread.name != WATCH:
            return REAL_START(thread)
        seen.append(from_a_second_thread(ask))
        REAL_START(thread)
        seen.append(from_a_second_thread(ask))

    monkeypatch.setattr(threading.Thread, "start", start)
    return seen


def test_the_status_of_a_server_that_starts_is_not_degraded_for_a_moment(
        admin, holder, monkeypatch):
    seen = asked_meanwhile(monkeypatch, lambda: admin.get("/v1/status").json_body())
    assert holder.start(threaded=False) is True
    assert len(seen) == 2
    for answer in seen:
        assert isinstance(answer, dict), answer
        assert "watchdog" not in answer["reasons"], answer["reasons"]
        assert answer["status"] == "ok", answer["reasons"]
    final = admin.get("/v1/status").json_body()
    assert final["watchdog"] == {"expected": True, "running": True, "start_failures": 0}
    assert final["status"] == "ok"


def test_a_server_whose_watchdog_was_refused_is_degraded_once_the_start_is_over(
        admin, holder, monkeypatch):
    seen = []

    def start(thread):
        if thread.name == WATCH and not seen:
            seen.append(from_a_second_thread(lambda: admin.get("/v1/status").json_body()))
            raise RuntimeError("can't start new thread")
        return REAL_START(thread)

    monkeypatch.setattr(threading.Thread, "start", start)
    holder.start(threaded=False)
    assert len(seen) == 1 and isinstance(seen[0], dict), seen
    assert "watchdog" not in seen[0]["reasons"]          # asked before it was refused
    after = admin.get("/v1/status").json_body()
    assert after["watchdog"] == {"expected": True, "running": False, "start_failures": 1}
    assert after["status"] == "degraded" and "does not" in after["reasons"]["watchdog"]
