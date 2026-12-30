"""`GET /v1/status`, `GET /v1/home`, `GET /v1/health` and `GET /metrics` answer, and say
that the engine is down, while the engine hangs.

All through `App.handle`. The engine hangs on an event the test holds, so a call the
test has not released cannot come back; nothing opens a socket.
"""

import threading

import pytest
from server_testlib import Client, make_app

from trailgrep.health import probe

SHORT = 0.05        # a bound for a call that is known to hang
LONG = 30.0         # a bound that a call released by the test never reaches


def answered(seconds, call):
    """`(True, value)` when `call()` returned within `seconds`, else `(False, None)`."""
    box = []
    thread = threading.Thread(target=lambda: box.append(call()), daemon=True)
    thread.start()
    thread.join(seconds)
    return (True, box[0]) if box else (False, None)


@pytest.fixture
def hung(tmp_path, monkeypatch):
    """(app, admin, release, calls): an app whose engine does not answer its health
    call until `release` is set."""
    app = make_app(tmp_path, route_modules=("core", "auth", "admin", "health"),
                   service_modules=("trailgrep.health.service",))
    admin = Client(app)
    admin.setup()
    release, calls = threading.Event(), []

    def health():
        calls.append(1)
        release.wait(60.0)          # the test releases it long before that
        return True
    monkeypatch.setattr(app.engine, "health", health)
    monkeypatch.setattr(probe, "ENGINE_SECONDS", SHORT)
    yield app, admin, release, calls
    release.set()
    app.close()


def test_every_route_that_reads_the_engine_answers_while_it_hangs(hung):
    app, admin, release, calls = hung
    done, status = answered(30.0, lambda: admin.get("/v1/status"))
    assert done, "GET /v1/status waits for the engine"
    body = status.json_body()
    assert status.status == 200 and body["status"] == "down"
    assert body["engine"]["status"] == "down" and body["engine"]["indexes"] is None
    assert "it has not answered for" in body["engine"]["error"]

    done, home = answered(30.0, lambda: admin.get("/v1/home"))
    assert done, "GET /v1/home waits for the engine"
    kinds = [item["kind"] for item in home.json_body()["needs_attention"]["items"]]
    assert "engine_down" in kinds

    done, health = answered(30.0, lambda: admin.get("/v1/health"))
    assert done, "GET /v1/health waits for the engine"
    body = health.json_body()
    assert body["status"] == "down" and body["components"][0]["id"] == "engine"
    assert body["components"][0]["level"] == "fail"
    assert "it has not answered for" in body["components"][0]["summary"]
    assert body["platform"]["items"][0]["rule_id"] == "system.platform.engine-unreachable"

    done, metrics = answered(30.0, lambda: admin.get("/metrics"))
    assert done, "GET /metrics waits for the engine"
    assert "\ntrailgrep_engine_up 0" in metrics.body.decode("utf-8")
    # One call each for the status, the health check and the metric; asked again, none more.
    held = len(calls)
    assert held <= 3
    for path in ("/v1/status", "/v1/health?refresh=true", "/metrics", "/v1/home"):
        done, again = answered(30.0, lambda path=path: admin.get(path))
        assert done and again.status == 200, path
    assert len(calls) == held


def test_the_routes_say_ok_again_once_the_engine_answers(hung, monkeypatch):
    app, admin, release, _ = hung
    assert admin.get("/v1/status").json_body()["status"] == "down"
    assert admin.get("/v1/health").json_body()["status"] == "down"
    release.set()
    for name in ("status-engine", "check-engine-answers"):
        assert probe.probe(app, name).settle(10.0)
    monkeypatch.setattr(probe, "ENGINE_SECONDS", LONG)
    assert admin.get("/v1/status").json_body()["engine"]["status"] == "ok"
    engine = admin.get("/v1/health/engine?refresh=true").json_body()
    assert engine["level"] == "ok" and engine["reachable"] is True
