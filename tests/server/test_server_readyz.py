"""`GET /readyz`: ready only when the server can serve.

`GET /healthz` says that the process answers, and touches neither the database nor
the engine. A probe that decides whether to send the server requests asked it too,
so a server whose database or engine was gone kept getting them. `/readyz` reads the
database and asks the engine, each inside a bound, and says one word about it.
"""

import shutil
import threading
import time

import pytest
from server_testlib import Client, header, make_app

from trailgrep.api.routes import core
from trailgrep.server.ratelimit import EXEMPT_PATHS
from trailgrep.server.static import is_api_path


@pytest.fixture
def app(tmp_path):
    made = make_app(tmp_path)
    yield made
    made.close()


def ask(app):
    response = Client(app, ip="203.0.113.9").get("/readyz")
    return response.status, response.json_body()


def test_ready_with_a_database_and_an_engine_and_no_sign_in(app):
    assert ask(app) == (200, {"status": "ready"})
    assert is_api_path("/readyz"), "the web app's page must not answer for it"


def test_not_ready_when_the_database_is_gone(app, tmp_path):
    assert ask(app)[0] == 200
    shutil.rmtree(app.config.get("data_dir"))
    assert ask(app) == (503, {"status": "not ready", "reason": "database"})
    # Liveness is another question: the process still answers.
    assert Client(app).get("/healthz").status == 200


def test_not_ready_when_the_store_is_closed(app):
    app.store.close()
    assert ask(app) == (503, {"status": "not ready", "reason": "database"})


def test_not_ready_when_the_engine_says_no_or_fails(app, monkeypatch):
    monkeypatch.setattr(app.engine, "health", lambda: False)
    assert ask(app) == (503, {"status": "not ready", "reason": "engine"})

    def broken():
        raise RuntimeError("connection refused to http://engine.internal:7280 (secret-token)")
    monkeypatch.setattr(app.engine, "health", broken)
    status, body = ask(app)
    assert (status, body) == (503, {"status": "not ready", "reason": "engine"})
    monkeypatch.setattr(app.engine, "health", lambda: True)
    assert ask(app) == (200, {"status": "ready"})


def test_a_hung_engine_holds_the_answer_no_longer_than_its_bound(app, monkeypatch):
    monkeypatch.setattr(core, "READY_ENGINE_SECONDS", 0.3)
    release, calls = threading.Event(), []

    def hung():
        calls.append(1)
        release.wait(30)
        return True
    monkeypatch.setattr(app.engine, "health", hung)
    try:
        for _ in range(3):
            start = time.monotonic()
            assert ask(app) == (503, {"status": "not ready", "reason": "engine"})
            assert time.monotonic() - start < 2.0
        # One call hangs, however often the probe asks: no thread for each request.
        assert len(calls) == 1
        assert len([t for t in threading.enumerate() if t.name == "trailgrep-readyz"]) == 1
    finally:
        release.set()
    deadline = time.monotonic() + 5
    while ask(app)[0] != 200 and time.monotonic() < deadline:
        time.sleep(0.05)
    assert ask(app) == (200, {"status": "ready"})


def test_the_bounds_are_short_and_the_probe_is_never_limited(tmp_path):
    assert 0 < core.READY_DATABASE_SECONDS <= 2 and 0 < core.READY_ENGINE_SECONDS <= 2
    assert "/readyz" in EXEMPT_PATHS
    limited = make_app(tmp_path, config={"rate_limit": "api=5,anonymous=4,ingest=8"})
    try:
        probe = Client(limited, ip="203.0.113.9")
        answers = [probe.get("/readyz") for _ in range(30)]
        assert {response.status for response in answers} == {200}
        assert header(answers[0], "x-ratelimit-limit") is None
    finally:
        limited.close()
