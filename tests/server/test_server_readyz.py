"""`GET /readyz`: ready only when the server can serve.

`GET /healthz` says that the process answers, and touches neither the database nor
the engine. A probe that decides whether to send the server requests asked it too,
so a server whose database or engine was gone kept getting them. `/readyz` reads the
database and asks the engine, each inside a bound, and says one word about it.
"""

import http.client
import json
import os
import shutil
import subprocess
import sys
import threading
import time

import pytest
from server_testlib import Client, header, make_app

from trailgrep.api.routes import core
from trailgrep.server import httpd
from trailgrep.server.ratelimit import EXEMPT_PATHS
from trailgrep.server.role import MODES, OPEN_PATHS, open_path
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


# -- every role, through the HTTP server -------------------------------------------------
#
# The probe of a deployment asks every process the same question. A process started
# with the worker role answered it 503 `worker_only`, so it never counted as ready.

#: The role a process is started with, and what it then is: (name, setting, whether
#: another process holds the lease already, the role it reports).
ROLES = (
    ("auto, with the lease", None, False, "primary"),
    ("auto, without the lease", None, True, "standby"),
    ("api", "api", False, "api"),
    ("worker, with the lease", "worker", False, "worker"),
    ("worker, without the lease", "worker", True, "standby"),
)


class Served(object):
    """A started process behind the real HTTP server, on a free port of this machine."""

    def __init__(self, tmp_path, role=None, started=True):
        config = {"scheduler": False}
        if role:
            config["role"] = role
        self.app = make_app(tmp_path, config=config)
        self.app.coordinator.renew_seconds = 3600.0    # its thread gets no turn in a test
        if started:
            self.app.start()
        self.server = httpd.make_server(self.app, host="127.0.0.1", port=0)
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()

    def get(self, path):
        """`(status, body)` of a GET without any sign-in."""
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1],
                                                timeout=20)
        try:
            connection.request("GET", path)
            response = connection.getresponse()
            raw = response.read().decode("utf-8")
            try:
                return response.status, json.loads(raw)
            except ValueError:
                return response.status, raw     # a page of the web app, not the API
        finally:
            connection.close()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)
        self.app.close()


@pytest.fixture
def serve(tmp_path):
    made = []

    def start(role=None, behind_another=False, started=True):
        if behind_another:                      # another process took the lease first
            made.append(Served(tmp_path))
        made.append(Served(tmp_path, role, started))
        return made[-1]

    yield start
    for served in reversed(made):
        served.close()


def test_the_roles_tested_are_the_roles_the_server_has():
    assert {setting or "auto" for _, setting, _, _ in ROLES} == set(MODES)
    assert {reports for _, _, _, reports in ROLES} == {"primary", "standby", "api", "worker"}


@pytest.mark.parametrize("name, role, behind, reports", ROLES, ids=[row[0] for row in ROLES])
def test_every_role_answers_the_readiness_probe_without_a_sign_in(serve, name, role, behind,
                                                                  reports):
    served = serve(role, behind)
    assert served.app.coordinator.mode == (role or "auto")
    assert served.app.coordinator.role == reports
    assert served.get("/readyz") == (200, {"status": "ready"})
    status, body = served.get("/healthz")
    assert status == 200 and body["status"] == "ok" and "process" not in body


@pytest.mark.parametrize("name, role, behind, reports", ROLES, ids=[row[0] for row in ROLES])
def test_every_role_says_not_ready_when_its_engine_does_not_answer(serve, monkeypatch, name,
                                                                   role, behind, reports):
    served = serve(role, behind)
    monkeypatch.setattr(served.app.engine, "health", lambda: False)
    assert served.get("/readyz") == (503, {"status": "not ready", "reason": "engine"})
    assert served.get("/healthz")[0] == 200, "liveness is another question"
    monkeypatch.setattr(served.app.engine, "health", lambda: True)
    assert served.get("/readyz") == (200, {"status": "ready"})


@pytest.mark.parametrize("name, role, behind, reports", ROLES, ids=[row[0] for row in ROLES])
def test_every_role_says_not_ready_when_its_database_is_gone(serve, name, role, behind,
                                                             reports):
    """A worker uses the database as every role does: the lease is in it, and so is
    what its sources and rules read."""
    served = serve(role, behind)
    assert served.get("/readyz")[0] == 200
    shutil.rmtree(served.app.config.get("data_dir"))
    assert served.get("/readyz") == (503, {"status": "not ready", "reason": "database"})
    assert served.get("/healthz")[0] == 200


# -- a process that cannot start the thread of a check ----------------------------------

CHECKS = (("database", 1), ("engine", 2))       # the checks run in this order


def _out_of_threads(monkeypatch, number, error=RuntimeError):
    """`threading.Thread.start` raises for the thread of one readiness check, the
    `number`-th that is started from now on, as it does in a process that has no
    thread left. Every other thread starts: the HTTP server needs its own."""
    real, seen = threading.Thread.start, []

    def start(self):
        if self.name == "trailgrep-readyz":
            seen.append(self)
            if len(seen) == number:
                raise error("can't start new thread")
        return real(self)
    monkeypatch.setattr(threading.Thread, "start", start)
    return seen


@pytest.mark.parametrize("error", (RuntimeError, MemoryError, OSError))
@pytest.mark.parametrize("part, number", CHECKS, ids=[row[0] for row in CHECKS])
def test_a_check_that_cannot_start_its_thread_is_answered_not_ready(app, monkeypatch, part,
                                                                   number, error):
    seen = _out_of_threads(monkeypatch, number, error)
    assert ask(app) == (503, {"status": "not ready", "reason": "threads"})
    assert len(seen) == number, "the checks after the one that failed are not made"
    assert ask(app) == (200, {"status": "ready"}), "the next request tries again"
    assert Client(app).get("/healthz").status == 200


@pytest.mark.parametrize("part, number", CHECKS, ids=[row[0] for row in CHECKS])
def test_a_process_that_stays_out_of_threads_answers_every_probe(app, monkeypatch, part,
                                                                 number):
    real = threading.Thread.start

    def start(self):
        if self.name == "trailgrep-readyz":
            raise RuntimeError("can't start new thread")
        return real(self)
    monkeypatch.setattr(threading.Thread, "start", start)
    for _ in range(3):
        assert ask(app) == (503, {"status": "not ready", "reason": "threads"})
    monkeypatch.undo()
    assert ask(app) == (200, {"status": "ready"})


def test_a_check_that_could_not_start_does_not_hide_what_is_wrong_next_time(app, monkeypatch):
    monkeypatch.setattr(app.engine, "health", lambda: False)
    _out_of_threads(monkeypatch, 2)
    assert ask(app) == (503, {"status": "not ready", "reason": "threads"})
    assert ask(app) == (503, {"status": "not ready", "reason": "engine"})


@pytest.mark.parametrize("part, number", CHECKS, ids=[row[0] for row in CHECKS])
@pytest.mark.parametrize("name, role, behind, reports", ROLES, ids=[row[0] for row in ROLES])
def test_every_role_answers_the_probe_when_a_check_cannot_start_its_thread(
        serve, monkeypatch, name, role, behind, reports, part, number):
    served = serve(role, behind)
    assert served.app.coordinator.role == reports
    _out_of_threads(monkeypatch, number)
    assert served.get("/readyz") == (503, {"status": "not ready", "reason": "threads"})
    assert served.get("/healthz")[0] == 200, "liveness is another question"
    assert served.get("/readyz") == (200, {"status": "ready"})


def test_a_process_that_has_not_started_answers_the_probe_too(serve):
    served = serve(started=False)
    assert served.app.coordinator.role == "inactive"
    assert served.get("/readyz") == (200, {"status": "ready"})


def test_a_hung_engine_holds_a_worker_no_longer_than_the_bound(serve, monkeypatch):
    monkeypatch.setattr(core, "READY_ENGINE_SECONDS", 0.3)
    served = serve("worker")
    release = threading.Event()

    def hung():
        release.wait(30)
        return True
    monkeypatch.setattr(served.app.engine, "health", hung)
    try:
        start = time.monotonic()
        assert served.get("/readyz") == (503, {"status": "not ready", "reason": "engine"})
        assert time.monotonic() - start < 2.0
    finally:
        release.set()


def test_a_worker_still_answers_nothing_but_health(serve):
    served = serve("worker")
    assert "/readyz" in OPEN_PATHS and "/healthz" in OPEN_PATHS
    assert open_path("/readyz") and not open_path("/readyzz") and not open_path("/v1/me")
    for path in ("/v1/me", "/v1/search", "/v1/rules", "/v1/nothing", "/v1/readyz"):
        status, body = served.get(path)
        assert status == 503 and body["error"]["code"] == "worker_only", path
    # The probe is a GET of that one path: nothing under it is answered as ready.
    assert served.get("/readyz/anything")[1] != {"status": "ready"}


# -- the bounds are variables ------------------------------------------------------------

def test_the_bounds_have_names_defaults_and_a_range():
    assert core.READY_DATABASE_VARIABLE == "TRAILGREP_READY_DATABASE_SECONDS"
    assert core.READY_ENGINE_VARIABLE == "TRAILGREP_READY_ENGINE_SECONDS"
    assert core.DEFAULT_READY_SECONDS == 2.0
    assert (core.READY_SECONDS_LEAST, core.READY_SECONDS_MOST) == (0.05, 30.0)


def test_a_bound_is_read_from_the_environment_within_its_range(monkeypatch):
    name = "TRAILGREP_READY_TEST_SECONDS"
    monkeypatch.delenv(name, raising=False)
    assert core._ready_seconds(name) == 2.0
    for text, expected in (("0.5", 0.5), ("7", 7.0), (" 3.5 ", 3.5), ("0", 0.05), ("-1", 0.05),
                           ("0.001", 0.05), ("600", 30.0), ("inf", 30.0), ("nan", 2.0),
                           ("soon", 2.0), ("", 2.0)):
        monkeypatch.setenv(name, text)
        assert core._ready_seconds(name) == expected, text


def test_the_server_reads_the_bounds_when_it_starts():
    """In a process of its own, as the server reads them: once, at import."""
    import trailgrep
    source = os.path.dirname(os.path.dirname(os.path.abspath(trailgrep.__file__)))
    environment = dict(os.environ, PYTHONPATH=source, PYTHONDONTWRITEBYTECODE="1",
                       TRAILGREP_READY_DATABASE_SECONDS="0.5",
                       TRAILGREP_READY_ENGINE_SECONDS="100")
    program = ("from trailgrep.api.routes import core; "
               "print(core.READY_DATABASE_SECONDS, core.READY_ENGINE_SECONDS)")
    done = subprocess.run([sys.executable, "-B", "-c", program], env=environment,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
    assert done.returncode == 0, done.stderr.decode("utf-8", "replace")
    assert done.stdout.decode("utf-8").split() == ["0.5", "30.0"]


def test_a_hung_database_holds_the_answer_no_longer_than_its_bound(app, monkeypatch):
    monkeypatch.setattr(core, "READY_DATABASE_SECONDS", 0.3)
    release, calls = threading.Event(), []

    def hung(name, default=None):
        calls.append(name)
        release.wait(30)
        return default
    monkeypatch.setattr(app.store, "get_setting", hung)
    try:
        for _ in range(3):
            start = time.monotonic()
            assert ask(app) == (503, {"status": "not ready", "reason": "database"})
            assert time.monotonic() - start < 2.0
        assert calls == [core.READY_SETTING], "one read hangs, however often it is asked"
    finally:
        release.set()
    deadline = time.monotonic() + 5
    while ask(app)[0] != 200 and time.monotonic() < deadline:
        time.sleep(0.05)
    assert ask(app) == (200, {"status": "ready"})


def test_each_check_is_waited_for_its_own_bound(app, monkeypatch):
    monkeypatch.setattr(core, "READY_DATABASE_SECONDS", 5.0)
    monkeypatch.setattr(core, "READY_ENGINE_SECONDS", 0.2)
    checks = core._ready_checks(app)
    assert (checks["database"].seconds, checks["engine"].seconds) == (5.0, 0.2)
