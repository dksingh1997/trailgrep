import select
import socket
import threading
import time
from types import SimpleNamespace

import pytest
from server_testlib import make_app

from trailgrep import searchguard, searchlimits
from trailgrep.api import ApiError
from trailgrep.auth import Principal
from trailgrep.query.result import Result
from trailgrep.server.admission import Admission
from trailgrep.server.config import ConfigError, load_config
from trailgrep.server.httpd import _disconnected


def test_planner_bound_queue_timeout_and_cancellation():
    config = load_config({"TRAILGREP_SEARCH_MAX_CONCURRENT": "1",
                          "TRAILGREP_SEARCH_QUEUE_SIZE": "1",
                          "TRAILGREP_SEARCH_QUEUE_TIMEOUT_MS": "200"})
    gate = Admission(config)
    errors = []

    def wait():
        with pytest.raises(ApiError) as err:
            with gate.slot("waiting", None):
                pytest.fail("over-capacity work started")
        errors.append(err.value.status)

    with gate.slot("active", None):
        t = threading.Thread(target=wait)
        t.start()
        with gate.condition:
            assert gate.condition.wait_for(lambda: gate.pending_bytes > 0, timeout=0.1)
        with pytest.raises(ApiError) as caught:
            with gate.slot("overloaded", None):
                pytest.fail("full queue accepted a request")
        assert caught.value.status == 429
        t.join(2)
        assert errors == [429]
    with pytest.raises(searchguard.SearchCancelled):
        with gate.slot("cancelled", SimpleNamespace(cancelled=lambda: True)):
            pytest.fail("cancelled request ran")
    assert not gate.queue and not gate.active and not gate.pending_bytes


def test_socket_check_does_not_consume_pipelined_data():
    left, right = socket.socketpair()
    try:
        assert not _disconnected(left)
        right.sendall(b"next")
        assert not _disconnected(left)
        assert left.recv(4) == b"next"
        right.close()
        assert _disconnected(left)
    finally:
        left.close()
        right.close()


@pytest.mark.parametrize("meta,outcome,code", [
    ({"partial": True, "unacknowledged": True}, "integrity", 503),
    ({"partial": True}, "partial", None),
    ({"more": True}, "limited", None),
    ({"approximate": True}, "approximate", None),
])
def test_outcomes_are_not_recorded_as_complete(tmp_path, monkeypatch, meta, outcome, code):
    app = make_app(tmp_path)
    monkeypatch.setattr("trailgrep.server.app.run_scoped",
                        lambda *a, **k: Result(events=[], meta=meta))
    try:
        if code:
            with pytest.raises(ApiError) as err:
                app.query(Principal.system(), "hello")
            assert err.value.status == code
        else:
            app.query(Principal.system(), "hello")
        assert app.metrics.value("trailgrep_queries_total", {"source": "api", "outcome": outcome})
        assert not app.metrics.value("trailgrep_queries_total", {"source": "api",
                                                                 "outcome": "success"})
    finally:
        app.close()


@pytest.mark.parametrize("failure,code", [("time", 504), ("bytes", 422)])
def test_failed_queries_release_resources(tmp_path, failure, code, monkeypatch):
    def execute(*args, **kwargs):
        if failure == "bytes":
            searchlimits.charge(2000000000)
        time.sleep(0.03)
        return Result(events=[], meta={})

    app = make_app(tmp_path, config={"search_timeout_seconds": 0.01})
    monkeypatch.setattr("trailgrep.server.app.run_scoped", execute)
    try:
        with pytest.raises(ApiError) as err:
            app.query(Principal.system(), "hello")
        assert err.value.status == code
        assert not app.search_admission.active and not searchlimits.active()
    finally:
        app.close()


def test_invalid_limits_block_startup():
    with pytest.raises(ConfigError):
        load_config({"TRAILGREP_SEARCH_TIMEOUT_SECONDS": "0"})
    with pytest.raises(ConfigError):
        load_config({"TRAILGREP_SEARCH_MAX_CONCURRENT": "0"})

def test_select_descriptor_limit_does_not_cancel_live_clients(monkeypatch):
    def too_high(*args):
        raise ValueError("filedescriptor out of range in select()")

    monkeypatch.delattr(select, "poll", raising=False)
    monkeypatch.setattr(select, "select", too_high)
    with socket.socket() as client:
        assert not _disconnected(client)
    assert _disconnected(client)


def test_planner_capacity_is_scraped_before_the_first_query(tmp_path, monkeypatch):
    from trailgrep.cluster import telemetry

    app = make_app(tmp_path, config={"search_max_concurrent": 7, "search_queue_size": 3})
    try:
        monkeypatch.setattr(telemetry, "pressure", lambda: True)
        scrape = app.metrics.render().splitlines()
        for name, expected in [("capacity", 7), ("effective_capacity", 3),
                               ("queue_capacity", 3), ("queued_bytes", 0)]:
            line, = [s for s in scrape if s.startswith("trailgrep_search_" + name + " ")]
            assert float(line.rsplit(" ", 1)[1]) == expected
    finally:
        app.close()


def test_disconnect_poll_is_bounded_and_a_closed_peer_stays_cancelled(monkeypatch):
    from trailgrep.server import httpd

    now = [100.0]
    calls = []
    monkeypatch.setattr(httpd, "time", SimpleNamespace(monotonic=lambda: now[0]))
    monkeypatch.setattr(httpd, "_disconnected", lambda sock: calls.append(sock) or len(calls) == 2)
    check = httpd._watch_disconnect("peer")
    assert not any(check() for _ in range(10000))
    assert calls == ["peer"]
    now[0] += 0.051
    assert check()
    now[0] += 1
    assert check() and len(calls) == 2


def test_real_query_route_maps_busy_engine_to_retryable_429(tmp_path, monkeypatch):
    from server_testlib import ROUTES, Client, error_code, header
    from trailgrep import measurements

    monkeypatch.setattr(measurements, "_events", {})
    app = make_app(tmp_path, route_modules=ROUTES + ("query",))
    try:
        admin = Client(app)
        admin.setup()

        def busy(*args, **kwargs):
            raise searchguard.SearchBusy("reader at capacity", status=429)

        monkeypatch.setattr(app.engine, "search", busy)
        result = admin.post("/v1/query", {"query": "team=a"})
        assert result.status == 429 and error_code(result) == "search_overloaded"
        assert header(result, "Retry-After") == "1"
        assert result.json_body()["error"]["retry_after"] == 1
        counts = {name: values for name, _, values in measurements.snapshot("planner")}
        assert counts["search_rejected_total"][()] == 1
        assert not app.search_admission.active
    finally:
        app.close()
