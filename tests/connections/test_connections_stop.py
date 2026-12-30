"""Stopping the connections service while its run threads are busy.

`stop` says it stops starting new work. It used to hand every run that the ticks had
queued behind the busy threads to a thread all the same, and wait for all of them, with
no limit. The server has a minute to stop, stops this service before four others and
before it gives the worker lease up, and calls the same `stop` when it loses the lease:
a process that should stop its background work at once went on starting runs.

Now a run that has not begun is dropped, and the runs under way get `STOP_SECONDS`.
Nothing here opens a socket, and every wait has a deadline that only a failure reaches.
"""

import threading

import pytest

from trailgrep.api import Router
from trailgrep.api.routes import collect as collect_routes
from trailgrep.api.routes import connections as connection_routes
from trailgrep.api.testing import FakeApp, call
from trailgrep.connections import Clients, ConnectionsService
from trailgrep.connections import service as service_module
from trailgrep.connections.service import RUN_THREADS
from trailgrep.engine.fake import FakeEngine

NOW = 1797768000.0      # 2026-12-20T12:00:00Z
CONNECTIONS = RUN_THREADS + 4
WAIT = 20.0


def _offline(request):
    raise AssertionError("unexpected outbound request: %s" % (request,))


class Runs(object):
    """Stands in for the worker's `run`: the first `RUN_THREADS` runs take until `gate`
    is set, as the first run over a large bucket does."""

    def __init__(self, svc):
        self.gate = threading.Event()
        self.stop_called = threading.Event()
        self.began = threading.Semaphore(0)
        self.ended = threading.Semaphore(0)
        self.guard = threading.Lock()
        self.begun, self.after_stop = [], []
        svc.worker.run = self
        svc.keep_offers_warm = lambda: False    # reads a thousand rule files otherwise

    def __call__(self, record, now=None, stop=None):
        with self.guard:
            self.begun.append(record.id)
            if self.stop_called.is_set():
                self.after_stop.append(record.id)
            first = len(self.begun) <= RUN_THREADS
        self.began.release()
        try:
            if first:
                self.gate.wait(WAIT)
            return True
        finally:
            self.ended.release()

    def wait_for(self, what, count):
        for _ in range(count):
            assert what.acquire(timeout=WAIT), "%d of %d" % (_, count)


@pytest.fixture
def svc(tmp_path):
    data, rules = tmp_path / "data", tmp_path / "rules"
    data.mkdir()
    rules.mkdir()       # no rule packs: nothing here is about them, and they are slow
    app = FakeApp(str(data), engine=FakeEngine(), now=lambda: NOW,
                  config={"public_url": "https://trailgrep.example.test"})
    made = ConnectionsService(app, clients=Clients(
        app.config, collector_transport=_offline, clock=lambda: NOW,
        sleep=lambda seconds: None), rules_dir=str(rules))
    app.services["connections"] = made
    router = Router()
    connection_routes.register(router)
    collect_routes.register(router)
    for number in range(CONNECTIONS):
        answer = call(app, router, "POST", "/v1/connections",
                      {"source_type": "custom:json", "method": "push",
                       "name": "App %d" % number})
        assert answer.status == 201, answer.json_body()
    return made


def _stop(svc, runs):
    """Call `stop` on a thread. True when it came back while runs were under way."""
    runs.stop_called.set()
    stopper = threading.Thread(target=svc.stop, daemon=True)
    stopper.start()
    stopper.join(5.0)
    back = not stopper.is_alive()
    return stopper, back


def test_stop_starts_no_run_that_was_only_queued_and_waits_no_longer_than_it_says(
        svc, monkeypatch):
    monkeypatch.setattr(service_module, "STOP_SECONDS", 0.05, raising=False)
    runs = Runs(svc)
    svc.start()
    stopper = None
    try:
        assert svc.tick(NOW)["ran"] == CONNECTIONS   # one run for each connection
        runs.wait_for(runs.began, RUN_THREADS)
        stopper, back = _stop(svc, runs)
        assert back, ("stop() was still waiting 5 seconds after it was called with %d "
                      "runs under way; it was to wait 0.05 seconds" % (RUN_THREADS,))
        said = [line for line in svc.app.logs if "still going" in line]
        assert len(said) == 1 and said[0].startswith("connections: %d run(s)" % RUN_THREADS)
        assert "TRAILGREP_CONNECTIONS_STOP_SECONDS" in said[0]
        runs.gate.set()
        runs.wait_for(runs.ended, RUN_THREADS)
    finally:
        runs.gate.set()
        if stopper is not None:
            stopper.join(WAIT)
    assert runs.after_stop == [], (
        "stop() was called while %d runs were under way and %d were queued behind them, "
        "and %d runs of other connections began after it was called"
        % (RUN_THREADS, CONNECTIONS - RUN_THREADS, len(runs.after_stop)))
    assert len(runs.begun) == RUN_THREADS


def test_stop_comes_back_as_soon_as_the_runs_under_way_have_ended(svc):
    """With the limit as it is set (20 seconds), `stop` does not wait it out when the
    runs end before."""
    runs = Runs(svc)
    svc.start()
    stopped = threading.Event()
    try:
        svc.tick(NOW)
        runs.wait_for(runs.began, RUN_THREADS)
        runs.stop_called.set()
        stopper = threading.Thread(target=lambda: (svc.stop(), stopped.set()), daemon=True)
        stopper.start()
        runs.gate.set()
        assert stopped.wait(10.0), "stop() waited for more than the runs"
    finally:
        runs.gate.set()
    assert runs.after_stop == [] and not [
        line for line in svc.app.logs if "still going" in line]


def test_a_tick_that_is_under_way_when_the_service_stops_runs_nothing_more(svc):
    """`stop` arrives while a tick walks the connections: the tick neither hands the
    rest to the threads nor runs them itself, and it starts no backfill."""
    runs = Runs(svc)
    runs.gate.set()
    waiting = svc.store.create("backfills", {
        "index_rule_id": svc.store.list_all("index_rules")[0].id, "status": "pending"}).id
    svc.start()
    real = svc.store.list_all

    def list_all(kind, *args, **kwargs):
        found = list(real(kind, *args, **kwargs))
        if kind == "connections" and not runs.stop_called.is_set():
            runs.stop_called.set()
            svc.stop()
        return found
    svc.store.list_all = list_all
    try:
        done = svc.tick(NOW)
    finally:
        svc.store.list_all = real
    assert (done["ran"], done["skipped"]) == (0, CONNECTIONS)
    assert runs.begun == []
    assert done["backfills"] == 0 and svc._backfill_threads == {}
    assert svc.store.get("backfills", waiting).body["status"] == "pending"


def test_a_service_that_was_stopped_starts_and_runs_again(svc, monkeypatch):
    monkeypatch.setattr(service_module, "STOP_SECONDS", 0.0, raising=False)
    runs = Runs(svc)
    svc.start()
    try:
        svc.tick(NOW)
        runs.wait_for(runs.began, RUN_THREADS)
        svc.stop()                              # does not wait at all
        assert svc.threaded is False and svc._pool is None
        runs.gate.set()
        runs.wait_for(runs.ended, RUN_THREADS)
        # Not started: a tick does the work itself, as before `start`.
        assert svc.tick(NOW)["ran"] == CONNECTIONS
        assert len(runs.begun) == RUN_THREADS + CONNECTIONS
        svc.start()
        assert svc.tick(NOW)["ran"] == CONNECTIONS
        runs.wait_for(runs.ended, 2 * CONNECTIONS)
    finally:
        runs.gate.set()
        svc.stop()
    assert len(runs.begun) == RUN_THREADS + 2 * CONNECTIONS


@pytest.mark.parametrize("text, seconds", [
    (None, 20.0), ("", 20.0), ("5", 5.0), ("0", 0.0), ("2.5", 2.5), (" 7 ", 7.0),
    ("600", 600.0), ("601", 600.0), ("1e9", 600.0), ("-1", 20.0), ("soon", 20.0),
    ("nan", 20.0), ("inf", 600.0)])
def test_the_time_stop_waits_is_a_setting_with_a_range(monkeypatch, text, seconds):
    if text is None:
        monkeypatch.delenv("TRAILGREP_CONNECTIONS_STOP_SECONDS", raising=False)
    else:
        monkeypatch.setenv("TRAILGREP_CONNECTIONS_STOP_SECONDS", text)
    assert service_module._stop_seconds() == seconds


def test_a_backfill_that_a_shutdown_stopped_is_continued_at_the_next_start(svc):
    """A backfill that took longer to stop than `stop` waited ends as `cancelled`
    after `stop` has looked. The next start finds it; one a person cancelled stays."""
    rule = svc.store.list_all("index_rules")[0].id
    by_shutdown = svc.store.create("backfills", {"index_rule_id": rule,
                                                 "status": "cancelled"}).id
    by_person = svc.store.create("backfills", {"index_rule_id": rule,
                                               "status": "cancelled"}).id
    half_done = svc.store.create("backfills", {"index_rule_id": rule,
                                               "status": "running"}).id
    svc.state.update_backfill(by_person, cancel_requested=True)
    svc.start()
    try:
        found = {record.id: record.body["status"]
                 for record in svc.store.list_all("backfills")}
    finally:
        svc.stop()
    assert found == {by_shutdown: "pending", by_person: "cancelled", half_done: "pending"}
