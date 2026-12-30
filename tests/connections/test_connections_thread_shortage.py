"""The system has no thread to give ("can't start new thread") when a tick wants one.

A started service hands every run to a pool of run threads, and the pool starts a thread
when none of its own is free. When that start was refused, the error went out of the
tick: the connections after that one were not run, no backfill was started and the
health checks were not made, tick after tick, for as long as the shortage lasted. The
call stayed in the pool's queue all the same and was made when a thread could be
started again, beside the one the tick of that moment handed over. And a backfill whose
thread could not be started left a thread behind that had never run; `stop` waits for
the threads it finds, and failed on that one.

Now a tick goes on. A run waits for the run threads that are there. When there is
none, it is not begun, and it is due again at the next tick like every run; nothing of
it stays behind. A backfill stays pending and is started by the next tick, once.

`threading.Thread.start` fails here for the threads of this service, as often as a test
says. Nothing opens a socket, and every wait has a deadline that only a failure reaches.
"""

import threading

import pytest

from trailgrep.api import Router
from trailgrep.api.routes import collect as collect_routes
from trailgrep.api.routes import connections as connection_routes
from trailgrep.api.testing import FakeApp, call
from trailgrep.connections import Clients, ConnectionsService
from trailgrep.connections import service as service_module
from trailgrep.engine.fake import FakeEngine

NOW = 1797768000.0      # 2026-12-20T12:00:00Z
LATER = NOW + 10        # the next tick
CONNECTIONS = 4
WAIT = 20.0


def _offline(request):
    raise AssertionError("unexpected outbound request: %s" % (request,))


class Shortage(object):
    """Refuses the next `left` starts of this service's threads, the way the system
    does when it has none to give. `names` is how the names of those threads begin."""

    def __init__(self, monkeypatch):
        self.left = 0
        self.names = "trailgrep-"
        self.refused = []
        real, outer = threading.Thread.start, self

        def start(thread):
            if outer.left > 0 and thread.name.startswith(outer.names):
                outer.left -= 1
                outer.refused.append(thread.name)
                raise RuntimeError("can't start new thread")
            return real(thread)

        monkeypatch.setattr(threading.Thread, "start", start)


class Runs(object):
    """Stands in for the worker's `run` and for the two other calls a tick hands to
    the run threads. Notes what was begun; a run waits while `hold` is set."""

    def __init__(self, svc, monkeypatch):
        self.hold = threading.Event()
        self.go = threading.Event()
        self.began = threading.Semaphore(0)
        self.guard = threading.Lock()
        self.begun, self.warmed, self.swept, self.checked = [], [], [], []
        svc.worker.run = self
        svc.keep_offers_warm = lambda: self.warmed.append("warm")
        monkeypatch.setattr(service_module.landed, "sweep_safely",
                            lambda svc, now: self.swept.append(now))
        monkeypatch.setattr(service_module.monitor, "check",
                            lambda svc, now: self.checked.append(now) or [])

    def __call__(self, record, now=None, stop=None):
        with self.guard:
            self.begun.append((record.id, now))
        self.began.release()
        if self.hold.is_set():
            self.go.wait(WAIT)
        return True

    def wait_for_begun(self, count):
        for number in range(count):
            assert self.began.acquire(timeout=WAIT), "%d of %d runs began" % (number, count)

    def of(self, connection_id):
        return [now for found, now in self.begun if found == connection_id]


def finish(svc):
    """Come back when the run threads have made every call that waits in their queue,
    and have ended. A call that has no thread to take it stays where it is."""
    svc._pool.shutdown(wait=True)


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
    yield made
    made.stop()


def ids(svc):
    return sorted(record.id for record in svc.store.list_all("connections"))


def test_a_tick_that_gets_no_thread_goes_on_and_the_next_one_runs_every_connection_once(
        svc, monkeypatch):
    runs, shortage = Runs(svc, monkeypatch), Shortage(monkeypatch)
    svc.start()
    shortage.left = 1
    done = svc.tick(NOW)                         # must not raise
    assert shortage.refused == ["trailgrep-connection_0"]
    assert (done["ran"], done["skipped"]) == (0, CONNECTIONS)
    assert runs.checked == [NOW], "the health checks of this tick were not made"
    said = [line for line in svc.app.logs if "no thread" in line]
    assert len(said) == 1 and "can't start new thread" in said[0]
    assert "%d run(s)" % CONNECTIONS in said[0] and "next tick" in said[0]

    done = svc.tick(LATER)
    assert (done["ran"], done["skipped"]) == (CONNECTIONS, 0)
    finish(svc)
    # Every connection once, for the second tick: nothing of the first one was made.
    assert sorted(runs.begun) == [(found, LATER) for found in ids(svc)]
    assert runs.warmed == ["warm"]
    assert runs.swept == [LATER]                 # the sweep was due, and is made once
    assert len([line for line in svc.app.logs if "no thread" in line]) == 1


def test_a_call_that_no_thread_took_is_not_made_later_beside_the_next_one(
        svc, monkeypatch):
    """What the pool was handed stays in its queue when the thread for it cannot be
    started. It must not be made ticks later, as a second one."""
    runs, shortage = Runs(svc, monkeypatch), Shortage(monkeypatch)
    svc.start()
    shortage.left = 1
    try:
        svc.tick(NOW)
    except RuntimeError:
        pass                                     # the first test is about this
    svc.tick(LATER)
    finish(svc)
    assert runs.warmed == ["warm"], (
        "the call that got no thread at the first tick was made at the second, beside "
        "the one the second tick handed over")
    assert all(len(runs.of(found)) == 1 for found in ids(svc)), runs.begun


def test_runs_wait_for_the_threads_that_are_there_when_no_further_one_can_start(
        svc, monkeypatch):
    """A shortage lowers how many runs go on at once. It does not stop them."""
    runs, shortage = Runs(svc, monkeypatch), Shortage(monkeypatch)
    svc.start()
    runs.hold.set()
    try:
        assert svc.tick(NOW)["ran"] == CONNECTIONS
        runs.wait_for_begun(CONNECTIONS)         # every run thread there is, is busy
        shortage.left = 10 ** 6
        done = svc.tick(LATER)                   # must not raise
        assert shortage.refused, "no thread was asked for: the test proves nothing"
        assert (done["ran"], done["skipped"]) == (CONNECTIONS, 0)
        said = [line for line in svc.app.logs if "no further thread" in line]
        assert len(said) == 1 and "wait for the threads that are there" in said[0]
    finally:
        runs.go.set()
    finish(svc)
    # Each connection ran for the first tick and then for the second, and no more.
    assert all(runs.of(found) == [NOW, LATER] for found in ids(svc)), runs.begun


def _backfill(svc):
    rule = svc.store.list_all("index_rules")[0].id
    return svc.store.create("backfills", {"index_rule_id": rule, "status": "pending"}).id


def test_a_backfill_whose_thread_cannot_start_stays_pending_and_is_started_once(
        svc, monkeypatch):
    runs, shortage = Runs(svc, monkeypatch), Shortage(monkeypatch)
    taken = []
    monkeypatch.setattr(service_module.backfills, "run",
                        lambda svc, backfill_id: taken.append(backfill_id))
    first, second = _backfill(svc), _backfill(svc)
    svc.start()
    shortage.names, shortage.left = "trailgrep-backfill-", 1
    done = svc.tick(NOW)                         # must not raise
    assert len(shortage.refused) == 1
    assert done["backfills"] == 0 and svc._backfill_threads == {}
    assert taken == []
    assert done["ran"] == CONNECTIONS            # the runs had their threads
    assert runs.checked == [NOW], "the health checks of this tick were not made"
    said = [line for line in svc.app.logs if "no thread for the backfill" in line]
    assert len(said) == 1 and "stays pending" in said[0]
    assert shortage.refused[0][len("trailgrep-backfill-"):] in said[0]
    assert {record.body["status"] for record in svc.store.list_all("backfills")} \
        == {"pending"}

    assert svc.tick(LATER)["backfills"] == 2
    for thread in list(svc._backfill_threads.values()):
        thread.join(WAIT)
    assert sorted(taken) == sorted([first, second])     # each once


def test_stop_does_not_fail_on_a_backfill_thread_that_never_started(svc, monkeypatch):
    runs, shortage = Runs(svc, monkeypatch), Shortage(monkeypatch)
    monkeypatch.setattr(service_module.backfills, "run", lambda svc, backfill_id: None)
    waiting = _backfill(svc)
    svc.start()
    shortage.names, shortage.left = "trailgrep-backfill-", 10 ** 6
    try:
        svc.tick(NOW)
    except RuntimeError:
        pass                                     # the test above is about this
    assert shortage.refused == ["trailgrep-backfill-" + waiting]
    svc.stop()                                   # must not raise
    assert svc.store.get("backfills", waiting).body["status"] == "pending"
    assert svc.threaded is False and len(runs.begun) <= CONNECTIONS
