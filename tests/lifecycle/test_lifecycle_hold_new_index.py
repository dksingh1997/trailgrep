"""An index that is made for a name whose record is under legal hold.

The record of an index can outlive the index: the engine lost it, or the engine was
replaced by an empty one under a store that was kept. The hold in the record still
stands. Two things make an index on their way to something else, and both gave the
engine the retention period they had at hand:

- a connection (`connections.manager.ensure_index`), with the period of its draft;
- the start of the server (`sysindex.service.SysIndexService.ensure_indexes`), with the
  period of the built-in indexes.

Only the daily comparison of the records with the engine took the period off again.
What a period in the engine allows in that day:

- Quickwit removes the events older than the period by itself, on the daily schedule
  the period is written with. Nothing here stands between;
- the built-in engine removes them when it is asked to apply the period it holds. The
  hourly removal of old events does not ask for an index under hold (the guard below),
  so there the period alone removed nothing; the engine held it all the same.

Now the period is decided with the gate of the index held and from its record
(`lifecycle.retention.create_index`): under hold the index is made without one.
"""

import functools
import os
import threading
import types

import pytest
from lifecycle_testlib import NOW, error, lose_index, make_events

from trailgrep.api.testing import FakeApp
from trailgrep.connections.errors import ConnectionsError
from trailgrep.connections.manager import ensure_index
from trailgrep.engine import EngineError
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.move import count_documents
from trailgrep.engine.quickwit import QuickwitEngine
from trailgrep.lifecycle import holds, retention
from trailgrep.sysindex.service import DEFAULT_RETENTION_DAYS, SysIndexService

INDEX = "/v1/indexes/main"
HOLD = INDEX + "/legal-hold"
REASON = {"reason": "Litigation notice 2026-17", "reference": "MATTER-17"}
#: Ten days after the events of the corpus: older than any period used here.
LATER = NOW + 10 * 86400


@pytest.fixture
def app(tmp_path, clock):
    """An app on the built-in engine, which keeps the period an index is made with."""
    os.makedirs(str(tmp_path / "data"))
    engine = ChunkEngine(str(tmp_path / "engine"), scan_workers=0)
    engine.create_index("main")
    engine.ingest("main", make_events(6))
    made = FakeApp(data_dir=str(tmp_path / "data"), engine=engine, now=clock)
    yield made
    service = made.services.get("queryapi")
    if service is not None:
        service.stop()
    engine.close()


class Node(QuickwitEngine):
    """The Quickwit adapter, with the node behind it replaced by the index configs the
    adapter sent. A config with `retention` is one Quickwit acts on by itself."""

    def __init__(self):
        QuickwitEngine.__init__(self, "http://127.0.0.1:9")
        self.configs = {}

    def _request(self, method, path, body=None, content_type="application/json"):
        if (method, path) == ("POST", "/indexes"):
            self.configs[body["index_id"]] = dict(body)
            return {"index_config": dict(body)}
        if path.startswith("/indexes/") and method in ("GET", "PUT"):
            index_id = path[len("/indexes/"):]
            if method == "PUT":
                self.configs[index_id] = dict(body)
            if index_id not in self.configs:
                raise EngineError("index %s not found" % index_id, status=404)
            return {"index_config": dict(self.configs[index_id])}
        raise AssertionError("not expected of the adapter here: %s %s" % (method, path))


class Step(object):
    """A method of the built-in engine that stands still until it is told to go on."""

    def __init__(self, monkeypatch, name):
        self.entered, self.leave = threading.Event(), threading.Event()
        self.asked = []
        real = getattr(ChunkEngine, name)
        step = self

        @functools.wraps(real)
        def slow(engine, *args, **kwargs):
            step.asked.append(kwargs.get("retention_days"))
            if len(step.asked) == 1:
                step.entered.set()
                assert step.leave.wait(20)
            return real(engine, *args, **kwargs)

        monkeypatch.setattr(ChunkEngine, name, slow)


class Doing(object):
    """Something done on a thread of its own."""

    def __init__(self, act):
        self.result = None
        self.error = None

        def run():
            try:
                self.result = act()
            except BaseException as err:  # noqa: BLE001 - kept for the test to look at
                self.error = err

        self.thread = threading.Thread(target=run)
        self.thread.start()

    def over_within(self, seconds):
        self.thread.join(seconds)
        return not self.thread.is_alive()

    def done(self):
        self.thread.join(20)
        assert not self.thread.is_alive(), "it never came back"
        assert self.error is None, self.error
        return self.result


def connecting(app):
    """What `ensure_index` is given: the connections service, of which it uses the app."""
    return types.SimpleNamespace(app=app)


def held(app, name="main"):
    record = app.store.find("indexes", name)
    return bool(record is not None and holds.view(record.body)["on"])


def hold_and_lose(api, app):
    """Put `main` under legal hold, and then have the engine lose the index: its record,
    with the hold, is still in the store."""
    assert api("POST", HOLD, REASON).status == 200
    lose_index(app.engine, "main")
    assert held(app) and not app.engine.index_exists("main")


def held_record(app, name, days):
    """The record a legal hold leaves for an index the engine does not have."""
    app.store.create("indexes", {
        "name": name, "retention_managed": True, "retention_days": days,
        "retention_engine_days": None, "retention_pending": False, "legal_hold": True,
        "hold": {"reason": REASON["reason"], "reference": REASON["reference"],
                 "by": "ann", "at": "2026-12-23T12:00:00Z", "until": None}})


def builtin(app):
    """The built-in indexes, as the start of the server makes them."""
    service = SysIndexService(app.store, app.engine, now=app.now)
    assert service.ensure_indexes()
    return service


# --------------------------------------------------------------------- the two callers


def test_a_connection_makes_the_index_of_a_held_record_without_a_period(api, app):
    hold_and_lose(api, app)
    ensure_index(connecting(app), "main", 7)
    assert app.engine.index_exists("main")
    assert app.engine.retention("main") is None, (
        "the engine holds a retention period for an index whose record is under legal "
        "hold")
    assert held(app)


def test_a_builtin_index_of_a_held_record_is_made_without_a_period(app):
    held_record(app, "audit", 2555)
    builtin(app)
    assert app.engine.retention("audit") is None, (
        "the engine holds a retention period for the audit index, whose record is "
        "under legal hold")
    assert held(app, "audit")
    # The ones that are not held get the period of the built-in indexes, as before.
    assert app.engine.retention("usage") == DEFAULT_RETENTION_DAYS["usage"]
    assert app.engine.retention("detections") == DEFAULT_RETENTION_DAYS["detections"]


# ----------------------------------------------------------- what the period allowed


def test_the_engine_removes_nothing_by_period_from_an_index_made_for_a_held_record(
        api, app):
    """The built-in engine removes by the period it holds when it is asked to. Asked
    ten days later, it removed every event of the held index."""
    hold_and_lose(api, app)
    ensure_index(connecting(app), "main", 1)
    app.engine.ingest("main", make_events(6, tag="again"))      # read in again
    assert count_documents(app.engine, "main") == 6
    removed = app.engine.apply_retention("main", LATER)
    assert (removed, count_documents(app.engine, "main")) == (0, 6), (
        "the engine removed events of an index whose record is under legal hold")


def test_the_hourly_removal_passes_over_a_held_index_whose_engine_holds_a_period(
        api, app, life):
    """What stood between the period and the events on the built-in engine. The period
    is put into the engine here as the creation used to leave it."""
    hold_and_lose(api, app)
    app.engine.create_index("main", retention_days=1)
    app.engine.ingest("main", make_events(6, tag="again"))
    assert life.expire(LATER) == {}
    assert count_documents(app.engine, "main") == 6
    assert any("old events of main were not removed" in line for line in app.logs)


@pytest.mark.parametrize("caller", ["connection", "builtin"])
def test_quickwit_is_sent_no_retention_policy_for_an_index_made_for_a_held_record(
        caller, clock):
    """Quickwit removes what is older than the period of an index config by itself, on
    the schedule in it. So the config must not carry one."""
    app = FakeApp(engine=Node(), now=clock)
    if caller == "connection":
        name = "main"
        held_record(app, name, 30)
        ensure_index(connecting(app), name, 7)
    else:
        name = "audit"
        held_record(app, name, 2555)
        builtin(app)
    sent = [config for config in app.engine.configs.values()
            if config["index_id"].endswith(name)]
    assert len(sent) == 1
    assert "retention" not in sent[0], (
        "Quickwit was sent %r for an index whose record is under legal hold"
        % (sent[0]["retention"],))
    assert app.engine.retention(name) is None


# ----------------------------------------------------------------------- further shapes


def test_a_record_whose_period_was_set_here_gives_its_period_to_the_new_index(app):
    """Not a hold, but the same question: the record says 365 days, the connection 7."""
    app.engine.delete_index("main")
    app.store.create("indexes", {"name": "main", "retention_managed": True,
                                 "retention_days": 365})
    ensure_index(connecting(app), "main", 7)
    assert app.engine.retention("main") == 365


def test_an_index_nobody_decided_about_is_made_with_the_period_of_the_caller(app):
    """Unchanged: no record, a record without a period set here, and an index the
    engine already has."""
    ensure_index(connecting(app), "fresh", 7)
    assert app.engine.retention("fresh") == 7
    app.store.create("indexes", {"name": "seen", "retention_days": 30})
    ensure_index(connecting(app), "seen", 7)
    assert app.engine.retention("seen") == 7
    app.engine.set_retention("main", 90)
    ensure_index(connecting(app), "main", 7)
    assert app.engine.retention("main") == 90


def test_an_index_created_over_a_held_record_is_never_made_with_a_period(
        api, app, monkeypatch):
    """`POST /v1/indexes`: the engine held the period until the record was written."""
    hold_and_lose(api, app)
    step = Step(monkeypatch, "create_index")
    step.leave.set()
    answer = api("POST", "/v1/indexes", {"name": "main", "retention_days": 30})
    assert answer.status in (200, 201), error(answer)
    assert step.asked == [None], "the engine was asked for an index with a period"
    assert app.engine.retention("main") is None and held(app)
    assert app.store.find("indexes", "main").body["retention_days"] == 30


def test_a_hold_asked_for_while_the_index_is_being_made_finds_no_index_yet(
        api, app, monkeypatch):
    """There is nothing to hold before the engine has the index, so that hold is
    refused. The one asked for afterwards takes the period off."""
    app.engine.delete_index("main")             # no index and no record yet
    step = Step(monkeypatch, "create_index")
    making = Doing(lambda: ensure_index(connecting(app), "main", 7))
    assert step.entered.wait(10)                # it decided and asks the engine
    answer = api("POST", HOLD, REASON)
    assert answer.status == 404 and not held(app)
    step.leave.set()
    making.done()
    assert app.engine.retention("main") == 7
    assert api("POST", HOLD, REASON).status == 200
    assert held(app) and app.engine.retention("main") is None
    # The period the index was made with waits in the record for the release.
    assert app.store.find("indexes", "main").body["retention_days"] == 7


def test_a_connection_does_not_make_an_index_whose_gate_is_not_free(app, monkeypatch):
    app.engine.delete_index("main")
    monkeypatch.setattr(holds, "GATE_WAIT_SECONDS", 0.05)
    inside, leave = threading.Event(), threading.Event()

    def keep():
        with holds.gate(app, "main"):
            inside.set()
            assert leave.wait(20)

    keeping = Doing(keep)
    try:
        assert inside.wait(10)
        with pytest.raises(ConnectionsError) as raised:
            ensure_index(connecting(app), "main", 7)
    finally:
        leave.set()
        keeping.done()
    assert (raised.value.status, raised.value.code) == (503, "index_busy")
    assert not app.engine.index_exists("main")


def test_the_daily_comparison_gives_no_period_to_an_index_held_meanwhile(
        api, app, monkeypatch):
    """The comparison read the records before the hold was placed: 30 days in the
    record, 90 in the engine, so it is about to tell the engine 30."""
    app.store.create("indexes", {"name": "main", "retention_managed": True,
                                 "retention_days": 30})
    app.engine.set_retention("main", 90)
    real, fired = retention.engine_days, []

    def meanwhile(found, name):
        if name == "main" and not fired:
            fired.append(True)
            assert api("POST", HOLD, REASON).status == 200
        return real(found, name)

    monkeypatch.setattr(retention, "engine_days", meanwhile)
    retention.reconcile(app, NOW)
    assert fired and held(app)
    assert app.engine.retention("main") is None
