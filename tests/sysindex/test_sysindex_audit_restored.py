"""The audit outbox of a restored store is compared with `_audit` before it is written.

A backup holds the databases; the events stay in the engine. An audit event that
waited in the outbox when the backup was made was indexed a moment later. After a
restore of that backup the store says again that it waits, and the server wrote it a
second time: `_audit` held it twice under one `event_id`, and every count over the
audit log was wrong without a word.

A restore leaves a note in the store it puts back (`trailgrep.server.restored`), with a
part `audit` that is open. While it is open the outbox is not trusted: every event the
pass reads is looked for in `_audit` by its `_id` before it is sent, the ones the index
has leave the outbox without being sent, and the pass that got to the end of the outbox
with every question answered settles the part in the transaction of its
acknowledgement. A look that was not complete settles nothing and is made again.

The first tests run a whole server and the `trailgrep backup` and `trailgrep restore`
commands in this process; the others put the note into a store themselves.
"""

import collections
import io

import pytest

from trailgrep.api import Request
from trailgrep.cli.context import Deps
from trailgrep.cli.main import main as cli_main
from trailgrep.engine import EngineError
from trailgrep.engine.fake import FakeEngine
from trailgrep.server import App, restored
from trailgrep.store import Store
from trailgrep.store.outbox import Outbox
from trailgrep.sysindex import events as shapes
from trailgrep.sysindex import service as sysindex_service
from trailgrep.sysindex.service import KEPT_TOPIC, SysIndexService

KEY = "test-secret-key-not-real-000011"
ADMIN_KEY = "tgk_" + "0123456789abcdef" * 2
ENV = {"TRAILGREP_SECRET_KEY": KEY, "TRAILGREP_ADMIN_API_KEY": ADMIN_KEY}
T0 = 1798106700.0  # 2026-12-24T10:05:00Z
PASSWORD = "walnut-tram-Signal-88"
COPIES = "_index=_audit | stats count() as copies by event_id, action | where copies > 1"


class Clock(object):
    def __init__(self, start=T0):
        self.time = float(start)

    def __call__(self):
        return self.time

    def advance(self, seconds):
        self.time += seconds
        return self.time


class Killed(BaseException):
    """The process is gone: no `except Exception` of the product may clean up."""


# -- a whole server, and the commands ----------------------------------------------------

def _app(data, clock, logs=None):
    """A server on the data directory as `trailgrep serve` builds it: the store, the
    built-in engine in its `chunks/`, every route and every service."""
    sink = logs if logs is not None else []
    return App({"data_dir": str(data)}, clock=clock, log=sink.append, env=dict(ENV),
               auth_overrides={"password_iterations": 1000})


def _post(app, url, body):
    answer = app.handle(Request.build(
        "POST", url, json_body=body, headers={"authorization": "Bearer " + ADMIN_KEY},
        remote_ip="198.51.100.7"))
    assert answer.status in (200, 201), (answer.status, answer.json_body())
    return answer.json_body()


def _command(*argv):
    out, err = io.StringIO(), io.StringIO()
    code = cli_main(list(argv), env=dict(ENV), stdout=out, stderr=err,
                    stdin=io.StringIO(""), deps=Deps())
    assert code == 0, (out.getvalue(), err.getvalue())


def _backup(data, target):
    _command("--data-dir", str(data), "backup", str(target))


def _restore(data, target):
    _command("--data-dir", str(data), "restore", str(target), "--force")


def _changes(app):
    """Three changes of the workspace, each with its audit event in the outbox."""
    _post(app, "/v1/indexes", {"name": "main", "retention_days": 30})
    _post(app, "/v1/users", {"username": "ann@example.com", "password": PASSWORD,
                             "roles": ["analyst"]})
    _post(app, "/v1/roles", {"name": "night-shift", "permissions": ["indexes:read"],
                             "indexes": ["main"]})


def _twice(app):
    """`(action, copies)` of every audit event the index holds more than once, as a
    search of `_audit` counts them."""
    answer = _post(app, "/v1/query", {"query": COPIES, "start": "-7d", "limit": 1000})
    assert answer["meta"]["partial"] is False and answer["meta"]["approximate"] is False
    names = answer["columns"]
    return sorted((row[names.index("action")], row[names.index("copies")])
                  for row in answer["rows"] or [])


def _backed_up_while_three_events_wait(tmp_path, clock):
    """A server whose backup was made while three audit events waited in the outbox;
    they were indexed five seconds later, and the server was stopped."""
    data = tmp_path / "data"
    app = _app(data, clock)
    app.services["sysindex"].tick()
    _changes(app)
    assert app.store.audit_backlog() >= 3
    _backup(data, tmp_path / "night.tar.gz")
    clock.advance(5)
    app.services["sysindex"].tick()
    assert app.store.audit_backlog() == 0 and _twice(app) == []
    app.close()
    return data


def test_an_audit_event_is_in_the_audit_index_once_after_a_restore(tmp_path):
    clock = Clock()
    data = _backed_up_while_three_events_wait(tmp_path, clock)
    _restore(data, tmp_path / "night.tar.gz")
    app = _app(data, clock)
    try:
        assert app.store.audit_backlog() >= 3        # the restored store: they wait again
        for _ in range(2):
            clock.advance(5)
            app.services["sysindex"].tick()
            assert _twice(app) == []
    finally:
        app.close()


def test_the_first_round_after_a_restore_settles_the_audit_part_of_its_note(tmp_path):
    clock, logs = Clock(), []
    data = _backed_up_while_three_events_wait(tmp_path, clock)
    _restore(data, tmp_path / "night.tar.gz")
    app = _app(data, clock, logs)
    try:
        assert restored.waits(app.store, "audit")
        clock.advance(5)
        app.services["sysindex"].tick()
        assert not restored.waits(app.store, "audit")
        assert "audit" not in restored.last(app.store)["open"]
        assert any("were compared with the _audit index" in line for line in logs)
        assert any("were in the index already" in line for line in logs)
    finally:
        app.close()


def test_a_server_killed_in_its_first_round_after_a_restore_stores_nothing_twice(tmp_path):
    """Killed between the engine's answer and the acknowledgement, with an event that
    was recorded into the restored store before the first start: the note is still
    open for the server that starts next, and that event is in `_audit` once."""
    clock = Clock()
    data = _backed_up_while_three_events_wait(tmp_path, clock)
    _restore(data, tmp_path / "night.tar.gz")
    app = _app(data, clock)
    clock.advance(1)
    app.store.record_audit("usr_1", "workspace.restored", detail={"backup": "night.tar.gz"})

    def gone(ids):
        raise Killed()

    app.store.ack_audit = gone
    with pytest.raises(Killed):
        app.services["sysindex"].drain_outbox()
    del app.store.ack_audit
    assert restored.waits(app.store, "audit")
    app.close()

    app = _app(data, clock)
    try:
        for _ in range(2):
            clock.advance(5)
            app.services["sysindex"].tick()
            assert _twice(app) == []
        assert not restored.waits(app.store, "audit")
        found = _post(app, "/v1/query", {"query": "_index=_audit action=workspace.restored",
                                         "start": "-7d", "limit": 10})
        assert len(found["events"]) == 1
    finally:
        app.close()


def test_control_an_audit_event_is_in_the_audit_index_once_after_a_restart(tmp_path):
    """The same steps without the restore."""
    clock = Clock()
    data = _backed_up_while_three_events_wait(tmp_path, clock)
    app = _app(data, clock)
    try:
        clock.advance(5)
        app.services["sysindex"].tick()
        assert _twice(app) == []
        assert restored.last(app.store) is None
    finally:
        app.close()


def test_control_a_restore_of_a_backup_with_an_empty_outbox_indexes_nothing_twice(tmp_path):
    """The backup is made after the events were indexed: nothing waits in the restored
    outbox, nothing is indexed twice, and the part settles all the same."""
    clock, data = Clock(), tmp_path / "data"
    app = _app(data, clock)
    app.services["sysindex"].tick()
    _changes(app)
    clock.advance(5)
    app.services["sysindex"].tick()
    assert app.store.audit_backlog() == 0
    _backup(data, tmp_path / "night.tar.gz")
    app.close()

    _restore(data, tmp_path / "night.tar.gz")
    app = _app(data, clock)
    try:
        clock.advance(5)
        app.services["sysindex"].tick()
        assert _twice(app) == []
        assert not restored.waits(app.store, "audit")
    finally:
        app.close()


# -- the service on a store that holds the note ------------------------------------------

def _store(tmp_path, clock):
    return Store(str(tmp_path / "trailgrep.db"), secret_key=KEY, clock=clock)


def _service(store, clock, engine, logs=None):
    return SysIndexService(store, engine, now=clock,
                           log=None if logs is None else logs.append)


def _record(store, clock, count, action="auth.login"):
    ids = []
    with store.transaction():
        for number in range(count):
            clock.advance(1)
            ids.append(store.record_audit("usr_1", action, detail={"n": number}))
    return ids


def _note(store):
    restored.note(store, backup_made_at="2026-12-24T09:00:00Z", backup="night.tar.gz",
                  by="operator")


def _copies(engine):
    return collections.Counter(event.get("event_id") for event in engine.events("audit"))


def _once(engine, ids):
    """Every event of the index is in it once, and these are among them."""
    counts = _copies(engine)
    return set(counts.values()) == {1} and all(one in counts for one in ids)


def _asked(engine):
    """How many `_id`s each search of the fake engine asked for."""
    return [len(body["query"]["terms"]["_id"]) for _indexes, body, _start, _end
            in engine.calls if "terms" in body.get("query", {})]


def _restored_with_three_in_the_index(tmp_path, clock, engine):
    """A store as a restore leaves it: three audit events wait in its outbox, the index
    has all three, and the note of the restore is in it. Writing the note is a change
    of a setting, which has an audit event of its own: four events wait."""
    store = _store(tmp_path, clock)
    events = _record(store, clock, 3)
    before = _service(store, clock, engine)
    before.start()

    def gone(ids):
        raise Killed()

    store.ack_audit = gone
    with pytest.raises(Killed):
        before.tick(clock.advance(5))
    del store.ack_audit
    store.close()
    store = _store(tmp_path, clock)
    _note(store)
    assert store.audit_backlog() == 4 and _copies(engine) == dict((one, 1) for one in events)
    return store, events


class Blind(FakeEngine):
    """An engine whose searches fail while `blind` is set, with `status`."""

    def __init__(self, status=503):
        FakeEngine.__init__(self)
        self.blind, self.status = False, status

    def search(self, indexes, body, start=None, end=None):
        if self.blind:
            raise EngineError("the index cannot be searched now", status=self.status)
        return FakeEngine.search(self, indexes, body, start, end)


def test_what_a_restored_store_says_is_waiting_is_not_written_a_second_time(tmp_path):
    clock, engine, logs = Clock(), FakeEngine(), []
    store, events = _restored_with_three_in_the_index(tmp_path, clock, engine)
    service = _service(store, clock, engine, logs)
    service.start()
    assert service.tick(clock.advance(5))["drained"] == 4
    assert _once(engine, events) and len(engine.events("audit")) == 4
    assert not restored.waits(store, "audit")
    settled = restored.last(store)["settled"]
    assert [item["part"] for item in settled] == ["audit"]
    assert any("were compared with the _audit index" in line for line in logs)
    assert any("3 events of the audit index that waited in the store were in the index "
               "already" in line for line in logs)
    # Settling changed the note, which is an audit event again: it is written next.
    assert service.tick(clock.advance(5))["drained"] == 1
    assert _once(engine, events) and store.audit_backlog() == 0
    store.close()


def test_an_event_the_restore_put_into_the_store_is_in_the_index_once(tmp_path):
    """What the restore records of itself waits in the outbox at the first start. It
    is not in the index, so it is written, once; the events beside it are not."""
    clock, engine = Clock(), FakeEngine()
    store, events = _restored_with_three_in_the_index(tmp_path, clock, engine)
    clock.advance(1)
    own = store.record_audit("operator", "workspace.restored", detail={"backup": "night"})
    service = _service(store, clock, engine)
    service.start()
    assert service.tick(clock.advance(5))["drained"] == 5
    assert _once(engine, events + [own]) and len(engine.events("audit")) == 5
    service.tick(clock.advance(5))
    assert _once(engine, events + [own]) and not restored.waits(store, "audit")
    store.close()


def test_while_the_part_is_open_every_event_the_pass_reads_is_asked_for(tmp_path):
    """Also an event recorded since this server began, which is otherwise sent without
    a question: nothing in a restored store is taken on trust until the outbox has
    been compared once."""
    clock, engine = Clock(), Blind()
    store, events = _restored_with_three_in_the_index(tmp_path, clock, engine)
    service = _service(store, clock, engine)
    service.start()
    engine.blind = True
    assert service.tick(clock.advance(5))["drained"] == 0      # the index cannot be asked
    assert restored.waits(store, "audit") and store.audit_backlog() == 4
    later = _record(store, clock, 1, "role.update")
    engine.blind = False
    del engine.calls[:]
    assert service.tick(clock.advance(5))["drained"] == 5
    assert _asked(engine) == [5]
    assert _once(engine, events + later) and not restored.waits(store, "audit")
    # Settled: what is recorded now is sent without a question again.
    del engine.calls[:]
    _record(store, clock, 2, "user.create")
    assert service.tick(clock.advance(5))["drained"] == 3 and _asked(engine) == []
    store.close()


def test_a_look_that_fails_settles_nothing_and_is_made_again(tmp_path):
    clock, engine = Clock(), Blind()
    store, events = _restored_with_three_in_the_index(tmp_path, clock, engine)
    service = _service(store, clock, engine)
    service.start()
    engine.blind = True
    for _ in range(3):
        assert service.tick(clock.advance(5))["drained"] == 0
        assert restored.waits(store, "audit") and store.audit_backlog() == 4
    engine.blind = False
    assert service.tick(clock.advance(5))["drained"] == 4
    assert _once(engine, events) and not restored.waits(store, "audit")
    store.close()


def test_an_engine_that_cannot_run_the_question_leaves_the_part_open(tmp_path):
    """Such an engine (status 400) is sent to without the question, so that the events
    do not wait for ever. Nothing was compared, so nothing is settled, at this pass or
    at a later one that finds the outbox empty: health goes on listing the part."""
    clock, engine = Clock(), Blind(status=400)
    store = _store(tmp_path, clock)
    _note(store)
    _record(store, clock, 3)
    service = _service(store, clock, engine)
    service.start()
    engine.blind = True
    assert service.tick(clock.advance(5))["drained"] == 4
    assert restored.waits(store, "audit")
    assert service.tick(clock.advance(5))["drained"] == 0
    assert restored.waits(store, "audit")
    assert "audit" in restored.health_item(store)["detail"]
    store.close()


def test_an_engine_without_a_search_leaves_the_part_open(tmp_path):
    class WritesOnly(object):
        def __init__(self):
            self.taken = []

        def ingest(self, name, events, commit="auto", retries=60):
            self.taken.extend(event["event_id"] for event in events)
            return {"ingested": len(events), "rejected": 0}

    clock, engine = Clock(), WritesOnly()
    store = _store(tmp_path, clock)
    _note(store)
    events = _record(store, clock, 3)
    service = _service(store, clock, engine)
    for _ in range(2):
        service.drain_outbox()
        assert restored.waits(store, "audit")
    assert sorted(one for one in engine.taken if one in events) == sorted(events)
    store.close()


def test_the_part_is_settled_in_the_transaction_that_takes_the_events_out(tmp_path, monkeypatch):
    """When the note cannot be written the events stay in the outbox with it: one is
    never without the other. The next pass finds the events in the index, takes them
    out and settles."""
    clock, engine = Clock(), FakeEngine()
    store, events = _restored_with_three_in_the_index(tmp_path, clock, engine)
    extra = _record(store, clock, 1, "role.update")
    service = _service(store, clock, engine)
    service.start()
    real = restored.settle

    def fails(store, part):
        real(store, part)
        raise RuntimeError("the store went away")

    monkeypatch.setattr(restored, "settle", fails)
    service.tick(clock.advance(5))
    assert store.audit_backlog() == 5 and restored.waits(store, "audit")
    monkeypatch.setattr(restored, "settle", real)
    assert service.tick(clock.advance(5))["drained"] == 5
    assert _once(engine, events + extra) and not restored.waits(store, "audit")
    store.close()


def test_a_kill_before_the_acknowledgement_leaves_the_part_open_for_the_next_server(tmp_path):
    clock, engine = Clock(), FakeEngine()
    store, events = _restored_with_three_in_the_index(tmp_path, clock, engine)
    extra = _record(store, clock, 2, "role.update")
    service = _service(store, clock, engine)
    service.start()

    def gone(ids):
        raise Killed()

    store.ack_audit = gone
    with pytest.raises(Killed):
        service.tick(clock.advance(5))
    del store.ack_audit
    store.close()

    store = _store(tmp_path, clock)
    assert restored.waits(store, "audit") and store.audit_backlog() == 6
    service = _service(store, clock, engine)
    service.start()
    assert service.tick(clock.advance(5))["drained"] == 6
    assert _once(engine, events + extra) and not restored.waits(store, "audit")
    store.close()


@pytest.mark.parametrize("empty", [False, True])
def test_a_restored_store_in_which_nothing_else_waits_settles_at_the_first_pass(
        tmp_path, empty):
    """With the event of the note alone in the outbox, and with an outbox that is
    empty (the part is then settled in a transaction of its own)."""
    clock, engine = Clock(), FakeEngine()
    store = _store(tmp_path, clock)
    _note(store)
    if empty:
        store.ack_audit([row["id"] for row in store.drain_audit(10)])
    service = _service(store, clock, engine)
    service.start()
    assert service.tick(clock.advance(5))["drained"] == (0 if empty else 1)
    assert not restored.waits(store, "audit")
    assert "audit" not in restored.pending(store)["open"]
    store.close()


def test_messages_a_stopped_server_left_for_the_audit_index_keep_the_part_open(tmp_path):
    """They are of the restored store too, and are looked for when they are written.
    Until they are, the outbox alone settles nothing."""
    clock, engine = Clock(), FakeEngine()
    store = _store(tmp_path, clock)
    _note(store)
    doc = shapes.finish(shapes.audit_event(
        {"event_id": "aud_kept", "action": "auth.login", "actor": "usr_1",
         "_time": T0 + 1}, T0), T0)
    Outbox(store).add(KEPT_TOPIC + "audit", {"events": [doc]})
    service = _service(store, clock, engine)
    service.start()
    assert service.drain_outbox() == 1                # the event of the note
    assert restored.waits(store, "audit")
    service.tick(clock.advance(5))
    assert _copies(engine)["aud_kept"] == 1
    assert not restored.waits(store, "audit")
    store.close()


def test_a_store_that_was_not_restored_is_asked_for_the_note_once(tmp_path, monkeypatch):
    """The usual writing pays nothing for this: the note is read at the first pass
    after a start, and events recorded while the server runs are sent without a
    question to the index."""
    clock, engine, reads = Clock(), FakeEngine(), []
    store = _store(tmp_path, clock)
    real = restored.waits
    monkeypatch.setattr(restored, "waits",
                        lambda store, part: reads.append(part) or real(store, part))
    service = _service(store, clock, engine)
    service.start()
    service.tick(clock.advance(5))
    for _ in range(3):
        _record(store, clock, 2)
        assert service.tick(clock.advance(5))["drained"] == 2
    assert reads == ["audit"] and _asked(engine) == []
    assert restored.last(store) is None
    service.start()                                  # the worker lease is taken again
    service.tick(clock.advance(5))
    assert reads == ["audit", "audit"]
    store.close()


def test_a_note_that_cannot_be_read_is_read_again_at_the_next_pass(tmp_path, monkeypatch):
    clock, engine, logs = Clock(), FakeEngine(), []
    store, events = _restored_with_three_in_the_index(tmp_path, clock, engine)
    real = restored.waits

    def away(store, part):
        raise RuntimeError("the store is away")

    monkeypatch.setattr(restored, "waits", away)
    service = _service(store, clock, engine, logs)
    service.start()
    service.tick(clock.advance(5))
    assert any("the note of a restore could not be read" in line for line in logs)
    assert _once(engine, events)                     # the line of this server still asks
    monkeypatch.setattr(restored, "waits", real)
    service.tick(clock.advance(5))
    assert not restored.waits(store, "audit")
    store.close()


def test_the_part_this_service_settles_is_one_the_note_knows():
    assert sysindex_service.RESTORED_PART in [name for name, _words in restored.PARTS]
    assert sysindex_service._restore_note() is restored
