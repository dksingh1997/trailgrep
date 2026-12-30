"""What a stopped server left in the store, on its way to the index, across a kill and
a second server: every event is in its index, and with the built-in engine once.

A server that stops while the engine is away writes what it has buffered to the store
(`test_sysindex_stop_keeps.py`). The server that ran next used to take such a message
out of the store in the transaction that read it and to put its events into its own
buffer. From then on they were in memory again: a kill before the engine had them
lost them for good.

Now a message stays in the store until the engine has its events. It is written the
way the audit outbox is: the request is written down before the engine publishes it,
and the message goes in the transaction that removes that record. These tests stop a
server at each step of that and start a new one on the same database and the same
index folder, with the real chunk engine where its receipts matter.
"""

import threading

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.chunk.store import IndexFolder
from trailgrep.store import Store
from trailgrep.sysindex import service as service_module
from trailgrep.sysindex.service import SysIndexService

from sysindex_testlib import Clock, FlakyEngine, usage

KEY = "test-secret-key-not-real-000006"


class Killed(BaseException):
    """The process is gone: no `except Exception` of the product may clean up."""


def _engine(tmp_path):
    return ChunkEngine(str(tmp_path / "chunks"), scan_workers=0)


def _stored(tmp_path):
    found = _engine(tmp_path).search(["usage"], {"size": 100, "query": {"match_all": {}}})
    return sorted(hit["_source"]["amount"] for hit in found["hits"]["hits"])


def _open(tmp_path, clock):
    return Store(str(tmp_path / "trailgrep.db"), secret_key=KEY, clock=clock)


def _away(name, events, commit="auto", retries=60):
    raise EngineError("cannot reach the engine: refused")


def _stopped(tmp_path, clock, count=3, engine=None):
    """A server that stopped while the engine was away. Returns the amounts of the
    usage events it left in the store."""
    store = _open(tmp_path, clock)
    engine = engine or _engine(tmp_path)
    service = SysIndexService(store, engine, now=clock)
    service.start()
    real = engine.ingest
    engine.ingest = _away
    for n in range(count):
        service.write_usage(usage(n))
    service.stop()
    engine.ingest = real
    assert service.kept.backlog() > 0 and service.writer.buffered() == 0
    store.close()
    return [1000 + n for n in range(count)]


def _restart(tmp_path, clock, engine=None):
    """A new process: the same database, the same index folder."""
    clock.advance(60)
    store = _open(tmp_path, clock)
    service = SysIndexService(store, engine or _engine(tmp_path), now=clock)
    service.start()
    return store, service


def _left(service):
    """Messages and records of requests that are still in the store."""
    return service.kept.backlog()


# -- one process after another, the real engine ------------------------------------------

def test_a_message_stays_in_the_store_until_the_engine_has_its_events(tmp_path):
    """The engine is still away after the restart, and then the server is killed."""
    clock = Clock()
    wanted = _stopped(tmp_path, clock)
    store, second = _restart(tmp_path, clock)
    second.engine.ingest = _away
    assert second.tick(clock.advance(5))["restored"] == 0
    assert (_left(second), second.writer.buffered()) == (1, 0), (
        "the message left the store before the engine had its events")
    store.close()                                   # killed: nothing is handed on

    store, third = _restart(tmp_path, clock)
    assert third.tick(clock.advance(5))["restored"] == 3
    stored, left = _stored(tmp_path), _left(third)
    store.close()
    assert stored == wanted and left == 0


def test_a_kill_before_the_request_reached_the_engine_loses_nothing(tmp_path):
    clock = Clock()
    wanted = _stopped(tmp_path, clock)
    store, second = _restart(tmp_path, clock)

    def killed(name, events, commit="auto", retries=60):
        raise Killed()

    second.engine.ingest = killed
    assert second.tick(clock.advance(5))["restored"] == 0
    store.close()

    store, third = _restart(tmp_path, clock)
    assert third.tick(clock.advance(5))["restored"] == 3
    stored, left = _stored(tmp_path), _left(third)
    store.close()
    assert stored == wanted, "the index holds %r for %r" % (stored, wanted)
    assert left == 0


def test_a_kill_after_the_request_was_written_down_and_before_it_was_published(
        tmp_path, monkeypatch):
    """The request is in the journal, its segment is stored, and the process dies
    before the receipt that makes the segment part of the index. The next server asks,
    the engine cancels that publication, and the events are sent once."""
    clock = Clock()
    wanted = _stopped(tmp_path, clock)
    store, second = _restart(tmp_path, clock)

    def killed(self, segment_id, size, uid):
        raise Killed()

    monkeypatch.setattr(IndexFolder, "_acknowledge", killed)
    assert second.tick(clock.advance(5))["restored"] == 0
    monkeypatch.undo()
    assert _stored(tmp_path) == [] and _left(second) == 2      # the message and its record
    store.close()

    store, third = _restart(tmp_path, clock)
    assert third.tick(clock.advance(5))["restored"] == 3
    stored, left = _stored(tmp_path), _left(third)
    store.close()
    assert stored == wanted and left == 0


def test_a_kill_between_the_index_write_and_the_removal_of_the_message_stores_nothing_twice(
        tmp_path):
    clock = Clock()
    wanted = _stopped(tmp_path, clock)
    store, second = _restart(tmp_path, clock)

    def killed(seqs):
        raise Killed()

    second.kept.ack = killed
    with pytest.raises(Killed):
        second.tick(clock.advance(5))
    assert _stored(tmp_path) == wanted
    store.close()

    store, third = _restart(tmp_path, clock)
    assert _left(third) == 2                        # the message and the record of its request
    assert third.tick(clock.advance(5))["restored"] == 3
    stored, left = _stored(tmp_path), _left(third)
    store.close()
    assert stored == wanted, "the index holds %r for %r" % (stored, wanted)
    assert left == 0


def test_two_kills_in_a_row_store_nothing_twice_and_lose_nothing(tmp_path, monkeypatch):
    clock = Clock()
    wanted = _stopped(tmp_path, clock)
    store, service = _restart(tmp_path, clock)

    def before_the_receipt(self, segment_id, size, uid):
        raise Killed()

    monkeypatch.setattr(IndexFolder, "_acknowledge", before_the_receipt)
    assert service.tick(clock.advance(5))["restored"] == 0
    monkeypatch.undo()
    store.close()

    store, service = _restart(tmp_path, clock)

    def after_the_write(seqs):
        raise Killed()

    service.kept.ack = after_the_write
    with pytest.raises(Killed):
        service.tick(clock.advance(5))
    store.close()

    store, service = _restart(tmp_path, clock)
    assert service.tick(clock.advance(5))["restored"] == 3
    stored, left = _stored(tmp_path), _left(service)
    store.close()
    assert stored == wanted and left == 0


def test_a_removal_that_fails_leaves_the_message_and_nothing_is_sent_again(tmp_path):
    clock = Clock()
    wanted = _stopped(tmp_path, clock)
    store, second = _restart(tmp_path, clock)
    requests, real, remove = [], second.engine.ingest, second.kept.ack

    def counted(name, events, commit="auto", retries=60):
        requests.append(name)
        return real(name, events, commit, retries)

    def away(seqs):
        raise RuntimeError("database is locked")

    second.engine.ingest, second.kept.ack = counted, away
    assert second.tick(clock.advance(5))["restored"] == 0
    assert _stored(tmp_path) == wanted and requests == ["usage"]
    second.kept.ack = remove
    assert second.tick(clock.advance(5))["restored"] == 3
    assert requests == ["usage"], "the events were sent a second time"
    stored, left = _stored(tmp_path), _left(second)
    store.close()
    assert stored == wanted and left == 0


def test_a_batch_the_engine_stored_and_could_not_confirm_before_the_stop_is_not_stored_again(
        tmp_path):
    """The engine stored a batch of the buffer and could not say so; asked, it still
    could not. The server stops. The message it leaves has the record of that request
    beside it, and the next server asks before it sends."""
    clock = Clock()
    store = _open(tmp_path, clock)
    engine = _engine(tmp_path)
    first = SysIndexService(store, engine, now=clock)
    first.start()
    for n in range(3):
        first.write_usage(usage(n))

    def away(folder, name, uid, written):
        error = EngineError("chunk engine: whether it is still the index could not be "
                            "found out", status=503)
        error.unknown = True
        error.pending = {"kind": "index", "segments": list(written)}
        error.accepted, error.rejected = 0, 0
        raise error

    engine._same_index = away
    engine.resolve = lambda name, pending: None     # the store is still away
    assert first.tick(clock.advance(5))["flushed"] is False
    assert first.stats()["held"] == 3
    first.stop()
    assert first.stats()["held"] == 0 and _left(first) == 2     # the message and its record
    store.close()

    store, second = _restart(tmp_path, clock)
    assert second.tick(clock.advance(5))["restored"] == 3
    stored, left = _stored(tmp_path), _left(second)
    store.close()
    assert stored == [1000, 1001, 1002], "the index holds %r" % (stored,)
    assert left == 0


def test_a_kill_while_the_stop_writes_its_messages_stores_nothing_twice(tmp_path, monkeypatch):
    """A kill during the stop loses what was not written to the store yet, as any
    kill loses what is in memory. What was written is stored once."""
    monkeypatch.setattr(service_module, "KEPT_EVENTS", 2)
    clock = Clock()
    store = _open(tmp_path, clock)
    engine = _engine(tmp_path)
    first = SysIndexService(store, engine, now=clock)
    first.start()
    engine.ingest = _away
    for n in range(6):
        first.write_usage(usage(n))
    real, calls = first.kept.add, []

    def killed(topic, body, now=None):
        calls.append(topic)
        if len(calls) == 2:
            raise Killed()
        return real(topic, body, now)

    first.kept.add = killed
    with pytest.raises(Killed):
        first.stop()
    store.close()

    store, second = _restart(tmp_path, clock)
    assert second.tick(clock.advance(5))["restored"] == 2
    stored, left = _stored(tmp_path), _left(second)
    store.close()
    assert stored == [1000, 1001] and left == 0


# -- two servers on one data directory ---------------------------------------------------

def test_a_second_server_that_takes_a_message_over_stores_nothing_twice(tmp_path, monkeypatch):
    """The first server is stuck in the engine between "written down" and "published".
    A second one finds the same message, asks about the request of the first, which
    cancels it, and stores the events. The first one's publication then fails."""
    clock = Clock()
    wanted = _stopped(tmp_path, clock)
    store_a, first = _restart(tmp_path, clock)
    stuck = first.engine._folder("usage")
    entered, release = threading.Event(), threading.Event()
    real = IndexFolder._acknowledge

    def held(self, segment_id, size, uid):
        if self is stuck:
            entered.set()
            release.wait(30)
        return real(self, segment_id, size, uid)

    monkeypatch.setattr(IndexFolder, "_acknowledge", held)
    ticking = threading.Thread(target=first.tick, args=(clock.advance(5),), daemon=True)
    ticking.start()
    try:
        assert entered.wait(20)
        store_b, second = _restart(tmp_path, clock)
        assert second.tick(clock.advance(5))["restored"] == 3
    finally:
        release.set()
    ticking.join(30)
    assert not ticking.is_alive()
    assert first.tick(clock.advance(5))["restored"] == 0
    stored, left = _stored(tmp_path), _left(second)
    store_a.close()
    store_b.close()
    assert stored == wanted, "the index holds %r for %r" % (stored, wanted)
    assert left == 0


def test_a_first_server_that_comes_back_late_publishes_nothing(tmp_path):
    """The other order: the first server is stuck before it wrote its request down.
    The second stores the events and removes the message. When the first comes back,
    the message is not in the store any more, and its request is not published."""
    clock = Clock()
    wanted = _stopped(tmp_path, clock)
    store_a, first = _restart(tmp_path, clock)
    entered, release = threading.Event(), threading.Event()
    real = first.journal.claim

    def late(*args, **kwargs):
        entered.set()
        release.wait(30)
        return real(*args, **kwargs)

    first.journal.claim = late
    ticking = threading.Thread(target=first.tick, args=(clock.advance(5),), daemon=True)
    ticking.start()
    try:
        assert entered.wait(20)
        store_b, second = _restart(tmp_path, clock)
        assert second.tick(clock.advance(5))["restored"] == 3
    finally:
        release.set()
    ticking.join(30)
    assert not ticking.is_alive()
    stored = _stored(tmp_path)
    assert "Claimed" in first.writer.stats()["indexes"]["usage"]["last_error"]
    left = _left(second)
    store_a.close()
    store_b.close()
    assert stored == wanted and left == 0


def test_two_servers_that_write_the_same_messages_at_once_store_them_once(tmp_path, monkeypatch):
    monkeypatch.setattr(service_module, "KEPT_EVENTS", 2)
    clock = Clock()
    wanted = _stopped(tmp_path, clock, count=8)
    servers = [_restart(tmp_path, clock) for _ in range(2)]
    barrier, failed = threading.Barrier(2), []

    def drain(service):
        try:
            barrier.wait(10)
            service.drain_kept()
        except BaseException as err:  # noqa: BLE001 - handed to the test
            failed.append(err)

    threads = [threading.Thread(target=drain, args=(service,), daemon=True)
               for _, service in servers]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    assert not failed and not any(thread.is_alive() for thread in threads), failed
    for _ in range(3):                              # what one left to the other
        for _, service in servers:
            service.tick(clock.advance(5))
    stored, left = _stored(tmp_path), _left(servers[0][1])
    for store, _ in servers:
        store.close()
    assert stored == wanted, "the index holds %r for %r" % (stored, wanted)
    assert left == 0


# -- a message and the audit outbox, both for one index -----------------------------------

class Unsure(FlakyEngine):
    """The first write to `audit` ends with "I cannot tell whether this is stored"; it
    is stored. `resolve` answers `verdict`."""

    def __init__(self):
        FlakyEngine.__init__(self)
        self.unsure = True
        self.verdict = None

    def ingest(self, name, events, commit="auto", retries=60):
        events = list(events)
        if name == "audit" and self.unsure:
            self.unsure = False
            FlakyEngine.ingest(self, name, events, commit, retries)
            err = EngineError("the index could not be looked at after the write", status=503)
            err.unknown = True
            err.pending = {"kind": "index", "segments": ["s1"], "accepted": len(events),
                           "rejected": 0}
            raise err
        return FlakyEngine.ingest(self, name, events, commit, retries)

    def resolve(self, name, pending):
        return self.verdict


def test_what_is_known_of_a_message_is_not_forgotten_when_the_audit_outbox_is_drained(
        tmp_path):
    """A message for `_audit` whose request the engine cannot tell of yet, and events
    in the audit outbox at the same time. The requests of the two places are written
    down apart: draining the outbox does not take the record of the message for one
    of events that have left the store."""
    clock = Clock()
    engine = Unsure()
    store = _open(tmp_path, clock)
    first = SysIndexService(store, engine, now=clock)
    first.start()
    for n in range(2):
        first.write_audit({"action": "rule.promote", "actor": "usr_1", "detail": {"n": n}})
    assert first.tick(clock.advance(5))["flushed"] is False     # stored, and it cannot say
    first.stop()
    store.close()

    store, second = _restart(tmp_path, clock, engine)
    store.record_audit("usr_1", "auth.login", detail={"n": 7})
    # The engine still cannot say. The record is older than the time an index waits
    # for such a request, so the outbox is drained past it.
    done = second.tick(clock.advance(5))
    assert (done["restored"], done["drained"]) == (0, 1)
    engine.verdict = True
    assert second.tick(clock.advance(5))["restored"] == 2
    actions = sorted(event["action"] for event in engine.events("audit"))
    left = _left(second)
    store.close()
    assert actions == ["auth.login", "rule.promote", "rule.promote"], (
        "an audit event of the message is in the index twice: %r" % (actions,))
    assert left == 0


# -- an engine that says nothing beforehand ----------------------------------------------

def test_with_an_engine_without_receipts_a_kill_after_its_answer_loses_nothing(tmp_path):
    """Such an engine names nothing before it stores, so the server that runs next
    cannot ask: it sends the message again. Nothing is lost; the batch can be in the
    index twice, which the page of the system indexes says."""
    clock = Clock()
    engine = FlakyEngine()
    wanted = _stopped(tmp_path, clock, engine=engine)
    store, second = _restart(tmp_path, clock, engine)

    def killed(seqs):
        raise Killed()

    second.kept.ack = killed
    with pytest.raises(Killed):
        second.tick(clock.advance(5))
    store.close()

    store, third = _restart(tmp_path, clock, engine)
    assert third.tick(clock.advance(5))["restored"] == 3
    amounts, left = [event["amount"] for event in engine.events("usage")], _left(third)
    store.close()
    assert sorted(set(amounts)) == wanted and left == 0
