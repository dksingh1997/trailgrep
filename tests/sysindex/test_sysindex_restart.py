"""The audit outbox across a restart, a kill and a second process: every audit event is
in the `_audit` index once.

The store keeps an audit event in its outbox until the `sysindex` service says the
engine has it (`drain_outbox`: `writer.send`, then `store.ack_audit`). What the writer
knew of a request in between it knew in memory only: the ids it wrote lately, the
request the engine could not tell of. A new process found the same events waiting and
sent them again, so they were in the index twice.

These tests stop a process in that gap and start a new one on the same database and
the same index folder, with the real chunk engine where its receipts matter, and
compare the ids in the index with the ids the outbox held.
"""

import sqlite3
import threading

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.chunk.store import IndexFolder
from trailgrep.store import Store
from trailgrep.sysindex.service import SysIndexService

from sysindex_testlib import Clock, FlakyEngine

KEY = "test-secret-key-not-real-000001"


class Killed(BaseException):
    """The process is gone: no `except Exception` of the product may clean up."""


def _engine(tmp_path):
    return ChunkEngine(str(tmp_path / "chunks"), scan_workers=0)


def _stored_ids(tmp_path):
    found = _engine(tmp_path).search(["audit"], {"size": 100, "query": {"match_all": {}}})
    return sorted(hit["_source"]["event_id"] for hit in found["hits"]["hits"])


def _open(tmp_path, clock):
    return Store(str(tmp_path / "trailgrep.db"), secret_key=KEY, clock=clock)


def _records(service):
    """How many requests of the audit index are written down in the store."""
    return service.journal.open("audit")


def _three(store):
    return sorted(store.record_audit("usr_1", "auth.login", detail={"n": n}) for n in range(3))


def _restart(tmp_path, clock, engine=None):
    """A new process: the same database, the same index folder."""
    clock.advance(60)
    store = _open(tmp_path, clock)
    service = SysIndexService(store, engine or _engine(tmp_path), now=clock)
    service.start()
    return store, service


# -- one process after another, the real engine ------------------------------------------

def test_a_restart_while_the_engine_cannot_tell_stores_no_audit_event_twice(tmp_path):
    """The engine stored the batch and could not say so (`EngineError.unknown` with
    `pending`); asked, it still cannot tell. The server is restarted. The new process
    asks about that request before it sends the events again."""
    clock = Clock()
    store = _open(tmp_path, clock)
    wanted = _three(store)
    engine = _engine(tmp_path)
    service = SysIndexService(store, engine, now=clock)
    service.start()

    def away(folder, name, uid, written):
        # What `ChunkEngine._same_index` raises when the store does not answer after
        # the segments were written: the events are stored, the engine cannot say so.
        error = EngineError("chunk engine: whether it is still the index could not be "
                            "found out", status=503)
        error.unknown = True
        error.pending = {"kind": "index", "segments": list(written)}
        error.accepted, error.rejected = 0, 0
        raise error

    engine._same_index = away
    engine.resolve = lambda name, pending: None       # the store is still away
    done = service.tick(clock.advance(5))
    assert done["drained"] == 0 and store.audit_backlog() == 3
    assert service.writer.stats()["indexes"]["audit"]["failing"] is True
    assert _stored_ids(tmp_path) == wanted            # stored once, as the engine could not say
    store.close()

    store, fresh = _restart(tmp_path, clock)
    done = fresh.tick(clock.advance(5))
    stored, backlog = _stored_ids(tmp_path), store.audit_backlog()
    assert stored == wanted, (
        "each of the %d audit events must be in the index once; the index holds %d"
        % (len(wanted), len(stored)))
    assert (done["drained"], backlog, _records(fresh)) == (3, 0, 0)
    store.close()


def test_a_kill_between_the_index_write_and_the_acknowledgement_stores_no_audit_event_twice(
        tmp_path):
    """The engine accepted the batch; the process dies before `ack_audit` commits.
    After the restart the outbox still holds the events, and the index already has
    them: they are not stored a second time."""
    clock = Clock()
    store = _open(tmp_path, clock)
    wanted = _three(store)
    service = SysIndexService(store, _engine(tmp_path), now=clock)
    service.start()

    def killed(ids):
        raise Killed()

    store.ack_audit = killed
    with pytest.raises(Killed):
        service.tick(clock.advance(5))
    assert _stored_ids(tmp_path) == wanted
    del store.ack_audit
    assert store.audit_backlog() == 3
    store.close()

    store, fresh = _restart(tmp_path, clock)
    assert fresh.tick(clock.advance(5))["drained"] == 3
    stored = _stored_ids(tmp_path)
    assert stored == wanted, (
        "each of the %d audit events must be in the index once; the index holds %d"
        % (len(wanted), len(stored)))
    assert _records(fresh) == 0
    store.close()


def test_a_kill_after_the_request_was_written_down_and_before_it_was_published(tmp_path,
                                                                                monkeypatch):
    """One step earlier: the request is in the journal, its segment is stored, and the
    process dies before the receipt that makes the segment part of the index. The new
    process asks, the engine cancels that publication, and the events are sent once."""
    clock = Clock()
    store = _open(tmp_path, clock)
    wanted = _three(store)
    service = SysIndexService(store, _engine(tmp_path), now=clock)
    service.start()

    def killed(self, segment_id, size, uid):
        raise Killed()

    monkeypatch.setattr(IndexFolder, "_acknowledge", killed)
    assert service.tick(clock.advance(5))["drained"] == 0
    monkeypatch.undo()
    assert _stored_ids(tmp_path) == [] and store.audit_backlog() == 3
    assert _records(service) == 1
    store.close()

    store, fresh = _restart(tmp_path, clock)
    assert fresh.tick(clock.advance(5))["drained"] == 3
    stored, left = _stored_ids(tmp_path), _records(fresh)
    store.close()
    assert stored == wanted and left == 0


def test_a_kill_before_anything_was_written_down(tmp_path):
    """One step earlier still: the request never reached the engine's store."""
    clock = Clock()
    store = _open(tmp_path, clock)
    wanted = _three(store)
    engine = _engine(tmp_path)
    service = SysIndexService(store, engine, now=clock)
    service.start()

    def killed(name, events, commit="auto", retries=60):
        raise Killed()

    engine.ingest = killed
    assert service.tick(clock.advance(5))["drained"] == 0
    assert _records(service) == 0
    store.close()

    store, fresh = _restart(tmp_path, clock)
    assert fresh.tick(clock.advance(5))["drained"] == 3
    stored = _stored_ids(tmp_path)
    store.close()
    assert stored == wanted


def test_two_kills_in_a_row_store_no_audit_event_twice(tmp_path):
    clock = Clock()
    store = _open(tmp_path, clock)
    wanted = _three(store)
    service = SysIndexService(store, _engine(tmp_path), now=clock)
    service.start()
    for _ in range(2):
        def killed(ids):
            raise Killed()

        store.ack_audit = killed
        with pytest.raises(Killed):
            service.tick(clock.advance(5))
        del store.ack_audit
        store.close()
        store, service = _restart(tmp_path, clock)
    assert service.tick(clock.advance(5))["drained"] == 3
    stored = _stored_ids(tmp_path)
    assert stored == wanted, "the index holds %d events for %d" % (len(stored), len(wanted))
    assert _records(service) == 0
    store.close()


def test_nothing_is_left_written_down_after_an_ordinary_drain(tmp_path):
    clock = Clock()
    store = _open(tmp_path, clock)
    service = SysIndexService(store, _engine(tmp_path), now=clock)
    service.start()
    wanted = []
    for round_ in range(3):
        wanted += [store.record_audit("usr_1", "auth.login", detail={"n": n})
                   for n in range(4)]
        assert service.tick(clock.advance(5))["drained"] == 4
        assert _records(service) == 0
        assert service.writer._buffers["audit"].claims == {}
    stored = _stored_ids(tmp_path)
    store.close()
    assert stored == sorted(wanted)


# -- two processes on one data directory -------------------------------------------------

def test_a_second_process_that_takes_the_work_over_stores_nothing_twice(tmp_path, monkeypatch):
    """The first process is stuck in the engine between "written down" and
    "published". A second one takes the work over, finds the same events waiting, asks
    about the request of the first, which cancels it, and stores the events. The first
    one's publication then fails: one copy."""
    clock = Clock()
    store_a = _open(tmp_path, clock)
    wanted = _three(store_a)
    engine_a = _engine(tmp_path)
    first = SysIndexService(store_a, engine_a, now=clock)
    first.start()
    stuck = engine_a._folder("audit")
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
        store_b = _open(tmp_path, clock)
        second = SysIndexService(store_b, _engine(tmp_path), now=clock)
        second.start()
        assert second.tick(clock.advance(5))["drained"] == 3
    finally:
        release.set()
    ticking.join(30)
    assert not ticking.is_alive()
    assert first.tick(clock.advance(5))["drained"] == 0
    stored = _stored_ids(tmp_path)
    assert stored == wanted, "the index holds %d events for %d" % (len(stored), len(wanted))
    assert _records(second) == 0
    store_a.close()
    store_b.close()


def test_a_first_process_that_comes_back_late_publishes_nothing(tmp_path):
    """The other order: the first process is stuck before it wrote its request down.
    The second stores and acknowledges the events. When the first comes back, the
    events do not wait in the store any more, and its request is not published."""
    clock = Clock()
    store_a = _open(tmp_path, clock)
    wanted = _three(store_a)
    first = SysIndexService(store_a, _engine(tmp_path), now=clock)
    first.start()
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
        store_b = _open(tmp_path, clock)
        second = SysIndexService(store_b, _engine(tmp_path), now=clock)
        second.start()
        assert second.tick(clock.advance(5))["drained"] == 3
    finally:
        release.set()
    ticking.join(30)
    assert not ticking.is_alive()
    stored = _stored_ids(tmp_path)
    assert "Claimed" in first.writer.stats()["indexes"]["audit"]["last_error"]
    store_a.close()
    store_b.close()
    assert stored == wanted


# -- an engine that says nothing beforehand ----------------------------------------------

class Unsure(FlakyEngine):
    """An engine without receipts. Its first write ends with "I do not know whether
    this is stored"; it did store it when `stores`. Asked, it answers `verdict`."""

    def __init__(self, stores=True):
        FlakyEngine.__init__(self)
        self.stores = stores
        self.verdict = None
        self.asked = 0

    def ingest(self, name, events, commit="auto", retries=60):
        events = list(events)
        if self.ingest_calls:
            return FlakyEngine.ingest(self, name, events, commit, retries)
        if self.stores:
            FlakyEngine.ingest(self, name, events, commit, retries)
        else:
            self.ingest_calls += 1
        err = EngineError("the index could not be looked at after the write", status=503)
        err.unknown = True
        err.pending = {"kind": "index", "segments": ["s1"], "accepted": len(events),
                       "rejected": 0}
        raise err

    def resolve(self, name, pending):
        self.asked += 1
        return self.verdict


def _ids_of(engine):
    return sorted(event["event_id"] for event in engine.events("audit"))


def test_an_engine_that_still_cannot_tell_after_the_restart_is_sent_nothing_again(tmp_path):
    clock = Clock()
    store = _open(tmp_path, clock)
    wanted = _three(store)
    engine = Unsure()               # stands for the index: it outlives the process
    service = SysIndexService(store, engine, now=clock)
    service.start()
    assert service.tick(clock.advance(5))["drained"] == 0
    assert _records(service) == 1
    store.close()

    store, fresh = _restart(tmp_path, clock, engine)
    for _ in range(3):
        assert fresh.tick(clock.advance(5))["drained"] == 0
    assert engine.ingest_calls == 1 and engine.asked >= 3 and store.audit_backlog() == 3
    engine.verdict = True
    assert fresh.tick(clock.advance(5))["drained"] == 3
    left = _records(fresh)
    store.close()
    assert _ids_of(engine) == wanted and engine.ingest_calls == 1 and left == 0


def test_a_request_the_engine_says_is_not_stored_is_sent_again_after_the_restart(tmp_path):
    clock = Clock()
    store = _open(tmp_path, clock)
    wanted = _three(store)
    engine = Unsure(stores=False)
    service = SysIndexService(store, engine, now=clock)
    service.start()
    assert service.tick(clock.advance(5))["drained"] == 0
    store.close()

    engine.verdict = False
    store, fresh = _restart(tmp_path, clock, engine)
    assert fresh.tick(clock.advance(5))["drained"] == 3
    left = _records(fresh)
    store.close()
    assert _ids_of(engine) == wanted and engine.ingest_calls == 2 and left == 0


# -- the store fails at the wrong moment -------------------------------------------------

def test_a_request_that_cannot_be_written_down_is_not_published(tmp_path):
    clock = Clock()
    store = _open(tmp_path, clock)
    wanted = _three(store)
    service = SysIndexService(store, _engine(tmp_path), now=clock)
    service.start()
    real, failed = service.journal.claim, []

    def full(*args, **kwargs):
        if not failed:
            failed.append(1)
            raise sqlite3.OperationalError("database or disk is full")
        return real(*args, **kwargs)

    service.journal.claim = full
    assert service.tick(clock.advance(5))["drained"] == 0
    assert _stored_ids(tmp_path) == [] and store.audit_backlog() == 3
    assert service.tick(clock.advance(5))["drained"] == 3
    stored = _stored_ids(tmp_path)
    store.close()
    assert stored == wanted


def test_an_acknowledgement_that_fails_leaves_the_record_and_nothing_is_sent_again(tmp_path):
    clock = Clock()
    store = _open(tmp_path, clock)
    wanted = _three(store)
    service = SysIndexService(store, _engine(tmp_path), now=clock)
    service.start()
    real, failed = store.ack_audit, []

    def busy(ids):
        if not failed:
            failed.append(1)
            raise sqlite3.OperationalError("database is locked")
        return real(ids)

    store.ack_audit = busy
    assert service.tick(clock.advance(5))["drained"] == 0
    assert store.audit_backlog() == 3 and _records(service) == 1
    assert service.tick(clock.advance(5))["drained"] == 3
    stored, left = _stored_ids(tmp_path), _records(service)
    store.close()
    assert stored == wanted and left == 0


def test_the_records_and_the_acknowledgement_go_together(tmp_path):
    """Closing the records fails: the acknowledgement is undone with it, so the events
    still wait and their records still say that they are stored."""
    clock = Clock()
    store = _open(tmp_path, clock)
    wanted = _three(store)
    service = SysIndexService(store, _engine(tmp_path), now=clock)
    service.start()
    real, failed = service.journal.close, []

    def broken(seqs):
        if not failed:
            failed.append(1)
            raise sqlite3.OperationalError("disk I/O error")
        return real(seqs)

    service.journal.close = broken
    assert service.tick(clock.advance(5))["drained"] == 0
    assert store.audit_backlog() == 3 and _records(service) == 1
    assert service.tick(clock.advance(5))["drained"] == 3
    stored, left = _stored_ids(tmp_path), _records(service)
    store.close()
    assert stored == wanted and left == 0


# -- the journal itself ------------------------------------------------------------------

def test_a_record_claims_its_events(tmp_path):
    from trailgrep.sysindex.journal import Claimed, Journal
    clock = Clock()
    with _open(tmp_path, clock) as store:
        journal = Journal(store)
        one = journal.claim("audit", ["a", "b"], {"kind": "receipt"}, known=2, refused=1)
        with pytest.raises(Claimed):
            journal.claim("audit", ["b", "c"], {"kind": "receipt"})
        assert journal.claim("usage", ["b"], {"kind": "receipt"}) > one     # another index
        two = journal.claim("audit", ["a", "b"], {"kind": "index"}, mine=[one])
        with pytest.raises(Claimed):
            journal.claim("audit", ["z"], {"kind": "receipt"}, waiting=lambda: False)
        rows = journal.rows("audit")
        assert [(row.seq, row.ids, row.pending, row.known, row.refused) for row in rows] == [
            (one, ["a", "b"], {"kind": "receipt"}, 2, 1), (two, ["a", "b"], {"kind": "index"}, 0, 0)]
        assert journal.close([one, two]) == 2 and journal.open("audit") == 0
        assert journal.open("usage") == 1


# -- what the engine settled before it failed --------------------------------------------

class Partly(FlakyEngine):
    """Its first request stores the first `settled` events and then fails, and says
    so (`EngineError.accepted`), as an engine does whose later segment or later
    request of one call fails."""

    def __init__(self, settled, unknown=False):
        FlakyEngine.__init__(self)
        self.settled = settled
        self.unknown = unknown
        self.verdict = None
        self.sent = []

    def ingest(self, name, events, commit="auto", retries=60):
        events = list(events)
        self.sent.extend(event["event_id"] for event in events)
        if self.ingest_calls:
            return FlakyEngine.ingest(self, name, events, commit, retries)
        FlakyEngine.ingest(self, name, events[:self.settled], commit, retries)
        err = EngineError("the store did not take the next segment", status=503)
        err.accepted, err.rejected = self.settled, 0
        if self.unknown:
            err.unknown = True
            err.pending = {"kind": "receipt", "accepted": len(events), "rejected": 0}
        raise err

    def resolve(self, name, pending):
        return self.verdict


@pytest.mark.parametrize("unknown, verdict", [(False, None), (True, False), (True, True)],
                         ids=["failed", "unknown, then not stored", "unknown, then stored"])
def test_what_the_engine_settled_before_it_failed_is_not_sent_again(tmp_path, unknown, verdict):
    clock = Clock()
    store = _open(tmp_path, clock)
    order = [store.record_audit("usr_1", "auth.login", detail={"n": n}) for n in range(5)]
    engine = Partly(2, unknown)
    service = SysIndexService(store, engine, now=clock)
    service.start()
    # What the engine has leaves the outbox at once when the rest is held: those two
    # are not in the way of anything. After a plain failure the pass ends as it is.
    gone = 2 if unknown else 0
    assert service.tick(clock.advance(5))["drained"] == gone
    assert store.audit_backlog() == 5 - gone
    if unknown and verdict:
        # The engine stored the rest after all, and says so when it is asked.
        FlakyEngine.ingest(engine, "audit", [
            {"event_id": event_id, "_time": "2026-12-24T09:00:00Z"} for event_id in order[2:]])
    engine.verdict = verdict
    assert service.tick(clock.advance(5))["drained"] == 5 - gone
    assert engine.sent[:5] == order
    assert engine.sent[5:] == ([] if unknown and verdict else order[2:]), "sent a second time"
    assert _ids_of(engine) == sorted(order)
    assert _records(service) == 0
    store.close()


def test_a_store_in_memory_takes_the_records_too(tmp_path):
    """The store of a test or of a one-off command: one connection, one lock. The
    request is written down from the thread that sends, inside the engine's call."""
    clock = Clock()
    with Store(":memory:", secret_key=KEY, clock=clock) as store:
        wanted = _three(store)
        service = SysIndexService(store, _engine(tmp_path), now=clock)
        service.start()
        assert service.tick(clock.advance(5))["drained"] == 3
        assert _stored_ids(tmp_path) == wanted and _records(service) == 0
