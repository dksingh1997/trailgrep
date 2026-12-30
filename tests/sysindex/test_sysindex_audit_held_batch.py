"""The audit outbox behind one request the engine cannot tell of.

Once the engine could not say what became of one batch of audit events, no audit
event recorded after it reached the `_audit` index any more, for as long as the engine
could not say, and across every restart (the request is written down in the store).
The outbox is drained oldest first, 500 at a time, and a drain ended at the first
`send` that answered False; a `send` whose batch holds one held event always answers
False, so the same oldest events were taken at every pass and nothing behind them was
ever sent.

Now the events of that batch which are written leave the outbox, the held ones stay
and are asked about, and the pass reads on past them, as the page of the system
indexes says for `TRAILGREP_SYSINDEX_UNSURE_SECONDS`: "After that the batch stays
held, is asked about on every pass and is never sent again on a guess, and newer
events are written again."

No sleeping: the clock is the service's own, moved by hand.
"""

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.fake import FakeEngine
from trailgrep.store import Store, ValidationError
from trailgrep.sysindex import events as shapes
from trailgrep.sysindex import service as sysindex_service
from trailgrep.sysindex.journal import Journal
from trailgrep.sysindex.service import SysIndexService
from trailgrep.sysindex.writer import Writer

KEY = "test-secret-key-not-real-000008"
T0 = 1798106700.0  # 2026-12-24T10:05:00Z


class Clock(object):
    def __init__(self, start=T0):
        self.time = float(start)

    def __call__(self):
        return self.time

    def advance(self, seconds):
        self.time += seconds
        return self.time


class Unsure(FakeEngine):
    """An engine whose first write is stored and ends with "I do not know whether this
    is stored" (`EngineError.unknown`). Asked (`resolve`), it answers `verdict`: None
    while it still cannot tell."""

    def __init__(self, unknown=(1,)):
        FakeEngine.__init__(self)
        self.unknown = unknown
        self.writes = 0
        self.verdict = None
        self.asked = 0
        self.sent = []

    def ingest(self, name, events, commit="auto", retries=60):
        events = list(events)
        self.writes += 1
        self.sent.extend(event["_id"] for event in events)
        done = FakeEngine.ingest(self, name, events, commit)
        if self.writes not in self.unknown:
            return done
        err = EngineError("the index could not be looked at after the write", status=503)
        err.unknown = True
        err.pending = {"kind": "index", "segments": ["s%d" % self.writes], "rejected": 0,
                       "accepted": len(events)}
        raise err

    def resolve(self, name, pending):
        self.asked += 1
        return self.verdict


def _record(store, clock, count, action):
    """`count` audit events in the outbox, each a second after the one before."""
    ids = []
    with store.transaction():
        for number in range(count):
            clock.advance(1)
            ids.append(store.record_audit("usr_1", action, detail={"n": number}))
    return ids


def _in_index(engine):
    return set(event["event_id"] for event in engine.events("audit"))


def _service(tmp_path, clock, engine):
    store = Store(str(tmp_path / "trailgrep.db"), secret_key=KEY, clock=clock)
    service = SysIndexService(store, engine, now=clock)
    service.start()
    return store, service


@pytest.mark.parametrize("held", (3, sysindex_service.OUTBOX_BATCH),
                         ids=("a held batch of 3", "a held batch of 500"))
def test_audit_events_recorded_after_a_held_batch_reach_the_index(tmp_path, held):
    clock, engine = Clock(), Unsure()
    store, service = _service(tmp_path, clock, engine)
    first = _record(store, clock, held, "auth.login")
    # The engine stores the batch and cannot say so; asked, it still cannot tell.
    assert service.tick(clock.advance(5))["drained"] == 0
    assert _in_index(engine) == set(first) and store.audit_backlog() == held
    assert service.writer.stats()["indexes"]["audit"]["held_requests"] == 1

    # The time nothing else is written to the index is over, and more.
    clock.advance(service.writer.unsure_seconds + 1)
    later = _record(store, clock, 600, "role.update")
    for _ in range(12):
        service.tick(clock.advance(5))
    missing = [event_id for event_id in later if event_id not in _in_index(engine)]
    backlog = store.audit_backlog()
    stats = service.writer.stats()["indexes"]["audit"]
    assert sorted(engine.sent) == sorted(set(engine.sent)), "an event was sent twice"
    store.close()
    assert not missing, "%d of %d later events are not in the index" % (len(missing),
                                                                         len(later))
    assert backlog == held and stats["held_requests"] == 1      # the held ones wait


def test_nothing_else_is_written_while_the_time_of_the_held_batch_runs(tmp_path):
    """The guard for the other half of the promise: inside `unsure_seconds` the index
    gets nothing, so that a batch that was in fact stored is not overtaken."""
    clock, engine = Clock(), Unsure()
    store, service = _service(tmp_path, clock, engine)
    _record(store, clock, 3, "auth.login")
    assert service.tick(clock.advance(5))["drained"] == 0
    later = _record(store, clock, 5, "role.update")
    assert service.tick(clock.advance(5))["drained"] == 0
    assert not set(later) & _in_index(engine) and store.audit_backlog() == 8
    store.close()


def test_a_restart_does_not_hold_the_audit_outbox_either(tmp_path):
    """The request is written down in the store, so a new process holds it as well.
    The outbox goes on past it there too."""
    clock, engine = Clock(), Unsure()
    store, service = _service(tmp_path, clock, engine)
    first = _record(store, clock, sysindex_service.OUTBOX_BATCH, "auth.login")
    assert service.tick(clock.advance(5))["drained"] == 0
    store.close()

    clock.advance(3600)                    # an hour later, a new process
    store, fresh = _service(tmp_path, clock, engine)
    later = _record(store, clock, 50, "role.update")
    for _ in range(14):                    # more than its `unsure_seconds` of passes
        fresh.tick(clock.advance(5))
    missing = [event_id for event_id in later if event_id not in _in_index(engine)]
    assert _in_index(engine) >= set(first)
    assert sorted(engine.sent) == sorted(set(engine.sent)), "an event was sent twice"
    backlog = store.audit_backlog()
    store.close()
    assert not missing, "%d of %d later events are not in the index" % (len(missing),
                                                                         len(later))
    assert backlog == sysindex_service.OUTBOX_BATCH


def test_the_outbox_is_empty_once_the_engine_can_tell(tmp_path):
    """With an engine that says "stored" when asked, every event is in the index once
    and the outbox is empty: the held ones leave it too."""
    clock, engine = Clock(), Unsure()
    store, service = _service(tmp_path, clock, engine)
    first = _record(store, clock, 3, "auth.login")
    assert service.tick(clock.advance(5))["drained"] == 0
    clock.advance(service.writer.unsure_seconds + 1)
    later = _record(store, clock, 600, "role.update")
    for _ in range(2):
        service.tick(clock.advance(5))
    assert store.audit_backlog() == 3           # the rest is written, the three wait
    engine.verdict = True
    for _ in range(2):
        service.tick(clock.advance(5))
    backlog = store.audit_backlog()
    store.close()
    assert _in_index(engine) == set(first) | set(later) and backlog == 0
    assert sorted(engine.sent) == sorted(set(engine.sent)), "an event was sent twice"


def test_a_held_batch_the_engine_did_not_store_is_sent_again_and_leaves(tmp_path):
    """Asked later, the engine says "not stored": the events are sent then, once."""

    class Lost(Unsure):
        def ingest(self, name, events, commit="auto", retries=60):
            if self.writes == 0:                 # the first write is not stored at all
                events = list(events)
                self.writes += 1
                err = EngineError("no answer", status=503)
                err.unknown = True
                err.pending = {"kind": "index", "segments": ["s1"], "rejected": 0,
                               "accepted": len(events)}
                raise err
            return Unsure.ingest(self, name, events, commit, retries)

    clock, engine = Clock(), Lost(unknown=())
    store, service = _service(tmp_path, clock, engine)
    first = _record(store, clock, 3, "auth.login")
    assert service.tick(clock.advance(5))["drained"] == 0 and not _in_index(engine)
    clock.advance(service.writer.unsure_seconds + 1)
    later = _record(store, clock, 4, "role.update")
    service.tick(clock.advance(5))
    assert _in_index(engine) == set(later) and store.audit_backlog() == 3
    engine.verdict = False
    for _ in range(2):
        service.tick(clock.advance(5))
    backlog = store.audit_backlog()
    store.close()
    assert _in_index(engine) == set(first) | set(later) and backlog == 0
    assert sorted(engine.sent) == sorted(set(engine.sent)), "an event was sent twice"


# -- the order ---------------------------------------------------------------------------

def test_what_is_sent_is_sent_oldest_first_and_a_batch_that_was_lost_goes_first(tmp_path):
    """A pass sends what it sends in the order of the outbox. A held batch keeps its
    place at the front of it: when the engine says "not stored", its events are the
    first to be sent at that pass, before anything recorded since."""

    class Lost(Unsure):
        def ingest(self, name, events, commit="auto", retries=60):
            if self.writes == 0:                 # the first write is not stored at all
                self.writes += 1
                err = EngineError("no answer", status=503)
                err.unknown = True
                err.pending = {"kind": "index", "segments": ["s1"], "rejected": 0,
                               "accepted": len(list(events))}
                raise err
            return Unsure.ingest(self, name, events, commit, retries)

    clock, engine = Clock(), Lost(unknown=())
    store, service = _service(tmp_path, clock, engine)
    first = _record(store, clock, 3, "auth.login")
    service.tick(clock.advance(5))
    clock.advance(service.writer.unsure_seconds + 1)
    second = _record(store, clock, 4, "role.update")
    service.tick(clock.advance(5))
    third = _record(store, clock, 2, "role.delete")
    engine.verdict = False
    service.tick(clock.advance(5))
    backlog = store.audit_backlog()
    store.close()
    wanted = [shapes.stable_id("audit", event_id) for event_id in second + first + third]
    assert engine.sent == wanted and backlog == 0


# -- more of them than one read ----------------------------------------------------------

def test_more_events_than_one_read_holds_stay_at_the_front_and_the_rest_is_written(
        tmp_path, monkeypatch):
    """Events that cannot be put into the shape of the index stay in the outbox. More
    of them than one read of the outbox holds were all a pass ever read."""
    clock, engine = Clock(), Unsure(unknown=())
    store, service = _service(tmp_path, clock, engine)
    real = shapes.audit_event

    def picky(raw, now):
        if raw.get("action") == "odd.one":
            raise ValueError("this event has no place in the index")
        return real(raw, now)

    monkeypatch.setattr(shapes, "audit_event", picky)
    _record(store, clock, sysindex_service.OUTBOX_BATCH + 100, "odd.one")
    later = _record(store, clock, 4, "role.update")
    assert service.tick(clock.advance(5))["drained"] == 4
    assert _in_index(engine) == set(later)
    assert store.audit_backlog() == sysindex_service.OUTBOX_BATCH + 100
    assert service.tick(clock.advance(5))["drained"] == 0           # and nothing twice
    assert sorted(engine.sent) == sorted(set(engine.sent))
    store.close()


def test_two_held_requests_and_a_restart_send_nothing_twice(tmp_path):
    """Two batches the engine cannot tell of, each a whole read of the outbox, and
    then a new process. Its first read holds the events of the first request only.
    The record of the second names none of them, and is still not done with: its
    events are not sent a second time, and what is recorded later is written."""
    batch = sysindex_service.OUTBOX_BATCH
    clock, engine = Clock(), Unsure(unknown=(1, 2))
    store, service = _service(tmp_path, clock, engine)
    first = _record(store, clock, batch, "auth.login")
    assert service.tick(clock.advance(5))["drained"] == 0
    clock.advance(service.writer.unsure_seconds + 1)
    second = _record(store, clock, batch, "role.update")
    assert service.tick(clock.advance(5))["drained"] == 0
    assert service.writer.stats()["indexes"]["audit"]["held_requests"] == 2
    assert service.journal.open("audit") == 2
    store.close()

    clock.advance(3600)                    # a new process
    store, fresh = _service(tmp_path, clock, engine)
    third = _record(store, clock, 50, "role.delete")
    assert fresh.tick(clock.advance(5))["drained"] == 50
    assert fresh.writer.stats()["indexes"]["audit"]["held_requests"] == 2
    assert fresh.journal.open("audit") == 2 and store.audit_backlog() == 2 * batch
    assert _in_index(engine) == set(first) | set(second) | set(third)
    assert sorted(engine.sent) == sorted(set(engine.sent)), "an event was sent twice"

    engine.verdict = True                  # the engine can tell: both are stored
    assert fresh.tick(clock.advance(5))["drained"] == 2 * batch
    left = (store.audit_backlog(), fresh.journal.open("audit"),
            fresh.writer.stats()["indexes"]["audit"]["held_requests"])
    store.close()
    assert left == (0, 0, 0)
    assert sorted(engine.sent) == sorted(set(engine.sent)), "an event was sent twice"
    assert len(engine.events("audit")) == 2 * batch + 50


def test_a_request_whose_events_leave_the_outbox_in_two_reads_is_done_with(tmp_path,
                                                                           monkeypatch):
    """The events of one request need not be in one read of a later pass. The part of
    them a read holds leaves the outbox with that read. The record stays for as long
    as one of its events waits, and goes when none does."""
    clock, engine = Clock(), Unsure()
    store, service = _service(tmp_path, clock, engine)
    first = _record(store, clock, 300, "auth.login")
    assert service.tick(clock.advance(5))["drained"] == 0
    monkeypatch.setattr(sysindex_service, "OUTBOX_BATCH", 200)
    engine.verdict = True
    assert service.tick(clock.advance(5))["drained"] == 300
    assert store.audit_backlog() == 0
    later = _record(store, clock, 1, "role.update")
    assert service.tick(clock.advance(5))["drained"] == 1
    left = service.journal.open("audit")
    store.close()
    assert left == 0
    assert _in_index(engine) == set(first) | set(later)
    assert sorted(engine.sent) == sorted(set(engine.sent)), "an event was sent twice"


# -- what is written down ----------------------------------------------------------------

def test_the_request_is_written_down_with_the_places_of_its_events(tmp_path):
    clock, engine = Clock(), Unsure()
    store, service = _service(tmp_path, clock, engine)
    _record(store, clock, 3, "auth.login")
    waiting = [event["id"] for event in store.drain_audit(10)]
    service.tick(clock.advance(5))
    rows = service.journal.rows("audit")
    store.close()
    assert [row.where for row in rows] == [waiting]
    assert [len(row.ids) for row in rows] == [3]


def test_a_request_written_down_without_its_places_is_not_done_with_either(tmp_path):
    """A record of a server that read no further than the front of the outbox names
    no places. Its events are among the first a pass reads while they wait, and it is
    told from that: the pass reads on, and the record stays."""
    clock, engine = Clock(), Unsure(unknown=())
    store, service = _service(tmp_path, clock, engine)
    first = _record(store, clock, 3, "auth.login")
    moment = clock()
    docs = [shapes.finish(shapes.audit_event(event, moment), moment)
            for event in store.drain_audit(10)]
    FakeEngine.ingest(engine, "audit", docs)        # stored, and the engine cannot say
    service.journal.claim("audit", [doc["_id"] for doc in docs],
                          {"kind": "index", "segments": ["s0"], "accepted": 3,
                           "rejected": 0})
    clock.advance(service.writer.unsure_seconds + 1)
    later = _record(store, clock, 2 * sysindex_service.OUTBOX_BATCH, "role.update")
    for _ in range(3):
        service.tick(clock.advance(5))
    assert _in_index(engine) == set(first) | set(later)
    assert service.journal.open("audit") == 1 and store.audit_backlog() == 3
    assert not set(doc["_id"] for doc in docs) & set(engine.sent), "sent a second time"
    engine.verdict = True
    assert service.tick(clock.advance(5))["drained"] == 3
    left = (store.audit_backlog(), service.journal.open("audit"))
    store.close()
    assert left == (0, 0) and len(engine.events("audit")) == 3 + len(later)


@pytest.mark.parametrize("places", (True, False), ids=("with its places", "without"))
def test_a_record_whose_events_have_left_the_outbox_goes(tmp_path, places):
    """Another process has written and acknowledged the events (or an older server,
    which knows no records). The record says nothing any more: it goes at the next
    sending, and is not held."""
    clock, engine = Clock(), Unsure(unknown=())
    store, service = _service(tmp_path, clock, engine)
    _record(store, clock, 3, "auth.login")
    waiting = store.drain_audit(10)
    moment = clock()
    docs = [shapes.finish(shapes.audit_event(event, moment), moment) for event in waiting]
    named = {"where": [event["id"] for event in waiting]} if places else {}
    service.journal.claim("audit", [doc["_id"] for doc in docs],
                          {"kind": "index", "segments": ["s0"], "accepted": 3, "rejected": 0},
                          **named)
    store.ack_audit([event["id"] for event in waiting])
    later = _record(store, clock, 2, "role.update")
    assert service.tick(clock.advance(5))["drained"] == 2
    left = (service.journal.open("audit"),
            service.writer.stats()["indexes"]["audit"]["held_requests"])
    store.close()
    assert left == (0, 0) and _in_index(engine) == set(later) and engine.asked == 0


# -- the real engine, and a kill ---------------------------------------------------------

class Killed(BaseException):
    """The process is gone: no `except Exception` of the product may clean up."""


def _chunks(tmp_path):
    return ChunkEngine(str(tmp_path / "chunks"), scan_workers=0)


def _stored(tmp_path):
    found = _chunks(tmp_path).search(["audit"], {"size": 100, "query": {"match_all": {}}})
    return sorted(hit["_source"]["event_id"] for hit in found["hits"]["hits"])


def test_a_kill_behind_a_held_batch_stores_no_audit_event_twice(tmp_path):
    """The built-in engine stored the first batch and could not say so. The pass goes
    on behind it; the process is killed between the engine's answer for the later
    events and their acknowledgement. The next process stores nothing a second time
    and empties the outbox: both requests are written down, and it asks about both."""
    clock = Clock()
    store = Store(str(tmp_path / "trailgrep.db"), secret_key=KEY, clock=clock)
    engine = _chunks(tmp_path)
    service = SysIndexService(store, engine, now=clock)
    service.start()
    first = _record(store, clock, 3, "auth.login")

    def away(folder, name, uid, written):
        error = EngineError("chunk engine: whether it is still the index could not be "
                            "found out", status=503)
        error.unknown = True
        error.pending = {"kind": "index", "segments": list(written)}
        error.accepted, error.rejected = 0, 0
        raise error

    engine._same_index = away
    engine.resolve = lambda name, pending: None       # the store is still away
    assert service.tick(clock.advance(5))["drained"] == 0
    del engine._same_index
    assert _stored(tmp_path) == sorted(first) and service.journal.open("audit") == 1

    clock.advance(service.writer.unsure_seconds + 1)
    later = _record(store, clock, 5, "role.update")

    def killed(ids):
        raise Killed()

    store.ack_audit = killed
    with pytest.raises(Killed):
        service.tick(clock.advance(5))
    del store.ack_audit
    assert _stored(tmp_path) == sorted(first + later) and store.audit_backlog() == 8
    assert service.journal.open("audit") == 2
    store.close()

    clock.advance(60)                      # a new process, and an engine that can tell
    store = Store(str(tmp_path / "trailgrep.db"), secret_key=KEY, clock=clock)
    fresh = SysIndexService(store, _chunks(tmp_path), now=clock)
    fresh.start()
    assert fresh.tick(clock.advance(5))["drained"] == 8
    left = (store.audit_backlog(), fresh.journal.open("audit"))
    store.close()
    assert left == (0, 0)
    assert _stored(tmp_path) == sorted(first + later), "an event is in the index twice"


# -- the writer and the store, by themselves ---------------------------------------------

def _doc(number):
    return {"_id": "id-%d" % number, "_time": "2026-12-24T10:05:00Z", "event_id": "e%d" % number}


def _writer(tmp_path, clock, engine):
    store = Store(str(tmp_path / "trailgrep.db"), secret_key=KEY, clock=clock)
    journal = Journal(store)
    engine.create_index("audit")
    return store, journal, Writer(engine, now=clock, journal=journal, unsure_seconds=0)


def test_the_writer_says_of_each_event_whether_it_is_written_held_or_neither(tmp_path):
    clock, engine = Clock(), Unsure(unknown=(2,))
    store, journal, writer = _writer(tmp_path, clock, engine)
    assert writer.send("audit", [_doc(1)], waiting=lambda: True) is True
    assert writer.send("audit", [_doc(1), _doc(2)], waiting=lambda: True) is False
    assert writer.state("audit", [_doc(1), _doc(2), _doc(3), {"event_id": "no id"}]) == [
        True, None, False, False]
    engine.verdict = True
    assert writer.send("audit", [_doc(2)], waiting=lambda: True) is True
    assert writer.state("audit", [_doc(2)]) == [True]
    store.close()


@pytest.mark.parametrize("waits", (True, False), ids=("its events wait", "they have left"))
def test_a_record_is_done_with_when_its_events_have_left_and_not_before(tmp_path, waits):
    """`present` decides it, not whether a sending names the events of the record."""
    clock, engine = Clock(), Unsure(unknown=(1,))
    store, journal, writer = _writer(tmp_path, clock, engine)
    asked = []

    def present(row):
        asked.append((row.ids, row.where))
        return waits

    assert writer.send("audit", [_doc(1)], waiting=lambda: True, where={"id-1": 41},
                       present=present) is False
    assert journal.open("audit") == 1 and asked == []
    # Another part of the place: it names nothing of the request that is held.
    assert writer.send("audit", [_doc(2)], waiting=lambda: True, where={"id-2": 42},
                       present=present) is True
    assert asked == [(["id-1"], [41])]
    held = writer.stats()["indexes"]["audit"]["held_requests"]
    assert (journal.open("audit"), held) == ((1, 1) if waits else (0, 0))
    assert writer.state("audit", [_doc(1)]) == [None if waits else False]
    store.close()


def test_nothing_is_sent_when_the_store_cannot_say_whether_the_events_wait(tmp_path):
    clock, engine = Clock(), Unsure(unknown=(1,))
    store, journal, writer = _writer(tmp_path, clock, engine)
    assert writer.send("audit", [_doc(1)], waiting=lambda: True) is False

    def away(row):
        raise OSError("the database is away")

    assert writer.send("audit", [_doc(2)], waiting=lambda: True, present=away) is False
    assert engine.writes == 1 and journal.open("audit") == 1
    assert "could not be read from the store" in writer.stats()["indexes"]["audit"]["last_error"]
    store.close()


def test_a_place_is_written_down_only_when_every_event_has_one(tmp_path):
    """A record that named the places of some of its events only would be taken for
    done with as soon as those have left the store."""
    clock, engine = Clock(), Unsure(unknown=(1, 2))
    store, journal, writer = _writer(tmp_path, clock, engine)
    writer.send("audit", [_doc(1), _doc(2)], waiting=lambda: True, where={"id-1": 41})
    writer.send("audit", [_doc(3), _doc(4)], waiting=lambda: True,
                where={"id-3": 43, "id-4": 44}, present=lambda row: True)
    found = [(row.ids, row.where) for row in journal.rows("audit")]
    store.close()
    assert found == [(["id-1", "id-2"], None), (["id-3", "id-4"], [43, 44])]


def test_the_journal_reads_places_as_whole_numbers_or_not_at_all(tmp_path):
    clock = Clock()
    with Store(str(tmp_path / "trailgrep.db"), secret_key=KEY, clock=clock) as store:
        journal = Journal(store)
        journal.claim("audit", ["a"], {"kind": "receipt"}, where=[7, 8])
        journal.claim("audit", ["b"], {"kind": "receipt"}, where=[])
        journal.claim("audit", ["c"], {"kind": "receipt"})
        journal.outbox.add("sysindex.sent.audit", {"ids": ["d"], "pending": {}, "where": ["x"]})
        journal.outbox.add("sysindex.sent.audit", {"ids": ["e"], "pending": {}, "where": [True]})
        assert [row.where for row in journal.rows("audit")] == [[7, 8], None, None, None, None]
        with pytest.raises(TypeError):
            journal.claim("audit", ["f"], {"kind": "receipt"}, where=7)


def test_the_outbox_is_read_on_behind_an_event(tmp_path):
    clock = Clock()
    with Store(str(tmp_path / "trailgrep.db"), secret_key=KEY, clock=clock) as store:
        _record(store, clock, 5, "auth.login")
        every = store.drain_audit(10)
        ids = [event["id"] for event in every]
        assert store.drain_audit(2, after=ids[1]) == every[2:4]
        assert store.drain_audit(10, after=ids[-1]) == []
        assert store.drain_audit(10, after=0) == every == store.drain_audit(10, None)
        store.ack_audit(ids[:3])
        assert store.drain_audit(10, after=ids[0]) == every[3:]
        for wrong in ("3", 2.0, True):
            with pytest.raises(ValidationError):
                store.drain_audit(10, after=wrong)
