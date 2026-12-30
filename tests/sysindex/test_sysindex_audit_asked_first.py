"""What waits in the store when a server begins its work is looked for in the index
before it is sent.

That an event left the audit outbox is the only thing that says it is in `_audit`,
and the store does not always know. A server stored a batch and was killed before it
took the events out of the outbox; a release before this one wrote no request down,
and neither does an engine that names no request before it stores it. The server that
ran next found the events waiting, had nothing to ask the engine about, and stored
them a second time under the same `event_id`.

Now the first pass of a server draws a line: what waits at or before it is asked for
in the index by its `_id`, and what the index has leaves the outbox without being
sent. What is recorded after the line costs no question.

No sleeping: the clock is the service's own, moved by hand; a process is "killed" by
an exception that no `except Exception` of the product catches.
"""

import collections
import threading
import time

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.fake import FakeEngine
from trailgrep.queryapi import tail
from trailgrep.store import Store
from trailgrep.store.outbox import Outbox
from trailgrep.sysindex import events as shapes
from trailgrep.sysindex import service as sysindex_service
from trailgrep.sysindex import writer as sysindex_writer
from trailgrep.sysindex.journal import Journal
from trailgrep.sysindex.service import KEPT_TOPIC, SysIndexService
from trailgrep.sysindex.writer import Writer

KEY = "test-secret-key-not-real-000009"
T0 = 1798106700.0  # 2026-12-24T10:05:00Z
PATIENCE = 10.0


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


def _record(store, clock, count, action):
    """`count` audit events in the outbox, each a second after the one before."""
    ids = []
    with store.transaction():
        for number in range(count):
            clock.advance(1)
            ids.append(store.record_audit("usr_1", action, detail={"n": number}))
    return ids


def _chunks(tmp_path):
    return ChunkEngine(str(tmp_path / "chunks"), scan_workers=0)


def _server(tmp_path, clock, engine=None, logs=None, **options):
    """A server on the data directory: its store, its engine (the built-in one in
    `chunks/` unless one is given) and the service, started."""
    store = Store(str(tmp_path / "trailgrep.db"), secret_key=KEY, clock=clock)
    service = SysIndexService(store, engine if engine is not None else _chunks(tmp_path),
                              now=clock, log=None if logs is None else logs.append, **options)
    service.start()
    return store, service


def _killed_before_the_acknowledgement(store, service, clock):
    """One round of a server that is killed between the engine's answer and the
    removal of the events from the store. The store is closed as the system closes
    the files of a process that is gone."""
    def gone(ids):
        raise Killed()

    store.ack_audit = gone
    with pytest.raises(Killed):
        service.tick(clock.advance(5))
    del store.ack_audit
    store.close()


def _copies(place, index="audit", key="event_id"):
    """How often each event is in an index: of a fake engine, or of the built-in
    engine's folder under this path, read by an engine that is new."""
    if isinstance(place, FakeEngine):
        return collections.Counter(event.get(key) for event in place.events(index))
    found = _chunks(place).search([index], {"size": 1000, "query": {"match_all": {}}})
    return collections.Counter(hit["_source"].get(key) for hit in found["hits"]["hits"])


def _questions(engine):
    """The searches a fake engine was asked, as `(ids, start, end)`."""
    return [(body["query"]["terms"]["_id"], start, end)
            for _indexes, body, start, end in engine.calls]


# -- the server before this one stored the events and did not say so -----------------------

def test_events_a_server_before_stored_and_did_not_acknowledge_are_in_the_index_once(tmp_path):
    """What a user loses: after an upgrade the `_audit` index holds audit events
    twice. A count over it is too high, an export says that one change was made two
    times, and nothing says which rows are the repeats.

    The server before the upgrade wrote three audit events to `_audit` and was killed
    before it removed them from the store. It was of a release that wrote no request
    down, so the server that runs next has nothing to ask the engine about."""
    clock = Clock()
    store, old = _server(tmp_path, clock, journal=None)   # it writes no request down
    acked = _record(store, clock, 3, "auth.login")
    assert old.tick(clock.advance(5))["drained"] == 3
    unacked = _record(store, clock, 3, "rule.update")
    assert Journal(store).open("audit") == 0
    _killed_before_the_acknowledgement(store, old, clock)
    before = _copies(tmp_path)
    assert [before[event] for event in unacked] == [1, 1, 1], \
        "the server before had stored these three when it was killed"

    clock.advance(3600)
    logs = []
    store, new = _server(tmp_path, clock, logs=logs)
    assert store.audit_backlog() == 3 and Journal(store).open("audit") == 0
    waiting = _record(store, clock, 3, "case.note")
    done = new.tick(clock.advance(5))
    assert (done["drained"], store.audit_backlog()) == (6, 0), (done, logs)
    store.close()

    after = _copies(tmp_path)
    stored = {"acked": [after[event] for event in acked],
              "unacked": [after[event] for event in unacked],
              "waiting": [after[event] for event in waiting]}
    assert stored == {"acked": [1, 1, 1], "unacked": [1, 1, 1], "waiting": [1, 1, 1]}, (
        "every audit event must be in _audit once; the three the server before had "
        "stored and not yet acknowledged are there %s times" % (stored["unacked"],))
    assert any("3 events of the audit index that waited in the store were in the index "
               "already" in line for line in logs), logs


def test_control_after_a_clean_stop_of_the_server_before_every_event_is_stored_once(tmp_path):
    """The same two servers when the first ended after a whole round: six events it
    stored and acknowledged, three that were recorded after that round and wait. The
    second stores the three, once."""
    clock = Clock()
    store, old = _server(tmp_path, clock, journal=None)
    acked = _record(store, clock, 6, "auth.login")
    assert old.tick(clock.advance(5))["drained"] == 6
    waiting = _record(store, clock, 3, "case.note")
    store.close()

    clock.advance(3600)
    store, new = _server(tmp_path, clock)
    done = new.tick(clock.advance(5))
    assert (done["drained"], store.audit_backlog()) == (3, 0)
    store.close()
    after = _copies(tmp_path)
    assert sorted(after.values()) == [1] * 9 and set(after) == set(acked) | set(waiting)


def test_a_kill_on_an_engine_that_names_no_request_stores_no_audit_event_twice(tmp_path):
    """An engine that cannot name a request before it stores it leaves nothing in the
    store to ask about: the server that is killed between its answer and the removal
    wrote no record. The next one finds the events in the index."""
    clock, engine = Clock(), FakeEngine()
    store, first = _server(tmp_path, clock, engine)
    events = _record(store, clock, 3, "auth.login")
    _killed_before_the_acknowledgement(store, first, clock)
    assert sorted(_copies(engine).values()) == [1, 1, 1]

    store, second = _server(tmp_path, clock, engine)
    assert store.audit_backlog() == 3 and Journal(store).open("audit") == 0
    assert second.tick(clock.advance(5))["drained"] == 3
    assert store.audit_backlog() == 0
    assert _copies(engine) == dict((event, 1) for event in events)
    stats = second.writer.stats()["indexes"]["audit"]
    assert (stats["written"], stats["duplicates"], stats["failures"]) == (0, 3, 0)
    store.close()


def test_a_part_of_what_waited_is_in_the_index_and_the_rest_is_sent(tmp_path):
    """The server before had stored two of five when it was killed. The two leave the
    outbox as they are; the three are sent, in their order."""
    clock, engine = Clock(), FakeEngine()
    store, service = _server(tmp_path, clock, engine)
    events = _record(store, clock, 5, "auth.login")
    moment = clock()
    docs = [shapes.finish(shapes.audit_event(event, moment), moment)
            for event in store.drain_audit(10)]
    engine.ingest("audit", [docs[1], docs[3]])

    assert service.tick(clock.advance(5))["drained"] == 5
    assert [event["event_id"] for event in engine.events("audit")] == [
        events[1], events[3], events[0], events[2], events[4]]
    assert store.audit_backlog() == 0
    store.close()


# -- the cost stays off the usual path -----------------------------------------------------

def test_events_recorded_while_this_server_runs_are_not_asked_for(tmp_path):
    """The question is for what waited when the server began. What is recorded while
    it runs is written as before: no search, however much it is."""
    clock, engine = Clock(), FakeEngine()
    store, service = _server(tmp_path, clock, engine)
    assert service.tick(clock.advance(5))["drained"] == 0        # the first pass
    _record(store, clock, 5, "auth.login")
    assert service.tick(clock.advance(5))["drained"] == 5
    _record(store, clock, sysindex_service.OUTBOX_BATCH + 100, "role.update")
    assert service.tick(clock.advance(5))["drained"] == sysindex_service.OUTBOX_BATCH + 100
    assert engine.calls == [], "an event recorded after the start was looked for"
    store.close()


def test_what_waited_is_asked_for_once_with_its_ids_and_its_time_range(tmp_path):
    """One search for a read of the outbox: the `_id`s of the events that waited, and
    the seconds that hold their times with one to spare on either side."""
    clock, engine = Clock(), FakeEngine()
    store = Store(str(tmp_path / "trailgrep.db"), secret_key=KEY, clock=clock)
    _record(store, clock, 3, "auth.login")                       # at T0+1, +2, +3
    moment = clock()
    ids = [shapes.audit_event(event, moment)["_id"] for event in store.drain_audit(10)]
    service = SysIndexService(store, engine, now=clock)
    service.start()
    later = _record(store, clock, 2, "role.update")              # before the first pass
    assert service.tick(clock.advance(5))["drained"] == 5
    asked = _questions(engine)
    assert len(asked) == 1 and asked[0][0][:3] == ids and len(asked[0][0]) == 5
    assert asked[0][1:] == (int(T0), int(T0) + 5 + 2)
    assert engine.calls[0][1]["size"] == 5

    # The line is drawn at the first pass. What comes after it is not asked for.
    _record(store, clock, 4, "case.note")
    assert service.tick(clock.advance(5))["drained"] == 4
    assert len(engine.calls) == 1 and len(later) == 2
    store.close()


def test_a_server_that_takes_the_work_again_asks_for_what_waits_then(tmp_path):
    """A process that lost the worker lease and takes it again starts its services
    again: what waits then may have been sent by the process that held the lease in
    between, so the line is drawn anew."""
    clock, engine = Clock(), FakeEngine()
    store, service = _server(tmp_path, clock, engine)
    assert service.tick(clock.advance(5))["drained"] == 0
    events = _record(store, clock, 3, "auth.login")
    moment = clock()
    engine.ingest("audit", [shapes.finish(shapes.audit_event(event, moment), moment)
                            for event in store.drain_audit(10)])   # the other process
    service.start()
    assert service.tick(clock.advance(5))["drained"] == 3
    assert _copies(engine) == dict((event, 1) for event in events)
    assert len(engine.calls) == 1
    store.close()


def test_an_event_without_a_time_of_its_own_is_asked_for_in_the_whole_index(tmp_path):
    """The `_time` of such an event is the moment it was put into shape, so the copy
    a server before stored has another time: the search takes no range."""
    clock, engine = Clock(), FakeEngine()
    store, service = _server(tmp_path, clock, engine)
    _record(store, clock, 2, "auth.login")
    drain = store.drain_audit

    def without_time(*args, **kwargs):
        read = drain(*args, **kwargs)
        for event in read:
            del event["_time"]
        return read

    store.drain_audit = without_time
    earlier = clock()
    engine.ingest("audit", [shapes.finish(shapes.audit_event(event, earlier), earlier)
                            for event in without_time(10)])
    assert service.tick(clock.advance(3600))["drained"] == 2
    assert [question[1:] for question in _questions(engine)] == [(None, None)]
    assert sorted(_copies(engine).values()) == [1, 1]
    store.close()


# -- an index that cannot be asked ---------------------------------------------------------

class Blind(FakeEngine):
    """An engine whose searches fail while `blind` is set, with `status`."""

    def __init__(self, status=503):
        FakeEngine.__init__(self)
        self.blind, self.status = True, status

    def search(self, indexes, body, start=None, end=None):
        if self.blind:
            self.calls.append((list(indexes), body, start, end))
            raise EngineError("the index cannot be searched now", status=self.status)
        return FakeEngine.search(self, indexes, body, start, end)


def test_while_the_index_cannot_be_asked_nothing_that_waited_is_sent(tmp_path):
    """Sent on a guess, an event that is there would be there twice. The events stay
    in the outbox, the log says why, and the next pass asks again."""
    clock, engine, logs = Clock(), Blind(), []
    store, service = _server(tmp_path, clock, engine, logs)
    events = _record(store, clock, 3, "auth.login")
    assert service.tick(clock.advance(5))["drained"] == 0
    assert engine.events("audit") == [] and store.audit_backlog() == 3
    stats = service.writer.stats()["indexes"]["audit"]
    assert stats["failing"] and stats["failures"] == 1
    assert "could not be asked whether it holds 3 events" in stats["last_error"]
    assert any("could not be asked" in line for line in logs)

    engine.blind = False
    assert service.tick(clock.advance(5))["drained"] == 3
    assert _copies(engine) == dict((event, 1) for event in events)
    assert not service.writer.stats()["indexes"]["audit"]["failing"]
    store.close()


def test_an_engine_that_cannot_run_the_question_is_sent_to_and_the_log_says_so_once(tmp_path):
    """An engine that refuses the search itself (status 400) will refuse it at every
    pass: the events are sent without the question, so that they do not wait for
    ever, and the log says what that can mean."""
    clock, engine, logs = Clock(), Blind(status=400), []
    store, service = _server(tmp_path, clock, engine, logs)
    _record(store, clock, 3, "auth.login")
    assert service.tick(clock.advance(5))["drained"] == 3
    service.start()                                  # the line is drawn again
    _record(store, clock, 2, "role.update")
    assert service.tick(clock.advance(5))["drained"] == 2
    said = [line for line in logs if "cannot look for events of the audit index" in line]
    assert len(said) == 1 and "without the question" in said[0]
    assert len(engine.events("audit")) == 5
    store.close()


def test_an_index_that_is_not_there_holds_nothing_and_is_sent_to(tmp_path):
    """A service that was not started has made no index. The question is answered
    with "no such index" (status 404), which says that none of the events is in it:
    they are sent, and sending makes the index or fails for the lack of it."""
    clock, engine, logs = Clock(), FakeEngine(), []
    store = Store(str(tmp_path / "trailgrep.db"), secret_key=KEY, clock=clock)
    service = SysIndexService(store, engine, now=clock, log=logs.append)
    events = _record(store, clock, 3, "auth.login")
    with pytest.raises(EngineError) as refused:
        engine.search(["audit"], {"size": 1, "query": {"terms": {"_id": ["x"]}}}, None, None)
    assert refused.value.status == 404
    assert service.drain_outbox() == 3
    assert _copies(engine) == dict((event, 1) for event in events)
    assert not service.writer.stats()["indexes"]["audit"]["failing"]
    assert not any("could not be asked" in line for line in logs)
    store.close()


class WritesOnly(object):
    """An engine double that takes writes and has no search."""

    def __init__(self):
        self.taken = []

    def ingest(self, name, events, commit="auto", retries=60):
        self.taken.extend(event["_id"] for event in events)
        return {"ingested": len(self.taken), "rejected": 0}


def _doc(number, moment=T0):
    return shapes.finish(shapes.audit_event(
        {"event_id": "aud_%04d" % number, "action": "auth.login", "actor": "usr_1",
         "_time": moment + number}, moment), moment)


def test_an_engine_without_a_search_is_sent_to_without_the_question():
    engine = WritesOnly()
    writer = Writer(engine, now=Clock())
    docs = [_doc(number) for number in range(3)]
    assert writer.send("audit", docs, doubt=sysindex_writer.Doubt()) is True
    assert engine.taken == [doc["_id"] for doc in docs]


# -- the writer's side ---------------------------------------------------------------------

def test_the_writer_asks_for_the_events_in_doubt_only_and_knows_the_found_ones_as_written():
    clock, engine = Clock(), FakeEngine()
    engine.create_index("audit")
    docs = [_doc(number) for number in range(6)]
    engine.ingest("audit", [docs[0], docs[4]])
    writer = Writer(engine, now=clock)

    doubt = sysindex_writer.Doubt([doc["_id"] for doc in docs[:3]], clock(), int(T0) - 1, int(T0) + 7)
    assert writer.send("audit", docs, doubt=doubt) is True
    # 0 was found and is not sent; 4 is in the index and was not in doubt: it is sent.
    assert _questions(engine) == [([doc["_id"] for doc in docs[:3]], int(T0) - 1, int(T0) + 7)]
    assert [event["event_id"] for event in engine.events("audit")] == [
        "aud_0000", "aud_0004", "aud_0001", "aud_0002", "aud_0003", "aud_0004", "aud_0005"]
    assert writer.state("audit", docs) == [True] * 6
    stats = writer.stats()["indexes"]["audit"]
    assert (stats["written"], stats["duplicates"]) == (5, 1)

    # A repeat of the call: nothing is asked and nothing is sent.
    assert writer.send("audit", docs, doubt=sysindex_writer.Doubt()) is True
    assert len(engine.calls) == 1 and len(engine.events("audit")) == 7


def test_every_event_of_the_call_is_in_doubt_when_no_ids_are_named():
    clock, engine = Clock(), FakeEngine()
    engine.create_index("audit")
    docs = [_doc(number) for number in range(4)]
    engine.ingest("audit", docs[2:])
    writer = Writer(engine, now=clock)
    assert writer.send("audit", docs, doubt=sysindex_writer.Doubt()) is True
    assert _questions(engine) == [([doc["_id"] for doc in docs], None, None)]
    assert sorted(_copies(engine).values()) == [1, 1, 1, 1]


def test_an_event_that_is_there_several_times_does_not_keep_another_out_of_the_answer():
    """The answer holds as many hits as ids were asked for. An event that is in the
    index three times fills them all (the fake engine answers with what it took last
    first); the event the answer had no room for is asked for again, and is not sent
    as if it were missing."""
    clock, engine = Clock(), FakeEngine()
    engine.create_index("audit")
    docs = [_doc(number) for number in range(3)]
    engine.ingest("audit", [docs[1], docs[2], docs[2], docs[2]])    # 0 is not there
    writer = Writer(engine, now=clock)
    assert writer.send("audit", docs, doubt=sysindex_writer.Doubt()) is True
    ids = [doc["_id"] for doc in docs]
    assert [asked for asked, _start, _end in _questions(engine)] == [ids, ids[:2]], \
        "the first answer was to be full of the copies of one event"
    assert _copies(engine) == {"aud_0000": 1, "aud_0001": 1, "aud_0002": 3}


def test_more_ids_than_one_question_names_are_asked_for_in_parts(monkeypatch):
    monkeypatch.setattr(sysindex_writer, "LOOK_IDS", 4)
    clock, engine = Clock(), FakeEngine()
    engine.create_index("audit")
    docs = [_doc(number) for number in range(10)]
    engine.ingest("audit", [docs[1], docs[5], docs[9]])
    writer = Writer(engine, now=clock)
    assert writer.send("audit", docs, doubt=sysindex_writer.Doubt()) is True
    assert [len(ids) for ids, _start, _end in _questions(engine)] == [4, 4, 2]
    assert sorted(_copies(engine).values()) == [1] * 10


def test_a_failed_question_leaves_the_events_of_the_call_unsent_and_untold():
    clock, engine = Clock(), Blind()
    engine.create_index("audit")
    docs = [_doc(number) for number in range(3)]
    writer = Writer(engine, now=clock)
    assert writer.send("audit", docs, doubt=sysindex_writer.Doubt([docs[0]["_id"]])) is False
    assert engine.events("audit") == [] and writer.state("audit", docs) == [False] * 3
    engine.blind = False
    assert writer.send("audit", docs, doubt=sysindex_writer.Doubt([docs[0]["_id"]])) is True
    assert len(engine.events("audit")) == 3


# -- an engine that shows an event some time after it took it ------------------------------

class Late(FakeEngine):
    """An engine that does not show an event as soon as it has taken it, as one that
    commits on a timer: a search finds an event `after` seconds after its write."""

    commits_immediately = False

    def __init__(self, clock, after=9.0):
        FakeEngine.__init__(self)
        self.clock, self.after = clock, after
        self.taken = {}

    def ingest(self, name, events, commit="auto", retries=60):
        events = list(events)
        for event in events:
            self.taken.setdefault(event["_id"], self.clock())
        return FakeEngine.ingest(self, name, events, commit)

    def search(self, indexes, body, start=None, end=None):
        found = FakeEngine.search(self, indexes, body, start, end)
        found["hits"]["hits"] = [
            hit for hit in found["hits"]["hits"]
            if self.clock() - self.taken[hit["_source"]["_id"]] >= self.after]
        return found


def test_the_window_is_the_one_of_the_live_tail():
    """The numbers were measured for the live tail; the two are meant to agree."""
    assert (sysindex_writer.SHOWN_FACTOR, sysindex_writer.SHOWN_MARGIN_SECONDS,
            sysindex_writer.SHOWN_FLOOR_SECONDS) == (
                tail.LOOKBACK_FACTOR, tail.LOOKBACK_MARGIN, tail.LOOKBACK_FLOOR)


def test_an_engine_that_shows_events_late_is_asked_when_it_must_show_them(tmp_path):
    """Asked at once, such an engine does not show what the server before sent a
    moment ago, and the events would be sent again. What waited at the start is
    looked for when three commit timeouts and ten seconds have passed, and is sent
    then if it is not there. The log says so once."""
    clock = Clock()
    engine, logs = Late(clock), []
    store, first = _server(tmp_path, clock, engine, logs)
    events = _record(store, clock, 3, "auth.login")
    window = 3 * engine.commit_timeout("audit") + 10
    assert first.tick(clock.advance(5))["drained"] == 0
    assert first.tick(clock.advance(window - 6))["drained"] == 0
    assert engine.calls == [] and engine.events("audit") == []
    said = [line for line in logs if "may be in the index already" in line]
    assert len(said) == 1 and "within 40 seconds" in said[0]
    assert not first.writer.stats()["indexes"]["audit"]["failing"]
    clock.advance(2)
    _killed_before_the_acknowledgement(store, first, clock)     # asked, sent, killed
    assert len(engine.calls) == 1 and sorted(_copies(engine).values()) == [1, 1, 1]

    store, second = _server(tmp_path, clock, engine, logs)
    assert second.tick(clock.advance(5))["drained"] == 0
    assert second.tick(clock.advance(window - 6))["drained"] == 0
    assert len(engine.calls) == 1, "the engine was asked before it must show the events"
    assert second.tick(clock.advance(7))["drained"] == 3
    assert _copies(engine) == dict((event, 1) for event in events)
    assert store.audit_backlog() == 0
    store.close()


def test_an_engine_that_cannot_say_its_commit_timeout_is_given_a_minute(tmp_path):
    clock = Clock()
    engine = Late(clock)
    engine.commit_timeout = None
    store, service = _server(tmp_path, clock, engine)
    _record(store, clock, 2, "auth.login")
    window = 3 * sysindex_writer.SHOWN_COMMIT_SECONDS + 10
    assert service.tick(clock.advance(5))["drained"] == 0       # the line is drawn
    assert service.tick(clock.advance(window - 1))["drained"] == 0
    assert service.tick(clock.advance(2))["drained"] == 2
    store.close()


def test_an_engine_that_fails_to_say_its_commit_timeout_is_asked_again(tmp_path):
    clock = Clock()
    engine, logs = Late(clock), []
    store, service = _server(tmp_path, clock, engine, logs)
    _record(store, clock, 2, "auth.login")
    said = engine.commit_timeout

    def away(name):
        raise EngineError("cannot reach the engine", status=503)

    engine.commit_timeout = away
    assert service.tick(clock.advance(3600))["drained"] == 0
    assert engine.events("audit") == []
    assert any("could not say how long it holds an event" in line for line in logs)
    engine.commit_timeout = said
    assert service.tick(clock.advance(3600))["drained"] == 2
    store.close()


# -- the question is one more request of the sending: no wait without a limit --------------

class Hung(FakeEngine):
    """An engine whose searches do not come back until `release` is set."""

    def __init__(self):
        FakeEngine.__init__(self)
        self.release = threading.Event()
        self.threads = []

    def search(self, indexes, body, start=None, end=None):
        self.threads.append(threading.current_thread())
        self.release.wait(60)
        return FakeEngine.search(self, indexes, body, start, end)


def test_a_question_the_engine_does_not_answer_is_waited_for_no_longer_than_a_request(
        tmp_path):
    clock, engine = Clock(), Hung()
    store, service = _server(tmp_path, clock, engine, request_seconds=0.3)
    events = _record(store, clock, 3, "auth.login")
    try:
        began = time.monotonic()
        done = service.tick(clock.advance(5))
        took = time.monotonic() - began
        assert done["drained"] == 0 and took < 0.3 + PATIENCE
        assert [thread.name for thread in engine.threads] == ["trailgrep-sysindex-audit"]
        stats = service.writer.stats()["indexes"]["audit"]
        assert stats["stalls"] == 1 and stats["failing"]
    finally:
        engine.release.set()
    engine.threads[0].join(PATIENCE)
    assert not engine.threads[0].is_alive()
    # The sending went on behind the caller's back and wrote the events. They leave
    # the outbox at the next pass, and are not written a second time.
    assert service.tick(clock.advance(5))["drained"] == 3
    assert _copies(engine) == dict((event, 1) for event in events)
    store.close()


# -- what a stopped server left in the store -----------------------------------------------

def _usage(number):
    return {"metric": "bytes_ingested", "amount": 1000 + number, "index": "main",
            "source_type": "aws:cloudtrail"}


def _stopped_with_the_engine_away(tmp_path, clock, engine):
    """A server takes three usage events into its buffer and stops while the engine
    does not take writes: the events are kept in the store. Returns their `_id`s."""
    store, service = _server(tmp_path, clock, engine)
    service.tick(clock.advance(5))
    ids = [service.write_usage(_usage(number)) for number in range(3)]
    taking = engine.ingest

    def away(name, events, *args, **kwargs):
        raise EngineError("the engine is away", status=503)

    engine.ingest = away
    service.stop()
    engine.ingest = taking
    assert Outbox(store).backlog(KEPT_TOPIC + "usage") == 1
    store.close()
    return ids


def test_a_kept_message_a_server_sent_and_did_not_remove_is_written_once(tmp_path):
    """The server that ran next wrote the message to its index and was killed before
    it removed the message from the store. On an engine that names no request there
    is no record of that write; the one after it looks in the index."""
    clock, engine = Clock(), FakeEngine()
    ids = _stopped_with_the_engine_away(tmp_path, clock, engine)

    store, second = _server(tmp_path, clock, engine)

    def gone(seqs):
        raise Killed()

    second.kept.ack = gone
    with pytest.raises(Killed):
        second.tick(clock.advance(5))
    store.close()
    assert _copies(engine, "usage", "_id") == dict((one, 1) for one in ids)

    store, third = _server(tmp_path, clock, engine)
    assert third.tick(clock.advance(5))["restored"] == 3
    assert Outbox(store).backlog(KEPT_TOPIC + "usage") == 0
    assert _copies(engine, "usage", "_id") == dict((one, 1) for one in ids)
    asked = [ids_ for ids_, _start, _end in _questions(engine)]
    assert sorted(asked[-1]) == sorted(ids)
    store.close()


def test_control_a_kept_message_nobody_sent_is_written_once(tmp_path):
    clock, engine = Clock(), FakeEngine()
    ids = _stopped_with_the_engine_away(tmp_path, clock, engine)
    store, second = _server(tmp_path, clock, engine)
    assert second.tick(clock.advance(5))["restored"] == 3
    assert _copies(engine, "usage", "_id") == dict((one, 1) for one in ids)
    store.close()


# -- the store ------------------------------------------------------------------------------

def test_the_store_says_which_waiting_event_was_written_last(tmp_path):
    clock = Clock()
    store = Store(str(tmp_path / "trailgrep.db"), secret_key=KEY, clock=clock)
    assert store.last_audit_id() is None
    _record(store, clock, 3, "auth.login")
    waiting = [event["id"] for event in store.drain_audit(10)]
    assert store.last_audit_id() == waiting[-1]
    store.ack_audit(waiting[1:])
    assert store.last_audit_id() == waiting[0]
    store.ack_audit(waiting)
    assert store.last_audit_id() is None
    _record(store, clock, 1, "role.update")
    assert store.last_audit_id() > waiting[-1], "an outbox id is not given a second time"
    store.close()


def test_the_time_range_of_a_search_for_events():
    assert shapes.time_span(["2026-12-24T10:05:01.123Z", "2026-12-24T10:05:07.900Z"]) == (
        int(T0), int(T0) + 9)
    assert shapes.time_span([]) is None and shapes.time_span(["no time"]) is None
    assert shapes.time_span(["1969-12-31T23:59:59Z"]) is None
    assert shapes.own_time({"_time": "2026-12-24T10:05:01.123456Z"}, T0)
    assert not shapes.own_time({}, T0) and not shapes.own_time({"_time": "-5m"}, T0)
    assert not shapes.own_time({"time": "no time"}, T0)
