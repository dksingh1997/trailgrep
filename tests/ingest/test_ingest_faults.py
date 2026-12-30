"""What the ingest runner does when the engine fails, or answers less than it was asked,
and when an object is not the one that was listed any more.

Each test says what must never happen. They came out of reviews of failure modes:
an object was recorded as done on the word of an answer that did not account for its
events, a request the engine had taken a part of was sent again whole, and the
content that replaced an object between its listing and its read was ingested for
the etag of the listing and then a second time for its own.
"""

import io
import logging
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "aws"))
from fakes_aws import KEYS, Clock, FakeS3, Sleeps  # noqa: E402

from trailgrep.aws.http import Response  # noqa: E402
from trailgrep.aws.s3 import S3Client  # noqa: E402
from trailgrep.engine import EngineError  # noqa: E402
from trailgrep.ingest.pipeline import (  # noqa: E402
    IndexRule,
    ObjectError,
    ObjectReplaced,
    process_object,
)
from trailgrep.ingest.runner import (  # noqa: E402
    CHANGED,
    DONE,
    FAILED,
    PARTIAL,
    IngestRunner,
    MemoryFileState,
    RunAborted,
    SqliteFileState,
    ingest_object,
)
from trailgrep.objstore import LocalStore, ObjectInfo, S3Store  # noqa: E402
from test_ingest_support import (  # noqa: E402
    RecordingEngine,
    cloudtrail_file,
    jsonl,
    sample_event,
)

STEPS = [{"type": "extract_timestamp", "fields": ["eventTime"]}]


def rule(**fields):
    values = dict(id="r1", name="Trail", index="trail", source_type="test:faults",
                  prefix="trail/", format="cloudtrail", compression="gzip", steps=STEPS)
    values.update(fields)
    return IndexRule(**values)


@pytest.fixture
def store(tmp_path):
    return LocalStore(str(tmp_path / "store"))


def put(store, name, numbers):
    store.put("trail/%s.json.gz" % name,
              cloudtrail_file([sample_event(number) for number in numbers]))


def records_of(store, state):
    return dict((info.key.split("/")[-1].split(".")[0], state.get("r1", info.key, info.etag))
                for info in store.list("trail/"))


def sequences(engine):
    return [event["sequence"] for event in engine.events()]


def aborted(runner):
    """Run once; the RunAborted it must raise."""
    with pytest.raises(RunAborted) as caught:
        runner.run_once()
    return caught.value


# ----------------------------------------------------------------------- the answer


class Answering(RecordingEngine):
    """An engine that keeps the events and answers what it is told to."""

    def __init__(self, reply):
        RecordingEngine.__init__(self)
        self.reply = reply

    def ingest(self, index, events):
        RecordingEngine.ingest(self, index, events)
        return self.reply


@pytest.mark.parametrize("reply", [
    {"ingested": 0, "rejected": 0},         # an answer that is empty
    {},
    {"ingested": 2, "rejected": 0},         # one that is short
    {"rejected": 1},
    {"ingested": 5, "rejected": 0},         # one that counts more than was sent
    {"ingested": 3, "rejected": 1},
    {"ingested": -1, "rejected": 4},        # counts that cannot be
    {"ingested": "3", "rejected": 0},
    {"ingested": True, "rejected": 2},
], ids=repr)
def test_an_answer_that_does_not_account_for_every_event_is_a_failed_request(store, reply):
    """Never: an object recorded as done, and never read again, although the engine
    did not say what became of each of its events."""
    put(store, "a", range(3))
    state = MemoryFileState()
    err = aborted(IngestRunner(store, Answering(reply), [rule()], state))
    assert "3 events" in str(err) and "EngineAnswerError" in str(err)
    assert err.totals.objects == 0 and err.totals.events == 0
    record = records_of(store, state)["a"]
    assert (record.status, record.events) == (PARTIAL, 0), "it is read again"

    # The next run, with an engine that answers for all of them, ingests them.
    engine = RecordingEngine()
    totals = IngestRunner(store, engine, [rule()], state).run_once()
    assert (totals.objects, totals.events) == (1, 3) and sequences(engine) == [0, 1, 2]
    assert records_of(store, state)["a"].status == DONE


def test_an_answer_that_accounts_for_every_event_settles_the_objects(store):
    put(store, "a", range(3))
    state = MemoryFileState()
    engine = Answering({"ingested": 2, "rejected": 1})
    totals = IngestRunner(store, engine, [rule()], state).run_once()
    assert (totals.objects, totals.events, totals.rejected) == (1, 3, 1)
    assert records_of(store, state)["a"].status == DONE


def test_a_short_answer_for_one_object_alone_leaves_it_to_be_read_again(store):
    """`ingest_object` never raises: its result must say that the object is not done."""
    put(store, "a", range(3))
    info = next(store.list("trail/"))
    result = ingest_object(store, Answering({"ingested": 0, "rejected": 0}), rule(), info)
    assert (result.status, result.events) == (PARTIAL, 0)
    assert "accounts for 0" in result.error


def test_a_short_answer_in_the_middle_of_a_large_object_keeps_what_was_accepted(store):
    """Never: the events of a request with a short answer counted as accepted."""
    put(store, "big", range(12))
    state = MemoryFileState()

    class Tiring(RecordingEngine):
        def ingest(self, index, events):
            reply = RecordingEngine.ingest(self, index, events)
            return reply if len(self.calls) < 2 else {"ingested": 1, "rejected": 0}

    aborted(IngestRunner(store, Tiring(), [rule()], state, batch_events=5))
    record = records_of(store, state)["big"]
    assert (record.status, record.events) == (PARTIAL, 5), "the first request only"


# ------------------------------------------------------- an engine that fails in part


class Partial(RecordingEngine):
    """An engine that, in its n-th call, keeps the first `take` events and then raises
    an error that says so (`accepted`), as a provider does whose later request failed."""

    def __init__(self, call, take, rejected=None, error=None):
        RecordingEngine.__init__(self)
        self.call, self.take, self.rejected, self.error = call, take, rejected, error
        self.asked = 0

    def ingest(self, index, events):
        events = list(events)
        self.asked += 1
        if self.asked != self.call:
            return RecordingEngine.ingest(self, index, events)
        self.calls.append((index, events[:self.take]))
        error = self.error or EngineError("the engine is away", status=503)
        error.accepted = self.take
        error.rejected = self.rejected
        raise error


def test_what_the_engine_took_before_it_failed_is_not_sent_twice(store):
    """Never: an event the engine has said it stored sent to it a second time."""
    put(store, "a", range(0, 4))
    put(store, "b", range(4, 8))
    put(store, "c", range(8, 12))
    state = MemoryFileState()
    engine = Partial(call=1, take=6)
    err = aborted(IngestRunner(store, engine, [rule()], state))
    assert "the engine is away" in str(err)
    assert (err.totals.objects, err.totals.events) == (1, 6)
    found = records_of(store, state)
    # Each event is counted on the object it came from, in the order they were sent.
    assert [(found[name].status, found[name].events) for name in "abc"] == [
        (DONE, 4), (PARTIAL, 2), (PARTIAL, 0)]

    totals = IngestRunner(store, engine, [rule()], state).run_once()
    assert (totals.objects, totals.events) == (2, 6)
    assert sequences(engine) == list(range(12)), "every event once, in order"
    found = records_of(store, state)
    assert [(found[name].status, found[name].events) for name in "abc"] == [(DONE, 4)] * 3


def test_a_large_object_goes_on_exactly_after_the_events_the_engine_took(store):
    """Never: a position written down that is not the number of events the engine has."""
    put(store, "big", range(12))
    state = MemoryFileState()
    engine = Partial(call=2, take=3)
    aborted(IngestRunner(store, engine, [rule()], state, batch_events=5))
    record = records_of(store, state)["big"]
    assert (record.status, record.events) == (PARTIAL, 8), "5 of the first request, then 3"
    totals = IngestRunner(store, engine, [rule()], state, batch_events=5).run_once()
    assert totals.events == 4 and sequences(engine) == list(range(12))
    assert records_of(store, state)["big"].events == 12


@pytest.mark.parametrize("take", [0, 4, 8])
def test_a_failure_is_reported_whatever_the_engine_took(store, take):
    """Never: a failure of the engine that the run does not report, also when the
    engine took every event of the request before it failed."""
    put(store, "a", range(0, 4))
    put(store, "b", range(4, 8))
    state = MemoryFileState()
    engine = Partial(call=1, take=take)
    err = aborted(IngestRunner(store, engine, [rule()], state))
    assert "the engine is away" in str(err) and err.totals.events == take
    totals = IngestRunner(store, engine, [rule()], state).run_once()
    assert totals.events == 8 - take
    assert sequences(engine) == list(range(8))
    assert all(record.status == DONE and record.events == 4
               for record in records_of(store, state).values())


def test_the_events_the_engine_rejected_before_it_failed_are_counted(store):
    put(store, "a", range(0, 4))
    put(store, "b", range(4, 8))
    state = MemoryFileState()
    err = aborted(IngestRunner(store, Partial(call=1, take=6, rejected=2), [rule()], state))
    assert err.totals.rejected == 2
    assert sum(record.rejected for record in records_of(store, state).values()) == 2


@pytest.mark.parametrize("accepted", [None, -1, 9, True, "4", 2.0])
def test_an_error_that_says_what_cannot_be_settles_nothing(store, accepted):
    """Never: progress written down on the word of an error that does not make sense.
    The events are sent again: twice at the worst, never lost."""
    put(store, "a", range(0, 4))
    put(store, "b", range(4, 8))
    state = MemoryFileState()

    class Odd(RecordingEngine):
        def ingest(self, index, events):
            error = EngineError("the engine is away", status=503)
            error.accepted = accepted
            raise error

    err = aborted(IngestRunner(store, Odd(), [rule()], state))
    assert err.totals.events == 0
    assert [(record.status, record.events) for record in records_of(store, state).values()] \
        == [(PARTIAL, 0)] * 2


def test_an_error_of_any_kind_can_say_what_was_taken(store):
    """A provider of one's own may raise its own error: `accepted` is read from any."""
    put(store, "a", range(0, 4))
    state = MemoryFileState()
    engine = Partial(call=1, take=3, error=ConnectionError("cut off"))
    aborted(IngestRunner(store, engine, [rule()], state))
    assert records_of(store, state)["a"].events == 3
    IngestRunner(store, engine, [rule()], state).run_once()
    assert sequences(engine) == [0, 1, 2, 3]


def test_the_error_of_an_engine_says_nothing_of_what_was_taken_unless_it_is_set():
    error = EngineError("the engine is away", status=503)
    assert error.accepted is None and error.rejected is None
    assert EngineError.accepted is None and EngineError.rejected is None
    error.accepted, error.rejected = 3, 1
    assert (error.accepted, error.rejected, error.status) == (3, 1, 503)


# --------------------------------------------------------------- an engine under load


@pytest.mark.parametrize("status", [429, 503, None])
def test_an_engine_that_refuses_once_is_asked_again_by_the_next_run(store, status):
    """Never: an object recorded as done, or its events counted as rejected, because
    the engine was busy when they were sent."""
    put(store, "a", range(0, 2))
    put(store, "b", range(2, 6))
    state = MemoryFileState()

    class Busy(RecordingEngine):
        refused = 0

        def ingest(self, index, events):
            if not self.refused:
                self.refused += 1
                raise EngineError("the engine is busy", status=status)
            return RecordingEngine.ingest(self, index, events)

    engine = Busy()
    runner = IngestRunner(store, engine, [rule()], state)
    err = aborted(runner)
    assert "the engine is busy" in str(err)
    assert (err.totals.objects, err.totals.events, err.totals.rejected) == (0, 0, 0)
    assert [(record.status, record.events) for record in records_of(store, state).values()] \
        == [(PARTIAL, 0)] * 2
    totals = runner.run_once()
    assert (totals.objects, totals.events, totals.rejected) == (2, 6, 0)
    assert sequences(engine) == list(range(6))


# ------------------------------------------------------------ whose events were rejected


def test_no_object_is_said_to_have_more_events_rejected_than_it_sent(store):
    """The engine says how many events of a request it rejected, not which. Never: an
    object that carries more rejected events than it had in the request."""
    put(store, "a", range(0, 2))
    put(store, "b", range(2, 4))
    put(store, "c", range(4, 6))
    state = MemoryFileState()
    totals = IngestRunner(store, Answering({"ingested": 1, "rejected": 5}), [rule()],
                          state).run_once()
    assert totals.rejected == 5
    found = records_of(store, state)
    assert [found[name].rejected for name in "abc"] == [2, 2, 1]


# ------------------------------------------- an object that changed after it was listed
#
# Second review, item 6: the runner wrote down the etag of the listing and opened the
# object by its key alone.


def trail(numbers):
    return cloudtrail_file([sample_event(number) for number in numbers])


def stored(engine):
    """The `sequence` of every event the engine holds, sorted: one twice is an event
    that was stored twice."""
    return sorted(sequences(engine))


class Replacing(LocalStore):
    """A folder in which objects are replaced right after they were listed: the
    listing still says what they were."""

    def __init__(self, root):
        LocalStore.__init__(self, root)
        self.after_listing = {}

    def list(self, prefix=""):
        for info in LocalStore.list(self, prefix):
            data = self.after_listing.pop(info.key, None)
            if data is not None:
                self.put(info.key, data)
            yield info


class Wrapped(object):
    """A store that cannot hold a read to a listing: an `open` of its own, and every
    other name handed on to the store it wraps, the way a wrapper around a store or
    the store of a plugin is made."""

    def __init__(self, store):
        self._store = store

    def __getattr__(self, name):
        return getattr(self._store, name)

    def open(self, key):
        return self._store.open(key)


def s3_store():
    server = FakeS3()
    client = S3Client(region="us-east-1", credentials=KEYS, transport=server, sleep=Sleeps(),
                      clock=Clock())
    return S3Store("my-bucket", client=client), server


@pytest.fixture(params=["a folder", "s3", "a store that cannot hold the read"])
def any_store(request, store):
    if request.param == "s3":
        return s3_store()[0]
    return Wrapped(store) if request.param.startswith("a store") else store


def test_an_object_replaced_between_its_listing_and_its_read_is_stored_once(store, caplog):
    """Never: the content that replaced an object is ingested for the etag of the
    listing, and a second time when the next listing shows it under its own etag."""
    put(store, "a", range(3))
    put(store, "b", range(100, 103))
    old = next(store.list("trail/a")).etag
    replacing = Replacing(store.root)
    replacing.after_listing["trail/a.json.gz"] = trail(range(10, 15))
    engine, state = RecordingEngine(), MemoryFileState()

    with caplog.at_level(logging.WARNING, logger="trailgrep.ingest.runner"):
        totals = IngestRunner(replacing, engine, [rule()], state).run_once()  # no RunAborted
    assert stored(engine) == [100, 101, 102], "nothing of the object that changed"
    assert state.get("r1", "trail/a.json.gz", old) is None, "nothing is written down for it"
    found = records_of(store, state)
    assert found["a"] is None and found["b"].status == DONE
    assert (totals.objects, totals.events, totals.failed, totals.changed) == (1, 3, 0, 1)
    assert "trail/a.json.gz changed after it was listed" in caplog.text

    # The next listing shows the object as what it is now.
    totals = IngestRunner(store, engine, [rule()], state).run_once()
    assert stored(engine) == [10, 11, 12, 13, 14, 100, 101, 102], "every event once"
    assert (totals.objects, totals.events, totals.changed) == (1, 5, 0)
    assert records_of(store, state)["a"].status == DONE


def test_an_announced_object_that_was_replaced_since_is_not_read_as_announced(any_store):
    """Never, with any kind of store: an object is ingested for an etag it does not
    have any more. Its announcement needs no more work: what the object is now is
    announced by itself."""
    store = any_store
    store.put("trail/a.json.gz", trail(range(3)))
    store.put("trail/b.json.gz", trail(range(100, 103)))
    notes = list(store.list("trail/"))
    store.put("trail/a.json.gz", trail(range(10, 15)))      # after it was announced
    engine, state, acked = RecordingEngine(), MemoryFileState(), []
    changed = []
    runner = IngestRunner(store, engine, [rule()], state)
    runner.on_changed = changed.append
    runner.on_object = lambda result: acked.append(("recorded", result.key))

    totals = runner.watch(iter(notes), ack=acked.append)
    assert stored(engine) == [100, 101, 102]
    assert state.get("r1", "trail/a.json.gz", notes[0].etag) is None
    assert acked == [notes[0], ("recorded", "trail/b.json.gz"), notes[1]]
    assert (totals.objects, totals.events, totals.failed, totals.changed) == (1, 3, 0, 1)
    assert [(result.key, result.etag, result.status, result.events) for result in changed] \
        == [("trail/a.json.gz", notes[0].etag, CHANGED, 0)]

    totals = IngestRunner(store, engine, [rule()], state).run_once()
    assert stored(engine) == [10, 11, 12, 13, 14, 100, 101, 102], "every event once"
    assert (totals.objects, totals.events) == (1, 5)


def test_an_object_that_shares_a_request_is_taken_out_of_it_alone(store):
    """A store that cannot hold the read is asked after the read. Never: the events of
    the object that changed stay in the request they waited in, or those of the
    objects before and after it are lost with them."""
    for name, numbers in (("a", range(3)), ("b", range(100, 103)), ("c", range(200, 203))):
        put(store, name, numbers)
    notes = list(store.list("trail/"))
    put(store, "b", range(10, 15))
    engine, state = RecordingEngine(), MemoryFileState()
    totals = IngestRunner(Wrapped(store), engine, [rule()], state).watch(iter(notes))
    assert stored(engine) == [0, 1, 2, 200, 201, 202]
    assert [len(batch) for _, batch in engine.calls] == [6], "one request, without it"
    assert (totals.objects, totals.events, totals.changed) == (2, 6, 1)
    found = records_of(store, state)
    assert (found["a"].status, found["b"], found["c"].status) == (DONE, None, DONE)


def test_an_object_that_is_gone_after_it_was_read_is_done_all_the_same(any_store):
    """Never: an object that was read to its end is left out because it is not listed
    any more. What was read of it is all there is."""
    store = any_store
    store.put("trail/a.json.gz", trail(range(3)))
    note = next(store.list("trail/"))
    engine, state = RecordingEngine(), MemoryFileState()
    runner = IngestRunner(store, engine, [rule()], state,
                          on_event=lambda event: store.delete("trail/a.json.gz"))
    totals = runner.watch(iter([note]))
    assert (totals.objects, totals.events, totals.failed) == (1, 3, 0)
    assert stored(engine) == [0, 1, 2]
    assert state.get("r1", note.key, note.etag).status == DONE


def test_a_file_that_is_written_to_while_it_is_read_is_not_read_on(store):
    """Never: bytes of a file that were read after it was written to are ingested for
    the etag of the listing. What was read before that is of the listed file; nothing
    is written down, and the next run reads the file as what it is then."""
    lines = rule(format="jsonl", compression="none")
    path = os.path.join(store.root, "trail", "big.jsonl")
    store.put("trail/big.jsonl", jsonl([sample_event(number) for number in range(4000)]))
    old = next(store.list("trail/")).etag
    engine, state = RecordingEngine(), MemoryFileState()

    def write_to_it(event):
        if event["sequence"] == 10:
            with open(path, "ab") as handle:
                handle.write(jsonl([sample_event(4000)]))

    runner = IngestRunner(store, engine, [lines], state, on_event=write_to_it,
                          batch_events=100)
    totals = runner.run_once()
    before = sequences(engine)
    assert before == list(range(len(before))) and 0 < len(before) < 4000
    assert len(before) % 100 == 0, "what waited for a request was taken out of it"
    assert state.get("r1", "trail/big.jsonl", old) is None
    assert records_of(store, state) == {"big": None}
    assert (totals.objects, totals.failed, totals.changed) == (0, 0, 1)
    assert totals.events == len(before)

    totals = IngestRunner(store, engine, [lines], state, batch_events=100).run_once()
    assert sequences(engine).count(4000) == 1, "what was written to it is stored once"
    assert (totals.objects, totals.events, totals.changed) == (1, 4001, 0)
    # The file is another object now. What the first run had sent of the listed one
    # is in the index as well: a file that changes is read from its start.
    assert len(sequences(engine)) == len(before) + 4001


def test_an_object_that_went_on_from_where_it_stopped_is_not_gone_on_with_as_another(store):
    """Never: a later attempt goes on, after the events an earlier one sent, in the
    content that replaced the object."""
    put(store, "a", range(8))
    note = next(store.list("trail/"))
    state = MemoryFileState()
    err = aborted(IngestRunner(store, RecordingEngine(fail_after=4), [rule()], state,
                               batch_events=4))
    assert err.totals.events == 4
    assert state.get("r1", note.key, note.etag).status == PARTIAL
    put(store, "a", range(50, 61))
    engine = RecordingEngine()
    totals = IngestRunner(store, engine, [rule()], state, batch_events=4).watch(iter([note]))
    assert stored(engine) == [], "nothing of the content that replaced it"
    assert (totals.events, totals.changed) == (0, 1)
    record = state.get("r1", note.key, note.etag)
    assert (record.status, record.events) == (PARTIAL, 4), "what was written down stays"
    totals = IngestRunner(store, engine, [rule()], state).run_once()
    assert totals.events == 11 and stored(engine) == list(range(50, 61))


class Dropping(io.RawIOBase):
    """A body whose connection closes after `good` bytes."""

    def __init__(self, data, good):
        io.RawIOBase.__init__(self)
        self.data, self.good, self.sent = data, good, 0

    def read(self, size=-1):
        piece = self.data[self.sent:min(self.good, self.sent + (size if size > 0 else self.good))]
        self.sent += len(piece)
        return piece


def test_a_body_that_cannot_go_on_with_the_listed_object_is_not_a_failed_read():
    """A body that broke off asks for its rest with the etag of the listing. Never:
    it goes on with another object, and never is the refusal counted as a file that
    could not be read: the object is another one, and is read at the next listing."""
    lines = rule(format="jsonl", compression="none")
    store, server = s3_store()
    data = jsonl([sample_event(number) for number in range(40)])
    store.put("trail/a.jsonl", data)
    note = next(store.list("trail/"))
    server.failures.append(Response(
        200, {"content-length": str(len(data)), "etag": '"%s"' % note.etag},
        stream=Dropping(data, len(data) // 2)))
    server.objects[("my-bucket", "trail/a.jsonl")] = jsonl(
        [sample_event(number) for number in range(50, 61)])       # while it is read
    engine, state = RecordingEngine(), MemoryFileState()
    totals = IngestRunner(store, engine, [lines], state).watch(iter([note]))
    resume = server.requests[-1]
    assert resume.headers["If-Match"] == '"%s"' % note.etag and "Range" in resume.headers
    assert stored(engine) == [] and state.get("r1", note.key, note.etag) is None
    assert (totals.objects, totals.failed, totals.changed) == (0, 0, 1)
    totals = IngestRunner(store, engine, [lines], state).run_once()
    assert totals.events == 11 and stored(engine) == list(range(50, 61))


def test_reading_one_object_says_that_it_changed(store):
    """`process_object` and `ingest_object`, which read one object for a caller that
    keeps its own records: they say that the object changed, and are not to be
    taken for an object that could not be read, or for one that is done."""
    put(store, "a", range(3))
    note = next(store.list("trail/"))
    put(store, "a", range(10, 15))
    with pytest.raises(ObjectReplaced, match="changed after it was listed") as caught:
        list(process_object(store, note, rule()))
    assert isinstance(caught.value, ObjectError)
    with pytest.raises(ObjectReplaced):
        list(process_object(Wrapped(store), note, rule()))
    engine = RecordingEngine()
    result = ingest_object(store, engine, rule(), note)
    assert (result.status, result.events, engine.count()) == (CHANGED, 0, 0)
    assert result.status not in (DONE, FAILED, PARTIAL)
    # An object that is as it was listed is read as before, by either kind of store.
    now = next(store.list("trail/"))
    assert len(list(process_object(store, now, rule()))) == 5
    assert len(list(process_object(Wrapped(store), now, rule()))) == 5


def test_a_caller_that_names_a_file_itself_reads_it_as_before(store):
    """Never: a caller that describes a file of a folder itself, with an etag that
    no listing gave (the replay of the recall benchmark does), is told that the
    file changed, and gets no events."""
    put(store, "a", range(3))
    found = next(store.list("trail/"))
    for made_up in ("%x" % (found.size,), "etag"):
        info = ObjectInfo(key=found.key, size=found.size, etag=made_up,
                          last_modified=found.last_modified)
        assert len(list(process_object(store, info, rule()))) == 3
        engine = RecordingEngine()
        result = ingest_object(store, engine, rule(), info)
        assert (result.status, engine.count()) == (DONE, 3)



# ------------------------------------------- an engine that does not know what it took


class Unsure(RecordingEngine):
    """An engine whose n-th call fails without knowing whether its events are stored
    (`unknown` on the error), and that is asked afterwards (`resolve`). `stored`: it
    kept the first `stored` events of that call before it failed. `verdicts`: what
    `resolve` answers, one after the other, and then the last of them."""

    def __init__(self, call, stored, verdicts, rejected=0, pending=True):
        RecordingEngine.__init__(self)
        self.call, self.stored, self.verdicts = call, stored, list(verdicts)
        self.rejected, self.pending = rejected, pending
        self.asked, self.resolved = 0, []

    def ingest(self, index, events):
        events = list(events)
        self.asked += 1
        if self.asked != self.call:
            return RecordingEngine.ingest(self, index, events)
        if self.stored:
            self.calls.append((index, events[:self.stored]))
        error = EngineError("the store did not say whether the events arrived", status=503)
        error.unknown, error.accepted, error.rejected = True, 0, 0
        if self.pending:
            error.pending = {"index": index, "kind": "test", "accepted": self.stored,
                             "rejected": self.rejected}
        raise error

    def resolve(self, index, pending):
        self.resolved.append((index, dict(pending)))
        return self.verdicts.pop(0) if len(self.verdicts) > 1 else self.verdicts[0]


@pytest.fixture
def no_pause(monkeypatch):
    from trailgrep.ingest import runner
    monkeypatch.setattr(runner, "_RESOLVE_PAUSE", 0.0)
    monkeypatch.setattr(runner, "_RESOLVE_LONGEST", 0.0)


def test_events_the_engine_was_unsure_of_and_has_are_not_sent_again(store, no_pause):
    """Never: events sent a second time before the engine was asked what became of
    the first sending. It did not know, is asked, and says they are stored: the run
    goes on as if the request had been answered."""
    put(store, "a", range(0, 4))
    put(store, "b", range(4, 8))
    state = MemoryFileState()
    engine = Unsure(call=1, stored=8, verdicts=[None, None, True])
    totals = IngestRunner(store, engine, [rule()], state).run_once()
    assert (totals.objects, totals.events) == (2, 8)
    assert sequences(engine) == list(range(8)), "every event once"
    assert len(engine.resolved) == 3 and engine.resolved[0][0] == "trail"
    assert all(record.status == DONE for record in records_of(store, state).values())
    assert IngestRunner(store, engine, [rule()], state).run_once().events == 0


def test_events_the_engine_was_unsure_of_and_has_not_are_sent_again(store, no_pause):
    put(store, "a", range(0, 4))
    state = MemoryFileState()
    engine = Unsure(call=1, stored=0, verdicts=[False])
    err = aborted(IngestRunner(store, engine, [rule()], state))
    assert "did not say" in str(err) and err.totals.events == 0
    assert records_of(store, state)["a"].status == PARTIAL
    assert IngestRunner(store, engine, [rule()], state).run_once().events == 4
    assert sequences(engine) == list(range(4)) and len(engine.resolved) == 1


def test_a_part_of_a_request_the_engine_has_after_all_is_counted(store, no_pause):
    """The engine was unsure of one segment in the middle of a call: the events up to
    it are stored, the ones after it were never written. The next run goes on after
    the stored ones."""
    put(store, "a", range(0, 4))
    put(store, "b", range(4, 8))
    state = MemoryFileState()
    engine = Unsure(call=1, stored=6, verdicts=[True], rejected=1)
    err = aborted(IngestRunner(store, engine, [rule()], state))
    assert (err.totals.events, err.totals.rejected) == (6, 1)
    found = records_of(store, state)
    assert [(found[name].status, found[name].events) for name in "ab"] == [(DONE, 4),
                                                                           (PARTIAL, 2)]
    assert IngestRunner(store, engine, [rule()], state).run_once().events == 2
    assert sequences(engine) == list(range(8))


def test_an_engine_that_stays_unsure_is_asked_for_a_while_and_then_no_more(store, no_pause,
                                                                           caplog):
    put(store, "a", range(0, 4))
    state = MemoryFileState()
    engine = Unsure(call=1, stored=4, verdicts=[None])
    runner = IngestRunner(store, engine, [rule()], state)
    batcher_seconds = []
    from trailgrep.ingest import runner as module
    real = module._Batcher

    def quick(*args, **kwargs):
        made = real(*args, **kwargs)
        batcher_seconds.append(made.resolve_seconds)
        made.resolve_seconds = 0.0
        return made

    module._Batcher = quick
    try:
        with caplog.at_level("WARNING"):
            aborted(runner)
    finally:
        module._Batcher = real
    assert batcher_seconds == [module.RESOLVE_SECONDS] and module.RESOLVE_SECONDS == 300.0
    assert len(engine.resolved) == 1 and "could not confirm" in caplog.text
    # It cannot be resolved on the next run either: do not resend the batch.
    aborted(IngestRunner(store, engine, [rule()], state))
    assert sequences(engine) == [0, 1, 2, 3] and engine.asked == 1
    engine.verdicts = [True]
    IngestRunner(store, engine, [rule()], state).run_once()
    assert sequences(engine) == [0, 1, 2, 3] and engine.asked == 1
    assert records_of(store, state)["a"].pending is None


@pytest.mark.parametrize("engine", [
    Unsure(call=1, stored=0, verdicts=[True], pending=False),    # nothing to ask with
    Partial(call=1, take=0),                                     # an error that knows
])
def test_an_engine_that_cannot_be_asked_is_handled_as_before(store, engine):
    put(store, "a", range(0, 4))
    state = MemoryFileState()
    aborted(IngestRunner(store, engine, [rule()], state))
    assert getattr(engine, "resolved", []) == []
    assert IngestRunner(store, engine, [rule()], state).run_once().events == 4


def test_an_answer_that_counts_more_than_was_sent_settles_nothing(store, no_pause):
    put(store, "a", range(0, 4))
    state = MemoryFileState()
    engine = Unsure(call=1, stored=0, verdicts=[True])

    def ingest(index, events, real=engine.ingest):
        try:
            return real(index, events)
        except EngineError as err:
            if err.pending:
                err.pending["accepted"] = 99
            raise

    engine.ingest = ingest
    aborted(IngestRunner(store, engine, [rule()], state))
    assert records_of(store, state)["a"].events == 0


def metered(engine):
    """The engine behind the price meter of a connection, and what the meter was told:
    `(events, rejected)` of each request it counts."""
    from trailgrep.connections.metering import MeteredEngine
    told = []
    return MeteredEngine(engine, lambda batch: told.append((batch.events, batch.rejected))), told


def test_events_the_engine_has_after_all_are_metered_once(store, no_pause):
    """The meter counts a request when the engine accepts it, and nothing for one that
    fails. A request the engine could not tell of and then says is stored is not sent
    again, so it is counted when the engine says so: once, with its bytes."""
    put(store, "a", range(0, 4))
    put(store, "b", range(4, 8))
    state = MemoryFileState()
    inner = Unsure(call=1, stored=8, verdicts=[None, True])
    engine, told = metered(inner)
    assert IngestRunner(store, engine, [rule()], state).run_once().events == 8
    assert told == [(8, 0)] and sequences(inner) == list(range(8))
    assert len(inner.resolved) == 2


def test_events_the_engine_has_not_are_metered_when_they_are_sent_again(store, no_pause):
    put(store, "a", range(0, 4))
    state = MemoryFileState()
    inner = Unsure(call=1, stored=0, verdicts=[False])
    engine, told = metered(inner)
    aborted(IngestRunner(store, engine, [rule()], state))
    assert told == [], "not stored: nothing is counted for the request that failed"
    assert IngestRunner(store, engine, [rule()], state).run_once().events == 4
    assert told == [(4, 0)] and sequences(inner) == list(range(4))


def test_a_part_the_engine_has_after_all_is_metered_and_the_rest_when_it_is_sent(store,
                                                                               no_pause):
    """The engine kept three events of eight, one of them rejected, and says so when
    it is asked. Those three are counted then, and the other five when they are sent."""
    put(store, "a", range(0, 8))
    state = MemoryFileState()
    inner = Unsure(call=1, stored=3, verdicts=[True], rejected=1)
    engine, told = metered(inner)
    aborted(IngestRunner(store, engine, [rule()], state))
    assert told == [(2, 1)]
    assert IngestRunner(store, engine, [rule()], state).run_once().events == 5
    assert told == [(2, 1), (5, 0)] and sequences(inner) == list(range(8))


def test_the_meter_counts_only_what_the_engine_was_asked_about():
    """An answer about a request the meter wrote nothing down for counts nothing, the
    same request asked about twice counts once, and what is remembered has an end.
    That end loses no request: what one is billed is written in what its error
    carried, which is what a file state gives back after a restart."""
    from trailgrep.connections import metering

    class Engine(object):
        def __init__(self):
            self.verdict, self.claims = True, None

        def ingest(self, name, events):
            error = EngineError("not known", status=503)
            error.unknown = True
            error.pending = {"index": name, "kind": "test", "rejected": 0, "accepted":
                             len(events) if self.claims is None else self.claims}
            raise error

        def resolve(self, name, pending):
            return self.verdict

    inner, told, void = Engine(), [], []
    # The meter also says when a part it named is not stored, so that the name can be
    # taken out (`Batch.void`): that is no count.
    engine = metering.MeteredEngine(
        inner, lambda batch: (void if batch.void else told).append(batch.events))
    events = [{"_time": "2026-12-24T10:00:0%dZ" % n, "msg": "m%d" % n} for n in range(3)]

    def failed(sent):
        with pytest.raises(EngineError) as raised:
            engine.ingest("trail", sent)
        return raised.value.pending

    pending = failed(events)
    unmarked = dict((key, value) for key, value in pending.items()
                    if key != metering.TOKEN_KEY)
    assert engine.resolve("trail", unmarked) is True and told == [], "another one"
    inner.verdict = None
    assert engine.resolve("trail", pending) is None and told == [], "not known yet"
    inner.verdict = True
    # A copy of what the error carried is the same request: a file state gives one back.
    assert engine.resolve("trail", dict(pending)) is True and told == [3]
    assert engine.resolve("trail", pending) is True and told == [3], "once"
    inner.verdict = False
    assert engine.resolve("trail", failed(events)) is False and told == [3]
    assert void == [0], "said once, as a part that is not stored, with nothing to add"
    # An error that claims more events than were sent is not kept.
    inner.verdict, inner.claims = True, 4
    assert engine.resolve("trail", failed(events)) is True and told == [3]
    inner.claims = None
    kept = [failed(events[:1]) for _ in range(metering.UNSURE_KEPT + 3)]
    assert len(engine._unsure) == metering.UNSURE_KEPT, "what is remembered has an end"
    assert engine.resolve("trail", kept[0]) is True and told == [3, 1], "not remembered"
    assert engine.resolve("trail", kept[-1]) is True and told == [3, 1, 1]
    assert engine.resolve("trail", kept[0]) is True and told == [3, 1, 1], "once"


def test_the_seconds_an_engine_is_asked_are_a_setting(monkeypatch):
    from trailgrep.ingest import runner as module
    for text, seconds in (("", 300.0), ("12.5", 12.5), ("-3", 0.0), ("1e9", 86400.0),
                          ("long", 300.0)):
        monkeypatch.setenv(module.RESOLVE_VARIABLE, text)
        assert module._resolve_seconds() == seconds


@pytest.mark.parametrize("stored", [True, False])
def test_unknown_shared_request_survives_restart_and_changed_batch_size(
        store, tmp_path, monkeypatch, stored):
    from trailgrep.ingest import runner
    monkeypatch.setattr(runner, "RESOLVE_SECONDS", 0.0)
    put(store, "a", range(4))
    put(store, "b", range(4, 8))
    path = str(tmp_path / "checkpoint.db")
    first = SqliteFileState(path)
    engine = Unsure(call=1, stored=6, verdicts=[None], rejected=1)
    aborted(IngestRunner(store, engine, [rule()], first))
    if not stored:
        engine.calls.clear()   # it was never published
    assert all(r.pending for r in records_of(store, first).values())
    first.close()
    second = SqliteFileState(path)
    engine.verdicts = [stored]
    result = IngestRunner(store, engine, [rule()], second, batch_events=1).run_once()
    assert result.events == (2 if stored else 8)
    assert sequences(engine) == list(range(8))
    found = records_of(store, second)
    assert all(r.status == DONE and not r.pending and r.events == 4 for r in found.values())
    assert sum(r.rejected for r in found.values()) == int(stored)
    second.close()


def test_process_dies_while_asking_for_receipt(store, tmp_path, monkeypatch):
    class Killed(BaseException):
        pass

    def stop(*args):
        raise Killed()

    put(store, "a", range(7))
    path = str(tmp_path / "receipt.db")
    first = SqliteFileState(path)
    engine = Unsure(call=2, stored=3, verdicts=[True])
    with monkeypatch.context() as patcher:
        patcher.setattr(engine, "resolve", stop)
        with pytest.raises(Killed):
            IngestRunner(store, engine, [rule()], first, batch_events=3).run_once()
    first.close()
    second = SqliteFileState(path)
    found = records_of(store, second)["a"]
    assert found.events == 3 and found.pending["end"] == 6
    assert IngestRunner(store, engine, [rule()], second).run_once().events == 1
    assert sequences(engine) == list(range(7))
    second.close()
