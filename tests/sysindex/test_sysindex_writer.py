"""Buffering, flushing, retry and drop accounting of the built-in index writer."""

import pytest

from trailgrep.engine import EngineError
from trailgrep.sysindex import Writer, stable_id
from trailgrep.sysindex.events import finish, usage_event

from sysindex_testlib import T0, Clock, FlakyEngine, usage


def _doc(n, **extra):
    return finish(usage_event(usage(n, **extra), T0, "key-%d" % n), T0)


def _writer(engine, **options):
    return Writer(engine, now=Clock(), **options)


def test_events_wait_in_the_buffer_until_flush():
    engine = FlakyEngine()
    writer = _writer(engine)
    for n in range(3):
        assert writer.add("usage", _doc(n)) is True
    assert engine.ingest_calls == 0 and writer.buffered("usage") == 3
    assert writer.flush() is True
    assert writer.buffered() == 0
    assert [event["amount"] for event in engine.events("usage")] == [1000, 1001, 1002]
    stats = writer.stats()
    assert stats["written"] == 3 and stats["accepted"] == 3 and stats["dropped"] == 0


def test_a_large_buffer_is_sent_without_waiting_for_a_tick():
    engine = FlakyEngine()
    writer = _writer(engine, flush_events=4)
    for n in range(3):
        writer.add("usage", _doc(n))
    assert engine.ingest_calls == 0
    writer.add("usage", _doc(3))
    assert engine.batches == [("usage", 4)] and writer.buffered() == 0


def test_a_buffer_large_in_bytes_is_sent_too():
    engine = FlakyEngine()
    writer = _writer(engine, flush_bytes=600)
    writer.add("usage", _doc(0))
    assert engine.ingest_calls == 0
    writer.add("usage", _doc(1, note="x" * 600))
    assert len(engine.events("usage")) == 2


def test_flush_sends_batches_of_bounded_size():
    engine = FlakyEngine()
    writer = _writer(engine, flush_events=1000, batch_events=3)
    for n in range(8):
        writer.add("usage", _doc(n))
    writer.flush()
    assert engine.batches == [("usage", 3), ("usage", 3), ("usage", 2)]


def test_engine_failure_keeps_events_in_order_and_retries():
    engine = FlakyEngine()
    engine.down = True
    logged = []
    writer = Writer(engine, now=Clock(), log=logged.append, flush_events=2)
    for n in range(5):
        writer.add("usage", _doc(n))
    # the first size-triggered send failed; after that the writer waits for a flush
    assert engine.ingest_calls == 1 and writer.buffered("usage") == 5
    assert writer.flush() is False
    assert writer.buffered("usage") == 5 and engine.events("usage") == []
    stats = writer.stats()["indexes"]["usage"]
    assert stats["failing"] is True and stats["failures"] == 2 and stats["dropped"] == 0
    assert "cannot reach the engine" in stats["last_error"]

    engine.down = False
    assert writer.flush() is True
    assert [event["amount"] for event in engine.events("usage")] == [1000, 1001, 1002, 1003, 1004]
    stats = writer.stats()["indexes"]["usage"]
    assert stats["failing"] is False and stats["written"] == 5 and stats["buffered"] == 0
    assert len(logged) == 2 and "failing" in logged[0] and "work again" in logged[1]


def test_a_full_buffer_drops_the_oldest_and_counts_them():
    engine = FlakyEngine()
    engine.down = True
    writer = _writer(engine, max_events=3, flush_events=100)
    for n in range(5):
        writer.add("usage", _doc(n, time="2026-12-24T10:0%d:00Z" % n))
    assert writer.buffered("usage") == 3
    stats = writer.stats()
    assert stats["dropped"] == 2 and stats["indexes"]["usage"]["unreported_dropped"] == 2
    pending = writer.take_unreported()
    assert pending == {"usage": {"dropped": 2, "rejected": 0,
                                 "oldest": "2026-12-24T10:00:00.000Z",
                                 "newest": "2026-12-24T10:01:00.000Z"}}
    # taking does not clear; marking does
    assert writer.take_unreported() == pending
    writer.mark_reported("usage", pending["usage"])
    assert writer.take_unreported() == {}
    assert writer.stats()["dropped"] == 2  # the total stays

    engine.down = False
    writer.flush()
    assert [event["amount"] for event in engine.events("usage")] == [1002, 1003, 1004]


def test_the_byte_limit_bounds_the_buffer_too():
    engine = FlakyEngine()
    engine.down = True
    writer = _writer(engine, max_bytes=2000, flush_events=100, flush_bytes=10 ** 9)
    for n in range(20):
        writer.add("usage", _doc(n))
    stats = writer.stats()["indexes"]["usage"]
    assert stats["buffered_bytes"] <= 2000 and stats["dropped"] > 0
    assert stats["buffered"] + stats["dropped"] == 20


def test_failed_batch_goes_back_and_is_then_bounded():
    engine = FlakyEngine()
    writer = _writer(engine, max_events=4, flush_events=100)
    for n in range(4):
        writer.add("usage", _doc(n))
    engine.down = True
    assert writer.flush() is False
    assert writer.buffered("usage") == 4 and writer.stats()["dropped"] == 0
    writer.add("usage", _doc(4))
    assert writer.buffered("usage") == 4 and writer.stats()["dropped"] == 1
    engine.down = False
    writer.flush()
    assert [event["amount"] for event in engine.events("usage")] == [1001, 1002, 1003, 1004]


def test_stable_ids_stop_a_repeat_from_being_written_twice():
    engine = FlakyEngine()
    writer = _writer(engine)
    first = _doc(1)
    again = _doc(1)
    assert first["_id"] == again["_id"] == stable_id("usage", "key-1")
    assert len(first["_id"]) == 16 and int(first["_id"], 16) >= 0
    assert writer.add("usage", first) is True
    assert writer.add("usage", again) is False       # still buffered
    writer.flush()
    assert writer.add("usage", _doc(1)) is False      # already written
    writer.flush()
    assert len(engine.events("usage")) == 1
    assert writer.stats()["duplicates"] == 2
    assert writer.seen("usage", first["_id"]) and not writer.seen("usage", "0" * 16)


def test_a_retry_after_failure_writes_each_event_once():
    engine = FlakyEngine()
    writer = _writer(engine, flush_events=100)
    for n in range(3):
        writer.add("usage", _doc(n))
    engine.down = True
    for _ in range(3):
        assert writer.flush() is False
    engine.down = False
    assert writer.flush() is True and writer.flush() is True
    ids = [event["_id"] for event in engine.events("usage")]
    assert len(ids) == 3 and len(set(ids)) == 3


class Unsure(FlakyEngine):
    """An engine that stores the first batch and then says that it does not know
    whether it did (`EngineError.unknown`). Asked (`resolve`), it says `verdict`."""

    def __init__(self, verdict, accepted=None):
        FlakyEngine.__init__(self)
        self.verdict = verdict
        self.accepted = accepted
        self.asked = []

    def ingest(self, name, events, commit="auto", retries=60):
        reply = FlakyEngine.ingest(self, name, events, commit, retries)
        if self.ingest_calls > 1:
            return reply
        err = EngineError("stored, but the index could not be looked at", status=503)
        err.unknown = True
        err.pending = {"kind": "index", "segments": ["s1"], "rejected": 0,
                       "accepted": len(events) if self.accepted is None else self.accepted}
        raise err

    def resolve(self, name, pending):
        self.asked.append((name, pending["kind"]))
        if isinstance(self.verdict, Exception):
            raise self.verdict
        return self.verdict


def test_a_batch_the_engine_cannot_tell_of_is_asked_about_before_it_is_sent_again():
    """The built-in engine can fail after it stored a batch, not knowing whether the
    events are searchable. The writer asks it once what became of them: stored, the
    batch counts as written and is not sent a second time."""
    engine = Unsure(True)
    writer = _writer(engine, flush_events=100)
    for n in range(3):
        writer.add("usage", _doc(n))
    assert writer.flush() is True and writer.buffered() == 0
    assert engine.asked == [("usage", "index")] and engine.ingest_calls == 1
    assert writer.flush() is True and engine.ingest_calls == 1
    assert len(engine.events("usage")) == 3
    counters = writer.stats()["indexes"]["usage"]
    assert (counters["written"], counters["failures"]) == (3, 0)


@pytest.mark.parametrize("verdict, accepted", [
    (False, None), (None, None), (EngineError("still away"), None), (True, 2)])
def test_a_batch_that_is_not_known_to_be_stored_is_kept_and_sent_again(verdict, accepted):
    """Not stored, still not known, an engine that fails when asked, and one that says
    it took fewer events than were sent: each is a failure like any other. The batch
    stays in the buffer and the next flush sends it."""
    engine = Unsure(verdict, accepted)
    writer = _writer(engine, flush_events=100)
    for n in range(3):
        writer.add("usage", _doc(n))
    assert writer.flush() is False and writer.buffered("usage") == 3
    assert engine.asked == [("usage", "index")]
    assert writer.stats()["indexes"]["usage"]["failures"] == 1
    assert writer.flush() is True and engine.ingest_calls == 2


def test_send_writes_without_buffering_and_skips_what_was_written():
    engine = FlakyEngine()
    writer = _writer(engine, batch_events=2)
    docs = [_doc(n) for n in range(5)]
    engine.down = True
    assert writer.send("audit", docs) is False
    assert writer.buffered() == 0 and engine.events("audit") == []
    engine.down = False
    assert writer.send("audit", docs) is True
    assert engine.batches == [("audit", 2), ("audit", 2), ("audit", 1)]
    assert writer.send("audit", docs) is True          # nothing new: no engine call
    assert len(engine.events("audit")) == 5 and len(engine.batches) == 3


def test_events_refused_by_the_engine_are_counted_not_retried():
    engine = FlakyEngine()
    writer = _writer(engine)
    bad = _doc(0)
    bad["_time"] = "not a time"
    writer.add("usage", bad)
    writer.add("usage", _doc(1))
    assert writer.flush() is True
    stats = writer.stats()["indexes"]["usage"]
    assert stats["rejected"] == 1 and stats["written"] == 1 and stats["buffered"] == 0
    assert writer.take_unreported()["usage"]["rejected"] == 1


def test_the_memory_of_written_ids_is_bounded():
    engine = FlakyEngine()
    writer = _writer(engine, recent_ids=3)
    for n in range(10):
        writer.add("usage", _doc(n))
    writer.flush()
    assert not writer.seen("usage", _doc(0)["_id"])
    assert writer.seen("usage", _doc(9)["_id"])
