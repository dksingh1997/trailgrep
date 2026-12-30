"""A batch the engine could not tell of is not sent again on a guess.

The engine can store a request and fail before it can say so (`EngineError.unknown`).
Asked what became of it (`resolve`), it may still not know. The writer used to ask
once and then send the batch again: stored after all, the usage and audit records were
in their index twice. It now holds the batch aside, sends nothing more to that index,
and asks again before every later request.
"""

import pytest

from trailgrep.engine import EngineError
from trailgrep.sysindex import Writer
from trailgrep.sysindex.events import finish, usage_event

from sysindex_testlib import T0, Clock, FlakyEngine, usage


def _doc(n):
    return finish(usage_event(usage(n), T0, "key-%d" % n), T0)


def _amounts(engine, index):
    return [event["amount"] for event in engine.events(index)]


class Unsure(FlakyEngine):
    """An engine whose first request ends with "I do not know whether this is stored".
    It did store the first `accepted` events of it (all, when not given) unless
    `stores` is false. Asked, it answers from `verdicts`: one per question, the last
    one from then on. A verdict that is an exception is raised."""

    def __init__(self, verdicts, accepted=None, stores=True):
        FlakyEngine.__init__(self)
        self.verdicts = list(verdicts)
        self.accepted = accepted
        self.stores = stores
        self.asked = 0

    def ingest(self, name, events, commit="auto", retries=60):
        events = list(events)
        if self.ingest_calls:
            return FlakyEngine.ingest(self, name, events, commit, retries)
        took = len(events) if self.accepted is None else self.accepted
        if self.stores and took:
            FlakyEngine.ingest(self, name, events[:took], commit, retries)
        else:
            self.ingest_calls += 1
        err = EngineError("the index could not be looked at after the write", status=503)
        err.unknown = True
        err.pending = {"kind": "index", "segments": ["s1"], "rejected": 0, "accepted": took}
        raise err

    def resolve(self, name, pending):
        self.asked += 1
        verdict = self.verdicts.pop(0) if len(self.verdicts) > 1 else self.verdicts[0]
        if isinstance(verdict, Exception):
            raise verdict
        return verdict


CANNOT_SAY = [None, EngineError("still away"), "perhaps"]


@pytest.mark.parametrize("index", ["usage", "audit"])
@pytest.mark.parametrize("cannot_say", CANNOT_SAY)
def test_a_batch_the_engine_still_cannot_tell_of_is_not_sent_again(index, cannot_say):
    """Stored, and the engine cannot say so for two flushes. Nothing is sent again;
    when it can say, the three records are in the index once."""
    engine = Unsure([cannot_say, cannot_say, True])
    lines = []
    writer = Writer(engine, now=Clock(), log=lines.append, flush_events=100)
    for n in range(3):
        writer.add(index, _doc(n))
    assert writer.flush() is False
    assert writer.buffered(index) == 3 and writer.buffered() == 3
    assert writer.stats()["indexes"][index]["buffered"] == 3
    assert len(lines) == 1 and "cannot say" in lines[0]
    assert writer.flush() is False
    assert (engine.ingest_calls, engine.asked) == (1, 2)
    assert writer.flush() is True
    assert (engine.ingest_calls, engine.asked) == (1, 3)
    assert _amounts(engine, index) == [1000, 1001, 1002]
    counters = writer.stats()["indexes"][index]
    assert (counters["written"], counters["buffered"]) == (3, 0)
    assert writer.buffered() == 0 and lines[-1].endswith("work again")


def test_events_that_come_later_wait_behind_the_batch_and_a_repeat_is_refused():
    engine = Unsure([None, True])
    writer = Writer(engine, now=Clock(), flush_events=100)
    for n in range(3):
        writer.add("usage", _doc(n))
    assert writer.flush() is False
    assert writer.add("usage", _doc(1)) is False and writer.seen("usage", _doc(1)["_id"])
    assert writer.add("usage", _doc(3)) is True and writer.add("usage", _doc(4)) is True
    assert engine.ingest_calls == 1 and writer.buffered("usage") == 5
    assert writer.flush() is True
    assert engine.batches == [("usage", 3), ("usage", 2)]
    assert _amounts(engine, "usage") == [1000, 1001, 1002, 1003, 1004]
    assert writer.add("usage", _doc(2)) is False        # written, and remembered


def test_a_batch_that_was_not_stored_goes_back_to_the_front_and_is_sent_once():
    engine = Unsure([None, False], stores=False)
    writer = Writer(engine, now=Clock(), flush_events=100)
    for n in range(3):
        writer.add("usage", _doc(n))
    assert writer.flush() is False and engine.events("usage") == []
    writer.add("usage", _doc(3))
    assert writer.flush() is True
    assert engine.ingest_calls == 2
    assert _amounts(engine, "usage") == [1000, 1001, 1002, 1003]
    assert writer.stats()["indexes"]["usage"]["written"] == 4


@pytest.mark.parametrize("verdicts, flushes", [([True], [False, True]),
                                               ([None, True], [False, True])])
def test_the_events_the_engine_took_are_not_sent_again(verdicts, flushes):
    """The engine stored two of three and says so, at once or later. Only the third
    is sent again."""
    engine = Unsure(verdicts, accepted=2)
    writer = Writer(engine, now=Clock(), flush_events=100)
    for n in range(3):
        writer.add("usage", _doc(n))
    assert [writer.flush() for _ in flushes] == flushes
    assert engine.batches == [("usage", 2), ("usage", 1)]
    assert _amounts(engine, "usage") == [1000, 1001, 1002]
    counters = writer.stats()["indexes"]["usage"]
    assert (counters["written"], counters["buffered"]) == (3, 0)


def test_send_does_not_write_again_what_the_engine_cannot_tell_of():
    """The audit outbox keeps its events and sends them again on False. Stored after
    all, they are not written a second time."""
    engine = Unsure([None, None, True])
    writer = Writer(engine, now=Clock())
    docs = [_doc(n) for n in range(3)]
    assert writer.send("audit", docs) is False
    assert writer.send("audit", docs) is False
    assert (engine.ingest_calls, writer.buffered()) == (1, 0)
    assert writer.send("audit", docs + [_doc(3)]) is True
    assert engine.batches == [("audit", 3), ("audit", 1)]
    assert _amounts(engine, "audit") == [1000, 1001, 1002, 1003]


def test_send_writes_again_what_the_engine_says_is_not_stored():
    engine = Unsure([None, False], stores=False)
    writer = Writer(engine, now=Clock())
    docs = [_doc(n) for n in range(3)]
    assert writer.send("audit", docs) is False and engine.events("audit") == []
    assert writer.send("audit", docs) is True
    assert engine.ingest_calls == 2 and _amounts(engine, "audit") == [1000, 1001, 1002]


def test_one_index_that_waits_does_not_hold_another():
    engine = Unsure([None])
    writer = Writer(engine, now=Clock(), flush_events=100)
    writer.add("usage", _doc(0))
    assert writer.flush("usage") is False
    writer.add("audit", _doc(1))
    assert writer.flush("audit") is True and _amounts(engine, "audit") == [1001]
    assert writer.flush() is False and writer.buffered() == 1
