"""The writer of the built-in indexes waits for nothing without a limit.

It used to make its engine requests on the thread of whoever called it and to wait
for as long as they took: a tick of the scheduler, the thread that keeps the worker
lease, a thread that serves an API request, the thread that stops the server. An
engine that did not answer held all of them. And one batch the engine could never
tell of kept every later event of its index out of the index for good.

Now a request runs on a thread of its own and is waited for a limited time. A request
that is not answered goes on: its events are neither lost nor sent twice. A batch the
engine cannot tell of stops its index for a limited time, then stays held while newer
events are written.
"""

import threading
import time

import pytest

from trailgrep.engine import EngineError
from trailgrep.sysindex import Writer
from trailgrep.sysindex import writer as writer_module
from trailgrep.sysindex.events import finish, usage_event

from sysindex_testlib import T0, Clock, FlakyEngine, usage

#: What the tests set the limits to, in seconds.
REQUEST, INLINE, UNSURE = 0.6, 0.15, 60.0
#: How long a test waits for something that must not wait at all.
PATIENCE = 10.0


@pytest.fixture(autouse=True)
def limits(monkeypatch):
    """Short limits, set the way the environment sets them when the program starts."""
    monkeypatch.setattr(writer_module, "REQUEST_SECONDS", REQUEST, raising=False)
    monkeypatch.setattr(writer_module, "INLINE_SECONDS", INLINE, raising=False)
    monkeypatch.setattr(writer_module, "UNSURE_SECONDS", UNSURE, raising=False)


def _doc(n, **extra):
    return finish(usage_event(usage(n, **extra), T0, "key-%d" % n), T0)


def _amounts(engine, index):
    return sorted(event["amount"] for event in engine.events(index))


def timed(call):
    """Run `call` on a thread and give it `PATIENCE` seconds: `(seconds, what it
    returned)`. A call that is still waiting then is the failure these tests are
    about; what it raised is raised here."""
    box = {}

    def run():
        start = time.monotonic()
        try:
            box["value"] = call()
        except BaseException as err:  # noqa: BLE001 - handed to the test
            box["error"] = err
        box["seconds"] = time.monotonic() - start

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(PATIENCE)
    if thread.is_alive():
        pytest.fail("the call was still waiting for the engine after %d seconds" % PATIENCE)
    if "error" in box:
        raise box["error"]
    return box["seconds"], box["value"]


def until(what, seconds=PATIENCE):
    """Wait until `what()` is true."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if what():
            return True
        time.sleep(0.01)
    return bool(what())


def idle(writer, index):
    """No request of the index is with the engine."""
    return until(lambda: writer.stats()["indexes"][index].get("waiting_seconds") is None
                 and not writer.stats()["indexes"][index].get("sending"))


class Hung(FlakyEngine):
    """An engine whose requests do not come back until `release` is set. `only`: the
    index it hangs for. `begun` counts the requests that reached it."""

    def __init__(self, only=None, resolve=None):
        FlakyEngine.__init__(self)
        self.release = threading.Event()
        self.only = only
        self.begun = 0
        self.created_begun = 0
        if resolve is not None:
            self.resolve = resolve

    def ingest(self, name, events, commit="auto", retries=60):
        events = list(events)
        self.begun += 1
        if self.only in (None, name):
            self.release.wait(60)
        return FlakyEngine.ingest(self, name, events, commit, retries)

    def create_index(self, name, commit_timeout_secs=10, retention_days=None, exist_ok=True):
        self.created_begun += 1
        self.release.wait(60)
        return FlakyEngine.create_index(self, name, commit_timeout_secs, retention_days,
                                        exist_ok)


@pytest.fixture
def hung():
    engine = Hung()
    yield engine
    engine.release.set()        # whatever the test left waiting ends with it


def test_flush_does_not_wait_for_an_engine_that_never_answers(hung):
    lines = []
    writer = Writer(hung, now=Clock(), log=lines.append, flush_events=100)
    for n in range(3):
        writer.add("usage", _doc(n))
    took, sent = timed(writer.flush)
    assert sent is False and REQUEST * 0.5 < took < REQUEST + 5
    # The request goes on. Its events are neither lost nor back in the buffer.
    counters = writer.stats()["indexes"]["usage"]
    assert writer.buffered("usage") == 3 and counters["written"] == 0
    assert counters["stalls"] == 1 and counters["failing"] and counters["stalled"]
    assert counters["waiting_seconds"] >= REQUEST and writer.stats()["stalled"]
    assert len(lines) == 1 and "has not answered" in lines[0]


def test_a_request_that_is_out_is_waited_for_once_and_never_made_twice(hung):
    writer = Writer(hung, now=Clock(), flush_events=100)
    for n in range(3):
        writer.add("usage", _doc(n))
    assert timed(writer.flush)[1] is False
    # Later callers find the same request out: they neither wait for it again nor
    # send anything else to the index.
    for call in (writer.flush, lambda: writer.flush("usage"),
                 lambda: writer.send("usage", [_doc(7)]), lambda: writer.add("usage", _doc(8))):
        took, _ = timed(call)
        assert took < REQUEST / 2, "a later caller waited for the same request again"
    assert hung.begun == 1 and writer.stats()["indexes"]["usage"]["stalls"] == 1
    assert writer.send("usage", [_doc(7)]) is False and writer.flush() is False
    assert writer.buffered("usage") == 4            # the three that are out, and 8


def test_what_was_out_is_written_once_when_the_engine_answers(hung):
    lines = []
    writer = Writer(hung, now=Clock(), log=lines.append, flush_events=100)
    for n in range(3):
        writer.add("usage", _doc(n))
    assert timed(writer.flush)[1] is False
    writer.add("usage", _doc(3))
    hung.release.set()
    assert idle(writer, "usage")
    assert timed(writer.flush)[1] is True
    assert _amounts(hung, "usage") == [1000, 1001, 1002, 1003]
    counters = writer.stats()["indexes"]["usage"]
    assert (counters["written"], counters["buffered"], counters["failing"]) == (4, 0, False)
    assert counters["stalled"] is False and counters["waiting_seconds"] is None
    assert "has not answered" in lines[0] and lines[-1].endswith("work again")
    assert len(lines) == 2


def test_an_index_whose_request_is_out_does_not_hold_another():
    engine = Hung(only="usage")
    try:
        writer = Writer(engine, now=Clock(), flush_events=100)
        writer.add("usage", _doc(0))
        writer.add("audit", _doc(1))
        took, sent = timed(writer.flush)
        assert sent is False and took < REQUEST + 5
        assert [event["amount"] for event in engine.events("audit")] == [1001]
        assert timed(lambda: writer.flush("audit"))[1] is True
        assert timed(lambda: writer.send("audit", [_doc(2)]))[1] is True
    finally:
        engine.release.set()


def test_add_waits_only_its_own_short_time_for_a_large_buffer(hung):
    """`add` runs on a thread that serves a request: when the event it takes makes the
    buffer large enough to send, it is not held for as long as a flush would be."""
    writer = Writer(hung, now=Clock(), flush_events=2)
    assert timed(lambda: writer.add("usage", _doc(0)))[0] < REQUEST / 2
    took, added = timed(lambda: writer.add("usage", _doc(1)))
    assert added is True and took < REQUEST * 0.75, "add waited as long as a flush"
    assert hung.begun == 1
    # While that request is out, adding costs nothing and starts nothing.
    for n in range(2, 40):
        assert timed(lambda n=n: writer.add("usage", _doc(n)))[0] < REQUEST / 2
    assert hung.begun == 1 and writer.buffered("usage") == 40
    hung.release.set()
    assert idle(writer, "usage") and timed(writer.flush)[1] is True
    assert _amounts(hung, "usage") == [1000 + n for n in range(40)]


def test_a_full_buffer_drops_the_oldest_and_counts_them_while_a_request_is_out(hung):
    writer = Writer(hung, now=Clock(), flush_events=1000, batch_events=2, max_events=5)
    for n in range(2):
        writer.add("usage", _doc(n))
    assert timed(writer.flush)[1] is False                 # 0 and 1 are out
    for n in range(2, 12):                                # ten more into a buffer of five
        assert timed(lambda n=n: writer.add("usage", _doc(n)))[0] < REQUEST / 2
    counters = writer.stats()["indexes"]["usage"]
    assert (counters["accepted"], counters["dropped"], counters["buffered"]) == (12, 5, 7)
    assert writer.take_unreported()["usage"]["dropped"] == 5
    hung.release.set()
    assert idle(writer, "usage") and timed(writer.flush)[1] is True
    # The two that were out and the five the buffer kept: each once, none of the lost.
    assert _amounts(hung, "usage") == [1000, 1001, 1007, 1008, 1009, 1010, 1011]
    counters = writer.stats()["indexes"]["usage"]
    assert counters["written"] + counters["dropped"] == counters["accepted"] == 12


def test_a_send_that_was_given_up_is_not_written_again_by_the_repeat(hung):
    """The audit outbox keeps its events and sends them again on False. The request it
    stopped waiting for is stored in the end: the repeat must find that out, however
    many other events were written in between."""
    writer = Writer(hung, now=Clock(), flush_events=1000, recent_ids=5)
    docs = [_doc(n) for n in range(3)]
    took, sent = timed(lambda: writer.send("audit", docs))
    assert sent is False and took < REQUEST + 5
    assert timed(lambda: writer.send("audit", docs))[1] is False and hung.begun == 1
    hung.release.set()
    assert idle(writer, "audit")
    # More ids than the writer remembers are written before the outbox comes again.
    for n in range(100, 120):
        writer.add("audit", _doc(n))
    assert writer.flush() is True
    assert writer.send("audit", docs + [_doc(3)]) is True
    assert _amounts(hung, "audit") == [1000, 1001, 1002, 1003] + [1100 + n for n in range(20)]
    assert writer.stats()["indexes"]["audit"]["written"] == 24
    # Told once, the ids need no keeping: the memory of them stays bounded.
    assert writer.send("audit", docs) in (True, False)
    assert len(writer._buffers["audit"].kept) <= 5


def test_a_slow_engine_that_answers_in_time_is_waited_for():
    class Slow(FlakyEngine):
        def ingest(self, name, events, commit="auto", retries=60):
            time.sleep(REQUEST / 4)
            return FlakyEngine.ingest(self, name, events, commit, retries)

    engine, lines = Slow(), []
    writer = Writer(engine, now=Clock(), log=lines.append, flush_events=1000, batch_events=2)
    for n in range(8):
        writer.add("usage", _doc(n))
    # Four requests, together longer than the limit of one: no request is given up.
    took, sent = timed(writer.flush)
    assert sent is True and took >= REQUEST and lines == []
    assert engine.batches == [("usage", 2)] * 4 and writer.stats()["stalls"] == 0


class Gone(BaseException):
    """What ends a thread: not an answer of the engine."""


def test_a_writing_thread_that_dies_is_noticed_and_the_next_one_sends_its_batch():
    class Dying(FlakyEngine):
        def ingest(self, name, events, commit="auto", retries=60):
            if not self.batches and not getattr(self, "died", False):
                self.died = True
                raise Gone("the thread was torn down")
            return FlakyEngine.ingest(self, name, events, commit, retries)

    engine, lines = Dying(), []
    writer = Writer(engine, now=Clock(), log=lines.append, flush_events=100)
    for n in range(3):
        writer.add("usage", _doc(n))
    took, sent = timed(writer.flush)
    assert sent is False, "the caller is told, it does not die with the thread"
    counters = writer.stats()["indexes"]["usage"]
    assert counters["buffered"] == 3 and counters["failing"] and counters["failures"] == 1
    assert "stopped" in counters["last_error"] and "Gone" in counters["last_error"]
    assert len(lines) == 1 and "stopped" in lines[0]
    assert timed(writer.flush)[1] is True               # a new thread, the same batch
    assert _amounts(engine, "usage") == [1000, 1001, 1002]
    assert lines[-1].endswith("work again")


def test_no_thread_to_write_with_is_a_failure_that_keeps_the_events(monkeypatch):
    engine = FlakyEngine()
    writer = Writer(engine, now=Clock(), flush_events=100)
    writer.add("usage", _doc(0))
    real = threading.Thread.start

    def cannot(self):
        if self.name.startswith("trailgrep-sysindex"):
            raise RuntimeError("can't start new thread")
        return real(self)

    monkeypatch.setattr(threading.Thread, "start", cannot)
    assert writer.flush() is False and writer.buffered() == 1
    assert "thread" in writer.stats()["indexes"]["usage"]["last_error"]
    monkeypatch.setattr(threading.Thread, "start", real)
    assert writer.flush() is True and _amounts(engine, "usage") == [1000]


# -- a batch the engine cannot tell of -------------------------------------------------

class Unsure(FlakyEngine):
    """An engine whose requests numbered in `unknown` (from 1) end with "I do not know
    whether this is stored"; it did store them when `stores`. Asked, it answers what
    `verdict(pending)` returns."""

    def __init__(self, unknown=(1,), stores=True, verdict=lambda pending: None):
        FlakyEngine.__init__(self)
        self.unknown = unknown
        self.stores = stores
        self.verdict = verdict
        self.asked = 0
        self.sent = []          # every event of every request, as often as it was sent

    def ingest(self, name, events, commit="auto", retries=60):
        events = list(events)
        self.sent.extend(event["_id"] for event in events)
        number = self.ingest_calls + 1
        if self.unknown != "all" and number not in self.unknown:
            return FlakyEngine.ingest(self, name, events, commit, retries)
        if self.stores:
            FlakyEngine.ingest(self, name, events, commit, retries)
        else:
            self.ingest_calls += 1
        err = EngineError("the index could not be looked at after the write", status=503)
        err.unknown = True
        err.pending = {"kind": "index", "segments": ["s%d" % number], "rejected": 0,
                       "accepted": len(events)}
        raise err

    def resolve(self, name, pending):
        self.asked += 1
        return self.verdict(pending)


def test_a_batch_the_engine_can_never_tell_of_stops_its_index_only_for_a_while():
    clock, lines = Clock(), []
    engine = Unsure()
    writer = Writer(engine, now=clock, log=lines.append, flush_events=100)
    for n in range(3):
        writer.add("usage", _doc(n))
    assert writer.flush() is False
    writer.add("usage", _doc(3))
    clock.advance(UNSURE - 1)
    assert writer.flush() is False and engine.ingest_calls == 1, "it waits for the limit"
    clock.advance(2)
    # The limit is over. The batch stays held; what came later is written.
    assert writer.flush() is False, "something still waits, so the flush is not done"
    assert engine.batches == [("usage", 3), ("usage", 1)]
    assert _amounts(engine, "usage") == [1000, 1001, 1002, 1003]
    counters = writer.stats()["indexes"]["usage"]
    assert (counters["held"], counters["held_requests"], counters["buffered"]) == (3, 1, 3)
    assert counters["held_seconds"] >= UNSURE and counters["written"] == 1
    assert writer.stats()["held"] == 3
    said = [line for line in lines if "stay held" in line]
    assert len(said) == 1 and "3 events" in said[0]
    # It goes on like that, and the log does not say so again every five seconds.
    for n in range(4, 9):
        clock.advance(5)
        writer.add("usage", _doc(n))
        assert writer.flush() is False
    assert len([line for line in lines if "stay held" in line]) == 1
    assert len([line for line in lines if "are failing" in line]) == 1
    assert sorted(engine.sent) == sorted(set(engine.sent)), "an event was sent twice"
    assert writer.add("usage", _doc(1)) is False        # held: still not a new event
    # The engine can say at last: stored. Nothing is sent again, nothing waits.
    engine.verdict = lambda pending: True
    assert writer.flush() is True
    counters = writer.stats()["indexes"]["usage"]
    assert (counters["written"], counters["held"], counters["buffered"]) == (9, 0, 0)
    assert _amounts(engine, "usage") == [1000 + n for n in range(9)]


@pytest.mark.parametrize("asks", [1, 2, 5])
@pytest.mark.parametrize("stored", [True, False])
def test_an_engine_that_can_say_after_some_tries_settles_the_batch_once(asks, stored):
    answers = [None] * asks + [stored]
    engine = Unsure(stores=stored, verdict=lambda pending: answers.pop(0) if answers else stored)
    clock = Clock()
    writer = Writer(engine, now=clock, flush_events=100)
    for n in range(3):
        writer.add("usage", _doc(n))
    flushes = []
    for _ in range(asks + 1):
        flushes.append(writer.flush())
        clock.advance(5)
    assert flushes == [False] * asks + [True]
    assert _amounts(engine, "usage") == [1000, 1001, 1002]
    assert engine.ingest_calls == (1 if stored else 2)
    counters = writer.stats()["indexes"]["usage"]
    assert (counters["written"], counters["buffered"], counters["held"]) == (3, 0, 0)


def test_an_engine_that_can_tell_of_nothing_holds_a_bounded_number_of_requests():
    clock = Clock()
    engine = Unsure(unknown="all")
    writer = Writer(engine, now=clock, flush_events=1000, batch_events=2, max_events=30,
                    held_requests=3)
    accepted = 0
    for round_ in range(40):
        for n in range(3):
            writer.add("usage", _doc(accepted))
            accepted += 1
        assert timed(writer.flush)[1] is False
        clock.advance(UNSURE + 1)
    # Three requests are held, of two events each, and nothing more was sent.
    counters = writer.stats()["indexes"]["usage"]
    assert (counters["held_requests"], counters["held"], engine.ingest_calls) == (3, 6, 3)
    assert sorted(engine.sent) == sorted(set(engine.sent)), "an event was sent twice"
    # Nothing is lost without a count: held, buffered or dropped.
    assert counters["accepted"] == accepted == 120
    assert counters["buffered"] == 6 + 30 and counters["dropped"] == 120 - 36
    assert counters["written"] == 0 and writer.take_unreported()["usage"]["dropped"] == 84
    # The engine finds its voice: every held request was stored, the rest is sent.
    engine.verdict, engine.unknown = (lambda pending: True), ()
    assert writer.flush() is True
    counters = writer.stats()["indexes"]["usage"]
    assert counters["written"] == 36 and counters["held"] == 0 and counters["buffered"] == 0
    assert len(engine.events("usage")) == 36
    assert sorted(engine.sent) == sorted(set(engine.sent))


def test_held_batches_that_were_not_stored_go_back_in_their_order():
    clock = Clock()
    engine = Unsure(unknown=(1, 2), stores=False)
    writer = Writer(engine, now=clock, flush_events=1000, batch_events=2)
    for n in range(6):
        writer.add("usage", _doc(n))
    assert writer.flush() is False                      # 0, 1 held
    clock.advance(UNSURE + 1)
    assert writer.flush() is False                      # 2, 3 held as well
    assert writer.stats()["indexes"]["usage"]["held_requests"] == 2
    engine.verdict = lambda pending: False
    assert writer.flush() is True
    assert [event["amount"] for event in engine.events("usage")] == [1000 + n for n in range(6)]
    assert sorted(engine.sent) != sorted(set(engine.sent))      # 0 to 3 went twice ...
    assert len(engine.events("usage")) == 6                     # ... and are stored once


def test_a_send_goes_on_past_a_batch_that_is_held_and_never_repeats_it():
    """The audit outbox behind a held batch: its other events are written once, the
    held ones are not sent again, and it is told False until the engine can say."""
    clock = Clock()
    engine = Unsure()
    writer = Writer(engine, now=clock)
    docs = [_doc(n) for n in range(3)]
    assert writer.send("audit", docs) is False
    clock.advance(UNSURE + 1)
    more = docs + [_doc(3), _doc(4)]
    assert writer.send("audit", more) is False
    assert engine.batches == [("audit", 3), ("audit", 2)]
    assert writer.send("audit", more) is False and engine.ingest_calls == 2
    assert writer.send("audit", [_doc(5)]) is True      # nothing of it is held
    engine.verdict = lambda pending: True
    assert writer.send("audit", more) is True
    assert _amounts(engine, "audit") == [1000 + n for n in range(6)]
    assert sorted(engine.sent) == sorted(set(engine.sent)), "an event was sent twice"


def test_asking_about_a_held_batch_does_not_wait_for_ever_either(hung):
    """The question is a request too: an engine that does not answer it is waited for
    as long as any other, and the batch stays held."""
    asking = threading.Event()

    def never(name, pending):
        asking.set()
        hung.release.wait(60)
        return True

    engine = Unsure(verdict=lambda pending: None)
    writer = Writer(engine, now=Clock(), flush_events=100)
    for n in range(3):
        writer.add("usage", _doc(n))
    assert writer.flush() is False
    engine.resolve = never
    took, sent = timed(writer.flush)
    assert asking.is_set() and sent is False and took < REQUEST + 5
    assert timed(writer.flush)[0] < REQUEST / 2
    assert writer.stats()["indexes"]["usage"]["held"] == 3 and engine.ingest_calls == 1
    hung.release.set()
    assert idle(writer, "usage") and writer.flush() is True
    assert _amounts(engine, "usage") == [1000, 1001, 1002]


# -- many threads ----------------------------------------------------------------------

def test_many_adders_and_a_flusher_write_every_event_once():
    class Uneven(FlakyEngine):
        """Slow now and then, failing now and then."""

        def __init__(self):
            FlakyEngine.__init__(self)
            self.guard = threading.Lock()
            self.turn = 0

        def ingest(self, name, events, commit="auto", retries=60):
            with self.guard:
                self.turn += 1
                turn = self.turn
            if turn % 7 == 0:
                time.sleep(0.02)
            if turn % 5 == 0:
                raise EngineError("refused for a moment")
            with self.guard:
                return FlakyEngine.ingest(self, name, list(events), commit, retries)

    engine = Uneven()
    writer = Writer(engine, flush_events=20, batch_events=7)
    threads, stop = [], threading.Event()

    def adder(first):
        for n in range(first, first + 150):
            writer.add("usage", _doc(n))

    def flusher():
        while not stop.is_set():
            writer.flush()
            time.sleep(0.005)

    for first in range(0, 600, 150):
        threads.append(threading.Thread(target=adder, args=(first,), daemon=True))
    busy = threading.Thread(target=flusher, daemon=True)
    for thread in threads + [busy]:
        thread.start()
    for thread in threads:
        thread.join(PATIENCE * 3)
    stop.set()
    busy.join(PATIENCE)
    assert not any(thread.is_alive() for thread in threads + [busy])
    assert until(lambda: writer.flush() is True)
    stored = [event["amount"] for event in engine.events("usage")]
    assert sorted(stored) == [1000 + n for n in range(600)], "lost or written twice"
    counters = writer.stats()["indexes"]["usage"]
    assert (counters["written"], counters["buffered"], counters["dropped"]) == (600, 0, 0)


# -- the limits ------------------------------------------------------------------------

def test_the_limits_come_from_the_environment_within_their_ranges(monkeypatch):
    read = writer_module.seconds_setting
    monkeypatch.delenv("TRAILGREP_TEST_SECONDS", raising=False)
    assert read("TRAILGREP_TEST_SECONDS", 30.0, 1.0, 3600.0) == 30.0
    for text, expected in (("12.5", 12.5), ("0", 1.0), ("-4", 1.0), ("1e9", 3600.0),
                           ("soon", 30.0), ("nan", 30.0), ("", 30.0), (" 45 ", 45.0)):
        monkeypatch.setenv("TRAILGREP_TEST_SECONDS", text)
        assert read("TRAILGREP_TEST_SECONDS", 30.0, 1.0, 3600.0) == expected, text
    assert writer_module.REQUEST_VARIABLE == "TRAILGREP_SYSINDEX_REQUEST_SECONDS"
    assert writer_module.INLINE_VARIABLE == "TRAILGREP_SYSINDEX_INLINE_SECONDS"
    assert writer_module.UNSURE_VARIABLE == "TRAILGREP_SYSINDEX_UNSURE_SECONDS"
    assert (writer_module.DEFAULT_REQUEST_SECONDS, writer_module.DEFAULT_INLINE_SECONDS,
            writer_module.DEFAULT_UNSURE_SECONDS) == (30.0, 2.0, 60.0)


def test_a_writer_takes_the_limits_it_is_given_and_add_never_waits_longer_than_a_flush():
    writer = Writer(FlakyEngine(), request_seconds=3, inline_seconds=9, unsure_seconds=0)
    assert (writer.request_seconds, writer.inline_seconds, writer.unsure_seconds) == (3, 3, 0)
    assert Writer(FlakyEngine()).request_seconds == REQUEST
