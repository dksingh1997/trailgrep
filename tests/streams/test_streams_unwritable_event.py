"""A record of a stream that can never be written is left out, and the stream goes on.

Half of a surrogate pair in a text (`"\\ud83d"` in JSON: a text cut in the middle of an
emoji) passes the JSON reader and cannot be written as UTF-8. The runner handed such an
event to the buffer, the write raised, and the runner took that for a store that
refuses writes: it tried the same event again on every round, for ever, and committed
no position past it.

Now the event is left out when it is its turn, counted, and kept for whoever runs the
stream. It counts as handed over, so the position moves past it with its batch, and a
batch that is read again after a stop leaves it out like the events around it.
"""

import gzip
import json

import pytest

from trailgrep.connections.runtime import RecordingBuffer
from trailgrep.ingest.push import PushBuffer
from trailgrep.objstore import LocalStore
from trailgrep.streams import runner as reading
from trailgrep.streams.runner import StreamRunner
from trailgrep.streams.state import MemoryStreamState, SqliteStreamState, StreamBatch

CUT = "cut in the middle of an emoji " + chr(0xD83D)


class Pieces(object):
    """A source that hands out what a test queued, and cannot go back."""

    def __init__(self, state, *polls):
        self.state, self.polls, self.closed = state, list(polls), False

    def poll(self):
        return self.polls.pop(0) if self.polls else []

    def commit(self, positions):
        self.state.put_many(positions)

    def close(self):
        self.closed = True


class Refusing(LocalStore):
    """A store that takes `left` more writes and refuses every one after them."""

    left = None

    def put(self, key, data):
        if self.left is not None:
            if self.left <= 0:
                raise OSError("503 Slow Down")
            self.left -= 1
        LocalStore.put(self, key, data)


def buffer_of(store, max_bytes=1 << 20):
    """The buffer a stream connection writes through."""
    return RecordingBuffer(PushBuffer(store, "buffer", "custom:json", max_bytes=max_bytes,
                                      max_age=365 * 86400.0), lambda key: None)


def stored(store):
    """The numbers of the events in the files, in the order they were written."""
    found = []
    for info in sorted(store.list("buffer/"), key=lambda info: info.last_modified):
        with store.open(info.key) as stream:
            lines = gzip.decompress(stream.read()).decode().splitlines()
        found.extend(json.loads(line)["n"] for line in lines)
    return found


def read_of(count, cut):
    """One read of `count` events; those whose number is in `cut` cannot be written."""
    return StreamBatch([{"n": n, "text": CUT} if n in cut else {"n": n}
                        for n in range(count)], {"p": str(count)})


@pytest.mark.parametrize("noting", [True, False], ids=["described", "plain"])
def test_such_an_event_is_left_out_and_the_position_moves(tmp_path, noting):
    state = MemoryStreamState()
    store = LocalStore(str(tmp_path / "store"))
    runner = StreamRunner(Pieces(state, [read_of(3, {1})]), buffer_of(store),
                          store=store if noting else None)
    assert runner.step() == 2
    assert not runner.blocked and runner.stats.store_errors == 0
    assert stored(store) == [0, 2] and state.get("p") == "3"
    assert runner.stats.not_writable == 1 and runner.stats.events == 2
    events, more = runner.take_unwritable()
    assert [event["n"] for event in events] == [1] and more == 0
    assert runner.take_unwritable() == ([], 0)          # handed over once


def test_a_read_of_nothing_but_such_events_moves_the_position(tmp_path):
    state = MemoryStreamState()
    store = LocalStore(str(tmp_path / "store"))
    runner = StreamRunner(Pieces(state, [read_of(2, {0, 1})], [StreamBatch(
        [{"n": 5}], {"p": "3"})]), buffer_of(store), store=store)
    assert runner.step() == 0 and state.get("p") == "2" and stored(store) == []
    assert runner.step() == 1 and state.get("p") == "3" and stored(store) == [5]
    assert len(runner.take_unwritable()[0]) == 2


def test_a_buffer_that_takes_events_only_gets_the_others(tmp_path):
    """Anything with `add`, `flush`, `flush_if_due` and `__len__` is a buffer."""
    class Plain(object):
        def __init__(self):
            self.events, self.written = [], []

        def __len__(self):
            return len(self.events)

        def add(self, event):
            self.events.append(event)

        def flush(self):
            self.written, self.events = self.written + self.events, []

        flush_if_due = flush

    buffer = Plain()
    state = MemoryStreamState()
    runner = StreamRunner(Pieces(state, [read_of(3, {0})]), buffer)
    assert runner.step() == 2
    assert [event["n"] for event in buffer.written] == [1, 2] and state.get("p") == "3"


def test_only_the_first_such_events_are_kept_and_the_others_are_counted(tmp_path):
    state = MemoryStreamState()
    store = LocalStore(str(tmp_path / "store"))
    count = reading.UNWRITABLE_KEPT + 5
    runner = StreamRunner(Pieces(state, [read_of(count + 1, set(range(count)))]),
                          buffer_of(store), store=store)
    assert runner.step() == 1 and stored(store) == [count]
    events, more = runner.take_unwritable()
    assert (len(events), more) == (reading.UNWRITABLE_KEPT, 5)
    assert runner.stats.not_writable == count


@pytest.mark.parametrize("cut", [{1}, {7}, {0, 4, 9}],
                         ids=["in-the-part-that-was-written", "in-the-rest", "both"])
def test_a_read_with_such_events_that_was_stopped_in_the_middle_is_stored_once(
        tmp_path, cut):
    """The first part of the read is in a file, the rest could not be written, and the
    reader was closed. The next reader gets the read again: what the file holds is
    left out, and so is the event that was passed over on the way."""
    state = SqliteStreamState(str(tmp_path / "streams.sqlite"))
    store = Refusing(str(tmp_path / "store"))
    line = len('{"n":1}') + 1
    first = StreamRunner(Pieces(state, [read_of(10, cut)]), buffer_of(store, 3 * line),
                         store=store)
    store.left = 1
    first.step()
    first.close()
    store.left = None
    wanted = [n for n in range(10) if n not in cut]
    held = stored(store)
    assert held == wanted[:len(held)] and 0 < len(held) < len(wanted)
    assert state.get("p") is None and state.get(reading.AHEAD)

    second = StreamRunner(Pieces(state, [read_of(10, cut)]), buffer_of(store), store=store)
    for _ in range(3):
        second.step()
    second.close()
    assert stored(store) == wanted
    assert state.get("p") == "10" and not state.get(reading.AHEAD)
