"""A stream reader that is stopped between two writes stores every event once.

A buffer file is written to the object store, and then the position after its events is
written to the checkpoint store. A process that died between the two, or a checkpoint
store that refused the second write to a reader that was built again afterwards, left a
file whose events were read a second time from the saved position: they were stored and
indexed twice. And a file that was indexed before its position was saved left nothing
behind that said so.

Now what a file is going to hold is written down before the file is written, and stays
written down until the position after it is saved. A reader that finds such a record
when it starts keeps the file when it waits to be indexed and leaves its events out of
what it reads again; a file that does not wait was never handed on, and is taken away.
A file is indexed only once its position is saved.
"""

import pytest
from fakes_kafka import FakeCluster
from streams_flows import *  # noqa: F401,F403 - the fixtures and helpers of this folder
from streams_flows import (BOOTSTRAP, TOPIC, connect, health_of, indexed, kafka, offset_of,
                           produce, run)
from test_streams_runner import FlakyStore, numbers, stored_events

from trailgrep.connections import Clients, ConnectionsService
from trailgrep.connections.runtime import RecordingBuffer
from trailgrep.ingest.push import PushBuffer
from trailgrep.streams import runner as reading
from trailgrep.streams.kafka import KafkaSource
from trailgrep.streams.runner import StreamRunner
from trailgrep.streams.state import MemoryStreamState

KEY = "kafka/default/%s/0" % TOPIC
PAD = "x" * 200


# -- the reader on its own -----------------------------------------------------------------

class Checkpoints(MemoryStreamState):
    """A checkpoint store that can refuse every write that holds a position."""

    def __init__(self):
        MemoryStreamState.__init__(self)
        self.refuse = False
        self.writes = []

    def put_many(self, items):
        self.writes.append(sorted(items))
        if self.refuse and any(key.startswith("kafka/") for key in items):
            raise OSError("database or disk is full")
        MemoryStreamState.put_many(self, items)


def cluster_of():
    cluster = FakeCluster()
    cluster.create_topic(TOPIC)
    return cluster


def reader(cluster, state, store, on_key, max_bytes=1 << 20):
    """A reader as a stream connection has it: a file when the buffer is full and one at
    the end of every read, and `on_key` is told of every file that is written."""
    buffer = RecordingBuffer(PushBuffer(store, "buffer", "custom:json", max_bytes=max_bytes,
                                        max_age=365 * 86400.0), on_key)
    source = KafkaSource(BOOTSTRAP, [TOPIC], state, max_wait_ms=0,
                         socket_factory=cluster.socket_factory)
    return StreamRunner(source, buffer, store=store)


def keys_of(store):
    return [info.key for info in store.list("buffer/")]


def test_a_reader_that_dies_between_the_file_and_its_position_stores_nothing_twice(tmp_path):
    cluster, state, waiting = cluster_of(), Checkpoints(), []
    store = FlakyStore(str(tmp_path / "store"))
    produce(cluster, range(5))
    first = reader(cluster, state, store, waiting.append)
    state.refuse = True
    with pytest.raises(OSError, match="full"):
        first.step()             # the file is written and handed on, the position is not
    key, = keys_of(store)
    assert waiting == [key] and state.get(KEY) is None
    # The process dies here: nothing is closed. The next one starts on what is saved.
    state.refuse = False
    produce(cluster, [5, 6])
    second = reader(cluster, state, store, waiting.append)
    for _ in range(3):
        second.step()
    second.close()
    assert numbers(stored_events(store)) == list(range(7)), "each event in one file"
    assert second.stats.left_out == 5 and state.get(KEY) == "7"
    assert not state.get(reading.AHEAD) and not state.get(reading.OPEN)


def test_the_same_with_an_event_that_can_never_be_written_among_them(tmp_path):
    """Such an event is left out of the file and passed. The next reader meets it in
    the middle of the events the file holds: it must not take it for the end of what
    is stored, and store the events after it a second time."""
    cluster, state, waiting = cluster_of(), Checkpoints(), []
    store = FlakyStore(str(tmp_path / "store"))
    produce(cluster, [0, 1])
    cluster.append(TOPIC, 0, [b'{"n": 2, "half": "\\ud800"}'])
    produce(cluster, [3, 4])
    first = reader(cluster, state, store, waiting.append)
    state.refuse = True
    with pytest.raises(OSError, match="full"):
        first.step()
    assert first.stats.not_writable == 1 and len(keys_of(store)) == 1
    state.refuse = False
    second = reader(cluster, state, store, waiting.append)
    for _ in range(3):
        second.step()
    second.close()
    assert numbers(stored_events(store)) == [0, 1, 3, 4], "each event in one file"
    assert len(keys_of(store)) == 1 and state.get(KEY) == "5"


def test_the_same_in_the_middle_of_a_read_that_takes_two_files(tmp_path):
    """The first file of the read is saved with what it holds of the read; the reader
    dies after the second file is written and before anything is saved for it."""
    cluster, state, waiting = cluster_of(), Checkpoints(), []
    store = FlakyStore(str(tmp_path / "store"))
    produce(cluster, range(10))
    line = len('{"n":1}') + 1
    first = reader(cluster, state, store, waiting.append, max_bytes=4 * line)
    real = state.put_many
    saved = []

    def put_many(items):
        # The second write that is more than the record of a file about to be written.
        if reading.AHEAD in items or any(key.startswith("kafka/") for key in items):
            saved.append(sorted(items))
            if len(saved) == 2:
                raise OSError("database or disk is full")
        real(items)
    state.put_many = put_many
    with pytest.raises(OSError, match="full"):
        first.step()
    assert len(keys_of(store)) == 2 and len(waiting) == 2 and state.get(KEY) is None
    state.put_many = real
    second = reader(cluster, state, store, waiting.append)
    for _ in range(3):
        second.step()
    second.close()
    assert numbers(stored_events(store)) == list(range(10))
    assert state.get(KEY) == "10" and not state.get(reading.AHEAD)


def test_the_record_of_a_file_is_written_before_the_file(tmp_path):
    cluster, state = cluster_of(), Checkpoints()
    seen = []

    class Looking(FlakyStore):
        def put(self, key, data):
            seen.append((key, state.get(reading.OBJECTS + key), state.get(reading.OPEN)))
            FlakyStore.put(self, key, data)

    store = Looking(str(tmp_path / "store"))
    produce(cluster, range(3))
    runner = reader(cluster, state, store, lambda key: None)
    runner.step()
    (key, record, waiting), = seen
    assert record and key in waiting, "written down when the store was asked to write"
    found = runner.described(key)
    assert found["etag"] and found["n"] == 3 and "ahead" not in found
    assert not state.get(reading.OPEN), "the position is saved: nothing is open"


def test_a_file_that_was_written_down_and_not_written_is_read_again(tmp_path):
    """The other half of writing the record first: when the store refuses the file, or
    the reader dies before it is written, the record must not make the next reader
    leave the events out. They are in no file."""
    cluster, state, waiting = cluster_of(), Checkpoints(), []
    store = FlakyStore(str(tmp_path / "store"))
    produce(cluster, range(5))
    first = reader(cluster, state, store, waiting.append)
    store.broken = True
    first.step()
    assert first.blocked and keys_of(store) == [] and state.get(reading.OPEN)
    store.broken = False
    second = reader(cluster, state, store, waiting.append)   # the first one died
    second.reconcile(waiting)
    assert not state.get(reading.OPEN) and list(state.items(reading.OBJECTS)) == [
        (name, "") for name, _ in state.items(reading.OBJECTS)]
    for _ in range(2):
        second.step()
    second.close()
    assert numbers(stored_events(store)) == [0, 1, 2, 3, 4] and second.stats.left_out == 0
    assert state.get(KEY) == "5"


def test_a_file_that_was_written_and_never_handed_on_is_taken_away(tmp_path):
    """The file is in the store, and whoever keeps the files that wait refused its key;
    then the reader died. Nobody will index that file, so its events are read again,
    and the file must not stay behind as events nobody knows about."""
    cluster, state, waiting = cluster_of(), Checkpoints(), []
    store = FlakyStore(str(tmp_path / "store"))
    produce(cluster, range(5))

    def refusing(key):
        raise OSError("database is locked")

    first = reader(cluster, state, store, refusing)
    first.step()
    orphan, = keys_of(store)
    assert first.blocked and state.get(KEY) is None
    second = reader(cluster, state, store, waiting.append)
    second.reconcile(waiting)
    assert keys_of(store) == [], "it is deleted: its events come again"
    for _ in range(2):
        second.step()
    second.close()
    assert numbers(stored_events(store)) == [0, 1, 2, 3, 4]
    assert waiting == keys_of(store) and orphan not in waiting


def test_a_reader_that_goes_on_after_a_refused_position_saves_it_with_the_next_write(tmp_path):
    cluster, state, waiting = cluster_of(), Checkpoints(), []
    store = FlakyStore(str(tmp_path / "store"))
    produce(cluster, range(3))
    runner = reader(cluster, state, store, waiting.append)
    state.refuse = True
    with pytest.raises(OSError):
        runner.step()
    key, = keys_of(store)
    assert "etag" not in runner.described(key), "its position is not saved"
    runner.forget()             # what a run does when it finds no file to index
    assert runner.described(key) is not None, "and what is written down about it stays"
    state.refuse = False
    produce(cluster, [3])
    runner.step()
    assert state.get(KEY) == "4" and runner.described(key)["etag"]
    assert not state.get(reading.OPEN)
    runner.close()
    assert numbers(stored_events(store)) == [0, 1, 2, 3]


def test_what_is_written_down_about_a_file_does_not_grow_with_its_events(tmp_path):
    """It used to hold sixteen characters for every event of the file, for as long as
    the file was not indexed: with the engine away for a day that was most of what the
    checkpoint store held."""
    cluster, state = cluster_of(), Checkpoints()
    store = FlakyStore(str(tmp_path / "store"))
    for start in range(0, 3000, 500):
        produce(cluster, range(start, start + 500))
    runner = reader(cluster, state, store, lambda key: None)
    runner.step()
    key, = keys_of(store)
    assert runner.described(key)["n"] == 3000
    assert len(state.get(reading.OBJECTS + key)) < 200
    produce(cluster, [3000])
    runner.step()
    newest = [name for name in keys_of(store) if name != key]
    assert len(newest) == 1
    assert abs(len(state.get(reading.OBJECTS + newest[0]))
               - len(state.get(reading.OBJECTS + key))) < 20, "one event or three thousand"


# -- the connection as the server runs it ------------------------------------------------

def killed(app, svc, cluster, clock):
    """The server process dies, with nothing closed and nothing flushed, and is started
    again on the same data."""
    again = ConnectionsService(app, clients=Clients(
        app.config, collector_transport=svc.clients.collector_transport, clock=clock,
        sleep=lambda seconds: None))
    again.clients.socket_factory = cluster.socket_factory
    app.services["connections"] = again
    return again


def refuse_positions(svc, monkeypatch):
    """Let the checkpoint store refuse every write that holds an offset. Returns a list
    to clear: the store takes them again then."""
    refusing = [True]
    real = svc.stream_state.put_many

    def put_many(items):
        if refusing and any("/kafka/" in key and not key.endswith("/_started")
                            for key in items):
            raise OSError("database or disk is full")
        return real(items)
    monkeypatch.setattr(svc.stream_state, "put_many", put_many)
    return refusing


def said(api, made):
    return ((health_of(api, made)["errors"]["last_error"] or {}).get("message")) or ""


def files(svc):
    return [info.key for info in svc.clients.system_store().list("")
            if info.key.endswith(".ndjson.gz")]


def test_a_server_that_dies_between_the_file_and_the_offset_indexes_every_event_once(
        app, api, svc, clock, monkeypatch):
    cluster = kafka(svc)
    made = connect(api)
    produce(cluster, range(5))
    refusing = refuse_positions(svc, monkeypatch)
    run(svc, clock)             # the file is written; its offset cannot be saved
    assert offset_of(svc, made) is None and svc.state.pending_count(made["id"]) == 1
    assert "full" in said(api, made)
    del refusing[:]
    again = killed(app, svc, cluster, clock)
    produce(cluster, [5, 6])
    run(again, clock, 2)
    assert indexed(app, made) == list(range(7)), "every event once"
    assert offset_of(again, made) == "7" and again.state.pending_count(made["id"]) == 0
    assert said(api, made) == ""


def test_a_file_is_indexed_only_when_its_offset_is_saved(app, api, svc, clock, monkeypatch):
    """Indexed before that, a file leaves nothing behind that says its events are in
    the index when the reader stops before the offset is saved."""
    cluster = kafka(svc)
    made = connect(api)
    produce(cluster, range(5))
    refusing = refuse_positions(svc, monkeypatch)
    run(svc, clock, 2)
    assert indexed(app, made) == [] and svc.state.pending_count(made["id"]) == 1
    del refusing[:]
    run(svc, clock)
    assert indexed(app, made) == [0, 1, 2, 3, 4] and offset_of(svc, made) == "5"
    assert svc.state.pending_count(made["id"]) == 0 and said(api, made) == ""


def test_a_reader_that_is_built_again_after_a_refused_offset_indexes_every_event_once(
        app, api, svc, clock, monkeypatch):
    """The connection is changed while the checkpoint store refuses writes: the reader
    is closed, which cannot save the offset either, and a new one is built."""
    cluster = kafka(svc)
    made = connect(api)
    produce(cluster, range(5))
    refusing = refuse_positions(svc, monkeypatch)
    run(svc, clock)
    svc.worker.forget(made["id"])
    run(svc, clock)             # the new reader reads the same records again
    assert offset_of(svc, made) is None
    del refusing[:]
    produce(cluster, [5])
    run(svc, clock, 2)
    assert indexed(app, made) == [0, 1, 2, 3, 4, 5]
    assert offset_of(svc, made) == "6" and len(files(svc)) == 2


def test_a_server_that_dies_with_a_file_nobody_was_told_of_leaves_no_such_file(
        app, api, svc, clock, monkeypatch):
    """The file is written, the list of the files that wait refuses its key, and the
    server dies. The events are read again and indexed once, and the first file is not
    left in the store."""
    cluster = kafka(svc)
    made = connect(api)
    produce(cluster, range(5))
    real = svc.state.add_pending
    monkeypatch.setattr(svc.state, "add_pending",
                        lambda *args: (_ for _ in ()).throw(OSError("database is locked")))
    run(svc, clock)
    orphan, = files(svc)
    assert svc.state.pending_count(made["id"]) == 0 and offset_of(svc, made) is None
    monkeypatch.setattr(svc.state, "add_pending", real)
    again = killed(app, svc, cluster, clock)
    run(again, clock, 2)
    assert indexed(app, made) == [0, 1, 2, 3, 4]
    assert orphan not in files(again) and len(files(again)) == 1


def test_a_server_that_dies_before_the_file_is_written_loses_nothing(
        app, api, svc, clock, monkeypatch):
    """What is written down before the file must not hide its events from the reader
    after it when the file was never written."""
    cluster = kafka(svc)
    made = connect(api)
    produce(cluster, range(5))
    store = svc.clients.system_store()
    real = store.put
    monkeypatch.setattr(store, "put",
                        lambda key, data: (_ for _ in ()).throw(OSError("503 Slow Down")))
    run(svc, clock)
    assert files(svc) == [] and "refused a write" in said(api, made)
    monkeypatch.setattr(store, "put", real)
    again = killed(app, svc, cluster, clock)
    run(again, clock, 2)
    assert indexed(app, made) == [0, 1, 2, 3, 4] and offset_of(again, made) == "5"


def test_a_long_wait_for_the_engine_keeps_little_about_each_file(
        app, api, svc, clock, engine, monkeypatch):
    """While the engine is away the files pile up, and with them what the reader keeps
    about each of them until it is indexed."""
    cluster = kafka(svc)
    made = connect(api)
    engine.down = True
    for start in range(0, 2000, 500):
        produce(cluster, range(start, start + 500))
        run(svc, clock)
    kept = [value for name, value in svc.stream_state.items(
        "%s/%s" % (made["id"], reading.OBJECTS)) if value]
    assert len(kept) == 4 and max(len(value) for value in kept) < 300
    engine.down = False
    run(svc, clock, 2)
    assert indexed(app, made) == list(range(2000))
