"""Records a stream dropped before they were read are said where an operator looks.

Kafka answers "offset out of range" when the records between the saved offset and the
oldest record still in the log were removed by the topic's retention. The reader goes
on from the oldest record, which is right, and it knows what it jumped over. It said so
in a line of the Python logger only: the connection stayed healthy, "events arriving
as expected", and neither its health nor the server's log said that records of the
source never arrived. The same was true of a record that could not be decoded.
"""

import gzip
import json

from fakes_kafka import FakeCluster
from streams_flows import *  # noqa: F401,F403 - the fixtures and helpers of this folder
from streams_flows import (BOOTSTRAP, TOPIC, connect, health_of, indexed, kafka, offset_of,
                           produce, run)

from trailgrep.ingest.push import PushBuffer
from trailgrep.objstore import LocalStore
from trailgrep.streams import runner as reading
from trailgrep.streams.kafka import KafkaSource
from trailgrep.streams.runner import StreamRunner
from trailgrep.streams.state import (MemoryStreamState, SqliteStreamState, StreamBatch,
                                     gap_note)

KEY = "kafka/default/%s/0" % TOPIC


def expire(cluster, before, partition=0):
    """The topic's retention removes every record below this offset."""
    log = cluster.topics[TOPIC][partition]
    log["log"] = [entry for entry in log["log"] if entry[1] >= before]
    log["start"] = before


def paused_over_a_gap(api, app, svc, clock, cluster, made):
    """Records 0..4 are indexed; 5..9 are written and removed while the connection is
    paused; 10..12 are there when it is resumed."""
    produce(cluster, range(5))
    run(svc, clock)
    assert indexed(app, made) == [0, 1, 2, 3, 4]
    assert api("POST", "/v1/connections/%s/pause" % made["id"]).status == 200
    produce(cluster, range(5, 10))
    expire(cluster, 10)
    produce(cluster, range(10, 13))
    assert api("POST", "/v1/connections/%s/resume" % made["id"]).status == 200


def test_records_the_topic_dropped_before_they_were_read_are_reported(app, api, svc, clock):
    cluster = kafka(svc)
    made = connect(api)
    paused_over_a_gap(api, app, svc, clock, cluster, made)
    run(svc, clock, 4)
    # Reading goes on after the gap, and nothing is taken twice.
    assert indexed(app, made) == [0, 1, 2, 3, 4, 10, 11, 12]
    assert offset_of(svc, made) == "13"
    found = health_of(api, made)
    assert found["status"] == "warning", found["reason"]
    assert "5 records" in found["reason"] and "never read" in found["reason"]
    assert "offsets 5 to 9" in found["reason"] and "%s/0" % TOPIC in found["reason"]
    problem, = [item for item in found["quality"]["problems"] if item["kind"] == "stream_gap"]
    assert problem["count"] == 5 and problem["window"] == "24h"
    # The server's log has it too, with the name of the connection.
    said = [line for line in app.logs if "never read" in line]
    assert len(said) == 1 and made["id"] in said[0] and "5 records" in said[0]
    # The list of connections shows the same status.
    shown = api("GET", "/v1/connections/%s" % made["id"]).json_body()
    assert shown["status"] == "warning"


def test_the_gap_is_said_for_a_day_and_then_not_any_more(app, api, svc, clock):
    cluster = kafka(svc)
    made = connect(api)
    paused_over_a_gap(api, app, svc, clock, cluster, made)
    run(svc, clock, 2)
    assert health_of(api, made)["status"] == "warning"
    clock.advance(23 * 3600)
    produce(cluster, [13])
    run(svc, clock)
    assert health_of(api, made)["status"] == "warning"
    clock.advance(2 * 3600)
    produce(cluster, [14])
    run(svc, clock)
    found = health_of(api, made)
    assert found["status"] == "healthy" and found["quality"]["problems"] == []


def test_a_second_gap_adds_to_the_first(app, api, svc, clock):
    cluster = kafka(svc)
    made = connect(api)
    paused_over_a_gap(api, app, svc, clock, cluster, made)
    run(svc, clock, 2)
    assert api("POST", "/v1/connections/%s/pause" % made["id"]).status == 200
    produce(cluster, range(13, 16))
    expire(cluster, 16)
    produce(cluster, [16])
    assert api("POST", "/v1/connections/%s/resume" % made["id"]).status == 200
    run(svc, clock, 2)
    assert indexed(app, made) == [0, 1, 2, 3, 4, 10, 11, 12, 16]
    problem, = health_of(api, made)["quality"]["problems"]
    assert problem["count"] == 8 and "offsets 13 to 15" in problem["text"]
    assert len([line for line in app.logs if "never read" in line]) == 2


def test_a_gap_that_is_written_down_is_not_counted_again_when_the_next_one_fails(
        app, api, svc, clock, monkeypatch):
    """Two partitions lost records before one read, and what the second one lost could
    not be written down in that run: the next run says the second, not the first again."""
    cluster = kafka(svc, partitions=2)
    made = connect(api)
    produce(cluster, range(5))
    produce(cluster, range(100, 105), partition=1)
    run(svc, clock)
    assert len(indexed(app, made)) == 10
    assert api("POST", "/v1/connections/%s/pause" % made["id"]).status == 200
    produce(cluster, range(5, 10))
    expire(cluster, 10)
    produce(cluster, [10])
    produce(cluster, range(105, 108), partition=1)
    expire(cluster, 8, partition=1)
    produce(cluster, [108], partition=1)
    assert api("POST", "/v1/connections/%s/resume" % made["id"]).status == 200
    from trailgrep.streams import connection
    real, calls = connection._loss, []

    def loss(*args):
        calls.append(args)
        if len(calls) == 2:
            raise OSError("database is locked")
        return real(*args)

    monkeypatch.setattr(connection, "_loss", loss)
    run(svc, clock, 4)
    assert indexed(app, made) == [0, 1, 2, 3, 4, 10, 100, 101, 102, 103, 104, 108]
    assert len(calls) == 3
    problem, = [item for item in health_of(api, made)["quality"]["problems"]
                if item["kind"] == "stream_gap"]
    assert problem["count"] == 8, problem["text"]
    assert len([line for line in app.logs if "never read" in line]) == 2


def test_a_topic_that_was_made_again_is_said_too(app, api, svc, clock):
    """The saved offset is past the end of the log: the topic was deleted and created
    again. Reading starts at its oldest record; what the old topic held after the
    saved offset is not known."""
    cluster = kafka(svc)
    made = connect(api)
    produce(cluster, range(5))
    run(svc, clock)
    assert api("POST", "/v1/connections/%s/pause" % made["id"]).status == 200
    cluster.create_topic(TOPIC)
    produce(cluster, [20, 21])
    assert api("POST", "/v1/connections/%s/resume" % made["id"]).status == 200
    run(svc, clock, 2)
    assert indexed(app, made) == [0, 1, 2, 3, 4, 20, 21]
    found = health_of(api, made)
    assert found["status"] == "warning" and "made again" in found["reason"]


def test_a_record_that_cannot_be_decoded_is_reported(app, api, svc, clock):
    cluster = kafka(svc)
    made = connect(api)
    produce(cluster, [0])
    cluster.append(TOPIC, 0, [b"\x1f\x8b\x08\x00 this is not gzip"])
    produce(cluster, [2])
    run(svc, clock, 2)
    assert indexed(app, made) == [0, 2] and offset_of(svc, made) == "3"
    found = health_of(api, made)
    assert found["status"] == "warning"
    assert "1 record" in found["reason"] and "could not be decoded" in found["reason"]
    assert any("could not be decoded" in line for line in app.logs)


def gapped_source(state):
    """A reader alone on a log whose oldest record is 10. A state that has no offset
    yet gets 5, which is below it."""
    cluster = FakeCluster()
    cluster.create_topic(TOPIC)
    produce(cluster, range(12))
    expire(cluster, 10)
    if state.get(KEY) is None:
        state.put(KEY, "5")
    return KafkaSource(BOOTSTRAP, [TOPIC], state, max_wait_ms=0,
                       socket_factory=cluster.socket_factory)


def test_a_source_says_once_what_it_jumped_over_and_hands_the_jump_on():
    source = gapped_source(MemoryStreamState())
    # The jump comes as a read without events, so that whoever runs the source saves
    # it: a restart must not find the same records missing a second time.
    jump, = source.poll()
    assert jump.events == [] and jump.positions == {KEY: "10"} and jump.marks is None
    gap, = source.gaps
    assert gap["kind"] == "gap" and gap["records"] == 5 and gap["where"] == "%s/0" % TOPIC
    assert gap["key"] == KEY, "the note names the offset that moves past its records"
    assert (gap["first"], gap["last"]) == (5, 9) and source.skipped_records == 5
    batch, = source.poll()
    assert [event["n"] for event in batch.events] == [10, 11]
    assert len(source.gaps) == 1 and source.skipped_records == 5


def test_a_note_is_kept_with_the_offsets_until_it_is_taken(tmp_path):
    """The reader stops between the read that met the gap and the step that writes the
    gap down for the health of the connection: the note is saved with the jump, in one
    write, and the next reader hands it on."""
    state = SqliteStreamState(str(tmp_path / "streams.sqlite"))
    store = LocalStore(str(tmp_path / "objects"))
    runner = StreamRunner(gapped_source(state),
                          PushBuffer(store, "buffer/", "custom:json", max_age=0.0))
    runner.step()
    assert state.get(KEY) == "10" and state.get(reading.GAPS)
    runner.close()                           # stopped before anybody asked for the note
    again = StreamRunner(gapped_source(state),
                         PushBuffer(store, "buffer/", "custom:json", max_age=0.0))
    note, = again.gaps()
    assert note["kind"] == "gap" and note["records"] == 5
    again.step()
    assert [n["records"] for n in again.gaps()] == [5], "the gap is not met a second time"
    again.gaps_taken(1)
    assert again.gaps() == [] and state.get(reading.GAPS) is None
    again.close()


def test_a_gap_that_could_not_be_saved_is_not_said_twice(tmp_path):
    """The write that saves the jump fails. The note is not handed out before the jump
    is saved: a reader that stops now meets the same gap again after the start, and
    says it then, once."""
    state = SqliteStreamState(str(tmp_path / "streams.sqlite"))
    store = LocalStore(str(tmp_path / "objects"))

    def reader(refuse):
        source = gapped_source(state)
        real = source.commit

        def commit(positions):
            if refuse:
                raise IOError("disk full")
            real(positions)
        source.commit = commit
        return StreamRunner(source, PushBuffer(store, "buffer/", "custom:json", max_age=0.0))

    first = reader(refuse=[True])
    try:
        first.step()
    except IOError:
        pass
    assert state.get(KEY) == "5" and state.get(reading.GAPS) is None
    assert first.gaps() == [], "not said before the jump is saved"
    # The same reader goes on, and the write succeeds: now it is said.
    first.source.commit = first.source.state.put_many
    first.step()
    assert state.get(KEY) == "12" and [note["records"] for note in first.gaps()] == [5]
    # A reader that stopped instead, before that write, says it too, and once.
    state.remove([KEY, reading.GAPS])
    again = reader(refuse=[])
    again.step()
    assert [note["records"] for note in again.gaps()] == [5] and state.get(KEY) == "10"
    again.close()


# -- a note is saved in the write that saves the position after its records ---------------

class Scripted(object):
    """A source that hands out what a test gives it: for each read its batches, and
    the notes the source makes in that read."""

    def __init__(self, state, reads):
        self.state, self.reads, self.gaps = state, list(reads), []

    def poll(self):
        if not self.reads:
            return []
        batches, notes = self.reads.pop(0)
        self.gaps.extend(notes)
        return batches

    def commit(self, positions):
        self.state.put_many(positions)

    def close(self):
        pass


class Taking(LocalStore):
    """A store that takes so many objects and refuses every one after them."""

    def __init__(self, root, takes):
        LocalStore.__init__(self, root)
        self.takes = takes

    def put(self, key, data):
        if self.takes <= 0:
            raise OSError("503 Slow Down")
        self.takes -= 1
        return LocalStore.put(self, key, data)


def one_read(first, key="p/1"):
    """One read of two partitions: ten events of one of them, more than a buffer file
    takes, and a jump over five records of the other one, with the note about them.
    first: which of the two the read hands over first."""
    events = StreamBatch([{"n": n, "pad": "x" * 100} for n in range(10)], {"p/0": "10"},
                         key="p/0", marks=[(n, 0) for n in range(10)])
    jump = StreamBatch([], {"p/1": "10"})
    note = gap_note("gap", "p/1", "5 records were never read.", records=5, key=key)
    return ([events, jump] if first == "events" else [jump, events]), [note]


def small_files(state, store, reads):
    return StreamRunner(Scripted(state, reads),
                        PushBuffer(store, "buffer/", "custom:json", max_bytes=400, max_age=0.0),
                        store=store)


def numbers_in(store):
    found = []
    for info in store.list("buffer/"):
        with store.open(info.key) as stream:
            found.extend(json.loads(line)["n"]
                         for line in gzip.decompress(stream.read()).decode().splitlines())
    return sorted(found)


def test_a_note_is_not_saved_before_the_position_after_its_records(tmp_path):
    """The jump comes after a batch that takes more than one file. The first file is
    written and what it holds is saved; the note was saved in that write too, while the
    position after the gap was not. The store then refuses, the reader is stopped, and
    the next one met the same gap again: said twice, five records counted as ten."""
    state = MemoryStreamState()
    store = Taking(str(tmp_path / "objects"), takes=1)
    first = small_files(state, store, [one_read("events")])
    first.step()
    assert first.blocked and state.get(reading.AHEAD), "one file of the batch is written"
    assert state.get("p/1") is None and not state.get(reading.GAPS)
    assert first.gaps() == []
    first.close()
    store.takes = 100
    again = small_files(state, store, [one_read("events")])
    assert again.gaps() == [], "nothing is said before the gap is passed"
    again.step()
    assert state.get("p/1") == "10" and state.get("p/0") == "10"
    assert [note["records"] for note in again.gaps()] == [5]
    assert numbers_in(store) == list(range(10)), "and no event is in two files"
    again.close()


def test_a_note_is_not_saved_after_the_position_after_its_records(tmp_path):
    """The other order: the jump comes first, and its position is saved before the
    batch after it is stored. A note that waited for the whole read would be lost by a
    stop now, with the gap passed for good and nobody told."""
    state = MemoryStreamState()
    store = Taking(str(tmp_path / "objects"), takes=1)
    first = small_files(state, store, [one_read("jump")])
    first.step()
    assert first.blocked and state.get("p/1") == "10" and state.get("p/0") is None
    assert [note["records"] for note in json.loads(state.get(reading.GAPS))] == [5]
    first.close()
    store.takes = 100
    # The gap is passed: the next reader does not meet it, and still says it.
    events, _ = one_read("events")
    again = small_files(state, store, [([events[0]], [])])
    assert [note["records"] for note in again.gaps()] == [5]
    again.step()
    assert [note["records"] for note in again.gaps()] == [5]
    assert numbers_in(store) == list(range(10))
    again.close()


def test_a_note_that_names_no_position_is_saved_with_the_next_write(tmp_path):
    """A source that does not say which position passes the records: the note is not
    held back, so it cannot be lost."""
    state = MemoryStreamState()
    store = Taking(str(tmp_path / "objects"), takes=1)
    first = small_files(state, store, [one_read("events", key=None)])
    first.step()
    assert first.blocked and [note["records"] for note in first.gaps()] == [5]
    first.close()


def test_a_reader_without_checkpoints_hands_a_note_out_with_its_batch(tmp_path):
    store = Taking(str(tmp_path / "objects"), takes=1)
    source = Scripted(None, [one_read("events")])
    source.commit = lambda positions: None
    runner = StreamRunner(source, PushBuffer(store, "buffer/", "custom:json", max_bytes=400,
                                             max_age=0.0))
    runner.step()
    assert runner.blocked and runner.gaps() == []
    store.takes = 100
    runner.step()
    assert [note["records"] for note in runner.gaps()] == [5]
    runner.gaps_taken(1)
    assert runner.gaps() == []
    runner.close()


def test_the_note_of_a_kafka_gap_waits_for_the_offset_of_its_own_partition(tmp_path):
    """The same with the real reader: two partitions in one read, the events of one of
    them first, more than a file takes, then the jump of the other one."""
    def source(state):
        cluster = FakeCluster()
        cluster.create_topic(TOPIC, partitions=2, leaders={0: 1, 1: 1})
        produce(cluster, range(12))
        expire(cluster, 10)
        log = cluster.topics[TOPIC][0]
        log["log"], log["start"] = [], log["next"]      # nothing left of it but the gap
        produce(cluster, range(100, 110), partition=1, pad="x" * 100)
        if state.get(KEY) is None:
            state.put(KEY, "5")
        return KafkaSource(BOOTSTRAP, [TOPIC], state, max_wait_ms=0,
                           socket_factory=cluster.socket_factory)

    def reader(state, store):
        return StreamRunner(source(state), PushBuffer(store, "buffer/", "custom:json",
                                                      max_bytes=400, max_age=0.0), store=store)

    state = MemoryStreamState()
    store = Taking(str(tmp_path / "objects"), takes=1)
    first = reader(state, store)
    first.step()
    other = "kafka/default/%s/1" % TOPIC
    assert first.blocked and state.get(reading.AHEAD) and state.get(other) is None
    assert state.get(KEY) == "5", "the jump waits behind the events of the other partition"
    assert not state.get(reading.GAPS) and first.gaps() == []
    first.close()
    store.takes = 100
    again = reader(state, store)
    assert again.gaps() == []
    again.step()
    assert state.get(KEY) == "12" and state.get(other) == "10"
    assert [note["records"] for note in again.gaps()] == [7]
    assert numbers_in(store) == list(range(100, 110))
    again.close()
