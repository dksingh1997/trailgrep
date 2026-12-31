"""The two parts that bring the events of a lost buffer file back from a Kafka topic.

`KafkaSource.rewind` reads a stretch of a partition a second time and then goes on
where reading was. `StreamRunner` writes down, for each file it writes, where its events
are in the stream (the mark of the first and of the last event of each run of events of
one partition), and `read_again` takes exactly the events at those places out of the
stretch. A reader that was stopped in the middle of a read leaves out what a file holds
already, by the ids that are written down for a read that is not stored whole.
"""

import json

from fakes_kafka import FakeCluster
from test_streams_runner import FlakyStore, numbers, stored_events

from trailgrep.connections.runtime import RecordingBuffer, event_id
from trailgrep.ingest.push import PushBuffer
from trailgrep.streams import runner as reading
from trailgrep.streams.kafka import KafkaSource
from trailgrep.streams.runner import StreamRunner
from trailgrep.streams.state import MemoryStreamState, SqliteStreamState, StreamBatch

BOOTSTRAP = "b-1.kafka.example.com:9092"
TOPIC = "audit"
KEY = "kafka/default/audit/0"
OTHER = "kafka/default/audit/1"


class Clock(object):
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def cluster_of(partitions=1):
    cluster = FakeCluster()
    cluster.create_topic(TOPIC, partitions=partitions, leaders={0: 1, 1: 1})
    return cluster


def produce(cluster, values, partition=0):
    cluster.append(TOPIC, partition, [json.dumps({"n": n}).encode() for n in values])


def source_of(cluster, state=None, **options):
    return KafkaSource(BOOTSTRAP, [TOPIC], MemoryStreamState() if state is None else state,
                       max_wait_ms=0, socket_factory=cluster.socket_factory, **options)


def read(batches):
    return [event["n"] for batch in batches for event in batch.events]


def expire(cluster, before, partition=0):
    log = cluster.topics[TOPIC][partition]
    log["log"] = [entry for entry in log["log"] if entry[1] >= before]
    log["start"] = before


# -- the source ------------------------------------------------------------------------

def test_a_stretch_is_read_again_and_reading_goes_on_where_it_was():
    cluster = cluster_of()
    for start in (0, 4, 8):
        produce(cluster, range(start, start + 4))
    state = MemoryStreamState()
    source = source_of(cluster, state)
    first, = source.poll()
    assert read([first]) == list(range(12))
    assert first.positions == {KEY: "12"} and not first.replay
    # Every event says where it is: the offset of its record, and its place in it.
    assert first.key == KEY and first.marks == [(offset, 0) for offset in range(12)]
    assert source.rewind({KEY: (4, 7)}) and source.replaying
    produce(cluster, [12, 13])                      # the topic goes on meanwhile
    again, = source.poll()
    assert read([again]) == [4, 5, 6, 7] and again.replay
    assert again.marks == [(4, 0), (5, 0), (6, 0), (7, 0)]
    assert not source.replaying
    after, = source.poll()
    assert read([after]) == [12, 13] and not after.replay
    assert after.marks == [(12, 0), (13, 0)] and after.positions == {KEY: "14"}
    # The source saved nothing on the way: positions are saved by whoever stores events.
    assert list(state.items()) == []


def test_a_stretch_before_the_first_read_of_a_reader_leaves_its_start_alone():
    """A reader that was started a moment ago has not read the partition yet. The
    stretch is read, and then the partition is begun where its saved offset says."""
    cluster = cluster_of()
    produce(cluster, range(10))
    state = MemoryStreamState()
    state.put(KEY, "6")
    source = source_of(cluster, state)
    assert source.rewind({KEY: (2, 8)})             # it ends past the saved offset
    again, = source.poll()
    assert read([again]) == [2, 3, 4, 5, 6, 7, 8] and again.replay
    after, = source.poll()
    assert read([after]) == [6, 7, 8, 9] and not after.replay and state.get(KEY) == "6"


def test_two_stretches_of_one_partition_are_read_as_one():
    cluster = cluster_of()
    produce(cluster, range(10))
    source = source_of(cluster)
    source.poll()
    assert source.rewind({KEY: (6, 7)}) and source.rewind({KEY: (2, 3)})
    assert read(source.poll()) == [2, 3, 4, 5, 6, 7]
    assert not source.replaying and source.poll() == []


def test_a_stretch_that_cannot_be_named_is_refused_with_nothing_changed():
    cluster = cluster_of(partitions=2)
    produce(cluster, range(4))
    source = source_of(cluster)
    source.poll()
    for spans in [
            {"kafka/default/other/0": (1, 1)},                  # not its topic
            {"kafka/else/audit/0": (1, 1)},                     # not its name
            {KEY: (3, 1)},                                      # ends before it begins
            {KEY: ("one", 2)},
            {KEY: (1,)},
            {KEY: (-1, 2)},
            {KEY: (1, 1), "kafka/default/audit/x": (0, 0)},
            {KEY: (1, 1), OTHER: (5, 1)}]:
        assert source.rewind(spans) is False
        assert not source.replaying
    assert source.poll() == []
    # No stretch is no stretch.
    assert source.rewind({}) and not source.replaying
    only = source_of(cluster, partitions={TOPIC: [0]})
    assert only.rewind({OTHER: (0, 0)}) is False


def test_a_stretch_the_topic_dropped_ends_without_events():
    cluster = cluster_of()
    produce(cluster, range(6))
    produce(cluster, range(6, 10))
    source = source_of(cluster)
    source.poll()
    expire(cluster, 6)
    assert source.rewind({KEY: (1, 4)})
    assert source.poll() == [] and not source.replaying
    assert source.gaps == [], "what is missing of a second read is not a gap of the first"
    # A stretch of which the end is still there: that end is read.
    assert source.rewind({KEY: (1, 7)})
    assert source.poll() == [] and source.replaying       # it found where the log begins
    assert read(source.poll()) == [6, 7] and not source.replaying
    assert source.poll() == [] and source.gaps == []


def test_a_stretch_past_the_end_of_a_topic_that_was_made_again_ends():
    cluster = cluster_of()
    produce(cluster, range(10))
    source = source_of(cluster)
    source.poll()
    cluster.create_topic(TOPIC)
    produce(cluster, [100, 101, 102])
    assert source.rewind({KEY: (1, 7)})
    assert read(source.poll()) == [101, 102] and source.replaying
    assert source.poll() == [] and not source.replaying   # the log ends before the stretch does


def test_a_stretch_of_a_partition_the_topic_does_not_have_any_more_ends():
    cluster = cluster_of(partitions=2)
    produce(cluster, range(4), partition=1)
    clock = Clock()
    source = source_of(cluster, clock=clock, metadata_seconds=60.0)
    source.poll()
    cluster.create_topic(TOPIC, partitions=1)
    assert source.rewind({OTHER: (0, 3)}) and source.replaying
    clock.now += 61
    source.poll()
    assert not source.replaying


# -- the runner ------------------------------------------------------------------------

def buffer_of(store, max_bytes=1 << 20):
    """The buffer a stream connection writes through: a file when it is full, and one at
    the end of every read."""
    return RecordingBuffer(PushBuffer(store, "buffer", "custom:json", max_bytes=max_bytes,
                                      max_age=365 * 86400.0), lambda key: None)


def pipeline(tmp_path, cluster, state=None, max_bytes=1 << 20):
    state = SqliteStreamState(str(tmp_path / "streams.sqlite")) if state is None else state
    store = FlakyStore(str(tmp_path / "store"))
    runner = StreamRunner(source_of(cluster, state), buffer_of(store, max_bytes), store=store)
    return runner, state, store


def keys_of(store, runner=None):
    """The keys of the buffer files; with a runner, in the order they were written."""
    keys = [info.key for info in store.list("buffer/")]
    if runner is not None:
        keys.sort(key=lambda key: runner.described(key)["parts"][0][1:3])
    return keys


def events_of(store, key):
    return stored_events(store, prefix=key)


def test_each_file_is_written_down_with_the_places_of_its_events(tmp_path):
    cluster = cluster_of()
    produce(cluster, range(3))
    runner, state, store = pipeline(tmp_path, cluster)
    runner.step()
    produce(cluster, range(3, 5))
    runner.step()
    first, second = keys_of(store, runner)
    found = runner.described(first)
    # One run of three events of the partition: from offset 0 to offset 2.
    assert found["parts"] == [[KEY, 0, 0, 2, 0, 3]] and found["n"] == 3 and found["etag"]
    assert found["sum"] == reading.digest_of(
        event_id(event) for event in events_of(store, first))
    assert runner.described(second)["parts"] == [[KEY, 3, 0, 4, 0, 2]]
    assert runner.described("buffer/another") is None
    # It is saved with the offset, and gone when the file is indexed.
    assert state.get(reading.OBJECTS + first) and state.get(KEY) == "5"
    runner.forget([first])
    assert runner.described(first) is None and state.get(reading.OBJECTS + first) is None
    runner.forget()
    assert list(state.items(reading.OBJECTS)) == []


def test_a_file_that_holds_one_event_twice_comes_back_with_both(tmp_path):
    cluster = cluster_of()
    produce(cluster, [1, 1, 2])
    produce(cluster, [1, 3])
    runner, state, store = pipeline(tmp_path, cluster)
    runner.step()
    key, = keys_of(store)
    produce(cluster, [1])                                # the same event once more, later
    runner.step()
    assert runner.read_again(key) and runner.reading_again == [key]
    assert runner.read_again(key), "asked twice, read once"
    runner.step()
    assert runner.restored == {key: {"events": [{"n": 1}, {"n": 1}, {"n": 2}, {"n": 1},
                                                {"n": 3}], "missing": 0}}
    assert runner.reading_again == [] and runner.stats.read_again == 1
    assert state.get(KEY) == "6", "the saved offset did not move"
    assert numbers(stored_events(store)) == [1, 1, 1, 1, 2, 3], "nothing was stored for it"


def test_a_file_of_two_partitions_is_read_again_from_both(tmp_path):
    cluster = cluster_of(partitions=2)
    produce(cluster, [0, 1])
    produce(cluster, [2, 3], partition=1)
    runner, state, store = pipeline(tmp_path, cluster)
    runner.step()
    key, = keys_of(store)
    held = stored_events(store)
    assert sorted(part[0] for part in runner.described(key)["parts"]) == [KEY, OTHER]
    produce(cluster, [4])
    produce(cluster, [5], partition=1)
    assert runner.read_again(key)
    for _ in range(3):
        runner.step()
    assert runner.restored[key] == {"events": held, "missing": 0}
    assert numbers(stored_events(store)) == [0, 1, 2, 3, 4, 5]
    assert (state.get(KEY), state.get(OTHER)) == ("3", "3")


def test_two_files_of_one_stretch_each_get_their_own_events(tmp_path):
    """One read is cut into two files: both name the same stretch, and each takes from
    it what it held, in its order."""
    cluster = cluster_of()
    produce(cluster, range(10))
    line = len('{"n":1}') + 1
    runner, state, store = pipeline(tmp_path, cluster, max_bytes=6 * line)
    runner.step()
    first, second = keys_of(store, runner)
    held = {key: events_of(store, key) for key in (first, second)}
    assert numbers(held[first] + held[second]) == list(range(10))
    # Where the first file ends in the read the second one begins.
    (_, _, _, last, _, held_first), = runner.described(first)["parts"]
    assert runner.described(second)["parts"] == [[KEY, last + 1, 0, 9, 0, 10 - held_first]]
    assert runner.read_again(second) and runner.read_again(first)
    runner.step()
    assert runner.restored == {first: {"events": held[first], "missing": 0},
                               second: {"events": held[second], "missing": 0}}


def test_a_file_whose_events_the_topic_dropped_comes_back_with_what_is_left(tmp_path):
    cluster = cluster_of()
    produce(cluster, range(3))
    produce(cluster, range(3, 6))
    runner, state, store = pipeline(tmp_path, cluster)
    runner.step()
    key, = keys_of(store)
    expire(cluster, 3)
    assert runner.read_again(key)
    runner.step()
    assert runner.restored == {}, "not handed over before the stretch is read to its end"
    runner.step()
    assert runner.restored[key] == {"events": [{"n": 3}, {"n": 4}, {"n": 5}], "missing": 3}


def test_a_file_that_is_forgotten_is_not_read_again(tmp_path):
    cluster = cluster_of()
    produce(cluster, range(3))
    runner, state, store = pipeline(tmp_path, cluster)
    runner.step()
    key, = keys_of(store)
    assert runner.read_again(key) and runner.source.replaying
    runner.forget([key])                # it was indexed after all, or given up
    assert runner.reading_again == [] and not runner.source.replaying
    runner.step()
    assert runner.restored == {} and runner.read_again(key) is False
    assert numbers(stored_events(store)) == [0, 1, 2] and state.get(KEY) == "3"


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


def batch(first, last, position):
    return StreamBatch([{"n": n} for n in range(first, last)], {"p": str(position)})


def test_a_source_that_cannot_go_back_has_nothing_to_read_again(tmp_path):
    state = MemoryStreamState()
    store = FlakyStore(str(tmp_path / "store"))
    runner = StreamRunner(Pieces(state, [batch(0, 3, 3)]), buffer_of(store), store=store)
    runner.step()
    key, = keys_of(store)
    assert runner.described(key)["parts"] is None and runner.described(key)["n"] == 3
    assert runner.read_again(key) is False and runner.read_again("buffer/unknown") is False


class Refusing(FlakyStore):
    """A store that takes `left` more writes and refuses every one after them."""

    left = None

    def put(self, key, data):
        if self.left is not None:
            if self.left <= 0:
                raise OSError("503 Slow Down")
            self.left -= 1
        FlakyStore.put(self, key, data)


def stopped_in_the_middle(tmp_path, state, events=None):
    """A reader that wrote the first part of one read to a file, could not write the
    rest, and was closed. Returns the store and what the file holds."""
    store = Refusing(str(tmp_path / "store"))
    line = len('{"n":1}') + 1
    first = StreamBatch(events, {"p": str(len(events))}) if events else batch(0, 10, 10)
    runner = StreamRunner(Pieces(state, [first]), buffer_of(store, 2 * line), store=store)
    store.left = 1
    runner.step()
    runner.close()
    store.left = None
    held = [event["n"] for event in stored_events(store)]
    assert held == [event["n"] for event in first.events[:len(held)]]
    assert 0 < len(held) < len(first.events) and state.get("p") is None
    assert state.get(reading.AHEAD), "what the file holds of the read is written down"
    return store, held


def after(tmp_path, state, store, *polls):
    """The next reader on the same state and store, run until the stream is idle and
    then closed."""
    runner = StreamRunner(Pieces(state, *polls), buffer_of(store), store=store)
    for _ in range(len(polls) + 2):
        runner.step()
    runner.close()
    return runner


def test_a_read_that_comes_again_in_other_pieces_is_stored_once(tmp_path):
    state = SqliteStreamState(str(tmp_path / "streams.sqlite"))
    store, held = stopped_in_the_middle(tmp_path, state)
    runner = after(tmp_path, state, store, [batch(0, 1, 1)], [batch(1, 10, 10)])
    assert numbers(stored_events(store)) == list(range(10))
    assert state.get("p") == "10" and not state.get(reading.AHEAD)
    assert runner.stats.left_out == len(held)


def test_a_reader_stopped_again_before_the_read_is_whole_still_stores_it_once(tmp_path):
    """The second reader gets only the beginning of the read and is stopped too."""
    state = SqliteStreamState(str(tmp_path / "streams.sqlite"))
    store, held = stopped_in_the_middle(tmp_path, state)
    assert len(held) >= 2
    after(tmp_path, state, store, [batch(0, 1, 1)])
    assert state.get("p") == "1" and state.get(reading.AHEAD)
    assert numbers(stored_events(store)) == held
    after(tmp_path, state, store, [batch(1, 10, 10)])
    assert numbers(stored_events(store)) == list(range(10))
    assert state.get("p") == "10" and not state.get(reading.AHEAD)


def test_a_reader_that_cannot_write_either_leaves_the_note_as_it_is(tmp_path):
    state = SqliteStreamState(str(tmp_path / "streams.sqlite"))
    store, held = stopped_in_the_middle(tmp_path, state)
    note = state.get(reading.AHEAD)
    store.left = 0
    after(tmp_path, state, store, [batch(0, 10, 10)])
    assert state.get(reading.AHEAD) == note and state.get("p") is None
    store.left = None
    after(tmp_path, state, store, [batch(0, 10, 10)])
    assert numbers(stored_events(store)) == list(range(10)) and state.get("p") == "10"


def test_a_read_that_comes_again_without_its_beginning_is_stored_once(tmp_path):
    """The stream dropped the first record of the read meanwhile."""
    state = SqliteStreamState(str(tmp_path / "streams.sqlite"))
    store, held = stopped_in_the_middle(tmp_path, state)
    after(tmp_path, state, store, [batch(1, 12, 12)])
    assert numbers(stored_events(store)) == list(range(12))
    assert not state.get(reading.AHEAD)


def test_other_events_at_that_position_are_not_left_out(tmp_path):
    """The stream was made again: what comes from the saved position is something else,
    also where one of its events looks like one that is written down."""
    state = SqliteStreamState(str(tmp_path / "streams.sqlite"))
    store, held = stopped_in_the_middle(tmp_path, state)
    other = StreamBatch([{"n": 50}, {"n": 0}, {"n": 51}], {"p": "3"})
    after(tmp_path, state, store, [other])
    assert numbers(stored_events(store)) == sorted(held + [50, 0, 51])
    assert not state.get(reading.AHEAD)


def test_an_event_that_is_in_the_read_twice_is_left_out_as_often_as_it_is_stored(tmp_path):
    state = SqliteStreamState(str(tmp_path / "streams.sqlite"))
    same = [{"n": 1}, {"n": 1}, {"n": 2}, {"n": 1}, {"n": 3}]
    store, held = stopped_in_the_middle(tmp_path, state, events=same)
    assert held in ([1], [1, 1], [1, 1, 2])
    after(tmp_path, state, store, [StreamBatch([dict(event) for event in same], {"p": "5"})])
    assert numbers(stored_events(store)) == [1, 1, 1, 2, 3]
    assert state.get("p") == "5"


def test_two_reads_that_were_begun_are_each_stored_once(tmp_path):
    """The second reader gets less of the first read than is written down, begins a read
    of another partition and is stopped in the middle of that one too. What is written
    down is then about two reads, and where one of them ends does not end the other."""
    state = SqliteStreamState(str(tmp_path / "streams.sqlite"))
    store, held = stopped_in_the_middle(tmp_path, state)
    assert len(held) >= 2
    other = [{"n": n} for n in range(100, 110)]
    line = len('{"n":100}') + 1
    runner = StreamRunner(Pieces(state, [batch(0, 1, 1), StreamBatch(list(other), {"q": "10"})]),
                          buffer_of(store, 2 * line), store=store)
    store.left = 1
    runner.step()
    runner.close()
    store.left = None
    begun = [n for n in numbers(stored_events(store)) if n >= 100]
    assert 0 < len(begun) < 10 and (state.get("p"), state.get("q")) == ("1", None)
    assert len(json.loads(state.get(reading.AHEAD))) == 2, "one entry for each of the reads"
    after(tmp_path, state, store, [batch(1, 10, 10), StreamBatch(list(other), {"q": "10"})])
    assert numbers(stored_events(store)) == list(range(10)) + list(range(100, 110))
    assert (state.get("p"), state.get("q")) == ("10", "10") and not state.get(reading.AHEAD)


def test_a_file_that_is_not_among_the_waiting_ones_yet_stays_written_down(tmp_path):
    """The file was written and whoever keeps the waiting files refused its key: the
    buffer hands it over again later. Until then no file waits, and a run that finds
    none takes away what is written down about every file: not about this one."""
    state = MemoryStreamState()
    store = FlakyStore(str(tmp_path / "store"))
    taken = []

    def on_key(key):
        if not taken:
            taken.append(None)
            raise OSError("database is locked")
        taken.append(key)

    buffer = RecordingBuffer(PushBuffer(store, "buffer", "custom:json", max_bytes=1 << 20,
                                        max_age=365 * 86400.0), on_key)
    runner = StreamRunner(Pieces(state, [batch(0, 3, 3)]), buffer, store=store)
    runner.step()
    key, = keys_of(store)
    assert runner.blocked and buffer.unrecorded == [key] and state.get("p") is None
    runner.forget()                      # what a run does when no file waits
    assert runner.described(key)["n"] == 3, "it is still to be indexed"
    runner.step()
    assert not runner.blocked and taken == [None, key] and state.get("p") == "3"
    assert state.get(reading.OBJECTS + key), "saved with the position"
    runner.forget()
    assert runner.described(key) is None


class Bare(object):
    """A source that keeps no state: a test double, a one-off run."""

    def __init__(self, *polls):
        self.polls, self.committed = list(polls), {}

    def poll(self):
        return self.polls.pop(0) if self.polls else []

    def commit(self, positions):
        self.committed.update(positions)

    def close(self):
        pass


def test_a_source_without_a_state_is_read_as_before(tmp_path):
    """Nothing is written down, nothing is left out, and the runner works as it did."""
    store = FlakyStore(str(tmp_path / "store"))
    source = Bare([batch(0, 3, 3)], [batch(3, 5, 5)])
    runner = StreamRunner(source, buffer_of(store), store=store)
    for _ in range(3):
        runner.step()
    runner.close()
    assert numbers(stored_events(store)) == [0, 1, 2, 3, 4] and source.committed == {"p": "5"}
    assert runner.described(keys_of(store)[0]) is None and runner.gaps() == []
    assert runner.read_again(keys_of(store)[0]) is False
