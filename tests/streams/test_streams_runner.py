"""StreamRunner: stream source -> PushBuffer -> object store, at least once, with back-pressure."""

import gzip
import json
import os
import sys
import threading

import pytest
from fakes_kafka import FakeCluster

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "aws"))
from fakes_aws import KEYS, STREAM, Clock, FakeKinesis, Sleeps  # noqa: E402

from trailgrep.aws.kinesis import KinesisClient, KinesisSource  # noqa: E402
from trailgrep.ingest.push import PushBuffer  # noqa: E402
from trailgrep.objstore import LocalStore  # noqa: E402
from trailgrep.streams.kafka import KafkaSource  # noqa: E402
from trailgrep.streams.kafka_conn import KafkaConnectionError  # noqa: E402
from trailgrep.streams.runner import StreamRunner  # noqa: E402
from trailgrep.streams.state import MemoryStreamState, SqliteStreamState, StreamBatch  # noqa: E402

OFFSET = "kafka/default/audit/0"


class FlakyStore(LocalStore):
    """A local store whose writes can be made to fail."""

    def __init__(self, root):
        LocalStore.__init__(self, root)
        self.broken = False
        self.puts = 0

    def put(self, key, data):
        self.puts += 1
        if self.broken:
            raise OSError("503 Slow Down")
        LocalStore.put(self, key, data)


def stored_events(store, prefix="buffer/"):
    """Every event in every object under the prefix, in key order then line order."""
    events = []
    for info in store.list(prefix):
        with store.open(info.key) as stream:
            lines = gzip.decompress(stream.read()).decode().splitlines()
        events.extend(json.loads(line) for line in lines)
    return events


def numbers(events):
    return sorted(event["n"] for event in events)


def kafka_pipeline(tmp_path, cluster=None, state=None, max_bytes=1 << 20, max_age=5.0,
                   clock=None, **options):
    cluster = cluster or FakeCluster()
    if "audit" not in cluster.topics:
        cluster.create_topic("audit")
    state = MemoryStreamState() if state is None else state
    clock = clock or Clock()
    store = FlakyStore(str(tmp_path / "store"))
    source = KafkaSource("b-1.kafka.example.com:9092", ["audit"], state, max_wait_ms=0,
                         socket_factory=cluster.socket_factory, **options)
    buffer = PushBuffer(store, "buffer", "kafka:audit", max_bytes=max_bytes, max_age=max_age,
                        clock=clock)
    sleeps = Sleeps()
    return StreamRunner(source, buffer, sleep=sleeps), cluster, state, store, clock, sleeps


def produce(cluster, start, count, pad=""):
    cluster.append("audit", 0, [json.dumps({"n": start + i, "pad": pad}).encode()
                                for i in range(count)])


def test_events_reach_object_storage_and_offsets_are_committed_after_the_write(tmp_path):
    runner, cluster, state, store, clock, _ = kafka_pipeline(tmp_path)
    produce(cluster, 0, 5)
    assert runner.step() == 5
    # Buffered, not yet in an object: nothing may be committed.
    assert list(store.list()) == [] and state.get(OFFSET) is None
    clock.now += 6  # the buffer's age limit passes
    assert runner.step() == 0
    keys = [info.key for info in store.list()]
    assert len(keys) == 1
    assert keys[0].startswith("buffer/kafka_audit/2026/12/24/12/") and keys[0].endswith(".ndjson.gz")
    assert numbers(stored_events(store)) == [0, 1, 2, 3, 4]
    assert state.get(OFFSET) == "5"
    assert (runner.stats.events, runner.stats.objects, runner.stats.commits) == (5, 1, 1)


def test_a_size_triggered_flush_commits_only_batches_that_are_completely_stored(tmp_path):
    runner, cluster, state, store, clock, _ = kafka_pipeline(tmp_path, max_bytes=600,
                                                             partition_max_bytes=400)
    produce(cluster, 0, 3, pad="x" * 80)    # batch A, about 300 bytes of JSON
    produce(cluster, 3, 6, pad="x" * 80)    # batch B, about 600 bytes
    runner.step()                            # A is buffered whole
    assert state.get(OFFSET) is None
    runner.step()                            # B crosses the size limit part-way through
    assert len(list(store.list())) >= 1
    assert state.get(OFFSET) == "3"         # A is stored; B is only partly stored
    stored = numbers(stored_events(store))
    assert stored[:3] == [0, 1, 2] and len(stored) < 9
    clock.now += 6
    runner.step()
    assert state.get(OFFSET) == "9" and numbers(stored_events(store)) == list(range(9))


def test_a_crash_before_the_flush_loses_nothing(tmp_path):
    path = str(tmp_path / "state.sqlite")
    runner, cluster, state, store, clock, _ = kafka_pipeline(tmp_path, state=SqliteStreamState(path))
    produce(cluster, 0, 4)
    runner.step()
    clock.now += 6
    runner.step()                 # events 0-3 stored and committed
    produce(cluster, 4, 3)
    runner.step()                 # events 4-6 are in memory only...
    assert state.get(OFFSET) == "4"
    state.close()                 # ...and the process dies without a flush.
    again, _, state2, store2, clock2, _ = kafka_pipeline(
        tmp_path, cluster, state=SqliteStreamState(path), clock=clock)
    again.step()
    again.close()                 # a clean shutdown flushes and commits
    assert numbers(stored_events(store2)) == [0, 1, 2, 3, 4, 5, 6]
    assert state2.get(OFFSET) == "7"


def test_duplicates_after_a_crash_between_write_and_commit(tmp_path):
    runner, cluster, state, store, clock, _ = kafka_pipeline(tmp_path)
    produce(cluster, 0, 3)
    runner.step()
    runner.source.commit = lambda positions: (_ for _ in ()).throw(OSError("disk full"))
    clock.now += 6
    with pytest.raises(OSError, match="disk full"):
        runner.step()             # the object is written, the checkpoint is not
    assert numbers(stored_events(store)) == [0, 1, 2] and state.get(OFFSET) is None
    again, _, _, store2, clock2, _ = kafka_pipeline(tmp_path, cluster, state=state, clock=clock)
    again.step()
    again.close()
    assert numbers(stored_events(store2)) == [0, 0, 1, 1, 2, 2]  # at least once, not exactly once


def test_back_pressure_when_the_store_refuses_writes(tmp_path):
    runner, cluster, state, store, clock, _ = kafka_pipeline(tmp_path, max_bytes=250,
                                                             partition_max_bytes=300)
    for start in range(0, 20, 2):
        produce(cluster, start, 2, pad="y" * 60)   # ten batches of about 170 bytes
    store.broken = True
    for _ in range(4):           # read until the buffer is full and tries to write
        if not runner.blocked:
            runner.step()
    assert runner.blocked and runner.stats.store_errors == 1
    fetches = len(cluster.names("Fetch"))
    held = len(runner.buffer)
    for _ in range(5):
        assert runner.step() == 0
    # While blocked: no more fetching, the buffer does not grow, nothing is committed.
    assert len(cluster.names("Fetch")) == fetches and len(runner.buffer) == held
    assert state.get(OFFSET) is None and list(store.list()) == []
    assert runner.stats.store_errors == 6 and "503 Slow Down" in runner.stats.last_error
    store.broken = False
    for _ in range(30):
        runner.step()
    clock.now += 6
    runner.step()
    assert not runner.blocked
    assert numbers(stored_events(store)) == list(range(20))  # nothing lost, nothing doubled
    assert state.get(OFFSET) == "20"


def test_run_backs_off_on_errors_sleeps_when_idle_and_stops(tmp_path):
    runner, cluster, state, store, clock, sleeps = kafka_pipeline(tmp_path)
    produce(cluster, 0, 2)
    cluster.down.add(1)
    runner.run(max_steps=4)
    assert sleeps == [2.0, 4.0, 8.0, 16.0] and runner.stats.errors == 4
    assert "KafkaConnectionError" in runner.stats.last_error
    del sleeps[:]
    cluster.down.clear()
    runner.run(max_steps=3)
    assert sleeps == [0.5, 0.5]  # one busy round, then two idle ones
    stop = threading.Event()
    stop.set()
    runner.run(stop)             # returns at once
    runner.close()
    assert numbers(stored_events(store)) == [0, 1] and state.get(OFFSET) == "2"
    assert runner.source._connections == {}
    with pytest.raises(KafkaConnectionError):
        cluster.down.add(1)
        runner.step()            # step itself raises; run() is what retries


def test_a_store_failure_inside_run_is_retried_with_backoff(tmp_path):
    runner, cluster, state, store, clock, sleeps = kafka_pipeline(tmp_path, max_bytes=10)
    produce(cluster, 0, 1)
    store.broken = True
    runner.run(max_steps=3)
    assert sleeps == [2.0, 4.0, 8.0] and runner.blocked
    store.broken = False
    runner.run(max_steps=1)
    assert numbers(stored_events(store)) == [0] and state.get(OFFSET) == "1"


def test_close_does_not_commit_what_could_not_be_written(tmp_path):
    runner, cluster, state, store, clock, _ = kafka_pipeline(tmp_path)
    produce(cluster, 0, 2)
    runner.step()
    store.broken = True
    runner.close()
    assert state.get(OFFSET) is None and runner.stats.store_errors == 1


def test_batches_without_events_still_move_the_checkpoint(tmp_path):
    class Source(object):
        def __init__(self):
            self.committed = {}
            self.batches = [[StreamBatch([], {"k": "1"})],
                            [StreamBatch([{"n": 1}], {"k": "2"}), StreamBatch([], {"j": "9"})]]

        def poll(self):
            return self.batches.pop(0) if self.batches else []

        def commit(self, positions):
            self.committed.update(positions)

        def close(self):
            self.closed = True

    source = Source()
    store = FlakyStore(str(tmp_path / "store"))
    runner = StreamRunner(source, PushBuffer(store, "buffer", "custom", clock=Clock()),
                          sleep=Sleeps())
    runner.step()
    assert source.committed == {"k": "1"}   # nothing buffered, so it is safe at once
    runner.step()
    assert source.committed == {"k": "1"}   # an event is waiting in the buffer
    runner.close()
    assert source.committed == {"k": "2", "j": "9"} and source.closed


def test_kinesis_through_the_runner(tmp_path):
    clock = Clock()
    service = FakeKinesis(clock)
    service.add_shard("shardId-000000000000")
    client = KinesisClient(region="us-east-1", credentials=KEYS, transport=service,
                           sleep=Sleeps(), clock=clock, environ={"HOME": "/nonexistent"})
    state = MemoryStreamState()
    store = FlakyStore(str(tmp_path / "store"))
    buffer = PushBuffer(store, "buffer", "kinesis:" + STREAM, clock=clock)
    runner = StreamRunner(KinesisSource(client, STREAM, state, clock=clock), buffer,
                          sleep=Sleeps())
    for n in range(3):
        service.put("shardId-000000000000", {"n": n})
    service.split("shardId-000000000000", "shardId-000000000001", "shardId-000000000002")
    service.put("shardId-000000000001", {"n": 3})
    for _ in range(6):
        runner.step()
        clock.now += 1
    runner.close()
    assert [info.key.split("/")[1] for info in store.list()] == ["kinesis_trailgrep-logs"]
    assert numbers(stored_events(store)) == [0, 1, 2, 3]
    assert state.get("kinesis/trailgrep-logs/shardId-000000000000") == "SHARD_END"
    assert state.get("kinesis/trailgrep-logs/shardId-000000000001") == (
        service.shards["shardId-000000000001"]["records"][0][0])
