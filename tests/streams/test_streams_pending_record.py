"""A stream position is committed only for events in an object that is remembered.

A stream connection writes what it reads to buffer objects and remembers each one as
pending: the ingest step indexes the objects it finds in that list and no others. The
list is a database row, and writing it can fail after the object is in the store. An
object that is written and not remembered is never indexed, so the position of its
events must not be committed until it is remembered.
"""

import json
import os
import sqlite3
import sys

from fakes_kafka import FakeCluster

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "aws"))
from fakes_aws import Clock, Sleeps  # noqa: E402

from test_streams_runner import numbers, stored_events  # noqa: E402

from trailgrep.connections.runtime import RecordingBuffer  # noqa: E402
from trailgrep.ingest.push import PushBuffer  # noqa: E402
from trailgrep.objstore import LocalStore  # noqa: E402
from trailgrep.streams.kafka import KafkaSource  # noqa: E402
from trailgrep.streams.runner import StreamRunner  # noqa: E402
from trailgrep.streams.state import MemoryStreamState  # noqa: E402

OFFSET = "kafka/default/audit/0"
NEVER = 365 * 86400.0


class Pending(object):
    """The list of pending objects, with a write that can be made to fail."""

    def __init__(self):
        self.keys = []
        self.broken = False
        self.failures = 0

    def add(self, key):
        if self.broken:
            self.failures += 1
            raise sqlite3.OperationalError("database is locked")
        self.keys.append(key)


def pipeline(tmp_path, max_bytes=1 << 20, **options):
    cluster = FakeCluster()
    cluster.create_topic("audit")
    state = MemoryStreamState()
    store = LocalStore(str(tmp_path / "store"))
    source = KafkaSource("b-1.kafka.example.com:9092", ["audit"], state, max_wait_ms=0,
                         socket_factory=cluster.socket_factory, **options)
    pending = Pending()
    buffer = RecordingBuffer(PushBuffer(store, "buffer", "kafka:audit", max_bytes=max_bytes,
                                        max_age=NEVER, clock=Clock()), pending.add)
    return StreamRunner(source, buffer, sleep=Sleeps()), cluster, state, store, pending


def produce(cluster, start, count, pad=""):
    cluster.append("audit", 0, [json.dumps({"n": start + i, "pad": pad}).encode()
                                for i in range(count)])


def written(store):
    return [info.key for info in store.list("buffer/")]


def test_an_object_that_is_not_remembered_does_not_move_the_offset(tmp_path):
    runner, cluster, state, store, pending = pipeline(tmp_path)
    produce(cluster, 0, 5)
    pending.broken = True
    runner.step()
    # The object is in the store and the list of pending objects does not have it.
    assert len(written(store)) == 1 and pending.keys == []
    assert runner.blocked and state.get(OFFSET) is None
    # However often it is tried: nothing is committed while the object is not remembered,
    # and nothing more is read from the stream.
    produce(cluster, 5, 5)
    for _ in range(3):
        assert runner.step() == 0
        assert runner.blocked and state.get(OFFSET) is None
    assert pending.keys == [] and len(written(store)) == 1
    # The list takes writes again: the object is remembered first, then the offset moves.
    pending.broken = False
    runner.step()
    assert not runner.blocked
    assert sorted(pending.keys) == sorted(written(store))
    assert state.get(OFFSET) == "10"
    assert numbers(stored_events(store)) == list(range(10))


def test_the_event_that_filled_the_object_is_not_written_twice(tmp_path):
    runner, cluster, state, store, pending = pipeline(tmp_path, max_bytes=600,
                                                      partition_max_bytes=400)
    produce(cluster, 0, 9, pad="x" * 80)
    pending.broken = True
    for _ in range(4):
        runner.step()
    assert pending.keys == [] and state.get(OFFSET) is None
    assert len(written(store)) == 1, "nothing more is written while one is not remembered"
    pending.broken = False
    for _ in range(6):
        runner.step()
    assert state.get(OFFSET) == "9"
    assert numbers(stored_events(store)) == list(range(9)), "every event once"
    assert sorted(pending.keys) == sorted(written(store))


def test_closing_commits_nothing_for_an_object_that_is_not_remembered(tmp_path):
    runner, cluster, state, store, pending = pipeline(tmp_path)
    produce(cluster, 0, 5)
    pending.broken = True
    runner.step()
    runner.close()
    # Nothing is committed, so the next start reads the same events again.
    assert state.get(OFFSET) is None and pending.keys == []


def test_a_list_that_takes_every_write_changes_nothing(tmp_path):
    runner, cluster, state, store, pending = pipeline(tmp_path)
    produce(cluster, 0, 5)
    assert runner.step() == 5
    assert pending.keys == written(store) and len(pending.keys) == 1
    assert state.get(OFFSET) == "5" and pending.failures == 0
    assert (runner.stats.objects, runner.stats.commits, runner.stats.store_errors) == (1, 1, 0)


def test_the_buffer_says_what_it_has_not_handed_on(tmp_path):
    store = LocalStore(str(tmp_path / "store"))
    pending = Pending()
    buffer = RecordingBuffer(PushBuffer(store, "buffer", "kafka:audit", max_bytes=1 << 20,
                                        max_age=NEVER, clock=Clock()), pending.add)
    buffer.add({"n": 1})
    pending.broken = True
    try:
        buffer.flush()
    except sqlite3.OperationalError:
        pass
    else:
        raise AssertionError("the failed write must come out of the flush")
    assert buffer.unrecorded == written(store) and len(buffer.unrecorded) == 1
    try:
        buffer.add({"n": 2})
    except sqlite3.OperationalError:
        pass
    else:
        raise AssertionError("no event is taken while an object is not remembered")
    assert len(buffer) == 0
    pending.broken = False
    assert buffer.flush() is None           # nothing new to write
    assert buffer.unrecorded == [] and pending.keys == written(store)
