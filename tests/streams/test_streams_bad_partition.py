"""A Kafka stream connection with one partition that cannot be read.

The reader hands over what the readable partitions returned and raises the failing
partition's error at its next read. The run of the connection ended at that error,
before the step that indexes the buffer files, in every run in which the readable
partitions had anything new: their offsets moved on, their buffer files piled up, and
not one of their events reached the index. Now the files that wait are indexed before
the run says what failed, the run goes on reading the partitions that can be read, and
the connection is run again as soon as after any first failure.
"""

from streams_flows import *  # noqa: F401,F403 - the fixtures and helpers of this folder
from streams_flows import connect, health_of, indexed, kafka, offset_of, produce, run

from trailgrep.connections import runner as running


def unreadable(cluster, partition=0):
    """One batch this reader cannot read: a producer that compresses with snappy."""
    produce(cluster, [1000], partition=partition, codec=2, compressor=lambda raw: b"\x01" + raw)


def busy(cluster, monkeypatch, numbers, partition=1):
    """A partition that has one more record at every Fetch, as a busy topic has."""
    left = list(numbers)
    real = cluster._fetch

    def fetch(sock, request):
        if left:
            produce(cluster, [left.pop(0)], partition=partition)
        return real(sock, request)
    monkeypatch.setattr(cluster, "_fetch", fetch)


def wait_of(svc, made, clock):
    """Seconds until the connection is run again."""
    return (svc.state.get(made["id"]).get("next_run_at") or clock.now) - clock.now


def test_the_readable_partition_is_indexed_while_another_one_is_not_readable(
        app, api, svc, clock):
    cluster = kafka(svc, partitions=2, leaders={0: 1, 1: 1})
    made = connect(api)
    unreadable(cluster)
    sent = []
    for number in range(6):
        produce(cluster, [number * 2, number * 2 + 1], partition=1)
        sent.extend([number * 2, number * 2 + 1])
        run(svc, clock)
        # What a run read it indexes, and nothing waits for a run that may never come.
        assert indexed(app, made) == sent
        assert svc.state.pending_count(made["id"]) == 0
    assert offset_of(svc, made, 1) == "12" and offset_of(svc, made, 0) is None
    # The partition that cannot be read is still said, in the words of its error.
    found = health_of(api, made)
    assert found["status"] == "failing"
    assert "snappy" in found["errors"]["last_error"]["message"]


def test_a_run_reads_on_past_the_error_of_one_partition(app, api, svc, clock, monkeypatch):
    """Several reads are waiting in the readable partition: one run takes them all, not
    only the first one before the other partition's error comes up."""
    cluster = kafka(svc, partitions=2, leaders={0: 1, 1: 1})
    made = connect(api)
    unreadable(cluster)
    busy(cluster, monkeypatch, range(5))
    run(svc, clock)
    assert indexed(app, made) == [0, 1, 2, 3, 4]
    assert health_of(api, made)["errors"]["last_error"] is not None


def test_a_run_reads_a_bounded_number_of_times(app, api, svc, clock, monkeypatch):
    """The calls that only say what failed are not reads: a run makes `STREAM_STEPS`
    reads with or without a partition that fails, and not one more."""
    cluster = kafka(svc, partitions=2, leaders={0: 1, 1: 1})
    made = connect(api)
    unreadable(cluster)
    monkeypatch.setattr(running, "STREAM_STEPS", 4)
    busy(cluster, monkeypatch, range(9))
    before = len(cluster.names("Fetch"))
    run(svc, clock)
    assert len(cluster.names("Fetch")) - before == 4
    assert indexed(app, made) == [0, 1, 2, 3]
    run(svc, clock)
    assert indexed(app, made) == [0, 1, 2, 3, 4, 5, 6, 7]


def test_the_readable_partitions_are_not_made_to_wait_longer_and_longer(
        app, api, svc, clock, monkeypatch):
    """A connection that fails is run again after a wait that doubles. A partition that
    stays unreadable for a day must not slow the others down to a run every quarter of
    an hour: while they are read, the wait stays the first one."""
    cluster = kafka(svc, partitions=2, leaders={0: 1, 1: 1})
    made = connect(api)
    unreadable(cluster)
    for number in range(8):
        produce(cluster, [number], partition=1)
        run(svc, clock)
        assert wait_of(svc, made, clock) == running.FIRST_BACKOFF_SECONDS
    assert indexed(app, made) == list(range(8))
    assert svc.state.get(made["id"])["consecutive_errors"] == 8
    # Nothing new in the readable partition: it waits like any connection that fails.
    waits = []
    for _ in range(3):
        run(svc, clock)
        waits.append(wait_of(svc, made, clock))
    assert waits == sorted(waits) and waits[-1] > 8 * running.FIRST_BACKOFF_SECONDS
    # And as soon as there is something to read again, the wait is short again.
    produce(cluster, [8], partition=1)
    run(svc, clock)
    assert indexed(app, made) == list(range(9))
    assert wait_of(svc, made, clock) == running.FIRST_BACKOFF_SECONDS


def test_the_error_of_one_partition_is_said_by_the_run_that_met_it(app, api, svc, clock):
    """Nothing else is there to read. The reader hands over what the other partitions
    returned and keeps the error for its next read; the run ended after a read that
    brought nothing, as a run that went well, and the connection read healthy until
    the run after it."""
    cluster = kafka(svc, partitions=2, leaders={0: 1, 1: 1})
    made = connect(api)
    unreadable(cluster)
    run(svc, clock)
    found = health_of(api, made)
    assert found["errors"]["last_error"] is not None, "the first run says it"
    assert "snappy" in found["errors"]["last_error"]["message"]
    assert svc.state.get(made["id"])["consecutive_errors"] == 1
    # Nothing was read beside it, so the connection waits as after any failure.
    assert wait_of(svc, made, clock) == running.FIRST_BACKOFF_SECONDS
    run(svc, clock)
    assert svc.state.get(made["id"])["consecutive_errors"] == 2
    assert wait_of(svc, made, clock) == 2 * running.FIRST_BACKOFF_SECONDS


def test_the_only_partition_of_a_topic_cannot_be_read(app, api, svc, clock):
    cluster = kafka(svc)
    made = connect(api)
    unreadable(cluster)
    run(svc, clock)
    assert "snappy" in health_of(api, made)["errors"]["last_error"]["message"]
    assert svc.state.get(made["id"])["consecutive_errors"] == 1


def test_the_error_is_said_once_in_a_run_and_the_others_are_still_read(
        app, api, svc, clock, monkeypatch):
    """The run that says the error at once does not stop at it: what the readable
    partition gets meanwhile is read by the same run."""
    cluster = kafka(svc, partitions=2, leaders={0: 1, 1: 1})
    made = connect(api)
    unreadable(cluster)
    before = len(cluster.names("Fetch"))
    run(svc, clock)
    # The read that met the error, and one after it that brought nothing.
    assert len(cluster.names("Fetch")) - before == 2
    produce(cluster, [0, 1], partition=1)
    run(svc, clock)
    assert indexed(app, made) == [0, 1]
    assert "snappy" in health_of(api, made)["errors"]["last_error"]["message"]


def test_a_stream_that_cannot_be_read_at_all_is_tried_once_in_a_run(app, api, svc, clock):
    cluster = kafka(svc)
    made = connect(api)
    produce(cluster, [0])
    cluster.down.add(1)
    before = cluster.connections
    run(svc, clock)
    assert indexed(app, made) == [] and cluster.connections == before
    assert "KafkaConnectionError" in health_of(api, made)["errors"]["last_error"]["message"]
    # It waits longer after every run that failed, as it did.
    run(svc, clock)
    assert wait_of(svc, made, clock) == 2 * running.FIRST_BACKOFF_SECONDS
    cluster.down.clear()
    run(svc, clock)
    assert indexed(app, made) == [0]
    assert health_of(api, made)["errors"]["last_error"] is None


def test_files_that_wait_are_indexed_when_the_stream_cannot_be_reached(
        app, api, svc, clock, engine):
    """The same step one fault earlier: the engine was away, so a file waits; then the
    brokers are away. The file is indexed all the same."""
    cluster = kafka(svc)
    made = connect(api)
    produce(cluster, [0, 1])
    engine.down = True
    run(svc, clock)
    assert svc.state.pending_count(made["id"]) == 1 and indexed(app, made) == []
    engine.down = False
    cluster.down.add(1)
    run(svc, clock)
    assert indexed(app, made) == [0, 1] and svc.state.pending_count(made["id"]) == 0
    assert health_of(api, made)["errors"]["last_error"] is not None


def test_the_engine_failure_is_what_the_run_says_when_both_fail(app, api, svc, clock, engine):
    cluster = kafka(svc, partitions=2, leaders={0: 1, 1: 1})
    made = connect(api)
    unreadable(cluster)
    produce(cluster, [0, 1], partition=1)
    engine.down = True
    run(svc, clock)
    assert health_of(api, made)["errors"]["last_error"]["kind"] == "engine"
    assert svc.state.pending_count(made["id"]) == 1
    engine.down = False
    run(svc, clock)
    assert indexed(app, made) == [0, 1]
    assert "snappy" in health_of(api, made)["errors"]["last_error"]["message"]


def test_a_partition_that_can_be_read_again_ends_the_failure(app, api, svc, clock):
    """The other end of it: the batch that could not be read is gone from the topic (its
    retention took it), and the connection is healthy again."""
    cluster = kafka(svc, partitions=2, leaders={0: 1, 1: 1})
    made = connect(api)
    unreadable(cluster)
    produce(cluster, [0], partition=1)
    run(svc, clock, 2)
    assert "snappy" in health_of(api, made)["errors"]["last_error"]["message"]
    log = cluster.topics["audit"][0]
    log["log"], log["start"] = [], log["next"]
    produce(cluster, [1], partition=0)
    run(svc, clock, 3)
    assert indexed(app, made) == [0, 1]
    found = health_of(api, made)
    assert found["errors"]["last_error"] is None
    # The record nobody could read was never read, and that is what its health says.
    assert found["status"] == "warning" and "never read" in found["reason"]
