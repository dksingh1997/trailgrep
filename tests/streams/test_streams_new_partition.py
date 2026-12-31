"""A Kafka topic that gets one more partition while the connection runs.

The reader asked the brokers for the partitions of a topic at its first read and after
an error, and never again, so a partition added later was not read until the server was
restarted. With `start: latest` the restart then began that partition at its end, and
everything written to it in between was skipped for good while the health said
healthy. A partition that appears later is now found without a restart and is read
from its beginning, as a Kinesis shard that appears later is.
"""

from streams_flows import *  # noqa: F401,F403 - the fixtures and helpers of this folder
from streams_flows import (TOPIC, connect, health_of, indexed, kafka, offset_of, produce,
                           restarted, run)

from trailgrep.streams import kafka as reading


def add_partition(cluster, number=1):
    cluster.topics[TOPIC][number] = {"leader": 1, "log": [], "next": 0, "start": 0}


def test_records_of_a_partition_added_later_arrive(app, api, svc, clock):
    cluster = kafka(svc)
    made = connect(api, start="latest")
    run(svc, clock)                                   # the reader starts at the end
    produce(cluster, [0, 1, 2])
    run(svc, clock)
    assert indexed(app, made) == [0, 1, 2]
    # The topic gets a second partition, and producers write to it.
    add_partition(cluster)
    produce(cluster, [100, 101, 102], partition=1)
    for number in range(6):
        produce(cluster, [3 + number])
        run(svc, clock)
    assert indexed(app, made) == [0, 1, 2, 3, 4, 5, 6, 7, 8, 100, 101, 102]
    assert health_of(api, made)["status"] == "healthy"
    # A normal stop and start of the server changes nothing about it.
    again = restarted(app, svc, cluster, clock)
    run(again, clock)
    produce(cluster, [103], partition=1)
    run(again, clock, 3)
    assert indexed(app, made) == [0, 1, 2, 3, 4, 5, 6, 7, 8, 100, 101, 102, 103]
    assert offset_of(again, made, 1) == "4"


def test_a_partition_added_later_is_read_without_a_restart(app, api, svc, clock):
    cluster = kafka(svc)
    made = connect(api)
    produce(cluster, [0, 1, 2])
    run(svc, clock)
    assert indexed(app, made) == [0, 1, 2]
    asked = len(cluster.names("Metadata"))
    add_partition(cluster)
    produce(cluster, [100, 101, 102], partition=1)
    for number in range(6):
        produce(cluster, [3 + number])
        run(svc, clock)
    assert indexed(app, made) == [0, 1, 2, 3, 4, 5, 6, 7, 8, 100, 101, 102]
    assert len(cluster.names("Metadata")) > asked, "the partitions are asked for again"


def test_a_partition_found_after_a_restart_is_read_from_its_beginning(app, api, svc, clock):
    """The partition is added while the server is down: the start finds it, and it is
    not taken for the first start of the connection."""
    cluster = kafka(svc)
    made = connect(api, start="latest")
    run(svc, clock)
    produce(cluster, [0])
    run(svc, clock)
    svc.stop()
    add_partition(cluster)
    produce(cluster, [100, 101], partition=1)
    again = restarted(app, svc, cluster, clock)
    run(again, clock, 2)
    assert indexed(app, made) == [0, 100, 101]


def test_the_first_start_with_latest_still_begins_every_partition_at_its_end(
        app, api, svc, clock):
    cluster = kafka(svc, partitions=2, leaders={0: 1, 1: 1})
    produce(cluster, [0, 1])
    produce(cluster, [50, 51], partition=1)
    made = connect(api, start="latest")
    run(svc, clock)
    produce(cluster, [2])
    produce(cluster, [52], partition=1)
    run(svc, clock, 2)
    assert indexed(app, made) == [2, 52]
    assert (offset_of(svc, made, 0), offset_of(svc, made, 1)) == ("3", "3")


def test_a_partition_without_a_leader_at_the_first_read_begins_where_it_ended_then(
        app, api, svc, clock):
    """Under `latest` a partition the topic has at the first read begins at its end.
    One that had no leader then could not be asked for its end, and got the end it had
    when it was first read, which can be much later: everything written to it in
    between was skipped, and nothing said so."""
    cluster = kafka(svc, partitions=2, leaders={0: 1, 1: 1})
    before = int(clock.now * 1000) - 60000
    produce(cluster, [0, 1])
    produce(cluster, [50, 51], partition=1, base_timestamp=before)
    cluster.topics[TOPIC][1]["leader"] = -1          # its broker is away
    made = connect(api, start="latest")
    run(svc, clock)
    assert offset_of(svc, made, 0) == "2" and offset_of(svc, made, 1) is None
    # It gets a leader, and producers write to it before it is read for the first time.
    cluster.topics[TOPIC][1]["leader"] = 1
    produce(cluster, [52, 53], partition=1, base_timestamp=int(clock.now * 1000) + 1000)
    produce(cluster, [2])
    run(svc, clock, 3)
    # What was there at the first read is not read (`latest`); what came after it is.
    assert indexed(app, made) == [2, 52, 53]
    assert offset_of(svc, made, 1) == "4"
    assert health_of(api, made)["status"] == "healthy"


def test_such_a_partition_with_nothing_new_begins_at_its_end(app, api, svc, clock):
    cluster = kafka(svc, partitions=2, leaders={0: 1, 1: 1})
    produce(cluster, [50, 51], partition=1, base_timestamp=int(clock.now * 1000) - 60000)
    cluster.topics[TOPIC][1]["leader"] = -1
    made = connect(api, start="latest")
    run(svc, clock)
    cluster.topics[TOPIC][1]["leader"] = 1
    run(svc, clock, 2)
    assert indexed(app, made) == [] and offset_of(svc, made, 1) == "2"
    produce(cluster, [52], partition=1)
    run(svc, clock, 2)
    assert indexed(app, made) == [52]


def test_such_a_partition_is_found_by_the_server_after_a_restart_too(app, api, svc, clock):
    """The time of the first read is saved with the partitions the topic had then, so
    a reader that is built later knows it."""
    cluster = kafka(svc, partitions=2, leaders={0: 1, 1: 1})
    produce(cluster, [50, 51], partition=1, base_timestamp=int(clock.now * 1000) - 60000)
    cluster.topics[TOPIC][1]["leader"] = -1
    made = connect(api, start="latest")
    run(svc, clock)
    again = restarted(app, svc, cluster, clock)
    cluster.topics[TOPIC][1]["leader"] = 1
    produce(cluster, [52], partition=1, base_timestamp=int(clock.now * 1000) + 1000)
    run(again, clock, 3)
    assert indexed(app, made) == [52]


def test_a_reader_that_ran_before_this_was_built_reads_a_new_partition_from_its_start(
        app, api, svc, clock):
    """A connection that an earlier version started has saved offsets and no note of
    its first start. A partition it has no offset for is one that came later."""
    cluster = kafka(svc)
    made = connect(api, start="latest")
    produce(cluster, [0, 1])
    svc.stream_state.put("%s/kafka/trailgrep/%s/0" % (made["id"], TOPIC), "2")
    add_partition(cluster)
    produce(cluster, [100, 101], partition=1)
    produce(cluster, [2])
    run(svc, clock, 2)
    assert indexed(app, made) == [2, 100, 101]


def test_how_often_the_partitions_are_asked_for_is_a_setting(monkeypatch):
    name = "TRAILGREP_KAFKA_METADATA_SECONDS"
    assert name == reading.METADATA_VARIABLE
    monkeypatch.delenv(name, raising=False)
    assert reading._metadata_seconds() == 60.0 == reading.DEFAULT_METADATA_SECONDS
    for text, wanted in (("5", 5.0), ("0.2", 1.0), ("99999", 3600.0), ("soon", 60.0),
                         ("nan", 60.0), ("", 60.0), ("-4", 1.0)):
        monkeypatch.setenv(name, text)
        assert reading._metadata_seconds() == wanted, text
