"""Records a stream dropped before they were read are said where an operator looks.

Kafka answers "offset out of range" when the records between the saved offset and the
oldest record still in the log were removed by the topic's retention. The reader goes
on from the oldest record, which is right, and it knows what it jumped over. It said so
in a line of the Python logger only: the connection stayed healthy, "events arriving
as expected", and neither its health nor the server's log said that records of the
source never arrived. The same was true of a record that could not be decoded.
"""

from fakes_kafka import FakeCluster
from streams_flows import *  # noqa: F401,F403 - the fixtures and helpers of this folder
from streams_flows import (BOOTSTRAP, TOPIC, connect, health_of, indexed, kafka, offset_of,
                           produce, run)

from trailgrep.ingest.push import PushBuffer
from trailgrep.objstore import LocalStore
from trailgrep.streams import runner as reading
from trailgrep.streams.kafka import KafkaSource
from trailgrep.streams.runner import StreamRunner
from trailgrep.streams.state import MemoryStreamState, SqliteStreamState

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
    assert jump.events == [] and jump.positions == {KEY: "10"} and jump.start == {KEY: "5"}
    gap, = source.gaps
    assert gap["kind"] == "gap" and gap["records"] == 5 and gap["where"] == "%s/0" % TOPIC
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
