"""A buffer file of a stream that is lost before it was indexed.

What a stream connection reads is written to a buffer file, the position after it is
saved, and the file is indexed from the store. A file that was not in the store when it
was to be indexed (a lifecycle rule, a disk that was restored, a person) was looked for
on three runs and then given up: its events were counted as a file that failed and
never reached the index, although the topic still held every one of them.

Now the reader goes back to the stretch of the stream the file was written from, reads
it a second time, takes exactly the events the file held and writes the file again
under its key. Nothing is lost and nothing is stored twice, also when a part of the
file was indexed before it went. Where the stream does not give the events again, the
loss is a failed run, a file that failed, and a warning of the connection's health.
"""

import gzip
import os

import pytest
from streams_flows import *  # noqa: F401,F403 - the fixtures and helpers of this folder
from streams_flows import (TOPIC, connect, health_of, indexed, kafka, offset_of, produce,
                           restarted, run)

from connections_conftest import FlakyEngine  # noqa: E402 - streams_flows finds the folder
from connections_flows import stream_readers  # noqa: E402

from trailgrep.connections import runner as running  # noqa: E402
from trailgrep.engine import EngineError  # noqa: E402
from trailgrep.streams import runner as reading  # noqa: E402
from trailgrep.streams.state import StreamBatch  # noqa: E402

PAD = "x" * 200


def store_of(svc):
    return svc.clients.system_store()


def waiting(svc, made):
    return svc.state.pending(made["id"])


def said(api, made):
    """What the last run said went wrong; nothing when it went well."""
    return ((health_of(api, made)["errors"]["last_error"] or {}).get("message")) or ""


def buffered(svc, clock, engine, cluster, made, *reads):
    """Each of `reads` (lists of numbers) is produced, read and written to one buffer
    file while the engine is away, so nothing of it is indexed. Returns the keys."""
    engine.down = True
    for numbers in reads:
        produce(cluster, numbers)
        run(svc, clock)
    engine.down = False
    keys = waiting(svc, made)
    assert len(keys) == len(reads)
    return keys


def accept(engine, monkeypatch, requests):
    """Let the engine take this many more requests and refuse every one after them."""
    left = [requests]
    real = FlakyEngine.ingest

    def ingest(self, name, events, *args, **kwargs):
        if left[0] <= 0:
            raise EngineError("engine is down", status=503)
        left[0] -= 1
        return real(self, name, events, *args, **kwargs)

    monkeypatch.setattr(FlakyEngine, "ingest", ingest)
    return left


def expire(cluster, before, partition=0):
    """The topic's retention removes every record below this offset."""
    log = cluster.topics[TOPIC][partition]
    log["log"] = [entry for entry in log["log"] if entry[1] >= before]
    log["start"] = before


def written_down(svc, made):
    """What the reader keeps about buffer files that are not indexed yet."""
    return [key for key, value in svc.stream_state.items(
        "%s/%s" % (made["id"], reading.OBJECTS)) if value]


def flowing():
    """The module that runs a stream connection."""
    from trailgrep.streams import connection
    return connection


def failed_files(svc, made):
    return int(svc.state.get(made["id"]).get("failed_objects") or 0)


def fetched(cluster):
    """The offset each Fetch asked partition 0 from, in the order of the requests."""
    return [asked[(TOPIC, 0)][0] for _, name, asked in cluster.requests if name == "Fetch"]


# -- the events are still in the stream --------------------------------------------------

def test_a_buffer_file_that_is_gone_is_read_again_from_the_stream(
        app, api, svc, clock, engine):
    cluster = kafka(svc)
    made = connect(api)
    key, = buffered(svc, clock, engine, cluster, made, range(5))
    assert offset_of(svc, made) == "5" and indexed(app, made) == []
    store_of(svc).delete(key)
    run(svc, clock)
    # The run says what it found and what it does about it.
    assert key in said(api, made) and "read again from the stream" in said(api, made)
    assert waiting(svc, made) == [key], "the file is not given up"
    run(svc, clock)
    assert indexed(app, made) == [0, 1, 2, 3, 4]
    assert waiting(svc, made) == [] and said(api, made) == ""
    assert failed_files(svc, made) == 0
    found = health_of(api, made)
    assert found["status"] == "healthy" and found["quality"]["problems"] == []
    assert any("read again from the stream" in line and key in line for line in app.logs)
    # The saved offset never moved back, and the stream goes on after it.
    assert offset_of(svc, made) == "5"
    produce(cluster, range(5, 8))
    run(svc, clock, 2)
    assert indexed(app, made) == list(range(8))
    assert written_down(svc, made) == [], "what was kept about the files is taken away"


def test_only_the_file_that_is_gone_is_read_again(app, api, svc, clock, engine):
    """Three files wait and the one in the middle is gone: the two others are indexed
    in the same run, and of the stretch that is read again only its events are taken."""
    cluster = kafka(svc)
    made = connect(api)
    keys = buffered(svc, clock, engine, cluster, made, range(3), range(3, 6), range(6, 9))
    store_of(svc).delete(keys[1])
    before = len(fetched(cluster))
    run(svc, clock)
    assert indexed(app, made) == [0, 1, 2, 6, 7, 8]
    assert keys[1] in said(api, made)
    run(svc, clock)
    assert indexed(app, made) == list(range(9)) and waiting(svc, made) == []
    # Offsets 3 to 5 were asked for once more, and nothing before or after them.
    asked = fetched(cluster)[before:]
    assert asked.count(3) == 1 and min(asked) == 3
    assert said(api, made) == "" and failed_files(svc, made) == 0
    run(svc, clock, 2)
    assert indexed(app, made) == list(range(9))


def test_a_file_that_was_indexed_in_part_goes_on_where_it_stopped(
        app, api, svc, clock, engine, monkeypatch):
    cluster = kafka(svc)
    made = connect(api)
    key, = buffered(svc, clock, engine, cluster, made, range(4))
    svc.worker.live(made["id"]).runner.batch_events = 1
    left = accept(engine, monkeypatch, 2)
    run(svc, clock)                       # two of its events are indexed, then no more
    assert indexed(app, made) == [0, 1]
    store_of(svc).delete(key)
    left[0] = 1000
    run(svc, clock, 2)
    assert indexed(app, made) == [0, 1, 2, 3], "none of them twice, none of them missing"
    assert waiting(svc, made) == [] and failed_files(svc, made) == 0
    assert any("not sent again" in line and key in line for line in app.logs)
    run(svc, clock, 2)
    assert indexed(app, made) == [0, 1, 2, 3]


def test_a_file_that_was_cut_short_is_read_again_too(app, api, svc, clock, engine):
    cluster = kafka(svc)
    made = connect(api)
    key, = buffered(svc, clock, engine, cluster, made, range(5))
    with store_of(svc).open(key) as stream:
        data = stream.read()
    store_of(svc).put(key, data[:len(data) // 2])
    run(svc, clock)
    assert "cannot be read to their end" in said(api, made)
    run(svc, clock)
    assert indexed(app, made) == [0, 1, 2, 3, 4] and waiting(svc, made) == []
    assert failed_files(svc, made) == 0


def test_a_file_with_other_content_is_not_indexed_in_its_place(app, api, svc, clock, engine):
    """A store that was restored from a copy holds, under the key, what another file
    held: it is not what was written, so it is not indexed, and the events come from
    the stream."""
    cluster = kafka(svc)
    made = connect(api)
    key, = buffered(svc, clock, engine, cluster, made, range(5))
    store_of(svc).put(key, gzip.compress(b'{"n": 77}\n{"n": 78}\n'))
    run(svc, clock, 2)
    assert indexed(app, made) == [0, 1, 2, 3, 4] and waiting(svc, made) == []


def test_a_file_that_is_put_back_meanwhile_is_indexed_once(app, api, svc, clock, engine):
    """A disk that was not mounted lists as empty, and comes back."""
    cluster = kafka(svc)
    made = connect(api)
    key, = buffered(svc, clock, engine, cluster, made, range(5))
    with store_of(svc).open(key) as stream:
        data = stream.read()
    store_of(svc).delete(key)
    run(svc, clock)
    store_of(svc).put(key, data)
    run(svc, clock, 3)
    assert indexed(app, made) == [0, 1, 2, 3, 4] and waiting(svc, made) == []
    assert said(api, made) == "" and failed_files(svc, made) == 0


def test_a_file_that_was_indexed_and_then_lost_is_not_missed(
        app, api, svc, clock, engine, monkeypatch):
    """The server stopped between indexing the file and taking it off its list."""
    cluster = kafka(svc)
    made = connect(api)
    produce(cluster, range(3))
    real = svc.state.remove_pending

    def dies(connection_id, keys):
        raise RuntimeError("the process stopped here")
    monkeypatch.setattr(svc.state, "remove_pending", dies)
    run(svc, clock)
    assert indexed(app, made) == [0, 1, 2]
    key, = waiting(svc, made)
    monkeypatch.setattr(svc.state, "remove_pending", real)
    store_of(svc).delete(key)
    run(svc, clock, 2)
    assert indexed(app, made) == [0, 1, 2] and waiting(svc, made) == []
    assert said(api, made) == "" and failed_files(svc, made) == 0
    assert health_of(api, made)["status"] == "healthy"
    assert fetched(cluster).count(0) == 1, "nothing was read again for it"


@pytest.mark.parametrize("how", ["stopped", "built_again"])
def test_a_reader_that_is_replaced_while_it_reads_again_starts_over(
        app, api, svc, clock, engine, how):
    """The server stops, or the connection is changed through another process, between
    the run that found the file gone and the run that would have written it again."""
    cluster = kafka(svc)
    made = connect(api)
    keys = buffered(svc, clock, engine, cluster, made, range(3), range(3, 6))
    store_of(svc).delete(keys[0])
    run(svc, clock)
    assert indexed(app, made) == [3, 4, 5]
    if how == "stopped":
        svc = restarted(app, svc, cluster, clock)
    else:
        app.store.patch("connections", made["id"], {"name": "Audit topic, renamed"})
    run(svc, clock, 3)
    assert indexed(app, made) == list(range(6)) and waiting(svc, made) == []
    assert offset_of(svc, made) == "6" and failed_files(svc, made) == 0
    produce(cluster, [6])
    run(svc, clock)
    assert indexed(app, made) == list(range(7))


def test_the_engine_is_away_when_the_file_is_written_again(app, api, svc, clock, engine):
    cluster = kafka(svc)
    made = connect(api)
    key, = buffered(svc, clock, engine, cluster, made, range(5))
    store_of(svc).delete(key)
    run(svc, clock)
    engine.down = True
    run(svc, clock)                       # written again, and not indexed
    assert indexed(app, made) == [] and waiting(svc, made) == [key]
    assert health_of(api, made)["errors"]["last_error"]["kind"] == "engine"
    engine.down = False
    run(svc, clock, 2)
    assert indexed(app, made) == [0, 1, 2, 3, 4] and waiting(svc, made) == []


def test_the_brokers_are_away_while_the_file_is_read_again(app, api, svc, clock, engine):
    cluster = kafka(svc)
    made = connect(api)
    keys = buffered(svc, clock, engine, cluster, made, range(3), range(3, 6))
    store_of(svc).delete(keys[0])
    cluster.down.add(1)
    run(svc, clock, 2)
    # The file that is there is indexed all the same; the other one waits.
    assert indexed(app, made) == [3, 4, 5] and waiting(svc, made) == [keys[0]]
    assert "KafkaConnectionError" in said(api, made)
    cluster.down.clear()
    run(svc, clock, 3)
    assert indexed(app, made) == list(range(6)) and waiting(svc, made) == []


def spoil(store, key, tail=False):
    """What a disk does that loses bytes without saying so: the file is as long as it
    was and as old as it was, so the store calls it what it called it (the same
    etag), and it is not the buffer file that was written. Filled with nothing, as
    after a power cut; or, with `tail`, only its second half, which cannot be read."""
    path = store._path(key)
    before = os.stat(path)
    with open(path, "r+b") as handle:
        if tail:
            handle.seek(before.st_size // 2)
            handle.write(b"\xff" * (before.st_size - before.st_size // 2))
        else:
            handle.write(b"\0" * before.st_size)
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
    assert [info.etag for info in store.list(key)] == [
        "%x-%x" % (before.st_size, before.st_mtime_ns)]


def test_a_file_a_disk_filled_with_nothing_is_read_again_from_the_stream(
        app, api, svc, clock, engine):
    """The store calls the file what it called it when it was written, so nothing looks
    into it before it is indexed; and the engine takes a file of nothing to its end
    without an error. It was counted as indexed, with none of its events in the index,
    and nothing said so."""
    cluster = kafka(svc)
    made = connect(api)
    key, = buffered(svc, clock, engine, cluster, made, range(5))
    spoil(store_of(svc), key)
    run(svc, clock)
    assert indexed(app, made) == [] and waiting(svc, made) == [key], "it is not given up"
    assert key in said(api, made) and "read again from the stream" in said(api, made)
    run(svc, clock, 2)
    assert indexed(app, made) == [0, 1, 2, 3, 4] and waiting(svc, made) == []
    assert failed_files(svc, made) == 0 and said(api, made) == ""
    assert written_down(svc, made) == []
    run(svc, clock, 2)
    assert indexed(app, made) == [0, 1, 2, 3, 4], "and it is indexed once"


def test_such_a_file_of_which_a_part_was_indexed_goes_on_where_it_stopped(
        app, api, svc, clock, engine, monkeypatch):
    cluster = kafka(svc)
    made = connect(api)
    key, = buffered(svc, clock, engine, cluster, made, range(4))
    svc.worker.live(made["id"]).runner.batch_events = 1
    left = accept(engine, monkeypatch, 2)
    run(svc, clock)                       # two of its events are indexed, then no more
    assert indexed(app, made) == [0, 1]
    spoil(store_of(svc), key)
    left[0] = 1000
    run(svc, clock, 3)
    assert indexed(app, made) == [0, 1, 2, 3], "none of them twice, none of them missing"
    assert waiting(svc, made) == [] and failed_files(svc, made) == 0


def test_such_a_file_is_found_again_by_the_server_after_a_restart(
        app, api, svc, clock, engine):
    """The server stops after the run that found the file out, before its events came
    again: the next one must not take the engine's word that the file is at its end."""
    cluster = kafka(svc)
    made = connect(api)
    key, = buffered(svc, clock, engine, cluster, made, range(5))
    spoil(store_of(svc), key)
    run(svc, clock)
    assert waiting(svc, made) == [key]
    again = restarted(app, svc, cluster, clock)
    run(again, clock, 4)
    assert indexed(app, made) == [0, 1, 2, 3, 4] and waiting(again, made) == []
    assert failed_files(again, made) == 0


class NoWayBack(object):
    """A reader that keeps its positions and offers no way back: no `rewind`, and no
    marks on what it reads."""

    def __init__(self, state, waiting):
        self.state, self.waiting = state, waiting

    def poll(self):
        batches, self.waiting[:] = list(self.waiting), []
        return batches

    def commit(self, positions):
        self.state.put_many(positions)

    def close(self):
        pass


def test_such_a_file_of_a_stream_that_cannot_go_back_is_a_loss_that_is_said(
        app, api, svc, clock, engine):
    """Where the events cannot be read again the file is not counted as indexed
    either: it is a file that failed, and the health says how many events are missing."""
    kafka(svc)                            # what the connection is checked against
    arriving = [StreamBatch([{"n": 0}, {"n": 1}, {"n": 2}], {"p": "3"})]
    svc.clients.stream_factory = lambda config, state: NoWayBack(state, arriving)
    made = connect(api)
    engine.down = True
    run(svc, clock)
    engine.down = False
    key, = waiting(svc, made)
    spoil(store_of(svc), key)
    run(svc, clock)
    assert waiting(svc, made) == [] and indexed(app, made) == []
    assert "does not hold what was written" in said(api, made) and key in said(api, made)
    assert "3 events are not indexed" in said(api, made)
    assert failed_files(svc, made) == 1
    found = health_of(api, made)
    assert found["status"] != "healthy" and "3 events are not indexed" in found["reason"]


def test_a_file_that_is_tried_and_cannot_be_read_is_read_again_however_long_the_list(
        app, api, svc, clock, engine, monkeypatch):
    """A file that is in the store under the etag it was written with and cannot be
    read to its end is tried like any file, and then put back on the list to be read
    again from the stream. It is put back at the end of the list, which can be past
    what one run looks at: what is written down about the file has to stay all the
    same, or the file is given up after all."""
    monkeypatch.setattr(running, "PENDING_PER_RUN", 1)
    cluster = kafka(svc)
    made = connect(api)
    keys = buffered(svc, clock, engine, cluster, made, range(3), range(3, 6), range(6, 9))
    spoil(store_of(svc), keys[0], tail=True)
    for _ in range(16):
        run(svc, clock)
        if not waiting(svc, made):
            break
    assert indexed(app, made) == list(range(9)) and waiting(svc, made) == []
    assert any("read again from the stream" in line and keys[0] in line for line in app.logs)
    assert written_down(svc, made) == []


def test_more_files_are_gone_than_are_read_again_at_a_time(
        app, api, svc, clock, engine, monkeypatch):
    monkeypatch.setattr(flowing(), "REREAD_FILES", 1)
    cluster = kafka(svc)
    made = connect(api)
    keys = buffered(svc, clock, engine, cluster, made, range(2), range(2, 4), range(4, 6))
    for key in keys:
        store_of(svc).delete(key)
    stream = svc.worker.live(made["id"]).stream
    seen = []
    for _ in range(8):
        run(svc, clock)
        seen.append(len(stream.reading_again) + len(stream.restored))
    assert max(seen) == 1, "one file's events are held at a time"
    assert indexed(app, made) == list(range(6)) and waiting(svc, made) == []
    assert failed_files(svc, made) == 0 and said(api, made) == ""


def test_the_first_part_of_a_read_is_lost_and_the_server_stopped(
        app, api, svc, clock, engine, monkeypatch):
    """Two faults at once. One read is larger than a file takes: its first part is in a
    file, the write of the second part is refused, and the server stops. The first file
    is gone when it starts. The read comes again (its position was never saved) with
    its first part left out, because a file holds it; and that file is read again."""
    line = len('{"n":10,"pad":"%s"}' % PAD) + 1
    monkeypatch.setattr(running, "MAX_BYTES", line * 60)
    cluster = kafka(svc)
    made = connect(api)
    store = store_of(svc)
    real, writes = store.put, []

    def put(key, data):
        if writes:
            raise OSError("503 Slow Down")
        writes.append(key)
        return real(key, data)
    monkeypatch.setattr(store, "put", put)
    produce(cluster, range(100), pad=PAD)
    engine.down = True
    run(svc, clock)
    key, = waiting(svc, made)
    assert offset_of(svc, made) is None and indexed(app, made) == []
    again = restarted(app, svc, cluster, clock)        # its stop cannot write either
    engine.down = False
    monkeypatch.setattr(store, "put", real)
    again.clients.system_store().delete(key)
    run(again, clock, 4)
    assert indexed(app, made) == list(range(100))
    assert waiting(again, made) == [] and offset_of(again, made) == "100"
    assert failed_files(again, made) == 0


# -- the stream does not give the events again -------------------------------------------

def test_events_the_topic_does_not_hold_any_more_are_a_loss_that_is_said(
        app, api, svc, clock, engine):
    cluster = kafka(svc)
    made = connect(api)
    key, = buffered(svc, clock, engine, cluster, made, range(5))
    store_of(svc).delete(key)
    expire(cluster, 5)                    # the topic's retention took them meanwhile
    run(svc, clock, 2)
    assert indexed(app, made) == [] and waiting(svc, made) == []
    # A failed run, a file that failed, and a warning that stays.
    message = said(api, made)
    assert key in message and "5 events are not indexed" in message
    assert failed_files(svc, made) == 1
    assert any("5 events are not indexed" in line and made["id"] in line for line in app.logs)
    produce(cluster, range(5, 8))
    run(svc, clock, 2)
    assert indexed(app, made) == [5, 6, 7] and said(api, made) == ""
    found = health_of(api, made)
    assert found["status"] == "warning" and "5 events are not indexed" in found["reason"]
    kinds = [item["kind"] for item in found["quality"]["problems"]]
    assert kinds == ["stream_gap", "failed_objects"]
    assert found["quality"]["problems"][0]["count"] == 5
    assert written_down(svc, made) == []


def test_only_a_part_of_the_events_is_still_in_the_topic(app, api, svc, clock, engine):
    cluster = kafka(svc)
    made = connect(api)
    for key in buffered(svc, clock, engine, cluster, made, [0], [1], [2], [3], [4]):
        store_of(svc).delete(key)
    expire(cluster, 3)
    run(svc, clock, 4)
    # What the topic still has is indexed, once; what it dropped is said.
    assert indexed(app, made) == [3, 4] and waiting(svc, made) == []
    found = health_of(api, made)
    assert found["status"] == "warning"
    problem = found["quality"]["problems"][0]
    assert problem["kind"] == "stream_gap" and problem["count"] == 3
    assert failed_files(svc, made) == 3


def test_a_file_of_which_a_part_comes_again_is_written_with_what_came(
        app, api, svc, clock, engine):
    cluster = kafka(svc)
    made = connect(api)
    engine.down = True
    produce(cluster, range(3))            # three record batches in one read, one file
    produce(cluster, range(3, 6))
    run(svc, clock)
    engine.down = False
    key, = waiting(svc, made)
    store_of(svc).delete(key)
    expire(cluster, 3)
    run(svc, clock, 2)
    assert indexed(app, made) == [3, 4, 5] and waiting(svc, made) == []
    message = said(api, made)
    assert "only 3 of its 6 events" in message and "3 events are not indexed" in message
    assert failed_files(svc, made) == 0, "the file was indexed with what came"
    run(svc, clock, 2)
    assert indexed(app, made) == [3, 4, 5] and said(api, made) == ""
    found = health_of(api, made)
    assert found["status"] == "warning" and "3 events are not indexed" in found["reason"]


def test_a_file_that_is_put_back_is_not_written_over_with_less(
        app, api, svc, clock, engine):
    """The topic holds only a part of its events by now. The file that came back holds
    them all, and it is the file that is indexed."""
    cluster = kafka(svc)
    made = connect(api)
    engine.down = True
    produce(cluster, range(3))
    produce(cluster, range(3, 6))
    run(svc, clock)
    engine.down = False
    key, = waiting(svc, made)
    with store_of(svc).open(key) as stream:
        data = stream.read()
    store_of(svc).delete(key)
    expire(cluster, 3)
    run(svc, clock)
    assert key in said(api, made)
    store_of(svc).put(key, data)
    run(svc, clock, 3)
    assert indexed(app, made) == [0, 1, 2, 3, 4, 5] and waiting(svc, made) == []
    found = health_of(api, made)
    assert found["status"] == "healthy" and found["quality"]["problems"] == []
    assert failed_files(svc, made) == 0


def test_a_stream_that_cannot_go_back_gives_the_file_up_as_before(
        app, api, svc, clock, engine):
    """A reader that offers no way back (it has no `rewind`): the file is looked for on
    `GONE_ATTEMPTS` runs and then given up, as a failed run and a file that failed."""
    kafka(svc)                            # what the connection is checked against
    stream = stream_readers(svc)          # and what it is read through
    made = connect(api)
    stream.put(StreamBatch([{"n": 0}, {"n": 1}], {"p": "2"}))
    engine.down = True
    run(svc, clock)
    engine.down = False
    key, = waiting(svc, made)
    store_of(svc).delete(key)
    for look in range(running.GONE_ATTEMPTS):
        assert waiting(svc, made) == [key]
        run(svc, clock)
        assert key in said(api, made)
    assert waiting(svc, made) == [] and indexed(app, made) == []
    assert failed_files(svc, made) == 1
    assert health_of(api, made)["status"] != "healthy"


# -- the setting -------------------------------------------------------------------------

@pytest.mark.parametrize("text, wanted", [
    ("", 4), ("1", 1), ("64", 64), ("65", 64), ("0", 4), ("-3", 4), ("many", 4), ("2.5", 4)])
def test_how_many_files_are_read_again_at_a_time_is_a_setting(monkeypatch, text, wanted):
    monkeypatch.setenv("TRAILGREP_STREAM_REREAD_FILES", text)
    assert flowing().REREAD_VARIABLE == "TRAILGREP_STREAM_REREAD_FILES"
    assert flowing()._reread_files() == wanted
