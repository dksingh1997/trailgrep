"""The object that holds the footers of the segments of an index in a bucket
(`engine/chunk/remote.py`): a search with an empty cache fetches it with one request, and
does not ask for the end of every segment.

What a search returns is checked against `FakeEngine`; what it costs, on the count of
requests and bytes, with the stand-ins for a bucket of test_chunk_bucket.py. The end a
reader asks of a segment is made small here, and so are the slices of the token index, so
that the segments of a few hundred events are larger than that end and get listed in the
object. With the usual quarter megabyte a segment that small comes whole with one request
and the object does not list it.
"""

import json
import os
import shutil
import struct
import sys
import time
import zlib

import pytest

from trailgrep.engine.chunk import commit, remote, tokenindex
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.chunk.segment import SUFFIX
from trailgrep.engine.fake import FakeEngine

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from test_chunk_bucket import (BY_WHO, COLD_READ, COMMIT_READ, COUNT, DIR,  # noqa: E402,F401
                               NEWEST, SETTINGS_READ,
                               Lake, bodies_for, cached_chunks, clean_environment,
                               events_of, filled, lake as lake, only_the_mark, spent)
from test_chunk_engine import (TRICKY_CALLS, TRICKY_EVENTS, TRICKY_QUERIES,  # noqa: E402
                               TRICKY_ROWS, compare_many, load, term)

#: Enough of the end of a test segment for its footer and the end of its token index, and
#: too little for the index itself. After merging, the 48 origin-bearing chunk IDs
#: increase the footer to roughly 1,740 bytes plus the trailer and slice directory.
TAIL = 1600
MERGED_TAIL = 2304

BODIES = [COUNT, BY_WHO, dict(NEWEST, track_total_hits=True),
          {"query": term("who", "user6"), "size": 50, "track_total_hits": True},
          {"query": term("note", "only123"), "size": 5, "track_total_hits": True}]


@pytest.fixture(autouse=True)
def small(monkeypatch):
    monkeypatch.setattr(tokenindex, "SLICE_PAIRS", 64)
    monkeypatch.setattr(remote, "TAIL_BYTES", TAIL)


def at_every_change(monkeypatch):
    """Have the object written with every ingest, and not once a minute."""
    monkeypatch.setattr(remote, "FOOTERS_SECONDS", 0)


def one_word(word):
    return {"query": term("note", word), "size": 5, "track_total_hits": True}


def ids(found):
    return [hit["_source"]["_id"] for hit in found["hits"]["hits"]]


def objects(lake):
    """The names of the footers objects of the index `t` in the bucket."""
    return [key[len(DIR) + 1:] for key in lake.keys(remote.FOOTERS_SUFFIX)]


def said(lake):
    """`(name, segments, replaced)` of the one footers object of `t`: the segments it
    holds the footers of as `{name: (size, footer, end of the token index)}`, and the
    names it gives as replaced."""
    (name,) = objects(lake)
    segments, replaced = remote.read_footers(lake.read("%s/%s" % (DIR, name)))
    return name, segments, replaced


def names(lake):
    """The names of the segments of `t` in the bucket, replaced ones included."""
    return [key[len(DIR) + 1:-len(SUFFIX)] for key in lake.segments()]


def parts_of(engine):
    """The parts in the cache of an engine: `{segment: [part, ...]}`; the footers object
    is under `footers`."""
    found = {}
    for folder, _, files in os.walk(engine.bucket.cache.directory):
        kept = sorted(name for name in files if name != "lock" and not name.endswith(".lock"))
        if kept:
            found[os.path.basename(folder)] = kept
    return found


def opened(engine):
    """The names of the segments of `t` an engine has opened."""
    return sorted(name[:-len(SUFFIX)] for name in engine._folder("t")._open)


def three_segments(lake, **options):
    """`(fake, writer)`: 480 events in three segments of sixteen chunks, each with a
    token index of sixteen slices, and larger than the end a reader asks for."""
    fake, writer = filled(lake, events_of(480), (160, 160, 160), **options)
    stored = writer.storage("t")
    assert (stored["chunk_count"], stored["segments"]) == (48, 3)
    for segment in writer._folder("t").live():
        footer = segment.size - 24 - sum(segment._tix)
        assert footer + 24 + segment._tix_end < TAIL < segment.size - segment._tix[0]
    return fake, writer


def sealed(body):
    return body + struct.pack("<I", zlib.crc32(body) & 0xffffffff)


# --------------------------------------------------------------------------- the object


def test_the_object_reads_back_as_it_was_written():
    entries = [("001a-aa", 5000, b"footer of a", b""),
               ("001b-bb", 70000, bytes(range(256)) * 3, b"where the slices are")]
    data = remote.pack_footers(entries, ["0019-xx", "0019-yy"])
    assert remote.read_footers(data) == (
        {"001a-aa": (5000, b"footer of a", b""),
         "001b-bb": (70000, bytes(range(256)) * 3, b"where the slices are")},
        ["0019-xx", "0019-yy"])
    assert remote.read_footers(remote.pack_footers([])) == ({}, [])
    assert remote.read_footers(remote.pack_footers([], ["only-replaced"])) == (
        {}, ["only-replaced"])
    assert remote.read_footers(bytearray(data)) == remote.read_footers(data)


def test_a_damaged_object_is_refused():
    data = remote.pack_footers([("001a-aa", 5000, b"footer of a", b"end"),
                                ("001b-bb", 70000, b"footer of b", b"")], ["0019-xx"])
    for at in range(len(data)):
        for bit in (1, 0x80):
            damaged = bytearray(data)
            damaged[at] ^= bit
            with pytest.raises(ValueError):
                remote.read_footers(bytes(damaged))
    for cut in range(len(data)):
        with pytest.raises(ValueError):
            remote.read_footers(data[:cut])
    for more in (b"\x00", data[-4:], data):
        with pytest.raises(ValueError):
            remote.read_footers(data + more)
    # Whole by its checksum and still wrong: bytes that belong to nothing, more segments
    # counted than there are, a length that points past the end.
    body = data[:-4]
    count = struct.unpack_from("<I", body, 8)[0]
    assert count == 2
    for wrong in (body + b"more",
                  body[:8] + struct.pack("<I", 3) + body[12:],
                  body[:8] + struct.pack("<I", 1) + body[12:],
                  body[:12] + struct.pack("<H", 4000) + body[14:],
                  body[:22] + struct.pack("<I", 1 << 30) + body[26:],
                  b"TGFOOT2\n" + body[8:], b""):
        with pytest.raises(ValueError):
            remote.read_footers(sealed(wrong))
    assert remote.read_footers(sealed(body))[1] == ["0019-xx"]


def test_the_name_says_what_the_object_lists():
    name = remote.footers_name(["b", "a"], ["y", "x"])
    assert name == remote.footers_name(["a", "b"], ["x", "y"])
    assert name == remote.footers_name(iter(["a", "b"]), iter(["x", "y"]))
    assert name.startswith("footers.2-") and name.endswith(".tgf") and len(name) == 22
    others = [remote.footers_name(*what) for what in (
        (["a", "b"],), (["a"], ["x", "y"]), (["a", "b", "c"], ["x", "y"]),
        (["a", "b"], ["x"]), (["a", "b"], ["x", "z"]), (["a", "b", "x"], ["y"]),
        (["a", "b", "x", "y"],), ([], ["a", "b", "x", "y"]), ([],))]
    assert len(set(others + [name])) == len(others) + 1
    assert remote.footers_name([]) == "footers.0-%08x.tgf" % (zlib.crc32(b"\n\n"),)


# --------------------------------------------------------------------------- reading


def test_a_search_with_an_empty_cache_fetches_the_footers_with_one_request(lake, monkeypatch):
    at_every_change(monkeypatch)
    fake, writer = three_segments(lake)
    name, held, replaced = said(lake)
    assert sorted(held) == names(lake) and replaced == []
    assert name == remote.footers_name(held) and name.startswith("footers.3-")
    for segment in writer._folder("t").live():
        size, footer, end = held[segment.id]
        assert size == segment.size and len(end) == segment._tix_end == 8 * 16 + 24
        assert lake.read("%s/%s%s" % (DIR, segment.id, SUFFIX))[-24 - len(footer):-24] == footer
    size = len(lake.read("%s/%s" % (DIR, name)))

    reader = lake.engine()
    found, cost = spent(reader, lambda: reader.search(["t"], one_word("only123")))
    assert ids(found) == ["e00123"]
    # The object; of each segment the one slice the word is in; one chunk of the 48.
    # Without the object it is the end and a slice of each segment, and the chunk.
    assert cost["lists"] == 1 and cost["gets"] == 1 + 3 + 1 + COLD_READ
    assert cached_chunks(reader) == ["c12"]
    parts = parts_of(reader)
    assert parts.pop("footers") == [name]
    assert sorted(parts) == names(lake)
    for kept in parts.values():
        assert "footer" in kept and "tixd" in kept and "tix" not in kept
        assert len([part for part in kept if part[0] == "t" and part[1:].isdigit()]) == 1
    assert size < cost["bytes_read"] < size + 3 * 400 + 2000

    # Again it reads nothing, and so does another engine of the same machine.
    _, cost = spent(reader, lambda: reader.search(["t"], one_word("only123")))
    assert (cost["lists"], cost["gets"]) == (1, 0)
    again = lake.engine(cache_dir=reader.bucket.cache.directory.rsplit(os.sep, 1)[0])
    found, cost = spent(again, lambda: again.search(["t"], one_word("only123")))
    assert ids(found) == ["e00123"] and cost["gets"] == COLD_READ
    compare_many(fake, reader, BODIES)
    compare_many(fake, lake.engine(), BODIES)

    # The object is a help and nothing more: without it the answers are the same.
    lake.store().delete("%s/%s" % (DIR, name))
    plain = lake.engine()
    found, cost = spent(plain, lambda: plain.search(["t"], one_word("only123")))
    assert ids(found) == ["e00123"] and cost["gets"] == 3 * 2 + 1 + COLD_READ
    assert "footers" not in parts_of(plain)
    compare_many(fake, lake.engine(), BODIES)


def test_a_cache_that_dropped_the_footers_gets_them_from_the_object_again(lake, monkeypatch):
    """A cache drops its oldest parts when it is full, and a folder can be emptied under
    an engine that runs. The engine remembers what the object said and not its bytes:
    it reads the copy in the cache, or fetches the object once more, and does not go
    back to asking for the end of every segment."""
    at_every_change(monkeypatch)
    fake, writer = three_segments(lake)
    name = said(lake)[0]
    reader = lake.engine()
    found, cost = spent(reader, lambda: reader.search(["t"], one_word("only123")))
    assert ids(found) == ["e00123"] and cost["gets"] == 1 + 3 + 1 + COLD_READ

    # The footers are gone and the object is still in the cache: nothing is fetched.
    for segment in names(lake):
        reader.bucket.cache.forget(DIR, segment, "footer")
    reader._folders.clear()
    found, cost = spent(reader, lambda: reader.search(["t"], one_word("only123")))
    assert ids(found) == ["e00123"] and cost["gets"] == COLD_READ
    assert all("footer" in parts for parts in parts_of(reader).values() if parts != [name])

    # Everything is gone: the object is fetched again, and what the first search read.
    shutil.rmtree(reader.bucket.cache.directory)
    reader._folders.clear()
    found, cost = spent(reader, lambda: reader.search(["t"], one_word("only123")))
    assert ids(found) == ["e00123"] and cost["gets"] == 1 + 3 + 1 + COLD_READ
    assert parts_of(reader).pop("footers") == [name]
    compare_many(fake, reader, BODIES)

    # One footer gone and nothing else: its end is one request, as the object would be.
    reader.bucket.cache.forget(DIR, names(lake)[0], "footer")
    reader.bucket.cache.forget(DIR, "footers", name)
    reader._folders.clear()
    found, cost = spent(reader, lambda: reader.search(["t"], one_word("only123")))
    assert ids(found) == ["e00123"] and cost["gets"] == 1 + COLD_READ
    assert "footers" not in parts_of(reader)


def test_a_cache_that_keeps_nothing_does_not_fetch_the_object_twice(lake, monkeypatch):
    at_every_change(monkeypatch)
    fake, writer = three_segments(lake)
    reader = lake.engine()
    monkeypatch.setattr(reader.bucket.cache, "write", lambda *given, **more: None)
    found, first = spent(reader, lambda: reader.search(["t"], one_word("only123")))
    assert ids(found) == ["e00123"]
    reader._folders.clear()
    found, second = spent(reader, lambda: reader.search(["t"], one_word("only123")))
    assert ids(found) == ["e00123"]
    assert second["gets"] == first["gets"] - 1, "the object was of no use and is left alone"
    compare_many(fake, reader, BODIES)


def test_a_token_index_that_is_not_cut_is_read_whole_after_the_object(lake, monkeypatch):
    monkeypatch.setattr(tokenindex, "SLICE_PAIRS", 0)
    at_every_change(monkeypatch)
    fake, writer = filled(lake, events_of(480), (160, 160, 160))
    name, held, replaced = said(lake)
    assert sorted(held) == names(lake) and [end for _, _, end in held.values()] == [b""] * 3
    reader = lake.engine()
    found, cost = spent(reader, lambda: reader.search(["t"], one_word("only123")))
    assert ids(found) == ["e00123"]
    # The object, the token index of each segment, one chunk. Without it the end of
    # each segment comes first: three requests more.
    assert cost["lists"] == 1 and cost["gets"] == 1 + 3 + 1 + COLD_READ
    compare_many(fake, lake.engine(), BODIES)


def test_every_search_answers_the_same_with_the_object(lake, monkeypatch):
    at_every_change(monkeypatch)
    fake, writer = filled(lake, TRICKY_EVENTS, TRICKY_CALLS, chunk_rows=TRICKY_ROWS)
    bodies = bodies_for(TRICKY_QUERIES)
    assert len(objects(lake)) == 1
    compare_many(fake, lake.engine(), bodies)
    workers = lake.engine(scan_workers=2, scan_min_rows=0)
    try:
        compare_many(fake, workers, bodies)
    finally:
        workers.close()


def test_a_segment_the_object_does_not_know_is_read_as_before(lake, monkeypatch):
    fake, writer = three_segments(lake)
    # Written when the second segment came, and not again within the minute.
    name, held, replaced = said(lake)
    assert name.startswith("footers.2-") and sorted(held) == names(lake)[:2]
    reader = lake.engine()
    found, cost = spent(reader, lambda: reader.search(["t"], one_word("only123")))
    assert ids(found) == ["e00123"]
    # The object and a slice of the two segments it holds; the end and a slice of the
    # third; one chunk.
    assert cost["gets"] == 1 + 2 + 2 + 1 + COLD_READ
    compare_many(fake, lake.engine(), BODIES)

    # A reader that lacks the footer of one segment asks for its end and not for the
    # object, even when a new object lists it.
    at_every_change(monkeypatch)
    more = events_of(160, start=480)
    fake.ingest("t", more)
    load(writer, "t", more)
    newer, held, _ = said(lake)
    assert newer.startswith("footers.4-") and sorted(held) == names(lake)
    found, cost = spent(reader, lambda: reader.search(["t"], one_word("only600")))
    assert ids(found) == ["e00600"]
    assert parts_of(reader)["footers"] == [name], "the new object was not fetched"
    assert cost["gets"] <= 1 + 4 + 1
    compare_many(fake, reader, BODIES)


def test_what_the_object_says_of_other_segments_is_ignored(lake, monkeypatch):
    at_every_change(monkeypatch)
    fake, writer = three_segments(lake)
    name, held, _ = said(lake)
    first, second, third = names(lake)
    # The first as it is; the second with another size; the third not at all; and two
    # segments that are not in the bucket, one of them as replaced.
    wrong = [(first,) + held[first],
             (second, held[second][0] + 1) + held[second][1:],
             ("0000000000000-000000000000",) + held[third]]
    lake.write("%s/%s" % (DIR, name), remote.pack_footers(wrong, ["0000000000001-000000000000"]))
    reader = lake.engine()
    found, cost = spent(reader, lambda: reader.search(["t"], one_word("only123")))
    assert ids(found) == ["e00123"]
    assert cost["gets"] == 1 + 1 + 2 * 2 + 1 + COLD_READ
    assert opened(reader) == names(lake)
    compare_many(fake, reader, BODIES)
    compare_many(fake, lake.engine(), BODIES)


@pytest.mark.parametrize("damage", ["cut", "bit", "other", "empty"])
def test_a_damaged_object_is_not_believed(lake, monkeypatch, damage):
    at_every_change(monkeypatch)
    fake, writer = three_segments(lake)
    name, held, _ = said(lake)
    key = "%s/%s" % (DIR, name)
    data = bytearray(lake.read(key))
    if damage == "cut":
        data = data[:len(data) // 2]
    elif damage == "bit":
        data[len(data) // 3] ^= 4
    elif damage == "other":
        data = bytearray(b"not the footers of anything" * 40)
    else:
        data = bytearray()
    lake.write(key, bytes(data))
    reader = lake.engine()
    found, cost = spent(reader, lambda: reader.search(["t"], one_word("only123")))
    assert ids(found) == ["e00123"]
    # One request for nothing, then every segment as before there was the object.
    assert cost["gets"] == 1 + 3 * 2 + 1 + COLD_READ
    assert "footers" not in parts_of(reader), "what is damaged is not kept"
    compare_many(fake, reader, BODIES)
    # It is not asked for again by this engine, and the next ingest writes a good one.
    _, cost = spent(reader, lambda: reader.search(["t"], one_word("only124")))
    assert cost["gets"] <= 3 + 1
    more = events_of(160, start=480)
    fake.ingest("t", more)
    load(writer, "t", more)
    newer, held, _ = said(lake)
    assert newer != name and sorted(held) == names(lake)
    cold = lake.engine()
    found, cost = spent(cold, lambda: cold.search(["t"], one_word("only123")))
    assert ids(found) == ["e00123"] and cost["gets"] == 1 + 4 + 1 + COLD_READ
    compare_many(fake, cold, BODIES)


def test_an_object_that_is_gone_when_it_is_asked_for_is_done_without(lake, monkeypatch):
    at_every_change(monkeypatch)
    fake, writer = three_segments(lake)
    name, held, _ = said(lake)
    reader = lake.engine()
    wanted = [(segment, held[segment][0]) for segment in names(lake)]
    # Listed, and taken away by a newer one before the read.
    gone = remote.footers_name(["a", "b"])
    before = reader.bucket.stats()["gets"]
    assert reader.bucket.install_footers(DIR, gone, 2000, wanted) == frozenset()
    assert reader.bucket.stats()["gets"] == before + 1 and parts_of(reader) == {}
    found, cost = spent(reader, lambda: reader.search(["t"], one_word("only123")))
    assert ids(found) == ["e00123"] and cost["gets"] == 1 + 3 + 1 + COLD_READ
    compare_many(fake, reader, BODIES)


def test_the_object_is_fetched_only_when_that_is_less_to_read(lake, monkeypatch):
    at_every_change(monkeypatch)
    fake, writer = three_segments(lake)
    name, held, _ = said(lake)
    size = len(lake.read("%s/%s" % (DIR, name)))
    wanted = [(segment, held[segment][0]) for segment in names(lake)]

    def fetched(engine, name=name, size=size, wanted=wanted):
        before = engine.bucket.stats()["gets"]
        engine.bucket.install_footers(DIR, name, size, wanted)
        return engine.bucket.stats()["gets"] - before

    # A request counts as much as `REQUEST_BYTES`: with that at nothing, an object
    # that is larger than the ends it stands for is left where it is.
    monkeypatch.setattr(remote, "REQUEST_BYTES", 0)
    assert 3 * 256 < size < 3 * TAIL
    monkeypatch.setattr(remote, "TAIL_BYTES", 256)
    assert fetched(lake.engine()) == 0
    monkeypatch.setattr(remote, "TAIL_BYTES", TAIL)
    assert fetched(lake.engine()) == 1
    # Three requests for the ends against one for the object.
    monkeypatch.setattr(remote, "REQUEST_BYTES", 1 << 20)
    monkeypatch.setattr(remote, "TAIL_BYTES", 256)
    assert fetched(lake.engine()) == 1
    # Never for one segment, and never by an engine that keeps nothing.
    assert fetched(lake.engine(), wanted=wanted[:1]) == 0
    assert fetched(lake.engine(cache_bytes=0)) == 0
    # Nor for segments whose footers are there already.
    reader = lake.engine()
    reader.search(["t"], COUNT)
    assert fetched(reader) == 0


def test_an_engine_without_a_cache_neither_reads_nor_writes_the_object(lake, monkeypatch):
    at_every_change(monkeypatch)
    fake, writer = filled(lake, events_of(480), (160, 160, 160), cache_bytes=0)
    assert objects(lake) == []
    assert writer.compact("t") >= 0 and objects(lake) == []
    other = lake.engine()
    more = events_of(160, start=480)
    fake.ingest("t", more)
    load(other, "t", more)
    assert len(objects(lake)) == 1
    reader = lake.engine(cache_bytes=0)
    start = reader.bucket.stats()["bytes_read"]
    compare_many(fake, reader, BODIES)
    assert reader.bucket.stats()["bytes_read"] > start
    assert not os.path.exists(reader.bucket.cache.directory)


# --------------------------------------------------------------------------- writing


def test_while_events_come_in_the_object_is_written_once_a_minute(lake, monkeypatch):
    writer = lake.engine()
    writer.create_index("t")
    events = events_of(800)
    load(writer, "t", events[:160])
    assert objects(lake) == [], "one segment: nothing to gain"
    load(writer, "t", events[160:320])
    first = objects(lake)
    assert len(first) == 1 and first[0].startswith("footers.2-")
    puts = writer.bucket.stats()["puts"]
    load(writer, "t", events[320:480])
    assert objects(lake) == first, "not again within the minute"
    assert writer.bucket.stats()["puts"] == puts + 3, \
        "the reservation, the segment and its committed receipt"
    # Nor by a call that finds nothing changed.
    assert writer.apply_retention("t") == 0 and objects(lake) == first
    # When the minute is over, the next ingest writes it and takes the old one away.
    monkeypatch.setattr(remote, "FOOTERS_SECONDS", 0)
    load(writer, "t", events[480:640])
    (second,) = objects(lake)
    assert second.startswith("footers.4-") and sorted(said(lake)[1]) == names(lake)
    # An object that is up to date is left alone, also by another machine.
    puts = writer.bucket.stats()["puts"]
    assert writer.apply_retention("t") == 0 and lake.engine().apply_retention("t") == 0
    assert objects(lake) == [second] and writer.bucket.stats()["puts"] == puts


def test_the_time_of_the_bucket_holds_another_machine_back(tmp_path, monkeypatch):
    # In a folder a listing gives the time an object was written; the stand-ins for S3
    # and Azure give a fixed one.
    lake = Lake(tmp_path, "folder")
    writer = lake.engine()
    writer.create_index("t")
    events = events_of(640)
    load(writer, "t", events[:320], (160, 160))
    first = objects(lake)
    assert len(first) == 1
    other = lake.engine()
    load(other, "t", events[320:480])
    assert objects(lake) == first, "written by the first machine less than a minute ago"
    monkeypatch.setattr(remote, "FOOTERS_SECONDS", 0.05)
    time.sleep(0.1)
    load(other, "t", events[480:])
    (second,) = objects(lake)
    assert second.startswith("footers.4-")


def test_a_deletion_and_retention_write_the_object_at_once(lake):
    now = time.time()

    def at(age_days, number):
        moment = time.gmtime(now - age_days * 86400 + number)
        return {"_time": time.strftime("%Y-%m-%dT%H:%M:%S.000Z", moment),
                "_id": "r%d-%d" % (age_days, number), "n": number,
                "who": "user%d" % (number % 7), "note": "only%d shared words" % number}

    events = [at(40, number) for number in range(160)] + \
        [at(2, number) for number in range(320)]
    fake = FakeEngine()
    fake.create_index("t")
    fake.ingest("t", events)
    writer = lake.engine(grace_seconds=0)
    writer.create_index("t", retention_days=30)
    load(writer, "t", events, (160, 160, 160))
    (first,) = objects(lake)
    assert first.startswith("footers.2-")
    bodies = [COUNT, BY_WHO, {"query": term("who", "user6"), "size": 500,
                              "track_total_hits": True}]

    # A deletion writes the three segments again.
    fake.delete_matching("t", 'who:"user6"')
    fake.mature("t")
    writer.delete_matching("t", 'who:"user6"')
    second, held, replaced = said(lake)
    assert second != first and sorted(held) == names(lake) and replaced == []
    compare_many(fake, lake.engine(), bodies)

    # Retention takes the oldest segment as a whole.
    assert writer.apply_retention("t") == 160 - 22
    third, held, replaced = said(lake)
    assert third != second and sorted(held) == names(lake) and len(held) == 2
    reader = lake.engine()
    found, cost = spent(reader, lambda: reader.search(["t"], COUNT))
    assert found["hits"]["total"]["value"] == 320 - 45
    # Counting everything needs the footers and nothing else.
    assert cost["gets"] == 1 + COLD_READ


@pytest.mark.parametrize("tail, extra_gets", [(TAIL, 2), (MERGED_TAIL, 0)])
def test_a_merge_into_one_segment_takes_the_object_away(lake, monkeypatch, tail, extra_gets):
    monkeypatch.setattr(remote, "TAIL_BYTES", tail)
    fake, writer = three_segments(lake, grace_seconds=0)
    assert len(objects(lake)) == 1
    assert writer.compact("t") == 1
    assert len(lake.segments()) == 1 and objects(lake) == []
    reader = lake.engine()
    found, cost = spent(reader, lambda: reader.search(["t"], one_word("only123")))
    # A short tail needs separate reads for the larger footer and slice directory.
    assert ids(found) == ["e00123"] and cost["gets"] == 2 + 1 + COLD_READ + extra_gets
    compare_many(fake, lake.engine(), BODIES)


def before_records(lake):
    """Make `t` an index from before there were commit records (`store.py`): none is
    stored, and its settings do not say that it goes by them. What a merge replaced is
    then told by the segments themselves, and by the footers object."""
    for key in lake.keys():
        if key.startswith("%s/%s" % (DIR, commit.PREFIX)):
            lake.store().delete(key)
    settings = json.loads(lake.read("%s/index.json" % DIR).decode("utf-8"))
    del settings["commits"]
    lake.write("%s/index.json" % DIR, json.dumps(settings, sort_keys=True).encode("utf-8"))


def merged_once(lake):
    """`(fake, writer, the merged segment, the three it replaced, the footers object)`
    of an index whose three segments were merged a moment ago."""
    fake, writer = three_segments(lake, grace_seconds=300)
    old = names(lake)
    assert writer.compact("t") == 1
    name, held, replaced = said(lake)
    (merged,) = [segment for segment in names(lake) if segment not in old]
    assert sorted(held) == [merged] and replaced == old
    assert name == remote.footers_name([merged], old) and name.startswith("footers.1-")
    return fake, writer, merged, old, name


@pytest.mark.parametrize("tail, extra_gets", [(TAIL, 2), (MERGED_TAIL, 0)])
def test_replaced_segments_are_not_opened_by_a_search(lake, monkeypatch, tail, extra_gets):
    monkeypatch.setattr(remote, "TAIL_BYTES", tail)
    fake, writer, merged, old, name = merged_once(lake)
    reader = lake.engine()
    found, cost = spent(reader, lambda: reader.search(["t"], one_word("only123")))
    assert ids(found) == ["e00123"]
    # The commit record says which segments are no longer part of the index: the three
    # the merge replaced are still in the bucket and are not asked for. What is asked
    # for is the end of the merged segment, a slice of it and a chunk. A short
    # tail also requires the footer and slice directory to be fetched separately.
    assert cost["gets"] == 1 + 1 + 1 + COLD_READ + extra_gets
    assert opened(reader) == [merged] and sorted(parts_of(reader)) == [merged]
    compare_many(fake, reader, BODIES)

    # The writer still sees them, and takes them away when their time is over; the
    # object then has nothing left to say.
    writer.bucket.grace = 0.0
    assert writer.apply_retention("t") == 0
    assert names(lake) == [merged] and objects(lake) == []
    compare_many(fake, lake.engine(), BODIES)


def test_an_index_from_before_commit_records_is_told_by_the_object_what_is_replaced(lake):
    fake, writer, merged, old, name = merged_once(lake)
    before_records(lake)
    reader = lake.engine()
    found, cost = spent(reader, lambda: reader.search(["t"], one_word("only123")))
    assert ids(found) == ["e00123"]
    # The object, a slice of the merged segment and a chunk: the three it replaced are
    # still in the bucket and are not asked for.
    assert cost["gets"] == 1 + 1 + 1 + SETTINGS_READ
    assert opened(reader) == [merged] and sorted(parts_of(reader)) == sorted([merged, "footers"])
    compare_many(fake, reader, BODIES)
    # The next search does not read the object again for the segments it left out.
    size = os.path.getsize(reader.bucket.cache.path(DIR, "footers", name))
    _, cost = spent(reader, lambda: reader.search(["t"], one_word("only300")))
    assert cost["gets"] <= 2 and cost["bytes_read"] < size + 400 + 2000
    # Without the object every segment in the bucket is opened, and the answers are
    # the same.
    lake.store().delete("%s/%s" % (DIR, name))
    plain = lake.engine()
    compare_many(fake, plain, BODIES)
    assert opened(plain) == names(lake) and len(opened(plain)) == 4

    # The writer takes them away when their time is over, as it always did. The next
    # one that rewrites the index, or finds its segments old enough to be named, gives
    # it its first commit record, and from then on it is read by records.
    later = lake.engine(grace_seconds=0)
    assert later.apply_retention("t") == 0
    assert names(lake) == [merged] and objects(lake) == []
    assert later.compact("t") == 0
    (record,) = [commit.Commit.read(lake.read(key)) for key in lake.keys()
                 if key.startswith("%s/%s" % (DIR, commit.PREFIX))]
    assert sorted(record.segments) == [merged] and record.number == 1
    compare_many(fake, lake.engine(), BODIES)


def test_small_segments_a_merge_replaced_are_named_too(lake, monkeypatch):
    # With the usual end of a quarter megabyte no segment here is listed with its
    # footer; the ones a merge replaced are still named, so that a search skips them.
    monkeypatch.setattr(remote, "TAIL_BYTES", 256 << 10)
    events = events_of(90)
    fake = FakeEngine()
    fake.create_index("t")
    fake.ingest("t", events)
    writer = lake.engine(grace_seconds=300)
    writer.create_index("t")
    load(writer, "t", events, (10,) * 9)          # the eighth small segment starts a merge
    live = [segment.id for segment in writer._folder("t").live()]
    name, held, replaced = said(lake)
    assert held == {} and name.startswith("footers.0-")
    assert sorted(replaced + live) == names(lake) and len(replaced) == 8
    reader = lake.engine()
    found, cost = spent(reader, lambda: reader.search(["t"], COUNT))
    assert found["hits"]["total"]["value"] == 90
    assert cost["gets"] == 1 + len(live) + COLD_READ
    assert opened(reader) == sorted(live)
    compare_many(fake, reader, BODIES[:4])
    compare_many(fake, lake.engine(), BODIES[:4])


def test_an_index_made_again_starts_without_the_old_object(lake, monkeypatch):
    at_every_change(monkeypatch)
    fake, writer = three_segments(lake)
    name, _, _ = said(lake)
    left = dict((key, lake.read(key)) for key in lake.keys() if not key.endswith("index.json"))
    assert "%s/%s" % (DIR, name) in left
    writer.delete_index("t")
    assert lake.keys() == [only_the_mark(lake)]
    # A deletion that died half way: the settings say deleted, the rest is still there.
    for key, data in left.items():
        if ".lease." not in key:
            lake.write(key, data)
    other = lake.engine()
    assert not other.index_exists("t")
    other.create_index("t")
    assert lake.segments() == [] and objects(lake) == []
    assert other.search(["t"], COUNT)["hits"]["total"]["value"] == 0
    load(other, "t", events_of(320), (160, 160))
    (again,) = objects(lake)
    assert again != name and again.startswith("footers.2-")
    assert lake.engine().search(["t"], COUNT)["hits"]["total"]["value"] == 320


def test_an_index_in_a_folder_has_no_such_object(tmp_path, monkeypatch):
    at_every_change(monkeypatch)
    engine = ChunkEngine(str(tmp_path / "chunks"), scan_workers=0, chunk_rows=10)
    engine.create_index("t")
    load(engine, "t", events_of(480), (160, 160, 160))
    engine.delete_matching("t", 'who:"user6"')
    assert engine.apply_retention("t") == 0 and engine.compact("t") >= 0
    found = [name for _, _, files in os.walk(str(tmp_path / "chunks")) for name in files]
    assert found and not [name for name in found if name.startswith(remote.FOOTERS_PREFIX)]
    assert engine.search(["t"], COUNT)["hits"]["total"]["value"] == 480 - 68
