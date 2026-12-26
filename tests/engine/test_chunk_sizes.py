"""The two sizes a deployment can set for the chunk engine: the events in a chunk
(`TRAILGREP_CHUNK_ROWS`) and the most chunks in a merged segment
(`TRAILGREP_CHUNK_SEGMENT_CHUNKS`). They change what a search fetches and decodes, never
what it answers.
"""

import os
import subprocess
import sys

from trailgrep.engine import open_engine
from trailgrep.engine.chunk import maintain
from trailgrep.engine.fake import FakeEngine

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(os.path.dirname(HERE)), "src")
sys.path.insert(0, HERE)
from test_chunk_engine import compare, load, stamp, term  # noqa: E402

MIB = 1024 * 1024


def _sizes(**variables):
    """The sizes a new process starts with: events in a chunk, the size below which a
    chunk is small, the most chunks in a merged segment, the most text in a chunk."""
    return _started("from trailgrep.engine.chunk import maintain as m; "
                    "print(m.CHUNK_ROWS, m.SMALL_CHUNK, m.MAX_SEGMENT_CHUNKS, m.CHUNK_BYTES)",
                    variables)


def _started(code, variables):
    """What a new process prints for `code`, with the settings of the chunk engine in
    its environment replaced by `variables`."""
    env = dict((name, value) for name, value in os.environ.items()
               if not name.startswith("TRAILGREP_CHUNK_"))
    env["PYTHONPATH"] = SRC
    env.update(variables)
    out = subprocess.run([sys.executable, "-c", code], env=env, stdout=subprocess.PIPE,
                         check=True)
    return [float(word) if "." in word else int(word) for word in out.stdout.decode().split()]


def test_the_sizes_are_read_from_the_environment_when_a_process_starts():
    assert _sizes() == [8000, 4000, 256, 12 * MIB]
    assert (maintain.DEFAULT_CHUNK_ROWS, maintain.DEFAULT_MAX_SEGMENT_CHUNKS) == (8000, 256)
    assert _sizes(TRAILGREP_CHUNK_ROWS="2000", TRAILGREP_CHUNK_SEGMENT_CHUNKS="64") == [
        2000, 1000, 64, 12 * MIB]
    # A chunk of many events may hold more text, so that the count is what cuts it.
    assert _sizes(TRAILGREP_CHUNK_ROWS="32000") == [32000, 16000, 256, 32000 * 1536]
    # Out of range is brought into range; what is not a number is not used.
    assert _sizes(TRAILGREP_CHUNK_ROWS="5", TRAILGREP_CHUNK_SEGMENT_CHUNKS="1")[:3] == [
        100, 50, 2]
    assert _sizes(TRAILGREP_CHUNK_ROWS="9999999999",
                  TRAILGREP_CHUNK_SEGMENT_CHUNKS="100000")[::2] == [1000000, 4096]
    assert _sizes(TRAILGREP_CHUNK_ROWS="many", TRAILGREP_CHUNK_SEGMENT_CHUNKS=" ")[::2] == [
        8000, 256]


def _merge_at(**variables):
    return _started("from trailgrep.engine.chunk import maintain as m; print(m.COMPACT_AT)",
                    variables)[0]


def test_how_many_small_segments_start_a_merge_is_a_setting():
    assert maintain.MERGE_AT_VARIABLE == "TRAILGREP_CHUNK_MERGE_AT"
    assert _merge_at() == maintain.DEFAULT_COMPACT_AT == 8
    assert _merge_at(TRAILGREP_CHUNK_MERGE_AT="4") == 4
    assert _merge_at(TRAILGREP_CHUNK_MERGE_AT="1") == 2
    assert _merge_at(TRAILGREP_CHUNK_MERGE_AT="1000") == 64
    assert _merge_at(TRAILGREP_CHUNK_MERGE_AT="a few") == 8


READING = ("TAIL_BYTES", "RUN_GAP", "RUN_BYTES", "FETCH_THREADS", "REQUEST_BYTES",
           "FOOTERS_SECONDS", "FOOTERS_SEGMENTS")


def _reading(**variables):
    """How a new process reads a bucket: the values of `READING` in `remote`."""
    return _started("from trailgrep.engine.chunk import remote as r; print(%s)"
                    % ", ".join("r." + name for name in READING), variables)


def test_how_a_bucket_is_read_is_set_in_the_environment():
    from trailgrep.engine.chunk import remote

    usual = [256 << 10, 64 << 10, 16 << 20, 16, 1 << 20, 60.0, 1024]
    assert _reading() == usual
    assert [remote.SETTINGS[name][0] for name in (
        remote.TAIL_VARIABLE, remote.RUN_GAP_VARIABLE, remote.RUN_BYTES_VARIABLE,
        remote.FETCH_THREADS_VARIABLE, remote.REQUEST_BYTES_VARIABLE,
        remote.FOOTERS_SECONDS_VARIABLE, remote.FOOTERS_SEGMENTS_VARIABLE)] == usual
    assert sorted(remote.SETTINGS) == sorted(
        "TRAILGREP_CHUNK_" + name for name in (
            "TAIL_BYTES", "RUN_GAP_BYTES", "RUN_BYTES", "FETCH_THREADS", "REQUEST_BYTES",
            "FOOTERS_SECONDS", "FOOTERS_SEGMENTS"))
    # Sizes are numbers of bytes or carry a unit; the rest are plain numbers.
    assert _reading(TRAILGREP_CHUNK_TAIL_BYTES="64KiB", TRAILGREP_CHUNK_RUN_GAP_BYTES="0",
                    TRAILGREP_CHUNK_RUN_BYTES="4 MB", TRAILGREP_CHUNK_FETCH_THREADS="32",
                    TRAILGREP_CHUNK_REQUEST_BYTES="262144",
                    TRAILGREP_CHUNK_FOOTERS_SECONDS="0.5",
                    TRAILGREP_CHUNK_FOOTERS_SEGMENTS="0") == [
        64 << 10, 0, 4 << 20, 32, 262144, 0.5, 0]
    # Out of range is brought into range.
    assert _reading(TRAILGREP_CHUNK_TAIL_BYTES="1", TRAILGREP_CHUNK_RUN_GAP_BYTES="1TB",
                    TRAILGREP_CHUNK_RUN_BYTES="1", TRAILGREP_CHUNK_FETCH_THREADS="0",
                    TRAILGREP_CHUNK_REQUEST_BYTES="64GB",
                    TRAILGREP_CHUNK_FOOTERS_SECONDS="-3",
                    TRAILGREP_CHUNK_FOOTERS_SEGMENTS="1000000") == [
        64, 64 << 20, 64 << 10, 1, 1 << 30, 0.0, 65535]
    assert _reading(TRAILGREP_CHUNK_FETCH_THREADS="5000")[3] == 256
    # What is no number or no size leaves the usual value.
    assert _reading(TRAILGREP_CHUNK_TAIL_BYTES="a lot", TRAILGREP_CHUNK_RUN_GAP_BYTES="-",
                    TRAILGREP_CHUNK_RUN_BYTES="16 pieces",
                    TRAILGREP_CHUNK_FETCH_THREADS="many", TRAILGREP_CHUNK_REQUEST_BYTES="x",
                    TRAILGREP_CHUNK_FOOTERS_SECONDS="nan",
                    TRAILGREP_CHUNK_FOOTERS_SEGMENTS="1.5") == usual


def _events(count):
    return [{"_time": stamp(number * 1000), "_id": "e%05d" % number, "n": number,
             "who": "user%d" % (number % 7), "note": "only%d shared words here" % number}
            for number in range(count)]


BODIES = [
    {"size": 0, "track_total_hits": True},
    {"size": 0, "aggs": {"who": {"terms": {"field": "who", "size": 20}}}},
    {"size": 5, "sort": [{"_time": "desc"}]},
    {"query": term("note", "only1234"), "size": 3, "track_total_hits": True},
    {"query": term("who", "user3"), "size": 0, "track_total_hits": True},
]


def test_an_index_written_with_other_sizes_gives_the_same_answers(tmp_path, monkeypatch):
    monkeypatch.setattr(maintain, "CHUNK_ROWS", 100)
    monkeypatch.setattr(maintain, "SMALL_CHUNK", 50)
    monkeypatch.setattr(maintain, "MAX_SEGMENT_CHUNKS", 4)
    events = _events(2000)
    fake = FakeEngine()
    fake.create_index("t")
    fake.ingest("t", events)
    engine = open_engine("chunk", str(tmp_path / "small"), chunk_rows=100, scan_workers=0)
    engine.create_index("t")
    load(engine, "t", events, [250] * 8)
    engine.compact("t")
    live = engine._folder("t").live()
    assert sum(info.rows for segment in live for info in segment.chunks) == 2000
    assert max(info.rows for segment in live for info in segment.chunks) == 100
    assert max(len(segment.chunks) for segment in live) <= 4 and len(live) >= 5
    for body in BODIES:
        assert not compare(fake, engine, body)
    # The sizes are changed on an index that holds data: the old chunks are small
    # now, a merge packs them again, and nothing is lost on the way.
    monkeypatch.setattr(maintain, "CHUNK_ROWS", 400)
    monkeypatch.setattr(maintain, "SMALL_CHUNK", 200)
    monkeypatch.setattr(maintain, "MAX_SEGMENT_CHUNKS", 64)
    engine.chunk_rows = 400
    more = [dict(event, _id="f%05d" % event["n"], n=event["n"] + 2000,
                 _time=stamp((event["n"] + 2000) * 1000)) for event in _events(300)]
    fake.ingest("t", more)
    load(engine, "t", more)
    engine.compact("t")
    live = engine._folder("t").live()
    rows = sorted(info.rows for segment in live for info in segment.chunks)
    assert sum(rows) == 2300 and len(live) == 1
    # A merge packs whole small chunks until there are enough events for a chunk, so a
    # packed chunk holds from half a chunk to a chunk and a half.
    assert len(rows) <= 7 and 200 <= rows[0] and rows[-1] < 600, rows
    for body in BODIES:
        assert not compare(fake, engine, body)


def test_with_two_chunks_in_a_segment_nothing_is_merged(tmp_path, monkeypatch):
    monkeypatch.setattr(maintain, "CHUNK_ROWS", 100)
    monkeypatch.setattr(maintain, "SMALL_CHUNK", 50)
    monkeypatch.setattr(maintain, "MAX_SEGMENT_CHUNKS", 2)
    engine = open_engine("chunk", str(tmp_path), chunk_rows=100, scan_workers=0)
    engine.create_index("t")
    load(engine, "t", _events(2000), [100] * 20)
    assert len(engine._folder("t").live()) == 20
    assert engine.compact("t") == 0
    assert len(engine._folder("t").live()) == 20
