"""Where the native chunk reader meets the engine: `store.Formats` and `ChunkEngine`.

`TRAILGREP_CHUNK_NATIVE` chooses what reads the chunks: `auto` (the library written in
Rust when it can be loaded, else the Python reader), `off` (the Python reader) and
`require` (the library, or an error). `Formats.decode` is the one place that choice is
made, and nothing above it may tell which reader read a chunk: an index written once
gives the same answers under both, to a search in one process and to one that worker
processes read for.

`test_chunk_native.py` holds the two readers to each other chunk by chunk. This module
checks the switch and the engine on top of it. The tests that need the library are
skipped when it is not built (`native/build.sh`).
"""

import json
import os
import pickle
import sys

import pytest

from trailgrep.engine import PROFILES, EngineError, open_engine
from trailgrep.engine.chunk import codec, native, reference
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.chunk.store import Formats

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_chunk_engine import (compile_engine_filter, make_corpus,  # noqa: E402
                               random_filters)

try:
    LIBRARY = native.library_path()
except native.NativeError:
    LIBRARY = ""
needs_library = pytest.mark.skipif(
    not LIBRARY, reason="the native chunk reader is not built (run native/build.sh)")

ROWS = [{"_time": "2026-01-01T00:00:%02dZ" % number, "eventName": "Run%d" % (number % 3),
         "user": {"name": "u%d" % number}, "n": number} for number in range(40)]


def a_chunk(formats=None):
    return (formats or Formats(use_native=False)).encode(ROWS, "dense")


# ---------------------------------------------------------------------------- the switch


def test_off_reads_with_the_python_reader(monkeypatch):
    monkeypatch.setenv(native.MODE_VARIABLE, "off")
    formats = Formats()
    assert formats.native is None and formats.reader == "python"
    assert isinstance(formats.decode(a_chunk()), codec.Chunk)
    engine = ChunkEngine(os.devnull + "-never-opened")
    assert engine.reader == "python"


@needs_library
@pytest.mark.parametrize("mode", ["auto", "require", "", " Require "])
def test_auto_and_require_read_with_the_library_when_it_is_there(monkeypatch, mode):
    monkeypatch.setenv(native.MODE_VARIABLE, mode)
    formats = Formats()
    assert formats.native is native and formats.reader == "native"
    chunk = formats.decode(a_chunk())
    assert isinstance(chunk, native.NativeChunk)
    assert chunk.rows() == codec.decode_chunk(a_chunk()).rows()


def test_auto_without_a_library_reads_with_the_python_reader(monkeypatch, tmp_path):
    monkeypatch.setenv(native.LIBRARY_VARIABLE, str(tmp_path / "no-such-library.so"))
    monkeypatch.delenv(native.MODE_VARIABLE, raising=False)
    formats = Formats()
    assert formats.native is None and formats.reader == "python"
    assert isinstance(formats.decode(a_chunk(formats)), codec.Chunk)


def test_require_without_a_library_is_an_error_that_says_what_to_do(monkeypatch, tmp_path):
    monkeypatch.setenv(native.LIBRARY_VARIABLE, str(tmp_path / "no-such-library.so"))
    monkeypatch.setenv(native.MODE_VARIABLE, "require")
    with pytest.raises(EngineError) as caught:
        Formats()
    said = str(caught.value)
    assert said.startswith("chunk engine: the native chunk reader cannot be loaded")
    assert "native/build.sh" in said and native.LIBRARY_VARIABLE in said
    with pytest.raises(EngineError):
        ChunkEngine(str(tmp_path / "chunks"))


def test_a_value_that_is_no_mode_is_refused(monkeypatch, tmp_path):
    monkeypatch.setenv(native.MODE_VARIABLE, "sometimes")
    with pytest.raises(EngineError) as caught:
        Formats()
    assert "%s must be one of auto, off, require" % native.MODE_VARIABLE in str(caught.value)
    with pytest.raises(EngineError):
        open_engine("chunk", str(tmp_path / "chunks"))


@needs_library
def test_what_the_caller_says_comes_before_the_variable(monkeypatch):
    monkeypatch.setenv(native.MODE_VARIABLE, "off")
    assert Formats(use_native=True).reader == "native"
    monkeypatch.setenv(native.MODE_VARIABLE, "require")
    assert Formats(use_native=False).reader == "python"


def test_the_reference_format_is_never_read_by_the_library(monkeypatch):
    monkeypatch.setenv(native.MODE_VARIABLE, "auto")
    plain = Formats(True)
    assert plain.native is None and plain.reader == "reference"
    assert Formats(True, use_native=True).native is None
    data = plain.encode(ROWS, "dense")
    # A reference chunk in an index that is otherwise compact goes to its own reader.
    assert Formats().decode(data).rows() == reference.decode_chunk(data).rows()


@needs_library
def test_what_is_written_does_not_depend_on_the_reader():
    assert a_chunk(Formats(use_native=True)) == a_chunk(Formats(use_native=False))


@needs_library
def test_a_damaged_chunk_is_the_same_error_under_both(monkeypatch):
    data = bytearray(a_chunk())
    data[len(data) // 2] ^= 0x55
    said = []
    for use in (False, True):
        with pytest.raises(EngineError) as caught:
            Formats(use_native=use).decode(bytes(data)).rows()
        said.append(str(caught.value))
    assert said[0] == said[1] and said[0].startswith("chunk engine: a chunk cannot be read")


# ------------------------------------------------------------------------------ the engine


def _answers(engine, filters):
    """What a set of searches gives: counts, the first hits, and one aggregation."""
    out = []
    for query in filters:
        found = engine.search(["t"], {"query": query, "size": 25, "track_total_hits": True,
                                      "sort": [{"_time": "desc"}]})
        out.append((found["hits"]["total"]["value"],
                    [json.dumps(hit["_source"], sort_keys=True) for hit in found["hits"]["hits"]]))
    grouped = engine.search(["t"], {"query": {"match_all": {}}, "size": 0, "aggs": {
        "by": {"terms": {"field": "eventName", "size": 50}}}})
    out.append(json.dumps(grouped["aggregations"], sort_keys=True))
    return out


@needs_library
@pytest.mark.parametrize("workers", [0, 2])
def test_an_index_gives_the_same_answers_under_both_readers(monkeypatch, tmp_path, workers):
    """One index, written once; searched by an engine that reads with the Python reader
    and by one that reads with the library, in one process and with worker processes
    (which read the variable for themselves)."""
    events = make_corpus(1200, seed=7)
    filters = [compile_engine_filter(node, PROFILES["lean"]).es_query
               for node in random_filters(events, count=60, seed=11)]
    filters = [query for query in filters if query is not None]
    root = str(tmp_path / "chunks")
    monkeypatch.setenv(native.MODE_VARIABLE, "off")
    writer = open_engine("chunk", root, chunk_rows=100, scan_workers=0)
    writer.create_index("t")
    for start in range(0, len(events), 300):
        writer.ingest("t", events[start:start + 300])
    writer.close()

    seen = {}
    for mode, reader in (("off", "python"), ("require", "native")):
        monkeypatch.setenv(native.MODE_VARIABLE, mode)
        engine = open_engine("chunk", root, chunk_rows=100, scan_workers=workers,
                             scan_min_rows=0)
        try:
            assert engine.reader == reader
            assert pickle.loads(pickle.dumps(engine)).reader == reader
            seen[mode] = _answers(engine, filters)
        finally:
            engine.close()
    assert len(seen["off"]) == len(filters) + 1
    assert any(count for count, _ in seen["off"][:-1]), "the searches found something"
    assert seen["off"] == seen["require"]


@needs_library
def test_events_ingested_under_one_reader_are_read_by_the_other(monkeypatch, tmp_path):
    """Merging reads chunks too: an index that ingests and merges under the library
    holds what one that did so under the Python reader holds."""
    events = make_corpus(900, seed=3)
    stored = {}
    for mode in ("off", "require"):
        monkeypatch.setenv(native.MODE_VARIABLE, mode)
        engine = open_engine("chunk", str(tmp_path / mode), chunk_rows=64, scan_workers=0)
        engine.create_index("t")
        for start in range(0, len(events), 90):
            engine.ingest("t", events[start:start + 90])
        found = engine.search(["t"], {"query": {"match_all": {}}, "size": 1000,
                                      "track_total_hits": True, "sort": [{"_time": "asc"}]})
        stored[mode] = (found["hits"]["total"]["value"],
                        [json.dumps(hit["_source"], sort_keys=True)
                         for hit in found["hits"]["hits"]])
        engine.close()
    assert stored["off"][0] == len(events)
    assert stored["off"] == stored["require"]


@needs_library
def test_sparse_leaf_lists_remain_independent():
    events = [{}, {"tags": ["a", "a", "b"]}, {}, {"tags": "b"}, {}] * 20
    data = codec.encode_chunk(events)
    expected = codec.decode_chunk(data).leaves("tags")
    result = native.decode_chunk(data).leaves("tags")
    assert result == expected
    assert result[:5] == [[], ["a", "a", "b"], [], ["b"], []]
    result[0].append("new")
    assert result[1:] == expected[1:]
