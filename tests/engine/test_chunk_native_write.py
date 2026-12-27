"""The native chunk writer (`native.encode_chunk`) against the Python one.

Both writers are given the same rows and the same arguments. The Python writer
(`codec.encode_chunk`) is the reference: what the library writes must be read by both
readers as the rows that went in, and must be the chunk the Python writer makes. Most
often that is the same bytes. Where it is not, and both use the same zlib (the writers
choose between the forms of a group by what zlib makes of them), it must still be the
same directory (tables, groups, the form of every group, which stream each is in), the
same bytes in every stream once it is decompressed, the same side area, and the same
bytes of every stream both deflated: only LZMA2 from another version of xz may differ.
With another zlib on each side the rows are what is held to.

The rows are those the other codec tests build, random ones from a seed, and real
ones when `TRAILGREP_TEST_CORPUS` names a folder that holds them.

Then what is not given to the library: rows that hold something JSON does not have
(`rows.Prepared.plain` says which), rows `json.dumps` does not take, and everything
when `TRAILGREP_CHUNK_NATIVE_WRITE` is `off`.

The whole module is skipped when the library is not built (`native/build.sh`) or was
built before it had a writer.
"""

import collections
import datetime
import decimal
import enum
import json
import os
import struct
import sys
import threading
import zlib

import pytest

from trailgrep.engine import EngineError, open_engine
from trailgrep.engine.chunk import codec, native
from trailgrep.engine.chunk.rows import prepare
from trailgrep.engine.chunk.store import WRITE_THREADS_VARIABLE, Formats

try:
    LIBRARY = native.library_path()
except native.NativeError as error:
    pytest.skip("the native chunk writer is not built (run native/build.sh): %s" % error,
                allow_module_level=True)
if not native.can_write():
    pytest.skip("the native library at %s was built before it had a writer" % LIBRARY,
                allow_module_level=True)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_chunk_native as reader              # noqa: E402
from test_chunk_engine import make_corpus       # noqa: E402

EFFORTS = ("dense", "fast")
#: The arguments `store.Formats.encode` gives a writer.
OPTIONS = ({}, {"deflate_only": True}, {"deflate_within": 0.0}, {"deflate_within": 2.5})
#: The writers choose between the forms of a group by what zlib makes of them.
SAME_ZLIB = zlib.ZLIB_RUNTIME_VERSION == native.zlib_version()
RAW_DEFLATE = 3
TIME = "2026-12-20T10:00:00Z"


# --------------------------------------------------------------------------- helpers


def taken_apart(data):
    """A version 2 chunk without its compression: the directory with what it says of
    how each stream is compressed left out, the rest of the head, every stream
    decompressed, the side area; and (method, stored bytes) of the head and of every
    stream."""
    assert data[:4] == b"TGCK" and data[4] == 2
    assert struct.unpack_from("<I", data, 5)[0] == zlib.crc32(data[9:])
    method, parameter, raw, stored = struct.unpack_from("<BBII", data, 9)
    head = codec._unpack_stream(method, parameter, data[19:19 + stored], raw)
    size = struct.unpack_from("<I", head)[0]
    directory = json.loads(head[4:4 + size].decode("utf-8", "surrogatepass"))
    packed = [(method, data[19:19 + stored])]
    opened = []
    at = 19 + stored
    for entry in directory[4]:
        method, parameter, stored, aux, text = entry
        opened.append(codec._unpack_stream(method, parameter, data[at:at + stored], aux + text))
        packed.append((method, data[at:at + stored]))
        at += stored
        entry[:3] = [None, None, None]
    assert len(data) - at == directory[9]
    return (directory, head[4 + size:], opened, data[at:]), packed


def same(ours, theirs, events):
    """Hold a chunk the library wrote to the one the Python writer wrote of the same
    rows."""
    assert ours is not None, "the library left the rows to the Python writer"
    for read in (codec.decode_chunk, native.decode_chunk):
        chunk = read(ours)
        assert chunk.count == len(events)
        assert reader.alike(chunk.rows(), list(events)), "the rows do not come back"
    (mine, my_streams) = taken_apart(ours)
    if ours == theirs or not SAME_ZLIB:
        return
    (other, their_streams) = taken_apart(theirs)
    assert mine[0] == other[0], "another directory"
    assert mine[1:] == other[1:], "other bytes in a stream or in the side area"
    for (method, stored), (their_method, their_stored) in zip(my_streams, their_streams):
        if method == their_method == RAW_DEFLATE:
            assert stored == their_stored, "deflate with other settings"


def check(events, effort, options=OPTIONS):
    for chosen in options:
        theirs = codec.encode_chunk(events, effort, **chosen)
        ours = native.encode_chunk(events, effort, **chosen)
        same(ours, theirs, events)
        # On any number of threads the bytes are the same.
        assert native.encode_chunk(events, effort, threads=3, **chosen) == ours
        assert native.encode_chunk(events, effort, threads=1, **chosen) == ours


def outcome(call):
    try:
        return ("gives", call())
    except Exception as error:      # noqa: BLE001 - the two writers are held to the same
        return ("raises", type(error).__name__)


# --------------------------------------------------------------------------- the same chunks


@pytest.mark.parametrize("effort", EFFORTS)
@pytest.mark.parametrize("name", sorted(reader.CORPORA))
def test_the_events_of_the_codec_tests(name, effort):
    check(reader.CORPORA[name](), effort)


@pytest.mark.parametrize("effort", EFFORTS)
@pytest.mark.parametrize("seed", reader.RANDOM_SEEDS)
def test_random_events(seed, effort):
    check(reader.random_events(seed), effort, OPTIONS[:2])


@pytest.mark.parametrize("effort", EFFORTS)
@pytest.mark.parametrize("seed", [1, 2, 3])
def test_a_field_of_every_kind(seed, effort):
    check(reader.tour(seed), effort)


def test_the_forms_the_dense_effort_writes_are_all_written():
    """The events of these tests make the library write every node there is."""
    kinds = set()
    for seed in (1, 2, 3):
        chunk = native.encode_chunk(reader.tour(seed), "dense")
        stack = [record[3] for record in taken_apart(chunk)[0][0][5]]
        while stack:
            node = stack.pop()
            if type(node) is list and node and type(node[0]) is str:
                kinds.add((node[0], node[2]) if node[0] == "n" else node[0])
            if type(node) is list:
                stack.extend(node)
    assert kinds >= {"t", "c", "d", "p", "h", "m", "e", ("n", 0), ("n", 1), ("n", 2)}


def test_timestamps_with_text_after_them():
    """A group of timestamps that end in one short text is packed as numbers and that
    text, by both writers alike when the text is in another script. The one known
    difference: text with a numeral outside ASCII in it, which the library leaves as
    text. Both chunks are read as the rows that went in."""
    def rows_with(tail):
        return [{"t": "2026-12-20T10:%02d:%02d%s" % (number // 60, number % 60, tail),
                 "n": number} for number in range(300)]

    for tail in ("Z", ".250Z", " UTC", "+05:30", " caf\u00e9", " \u6771\u4eac", "\u00b5s"):
        check(rows_with(tail), "dense", OPTIONS[:1])
        check(rows_with(tail), "fast", OPTIONS[:1])
    for tail in (" \u0663", " n\u00b0\u0967\u0968", "\u00bd"):
        rows = rows_with(tail)
        for effort in EFFORTS:
            for chunk in (native.encode_chunk(rows, effort), codec.encode_chunk(rows, effort)):
                for read in (codec.decode_chunk, native.decode_chunk):
                    assert reader.alike(read(chunk).rows(), rows)
        assert native.encode_chunk(rows, "fast") == codec.encode_chunk(rows, "fast")


def test_rows_as_the_engine_stores_them():
    """Events through `rows.prepare`, as `SegmentWriter` gives them to the writer: with
    the keys the engine adds, in chunks of the engine's size and in small ones."""
    events = make_corpus(2600, seed=5)
    tokens, kinds, places, seen = set(), {}, {}, set()
    rows = []
    for event in events:
        made = prepare(event, tokens, kinds, places, seen)
        assert made is not None and made.plain
        rows.append(made.row)
    check(rows, "dense")
    check(rows[:37], "fast")
    for start in range(0, len(rows), 700):
        check(rows[start:start + 700], "dense", OPTIONS[:1])


def real_rows(name):
    path = os.path.join(reader.REAL, name)
    if not reader.REAL or not os.path.isfile(path):
        pytest.skip("no real events: set TRAILGREP_TEST_CORPUS to a folder with %s" % name)
    tokens, kinds, places, seen = set(), {}, {}, set()
    rows = []
    with open(path, encoding="utf-8") as lines:
        for line in lines:
            if len(rows) >= reader.SAMPLE_LINES:
                break
            made = prepare(json.loads(line), tokens, kinds, places, seen)
            if made is not None:
                assert made.plain
                rows.append(made.row)
    return rows


@pytest.mark.parametrize("name", reader.SAMPLES)
def test_real_events(name):
    rows = real_rows(name)
    for start in range(0, len(rows), 8000):
        check(rows[start:start + 8000], "dense", OPTIONS[:2])
    check(rows[:300], "fast", OPTIONS[:1])


#: The constants of the Python writer, each with a value that changes what is written.
CONSTANTS = [("_KIN", 2.0), ("_KIN", 0.01), ("_KIN_BYTES", 16), ("_KIN_LINES", 3), ("_INLINE", 0),
             ("_INLINE", 10 ** 9), ("_BUNDLE", 300), ("_BUNDLE", 10 ** 9), ("_TABLE_ROWS", 1),
             ("_TABLE_ROWS", 50), ("_LOOSE_DEPTH", 0), ("_FIXED_ROWS", 4), ("_FIXED_ROWS", 10 ** 6),
             ("_FIXED_BITS", 4), ("_FIXED_BITS", 4000), ("_FIXED_SHAPES", 1), ("_FIXED_SHAPES", 0),
             ("_RANDOM_SHARE", 0.01), ("_RANDOM_SHARE", 5.0), ("_SMALL_DICT", 2),
             ("_SMALL_DICT", 10 ** 6), ("_PROBE", 1), ("_DEFLATE_LEVEL", 1), ("_DEFLATE_LEVEL", 9),
             ("_DEFLATE_WITHIN", 0.0), ("_DEFLATE_WITHIN", 50.0)]


@pytest.mark.parametrize("name, value", CONSTANTS)
def test_the_constants_of_the_python_writer_are_those_of_the_library(monkeypatch, name, value):
    """`codec.py` is the one place where they are set: the library is handed them with
    every chunk."""
    events = reader.tour(2, 300) + reader.random_events(104, 150)
    monkeypatch.setattr(codec, name, value)
    check(events, "dense", OPTIONS[:1])
    check(events, "fast", OPTIONS[:1])


def test_the_constants_change_what_the_library_writes(monkeypatch):
    """So the test above holds the library to something: with each constant at one of
    those values, the chunk is another one. Two are left out: `_PROBE` and `_KIN_LINES`
    say how much is looked at before a choice, and these events give the same choice."""
    events = reader.tour(2, 300) + reader.random_events(104, 150)
    usual = {effort: native.encode_chunk(events, effort) for effort in EFFORTS}
    moved = set()
    for name, value in CONSTANTS:
        with monkeypatch.context() as patch:
            patch.setattr(codec, name, value)
            if any(native.encode_chunk(events, effort) != usual[effort] for effort in EFFORTS):
                moved.add(name)
    assert moved == {name for name, _ in CONSTANTS} - {"_PROBE", "_KIN_LINES", "_LOOSE_DEPTH"}
    # Rows are kept whole where there are too few for a table and they are not nested
    # deeper than `_LOOSE_DEPTH`.
    monkeypatch.setattr(codec, "_TABLE_ROWS", 50)
    whole = native.encode_chunk(events, "dense")
    for depth in (0, 2):
        monkeypatch.setattr(codec, "_LOOSE_DEPTH", depth)
        check(events, "dense", OPTIONS[:1])
        assert native.encode_chunk(events, "dense") != whole


@pytest.mark.parametrize("name, value", [("_KIN_LINES", 0), ("_INLINE", -1), ("_BUNDLE", 0.5),
                                         ("_DEFLATE_LEVEL", 10), ("_PROBE", None),
                                         ("_SMALL_DICT", float("nan")), ("_FIXED_ROWS", "32")])
def test_constants_the_library_does_not_take_leave_the_rows_to_python(monkeypatch, name, value):
    monkeypatch.setattr(codec, name, value)
    assert native.encode_chunk([{"a": 1}, {"a": 2}], "dense") is None


def test_chunks_are_written_from_many_threads():
    """The library holds no lock while it writes and keeps nothing between two chunks."""
    sets = [reader.tour(seed, 250) for seed in (1, 2, 3)] + [reader.random_events(111, 400)]
    wanted = [codec.encode_chunk(events, "dense") for events in sets]
    failures = []

    def work(number):
        try:
            for turn in range(6):
                at = (number + turn) % len(sets)
                same(native.encode_chunk(sets[at], "dense", threads=1 + turn % 3), wanted[at],
                     sets[at])
        except Exception as error:      # noqa: BLE001 - reported below
            failures.append(error)

    workers = [threading.Thread(target=work, args=(number,)) for number in range(8)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()
    assert not failures, failures[0]


# --------------------------------------------------------------------------- what is left to Python


def test_rows_json_dumps_does_not_take_are_left_to_the_python_writer():
    wrote, left = native.written()
    assert native.encode_chunk([{"a": {1, 2}}], "dense") is None
    assert native.encode_chunk([{"a": b"bytes"}], "fast") is None
    assert native.encode_chunk(iter([{"a": 1}]), "fast") is None
    assert native.written() == (wrote, left + 3)


def test_events_nested_thousands_deep_are_written_by_one_of_the_two():
    """`json.dumps` of some interpreters takes rows this deep and of others does not
    (Python 3.9 raises RecursionError). Where it does, the library writes them, without
    a stack as deep as the rows; where it does not, the Python writer does, which does
    not call itself either. The chunk is the same."""
    deep = reader.deep_events()
    formats = Formats(use_native=True)
    for effort in EFFORTS:
        theirs = codec.encode_chunk(deep, effort)
        wrote, left = native.written()
        ours = native.encode_chunk(deep, effort)
        assert native.written() == ((wrote, left + 1) if ours is None else (wrote + 1, left))
        if ours is not None:
            same(ours, theirs, deep)
        stored = formats.encode(deep, effort, plain=True)
        assert stored == (theirs if ours is None else ours)
        assert reader.alike(codec.decode_chunk(stored).rows(), deep)


@pytest.mark.parametrize("rows", [[1, 2], [[{"a": 1}]], [{"a": 1}, None], {"a": 1}, "rows", 7,
                                  None])
def test_what_is_no_list_of_dicts_is_left_to_the_python_writer(rows):
    assert native.encode_chunk(rows, "dense") is None


def test_an_effort_that_is_none_is_left_to_the_python_writer():
    assert native.encode_chunk([{"a": 1}], "densest") is None
    with pytest.raises(ValueError):
        Formats(use_native=True).encode([{"a": 1}], "densest", plain=True)


class Text(str):
    pass


class Level(enum.IntEnum):
    LOW = 1


#: Events, and whether their row holds nothing but what JSON has.
EVENTS = [
    ({"_time": TIME, "a": 1, "b": [1, "x", None, 2.5, True], "c": {"d": {}, "e": []}}, True),
    ({"_time": TIME, "_type": "t", "_id": "abcdefgh12345678", "_file": "f", "n": -0.0}, True),
    ({"_time": TIME, "big": 10 ** 40, "nan": float("nan"), "inf": [float("inf")]}, True),
    ({"_time": TIME, "s": "\ud800 a lone surrogate", "\x00key": "hidden", "": {"": 1}}, True),
    ({"_time": TIME, "_all": ("given", 1), "a": "b"}, True),
    ({"_time": "2026-12-20T15:30:00.123456789+05:30", "a": [[1, [2, [3]]], {"b": [{}]}]}, True),
    (collections.OrderedDict([("_time", TIME), ("a", 1)]), True),
    ({"_time": TIME, "a": (1, 2)}, False),
    ({"_time": TIME, "a": [1, (2,)]}, False),
    ({"_time": TIME, "a": {"b": [{"c": (1,)}]}}, False),
    ({"_time": TIME, 1: "a key that is a number"}, False),
    ({"_time": TIME, "a": {2: "nested"}}, False),
    ({"_time": TIME, "a": {None: 1}}, False),
    ({"_time": TIME, "a": {True: 1}}, False),
    ({"_time": TIME, "a": Text("a subclass")}, False),
    ({"_time": TIME, "a": Level.LOW}, False),
    ({"_time": TIME, "a": decimal.Decimal("1.5")}, False),
    ({"_time": TIME, "a": datetime.datetime(2026, 12, 20)}, False),
    ({"_time": TIME, "a": b"bytes"}, False),
    ({"_time": TIME, "a": collections.OrderedDict(b=1)}, False),
    ({"_time": TIME, "a": {"b": collections.OrderedDict(c=1)}}, False),
    ({"_time": TIME, "_type": ("a", "b")}, False),
    ({"_time": TIME, "_file": Text("f")}, False),
    ({"_time": TIME, "_id": {"k": (1,)}}, False),
    ({"_time": TIME, "_long": [Text("p")]}, False),
    ({"_time": datetime.datetime(2026, 12, 20, tzinfo=datetime.timezone.utc), "a": 1}, False),
]


def plain_value(value):
    """Is the value made of nothing but what JSON has, each of exactly that type?"""
    stack = [value]
    while stack:
        item = stack.pop()
        if type(item) is dict:
            if not all(type(key) is str for key in item):
                return False
            stack.extend(item.values())
        elif type(item) is list:
            stack.extend(item)
        elif item is not None and type(item) not in (str, int, float, bool):
            return False
    return True


@pytest.mark.parametrize("event, plain", EVENTS, ids=[str(at) for at in range(len(EVENTS))])
def test_only_rows_that_hold_what_json_has_go_to_the_library(event, plain):
    """`prepare` says which rows those are, and never says it of a row that holds
    something else: the library would write a tuple as a list and a key that is a
    number as text, where the Python writer says what is wrong."""
    made = prepare(event, set(), {})
    if made is None:
        assert not plain
        return
    assert made.plain is plain
    assert plain_value(made.row) or not made.plain
    formats = Formats(use_native=True)
    wrote, left = native.written()
    for effort in EFFORTS:
        for rows in ([made.row], [made.row] * 3):
            mine = outcome(lambda: formats.encode(rows, effort, plain=made.plain))
            assert mine == outcome(lambda: codec.encode_chunk(rows, effort))
            if mine[0] == "gives":
                assert reader.alike(codec.decode_chunk(mine[1]).rows(), rows)
    # The library wrote the rows it may write, and was not asked for the others.
    assert native.written() == ((wrote + 4, left) if plain else (wrote, left))


def test_rows_that_are_not_said_to_be_plain_go_to_the_python_writer():
    formats = Formats(use_native=True)
    wrote, left = native.written()
    rows = [{"a": 1}, {"a": 2}]
    assert formats.encode(rows, "dense") == codec.encode_chunk(rows, "dense")
    assert formats.encode(rows, "dense", plain=False) == codec.encode_chunk(rows, "dense")
    with pytest.raises(TypeError):
        formats.encode([{"a": (1, 2)}], "dense")
    assert native.written() == (wrote, left)


# --------------------------------------------------------------------------- the switch


@pytest.fixture
def fresh(monkeypatch):
    for name in (native.MODE_VARIABLE, native.WRITE_VARIABLE, WRITE_THREADS_VARIABLE,
                 "TRAILGREP_CHUNK_COMPRESSION", "TRAILGREP_CHUNK_DEFLATE_WITHIN",
                 "TRAILGREP_CHUNK_REFERENCE"):
        monkeypatch.delenv(name, raising=False)
    return monkeypatch


def test_the_library_writes_where_it_reads(fresh):
    formats = Formats()
    assert formats.writer is native and formats.chunk_writer == "native"
    assert native.writes() and native.write_mode() == "auto"
    assert native.zlib_version()
    engine = open_engine("chunk", os.devnull + "-never-opened")
    assert engine.writer == "native" and engine.reader == "native"


@pytest.mark.parametrize("value", ["off", " OFF "])
def test_off_writes_with_the_python_writer(fresh, value):
    fresh.setenv(native.WRITE_VARIABLE, value)
    formats = Formats()
    assert formats.writer is None and formats.chunk_writer == "python"
    assert formats.native is native and formats.reader == "native"
    assert not native.writes()
    wrote, left = native.written()
    rows = [{"a": number} for number in range(40)]
    assert formats.encode(rows, "dense", plain=True) == codec.encode_chunk(rows, "dense")
    assert native.written() == (wrote, left)
    assert open_engine("chunk", os.devnull + "-never-opened").writer == "python"


def test_without_the_reader_there_is_no_writer(fresh):
    fresh.setenv(native.MODE_VARIABLE, "off")
    assert Formats().writer is None and not native.writes()
    assert Formats(use_native=False).writer is None
    fresh.delenv(native.MODE_VARIABLE)
    assert Formats(use_native=False).writer is None
    fresh.setenv("TRAILGREP_CHUNK_REFERENCE", "1")
    formats = Formats()
    assert formats.writer is None and formats.chunk_writer == "reference"


def test_a_setting_that_is_none_is_an_error(fresh):
    fresh.setenv(native.WRITE_VARIABLE, "on")
    with pytest.raises(ValueError, match=native.WRITE_VARIABLE):
        native.write_mode()
    with pytest.raises(EngineError, match=native.WRITE_VARIABLE):
        Formats()
    fresh.delenv(native.WRITE_VARIABLE)
    for bad in ("0", "65", "-1", "two", "1.5"):
        fresh.setenv(WRITE_THREADS_VARIABLE, bad)
        with pytest.raises(EngineError, match=WRITE_THREADS_VARIABLE):
            Formats()


@pytest.mark.parametrize("value, threads", [("", 0), ("auto", 0), (" Auto ", 0), ("1", 1),
                                           ("6", 6), ("64", 64)])
def test_the_threads_of_the_writer_are_a_setting_that_changes_no_byte(fresh, value, threads):
    fresh.setenv(WRITE_THREADS_VARIABLE, value)
    formats = Formats()
    assert formats.write_threads == threads
    rows = reader.tour(3, 500)
    assert formats.encode(rows, "dense", plain=True) == native.encode_chunk(rows, "dense",
                                                                             threads=1)


def test_the_settings_of_the_compression_reach_the_library(fresh):
    rows = reader.tour(1, 400)
    wrote, _ = native.written()
    fresh.setenv("TRAILGREP_CHUNK_COMPRESSION", "deflate")
    deflated = Formats().encode(rows, "dense", plain=True)
    same(deflated, codec.encode_chunk(rows, "dense", deflate_only=True), rows)
    fresh.delenv("TRAILGREP_CHUNK_COMPRESSION")
    fresh.setenv("TRAILGREP_CHUNK_DEFLATE_WITHIN", "0")
    smallest = Formats().encode(rows, "dense", plain=True)
    same(smallest, codec.encode_chunk(rows, "dense", deflate_within=0.0), rows)
    assert native.written()[0] == wrote + 2
    assert len(smallest) <= len(deflated)


def test_a_library_without_a_writer_writes_nothing(fresh):
    """A library that was built before the writer was added is still read with."""
    library = native._library()
    fresh.setattr(library, "encode", None)
    fresh.setattr(library, "zlib_version", None)
    assert not native.can_write() and not native.writes() and native.zlib_version() is None
    assert native.encode_chunk([{"a": 1}], "dense") is None
    formats = Formats()
    assert formats.writer is None and formats.native is native
    rows = [{"a": 1}, {"a": 2}]
    assert formats.encode(rows, "dense", plain=True) == codec.encode_chunk(rows, "dense")


# --------------------------------------------------------------------------- the engine


def stored(engine):
    found = engine.search(["t"], {"query": {"match_all": {}}, "size": 5000,
                                  "track_total_hits": True, "sort": [{"_time": "asc"}]})
    return (found["hits"]["total"]["value"],
            sorted(json.dumps(hit["_source"], sort_keys=True) for hit in found["hits"]["hits"]))


def test_an_index_holds_the_same_events_whoever_wrote_it(fresh, tmp_path):
    """Ingest and merging write chunks: an index written by the library holds what one
    written by the Python writer holds, and each is read by both readers."""
    events = make_corpus(1500, seed=9)
    seen = {}
    for value in ("auto", "off"):
        fresh.setenv(native.WRITE_VARIABLE, value)
        wrote, left = native.written()
        engine = open_engine("chunk", str(tmp_path / value), chunk_rows=64, scan_workers=0)
        engine.create_index("t")
        for start in range(0, len(events), 110):
            engine.ingest("t", events[start:start + 110])
        seen[value] = stored(engine)
        engine.close()
        if value == "auto":
            assert native.written()[0] > wrote + 10 and native.written()[1] == left
        else:
            assert native.written() == (wrote, left)
    assert seen["auto"][0] == len(events)
    assert seen["auto"] == seen["off"]
    fresh.setenv(native.MODE_VARIABLE, "off")
    for value in ("auto", "off"):
        engine = open_engine("chunk", str(tmp_path / value), chunk_rows=64, scan_workers=0)
        assert engine.reader == "python" and engine.writer == "python"
        assert stored(engine) == seen["auto"]
        engine.close()


def test_events_with_values_json_does_not_have_are_stored_as_before(fresh, tmp_path):
    """An event with such a value is refused or stored as it was before there was a
    native writer: its chunk goes to the Python writer."""
    odd = [{"_time": "2026-12-20T10:00:%02dZ" % number, "n": number,
            "who": Text("a subclass of str") if number == 7 else "plain"}
           for number in range(30)]
    answers = {}
    for value in ("auto", "off"):
        fresh.setenv(native.WRITE_VARIABLE, value)
        wrote, left = native.written()
        engine = open_engine("chunk", str(tmp_path / value), chunk_rows=1000, scan_workers=0)
        engine.create_index("t")
        answers[value] = outcome(lambda: engine.ingest("t", odd))
        if answers[value][0] == "gives":
            answers[value] = ("gives", stored(engine))
        engine.close()
        assert native.written() == (wrote, left)
    assert answers["auto"] == answers["off"]
