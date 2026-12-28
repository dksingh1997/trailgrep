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
when `TRAILGREP_CHUNK_NATIVE_WRITE` is `off`. And what the library is given and hands
back: a row with a key twice, a chunk too large to hand over, a library that fails or
is gone. Then an event that its giver goes on changing: the chunk holds it as it was
when the engine took it. Last, the keys of the word index: where the library writes
chunks it makes the keys of ASCII values as well, and they are the keys the Python
tokenizer makes.

The whole module is skipped when the library is not built (`native/build.sh`) or was
built before it had a writer.
"""

import collections
import datetime
import decimal
import enum
import json
import os
import random
import string
import struct
import sys
import threading
import zlib

import pytest

from trailgrep.engine import EngineError, open_engine
from trailgrep.engine.chunk import codec, native, store, tokenindex
from trailgrep.engine.chunk import rows as chunk_rows
from trailgrep.engine.chunk.maintain import SegmentWriter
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


def rows_with(tail, count=300):
    return [{"t": "2026-12-20T10:%02d:%02d%s" % (number // 60, number % 60, tail),
             "n": number} for number in range(count)]


@pytest.mark.parametrize("tail", [
    "Z", ".250Z", " UTC", "+05:30", ".1234567890", " caf\u00e9", " \u6771\u4eac", "\u00b5s",
    "\u2167", "\ud800", "\udc00", "\ud800\udc00", " \ud800 and nine", ".5\udfff",
    "\ud83d\ude00"[:1] * 12, "\ud800" * 13])
def test_timestamps_with_text_after_them(tail):
    """A group of timestamps that end in one short text is packed as numbers and that
    text, by both writers alike: text in ASCII, letters of any script, and what Python
    keeps of text that is no Unicode (a surrogate, one character of the twelve a tail
    may have, three bytes where the library reads it)."""
    for effort in EFFORTS:
        check(rows_with(tail), effort, OPTIONS[:1])
    if len(tail) <= 12:
        packed = taken_apart(native.encode_chunk(rows_with(tail), "dense"))[0][0]
        assert '"t"' in json.dumps(packed), "the timestamps were not packed as numbers"


def test_timestamps_from_the_review_with_a_surrogate_after_them():
    """45 rows, 130 bytes from the Python writer and once 223 from the library, which
    read a tail only when it was strict UTF-8."""
    rows = [{"t": "2025-01-01T00:00:%02d\ud800" % number} for number in range(45)]
    for effort in EFFORTS:
        check(rows, effort)
    assert len(native.encode_chunk(rows, "dense")) == len(codec.encode_chunk(rows, "dense"))


@pytest.mark.parametrize("tail", [" \u0663", "\u0663", ".5\u0663", " n\u00b0\u0967\u0968",
                                  "\u00bd", "\u00b2", "\u00a0UTC", "\u2192", "\uff08JST\uff09"])
def test_timestamps_the_library_does_not_judge_are_left_to_python(tail):
    """Python's pattern takes the digits of every script for digits, by the Unicode
    tables of that Python. A numeral, a sign or a space outside ASCII after the seconds
    is not judged by the library: where the timestamps would be read (the dense
    effort), it hands the chunk back, and the Python writer writes it as it always
    did. So no chunk is written in two ways."""
    rows = rows_with(tail)
    wrote, left = native.written()
    assert native.encode_chunk(rows, "dense") is None
    assert native.written() == (wrote, left + 1)
    formats = Formats(use_native=True)
    stored = formats.encode(rows, "dense", plain=True)
    assert stored == codec.encode_chunk(rows, "dense")
    for read in (codec.decode_chunk, native.decode_chunk):
        assert reader.alike(read(stored).rows(), rows)
    # The fast effort reads no timestamps.
    check(rows, "fast", OPTIONS[:1])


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
    """Eight threads that write at once get the chunks one thread gets: the library
    keeps nothing between two chunks. That they were in the library at the same time
    is not shown here; the next test shows it of this binding."""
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


def test_two_threads_are_in_the_library_at_once(monkeypatch):
    """This binding holds no lock across the call that writes a chunk: each of two
    threads is let into the library only once the other is at its door too, and a lock
    around the call would leave the second one outside for good. What the library does
    inside is its own code (`tg_encode` takes no handle and waits on nothing); from here
    that could only be timed."""
    library = native._library()
    inner = library.call
    door = threading.Barrier(2, timeout=20)

    def call(function, *arguments):
        if function is library.encode:
            door.wait()
        return inner(function, *arguments)

    monkeypatch.setattr(library, "call", call)
    rows = reader.tour(2, 200)
    wanted = codec.encode_chunk(rows, "dense")
    found, failures = [], []

    def work():
        try:
            found.append(native.encode_chunk(rows, "dense", threads=1))
        except Exception as error:      # noqa: BLE001 - reported below
            failures.append(error)

    workers = [threading.Thread(target=work) for _ in range(2)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()
    assert not failures, failures[0]
    assert len(found) == 2
    for blob in found:
        same(blob, wanted, rows)


# --------------------------------------------------------------------------- what is left to Python


def test_the_text_of_each_row_is_what_the_library_is_given():
    """`texts`: the JSON text of every row. The chunk is written from it, whatever the
    rows hold by then."""
    events = reader.tour(1, 300)
    as_json = json.JSONEncoder(ensure_ascii=False, separators=(",", ":")).encode
    texts = [as_json(event).encode("utf-8", "surrogatepass") for event in events]
    wanted = native.encode_chunk(events, "dense")
    assert native.encode_chunk(events, "dense", texts=texts) == wanted
    assert native.encode_chunk([{"other": 1}] * len(events), "dense", texts=texts) == wanted
    wrote, left = native.written()
    assert native.encode_chunk(events, "dense", texts=texts[:-1]) is None
    assert native.encode_chunk(events[:-1], "dense", texts=texts) is None
    assert native.written() == (wrote, left + 2)
    # `prepare` takes that text of a plain row when it is asked to, and of no other.
    made = prepare({"_time": TIME, "a": {"b": [1, "x\ud800"]}}, set(), {}, snapshot=True)
    assert made.plain and made.text == as_json(made.row).encode("utf-8", "surrogatepass")
    assert prepare({"_time": TIME, "a": 1}, set(), {}).text is None
    assert prepare({"_time": TIME, "a": (1,)}, set(), {}, snapshot=True).text is None


def test_a_row_with_a_key_twice_is_left_to_the_python_writer():
    """`json.dumps` writes the keys 1 and "1" of a dict as one text, and a row read
    back from that would have one of the two values. The library hands such rows
    back, and the Python writer refuses the dict."""
    rows = [{"a": {"1": "keep", 1: "overwrite"}}]
    assert '"1":"keep","1":"overwrite"' in json.dumps(rows, separators=(",", ":"))
    wrote, left = native.written()
    for effort in EFFORTS:
        assert native.encode_chunk(rows, effort) is None
        assert native.encode_chunk([{"n": 1}] * 40 + rows, effort) is None
    assert native.written() == (wrote, left + 4)
    with pytest.raises(TypeError, match="keys of an event must be str"):
        Formats(use_native=True).encode(rows, "dense", plain=True)


def test_a_chunk_too_large_to_hand_over_is_left_to_the_python_writer(monkeypatch):
    """An answer of the library has `MAX_OUTPUT` bytes at most, and no more are copied
    out of one: `ctypes.string_at` takes a C `int`, so a longer answer would be cut.
    The library declines such a chunk (its own tests write one against a small limit);
    this side refuses to copy one, whatever the library says."""
    assert native.MAX_OUTPUT == 2 ** 31 - 1
    rows = reader.tour(2, 200)
    formats = Formats(use_native=True)
    usual = formats.encode(rows, "dense", plain=True)
    monkeypatch.setattr(native, "MAX_OUTPUT", len(usual) - 1)
    wrote, left = native.written()
    assert native.encode_chunk(rows, "dense") is None
    assert formats.encode(rows, "dense", plain=True) == codec.encode_chunk(rows, "dense")
    assert native.written() == (wrote, left + 2)
    monkeypatch.setattr(native, "MAX_OUTPUT", len(usual))
    assert native.encode_chunk(rows, "dense") == usual
    assert native.written() == (wrote + 1, left + 2)


@pytest.mark.parametrize("status", [1, 2, 3, 77, -1])
def test_a_library_that_does_not_say_ok_leaves_the_rows_to_python(monkeypatch, status):
    """Whatever the library says that is not 0 (a damaged answer, a decline, a failure
    inside it, a number this code does not know), the Python writer writes the chunk."""
    library = native._library()
    inner = library.call

    def call(function, *arguments):
        if function is library.encode:
            return status, b"what went wrong"
        return inner(function, *arguments)

    monkeypatch.setattr(library, "call", call)
    rows = reader.tour(3, 120)
    wrote, left = native.written()
    assert native.encode_chunk(rows, "dense") is None
    assert Formats(use_native=True).encode(rows, "dense", plain=True) \
        == codec.encode_chunk(rows, "dense")
    assert native.written() == (wrote, left + 2)


def test_a_library_that_is_gone_leaves_the_rows_to_python(monkeypatch, tmp_path):
    """The engine chose the native writer when the library was there. With
    `TRAILGREP_NATIVE_LIB` naming a file that is not, the next chunk is written by the
    Python writer and not refused."""
    formats = Formats()
    assert formats.writer is native
    rows = reader.tour(1, 150)
    usual = formats.encode(rows, "dense", plain=True)
    monkeypatch.setenv(native.LIBRARY_VARIABLE, str(tmp_path / "no-such-library.dylib"))
    wrote, left = native.written()
    assert native.encode_chunk(rows, "dense") is None
    assert formats.encode(rows, "dense", plain=True) == codec.encode_chunk(rows, "dense")
    assert native.written() == (wrote, left + 2)
    monkeypatch.delenv(native.LIBRARY_VARIABLE)
    monkeypatch.setenv(native.LIBRARY_VARIABLE, LIBRARY)
    assert formats.encode(rows, "dense", plain=True) == usual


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


class Spoken(object):
    """Something whose text is a string of a class of its own."""

    def __str__(self):
        return Text("spoken")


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
    # What goes into the row from an `_all` that came with the event.
    ({"_time": TIME, "_all": Text("extra")}, False),
    ({"_time": TIME, "a": "b", "_all": Text("b")}, True),      # says what the row says
    ({"_time": TIME, "a": "b", "_all": ["b", "more", "and more"]}, True),
    ({"_time": TIME, "a": "b", "_all": ["b", Text("more")]}, True),
    ({"_time": TIME, "a": "b", "_all": ["b", Spoken()]}, False),
    ({"_time": TIME, "a": "b", "_all": [Spoken()]}, False),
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
                 store.WRITE_AUTO_THREADS_VARIABLE, store.WRITE_THREAD_BYTES_VARIABLE,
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


#: Every way a process is set up to read and write chunks: a wrong value of what says
#: how chunks are written is refused in all of them, with the same error.
SETUPS = [("the library", {}, {}), ("no library", {native.MODE_VARIABLE: "off"}, {}),
          ("the Python reader", {}, {"use_native": False}),
          ("the reference format", {"TRAILGREP_CHUNK_REFERENCE": "1"}, {}),
          ("the Python writer", {native.WRITE_VARIABLE: "off"}, {})]
WRONG = [(native.WRITE_VARIABLE, ("on", "1", "native", "require")),
         (WRITE_THREADS_VARIABLE, ("0", "65", "-1", "two", "1.5", "\u00b2", "\u0663", "9" * 5000)),
         (store.WRITE_AUTO_THREADS_VARIABLE, ("0", "65", "auto", "-4", "\u00b2", "4.0")),
         (store.WRITE_THREAD_BYTES_VARIABLE, ("-1", "many", str(2 ** 31 + 1), "\u00b9", "1e6"))]


@pytest.mark.parametrize("setup", SETUPS, ids=[setup[0] for setup in SETUPS])
@pytest.mark.parametrize("name, values", WRONG, ids=[name for name, _ in WRONG])
def test_a_setting_that_is_none_is_an_error(fresh, setup, name, values):
    _, environment, arguments = setup
    for key, value in environment.items():
        if key != name:
            fresh.setenv(key, value)
    for bad in values:
        fresh.setenv(name, bad)
        with pytest.raises(EngineError, match=name) as refused:
            Formats(**arguments)
        assert "chunk engine: " + name in str(refused.value)
        with pytest.raises(EngineError, match=name):
            open_engine("chunk", os.devnull + "-never-opened", **arguments).formats
    if name == native.WRITE_VARIABLE:
        with pytest.raises(ValueError, match=name):
            native.write_mode()
        assert store.NATIVE_WRITE_VARIABLE == name
        assert store.NATIVE_WRITE_MODES == native._WRITE_MODES


@pytest.mark.parametrize("name, value, field, wanted", [
    (store.WRITE_AUTO_THREADS_VARIABLE, "", "write_auto_threads", store.WRITE_AUTO_THREADS),
    (store.WRITE_AUTO_THREADS_VARIABLE, "1", "write_auto_threads", 1),
    (store.WRITE_AUTO_THREADS_VARIABLE, " 64 ", "write_auto_threads", 64),
    (store.WRITE_THREAD_BYTES_VARIABLE, "", "write_thread_bytes", store.WRITE_THREAD_BYTES),
    (store.WRITE_THREAD_BYTES_VARIABLE, "0", "write_thread_bytes", 0),
    (store.WRITE_THREAD_BYTES_VARIABLE, str(2 ** 31), "write_thread_bytes", 2 ** 31)])
def test_how_the_writer_takes_threads_is_two_settings_that_change_no_byte(fresh, name, value,
                                                                         field, wanted):
    """How many threads the writer takes by itself, and from how much text on: what
    was fixed in the library is read from the environment and handed over."""
    fresh.setenv(name, value)
    formats = Formats()
    assert getattr(formats, field) == wanted
    rows = reader.tour(3, 500)
    assert formats.encode(rows, "dense", plain=True) == native.encode_chunk(rows, "dense",
                                                                             threads=1)
    assert (store.WRITE_AUTO_THREADS, store.WRITE_THREAD_BYTES) \
        == (native.AUTO_THREADS, native.THREAD_BYTES)


@pytest.mark.parametrize("options", [{"auto_threads": 0}, {"auto_threads": 2.5},
                                     {"auto_threads": "4"}, {"thread_bytes": -1},
                                     {"thread_bytes": None, "auto_threads": float("nan")}])
def test_thread_numbers_the_library_does_not_take_leave_the_rows_to_python(options):
    assert native.encode_chunk([{"a": 1}, {"a": 2}], "dense", **options) is None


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


# --------------------------------------------------------------------------- events that change


def yielded_then(change):
    """A generator of one event, which changes what the event holds after it gave it:
    the engine has taken the event by then and has not written its chunk."""
    def events():
        inner = {"1": "keep", "list": [1, 2]}
        yield {"_time": TIME, "a": inner, "b": "kept"}
        change(inner)
    return events


def a_number_for_a_key(inner):
    inner[1] = "overwrite"


def a_tuple(inner):
    inner["list"] = (3, 4)


def a_string_of_its_own_class(inner):
    inner["1"] = Text("changed")


def another_value(inner):
    inner["1"] = "changed"
    inner["list"].append(3)


CHANGES = [a_number_for_a_key, a_tuple, a_string_of_its_own_class, another_value]


@pytest.mark.parametrize("change", CHANGES, ids=[change.__name__ for change in CHANGES])
def test_an_event_that_is_changed_after_it_was_taken_is_stored_as_it_was(fresh, tmp_path, change):
    """From the review: a generator gives an event and then adds the key 1 to a dict in
    it that has the key "1". `json.dumps` wrote both as "1", the index said one event
    was stored, and a search gave it back with the value of the wrong key.

    The native writer now writes the text the row had when the engine took the event:
    the chunk holds the event as it was given, whatever is done to it afterwards. The
    Python writer reads the event's lists and dicts when it writes the chunk, as it
    always did: it stores a later value, or refuses what is no JSON by then."""
    taken = {"_time": TIME, "a": {"1": "keep", "list": [1, 2]}, "b": "kept"}
    engine = open_engine("chunk", str(tmp_path / "native"), scan_workers=0)
    assert engine.writer == "native"
    engine.create_index("t")
    wrote, left = native.written()
    assert engine.ingest("t", yielded_then(change)())["ingested"] == 1
    assert native.written() == (wrote + 1, left)
    count, found = stored(engine)
    engine.close()
    assert count == 1
    event = json.loads(found[0])
    event.pop("_id", None)
    assert event == taken
    # The Python writer, as before there was another one.
    fresh.setenv(native.WRITE_VARIABLE, "off")
    engine = open_engine("chunk", str(tmp_path / "python"), scan_workers=0)
    engine.create_index("t")
    before = outcome(lambda: engine.ingest("t", yielded_then(change)())["ingested"])
    engine.close()
    assert before == (("gives", 1) if change is another_value else ("raises", "TypeError"))


def test_an_event_that_is_no_json_when_it_is_taken_is_refused_by_both(fresh, tmp_path):
    """What the Python writer refused it still refuses, with the native writer in use:
    a key that is a number next to its text, an `_all` that is a string of a class of
    its own. Nothing of such a call is stored."""
    refused = [[{"_time": TIME, "a": {"1": "keep", 1: "overwrite"}}],
               [{"_time": TIME, "n": 1}, {"_time": TIME, "a": {2: "a number for a key"}}],
               [{"_time": TIME, "_all": Text("extra")}],
               [{"_time": TIME, "a": "b", "_all": ["b", Spoken()]}]]
    for value in ("auto", "off"):
        fresh.setenv(native.WRITE_VARIABLE, value)
        engine = open_engine("chunk", str(tmp_path / value), scan_workers=0)
        engine.create_index("t")
        wrote, left = native.written()
        for events in refused:
            with pytest.raises(TypeError):
                engine.ingest("t", events)
        assert stored(engine) == (0, [])
        engine.close()
        assert native.written() == (wrote, left)


def test_the_writer_of_a_segment_keeps_the_text_of_each_row(fresh, tmp_path):
    """`SegmentWriter` asks `prepare` for the text of every row while the native
    writer may write the chunk, and for none from the first row on that has none:
    that chunk is the Python writer's."""
    engine = open_engine("chunk", str(tmp_path / "t"), scan_workers=0)
    engine.create_index("t")
    writer = SegmentWriter(engine._folder("t"))
    assert writer._texts == []
    writer.add({"_time": TIME, "n": 1})
    writer.add({"_time": TIME, "n": 2})
    assert writer._texts is not None and len(writer._texts) == 2
    writer.add({"_time": TIME, "n": (3,)})
    assert writer._texts is None
    writer.add({"_time": TIME, "n": 4})
    assert writer._texts is None and len(writer._rows) == 4
    writer.abort()
    assert writer._texts == []
    engine.close()
    fresh.setenv(native.WRITE_VARIABLE, "off")
    engine = open_engine("chunk", str(tmp_path / "t"), scan_workers=0)
    assert SegmentWriter(engine._folder("t"))._texts is None
    engine.close()


# --------------------------------------------------------------------------- index keys


#: A library from before it made keys still writes chunks: these tests need a newer one.
makes_keys = pytest.mark.skipif(not native.can_hash_ascii(),
                                reason="the native library was built before it made index keys")

LONGEST = chunk_rows._MAX_TOKEN
#: Values at every edge of what a token and a pair key are.
VALUES = [
    "", " ", "a", "A", "Z9", "CreateKeyPair", "HELLO_world", "x.A" * 20, "a-b_c.d/e:f@g",
    "10.0.0.1", "192.168.1.254", "1.2.3", "1..2", "1 - 2", "1_2", "3---4", "12 345 6789 0",
    "999.999", "999.1000", "1000.1", "0001", "000", "1a.2", "1.a.2", "a1 2 3b", "1.2a", "07.x.08",
    "2026-12-20T10:00:00Z", "arn:aws:iam::123456789012:role/test", "9 " + "A" * 255 + " 8",
    "9 " + "A" * 254 + " 8", "7." + "1" * 255 + ".7", "a" * 253, "a" * LONGEST,
    "A" * (LONGEST + 1), "b" * 600, "1" * LONGEST + " 2", "\t1\n2\r3", "\x7f1\x7f2",
    "\x011\x1f2", "~!@#$%^&*()", "[1]{2}(3)<4>", "1,2;3|4", "x=1&y=22&z=333&w=4444",
] + list(string.printable)


def python_keys(values):
    """The keys of values as `prepare` makes them where no library is asked."""
    found = set()
    chunk_rows._add_all_tokens(list(values), found)
    return set(tokenindex.token_hash(token) for token in found)


def spare_keys(values):
    """And as the writer of a segment makes them when its library is gone."""
    return set(tokenindex.token_hash(token) for token in chunk_rows.tokens_of(values))


def random_values(seed, count=400):
    """Short values that are mostly digits and what stands between them: what makes
    pair keys, which letters alone would seldom do."""
    rand = random.Random(seed)
    letters = "0123456789" * 3 + "abXY" + ".-_ :/,@\t" * 2
    return ["".join(rand.choice(letters) for _ in range(rand.randrange(1, 40)))
            for _ in range(count)]


@makes_keys
@pytest.mark.parametrize("seed", [None, 0, 1, 2, 3])
def test_the_library_makes_the_keys_the_python_tokenizer_makes(seed):
    """One value at a time, so that a difference names its value."""
    for value in VALUES if seed is None else random_values(seed):
        wanted = python_keys([value])
        assert spare_keys([value]) == wanted, repr(value)
        if value:
            assert set(native.ascii_hashes([value])) == wanted, repr(value)


@makes_keys
def test_the_keys_of_one_call_never_join_two_values():
    pair = tokenindex.token_hash("10.0")
    assert pair in native.ascii_hashes(["10 0"]) and pair in native.ascii_hashes(["10", "10.0"])
    assert pair not in native.ascii_hashes(["10", "0"])
    values = VALUES[1:] + random_values(7)
    assert set(native.ascii_hashes([value for value in values if value])) == python_keys(values)
    # What is not ASCII is not the library's: it says so and makes nothing of it.
    with pytest.raises(UnicodeEncodeError):
        native.ascii_hashes(["caf\u00e9"])


def keys_written(tmp_path, name, events, rows=64):
    """The keys of every chunk of the segments a writer makes of `events`, and how
    often the library was asked for keys."""
    engine = open_engine("chunk", str(tmp_path / name), scan_workers=0)
    engine.create_index("t")
    writer = SegmentWriter(engine._folder("t"), chunk_rows=rows, segment_chunks=4)
    built, asked = [], []
    build, hashes = writer.formats.build, native.ascii_hashes

    def record(sets):
        built.append([set(chunk) for chunk in sets])
        return build(sets)

    def counted(values):
        asked.append(len(values))
        return hashes(values)

    writer.formats.build = record
    native.ascii_hashes = counted
    try:
        for event in events:
            assert writer.add(dict(event))
        writer.close()
    finally:
        native.ascii_hashes = hashes
        engine.close()
    return built, len(asked)


def mixed_events():
    """Events with what the library is given and what it is not: text outside ASCII,
    a NUL, a token at the longest length and past it, numbers side by side."""
    events = make_corpus(700, seed=11)
    for number, value in enumerate(VALUES + random_values(5, 150) + [
            "caf\u00e9 10 0", "\u0130stanbul", "K\u212aelvin", "1\x002", "a\x00b 3 4",
            "\u00e9" * 300, "x" * 5000]):
        events.append({"_time": "2026-12-20T11:%02d:%02dZ" % divmod(number % 3600, 60),
                       "value": value, "more": [value, {"deep": value.upper()}], "n": number})
    return events


@makes_keys
def test_an_index_has_the_same_keys_whoever_made_them(fresh, tmp_path):
    """Chunk by chunk, and the library is asked only where it writes the chunks."""
    events = mixed_events()
    fresh.setenv(native.WRITE_VARIABLE, "off")
    python, asked = keys_written(tmp_path, "python", events)
    assert asked == 0 and len(python) > 2 and all(python[0])
    fresh.delenv(native.WRITE_VARIABLE)
    library, asked = keys_written(tmp_path, "library", events)
    assert asked >= sum(len(segment) for segment in library) - 1
    assert library == python
    # Without the reader there is no writer, and so no keys from the library either.
    fresh.setenv(native.MODE_VARIABLE, "off")
    assert keys_written(tmp_path, "neither", events) == (python, 0)


@makes_keys
def test_the_keys_come_from_python_when_the_library_cannot_be_asked(fresh, tmp_path):
    """The values were set aside for the library, and then it is gone: the chunk is
    cut all the same, with the keys the library would have made."""
    events = mixed_events()
    wanted, asked = keys_written(tmp_path, "whole", events)
    assert asked

    def gone(values):
        raise native.NativeError("the library is gone")

    fresh.setattr(native, "ascii_hashes", gone)
    engine = open_engine("chunk", str(tmp_path / "gone"), scan_workers=0)
    engine.create_index("t")
    writer = SegmentWriter(engine._folder("t"), chunk_rows=64, segment_chunks=4)
    assert writer._ascii == []
    built, build = [], writer.formats.build
    writer.formats.build = lambda sets: built.append([set(one) for one in sets]) or build(sets)
    for event in events:
        assert writer.add(dict(event))
    writer.close()
    engine.close()
    assert built == wanted


@makes_keys
def test_a_library_from_before_it_made_keys_leaves_them_to_python(fresh, tmp_path):
    events = mixed_events()
    wanted, _ = keys_written(tmp_path, "now", events)
    fresh.setattr(native._library(), "ascii_hashes", None)
    assert not native.can_hash_ascii() and native.can_write()
    engine = open_engine("chunk", str(tmp_path / "before"), scan_workers=0)
    engine.create_index("t")
    assert engine.writer == "native" and SegmentWriter(engine._folder("t"))._ascii is None
    engine.close()
    assert keys_written(tmp_path, "older", events) == (wanted, 0)


def test_a_writer_that_cannot_say_whether_it_makes_keys_makes_none(fresh, tmp_path):
    """Asked when a chunk is begun: a library that cannot be loaded then is not asked
    for keys when the chunk is cut."""
    engine = open_engine("chunk", str(tmp_path / "t"), scan_workers=0)
    engine.create_index("t")

    def gone():
        raise native.NativeError("the library is gone")

    fresh.setattr(native, "can_hash_ascii", gone)
    writer = SegmentWriter(engine._folder("t"))
    assert writer._ascii is None
    assert writer.add({"_time": TIME, "value": "10 0"})
    assert tokenindex.token_hash("10.0") in set(
        tokenindex.token_hash(token) for token in writer._tokens)
    writer.abort()
    engine.close()
