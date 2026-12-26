"""The native chunk reader (`trailgrep.engine.chunk.native`) against the Python one.

Both readers are given the same bytes and asked the same things in the same order:
every public method of a chunk, with arguments that find something, nothing, or are
refused. What they give must be the same values of the same types in the same order
(or the same error with the same words), and after every question both must have
decompressed the same streams in the same order. The Python reader is the reference.

The events are those the other codec tests build, random ones from a seed, and real
ones when `TRAILGREP_TEST_CORPUS` names a folder that holds them (see `REAL` below).
Damaged chunks are read by both: nothing but ValueError may come out of either, and
the native reader refuses to open what the Python reader refuses to open.

The whole module is skipped when the library is not built (`native/build.sh`).
"""

import base64
import datetime
import gc
import itertools
import json
import mmap
import os
import random
import re
import struct
import sys
import threading
import zlib

import pytest

from trailgrep.core.flatten import flatten
from trailgrep.engine.chunk import codec, native

try:
    LIBRARY = native.library_path()
except native.NativeError as error:
    pytest.skip("the native chunk reader is not built (run native/build.sh): %s" % error,
                allow_module_level=True)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_chunk_codec as base                 # noqa: E402
import test_chunk_codec_streams as streams      # noqa: E402
import test_chunk_long                          # noqa: E402
import test_chunk_quick                         # noqa: E402
import test_chunk_times                         # noqa: E402
import test_chunk_values                        # noqa: E402
import test_chunk_weighted                      # noqa: E402

EFFORTS = ("dense", "fast")
VERSIONS = (2, 1)
#: Where real events and segments are, when they are there: a folder with the first
#: lines of `sample-cloudtrail.jsonl`, `sample-k8s.jsonl` and `sample-zeek-dns.jsonl`,
#: and segment files (`*.tgs`) in it, in `TRAILGREP_TEST_SEGMENTS` or in the folder
#: `SEGMENTS` below it.
REAL = os.environ.get("TRAILGREP_TEST_CORPUS", "")
SAMPLES = ("sample-cloudtrail.jsonl", "sample-k8s.jsonl", "sample-zeek-dns.jsonl")
SAMPLE_LINES = 24000
SEGMENTS = os.path.join("size", "v2-flaws", "trailgrep-bench")


# --------------------------------------------------------------------------- helpers


def alike(left, right):
    """Equal with exact types (lists, tuples, sets, ints, floats, booleans), key order,
    -0.0 and NaN; no recursion."""
    stack = [(left, right)]
    while stack:
        a, b = stack.pop()
        if type(a) is not type(b):
            return False
        if type(a) is dict:
            if list(a) != list(b):
                return False
            stack.extend(zip(a.values(), b.values()))
        elif type(a) in (list, tuple):
            if len(a) != len(b):
                return False
            stack.extend(zip(a, b))
        elif type(a) is float:
            if repr(a) != repr(b):
                return False
        elif a != b:
            return False
    return True


def outcome(call, chunk):
    """What a call gives, or what it raises with its words."""
    try:
        return ("gives", call(chunk))
    except Exception as error:      # noqa: BLE001 - the two readers are held to the same
        return ("raises", type(error).__name__, str(error))


def brief(value):
    text = repr(value)
    return text if len(text) < 400 else text[:400] + "... (%d characters)" % len(text)


def encoded(events, effort, version):
    if version == 2:
        return codec.encode_chunk(events, effort)
    return codec._encode_one(events, effort)


def keys_of(events):
    """The runs of letters and digits in the keys of the events: a search reads no key."""
    runs = set()
    stack = list(events[:300])
    while stack and len(runs) < 4000:
        item = stack.pop()
        if type(item) is dict:
            for key, value in item.items():
                runs.update(re.findall("[a-z0-9]+", key.translate(base.ASCII_LOWER)))
                stack.append(value)
        elif type(item) is list:
            stack.extend(item)
    return sorted(runs)


def needles_for(events, rng, count):
    """Needles that are in the events, that are in none, that are only in keys, and
    that are in what JSON writes for a string and not in the string."""
    out = ["a", "0", "zz", "n", "t", "u", "r", "u00", "u0000", "u001f", "ud800", "udc00", "d83d",
           "ude00", "x", "e", "nan", "inf", "infinity", "true", "false", "null", "1", "5", "00",
           "e308", "e16", "324", "zzzzqqqq"]
    try:
        out.extend(base.needles_of(events, rng, count))
    except (IndexError, ValueError):
        pass
    keys = keys_of(events)
    out.extend(rng.sample(keys, min(len(keys), 6)))
    return list(dict.fromkeys(needle for needle in out if needle))


BAD_NEEDLES = [b"", b"A", b"a b", b"a-b", "abc", b"\xc3\xa9", b"a\n", None, bytearray(b"abc"), 7]


def asks_of(data, needles, paths=(), seed=3, most=60):
    """Everything a chunk can be asked, as (what it is, the call) for `agree`. The
    fields and keys are those the Python reader names."""
    rng = random.Random(seed)
    probe = codec.decode_chunk(data)
    count = probe.count
    some = sorted(rng.sample(range(count), min(count, 17)))
    mixed = [rng.randrange(count) for _ in range(min(count, 9) * 3)]
    asks = []

    def ask(what, call):
        asks.append((what, call))

    ask("rows()", lambda chunk: chunk.rows())
    ask("rows(%r)" % (some,), lambda chunk: chunk.rows(some))
    ask("rows(reversed(%r))" % (some,), lambda chunk: chunk.rows(reversed(some)))
    ask("rows(%r)" % (tuple(mixed),), lambda chunk: chunk.rows(tuple(mixed)))
    ask("rows(iter(%r))" % (mixed[:5],), lambda chunk: chunk.rows(iter(mixed[:5])))
    ask("rows([])", lambda chunk: chunk.rows([]))
    ask("rows(range)", lambda chunk: chunk.rows(range(count - 1, -1, -3)))
    for ordinal in some[:5] + [0, count - 1, count, -1, True, "0", 1.0, None, 2 ** 40]:
        ask("row(%r)" % (ordinal,), lambda chunk, ordinal=ordinal: chunk.row(ordinal))
    ask("rows([0, count])", lambda chunk: chunk.rows([0, count]))
    ask("rows(5)", lambda chunk: chunk.rows(5))
    ask("top_keys()", lambda chunk: chunk.top_keys())
    ask("loose_rows()", lambda chunk: chunk.loose_rows())
    ask("fields()", lambda chunk: chunk.fields())
    packed = [needle.encode("ascii") for needle in needles]
    for needle in packed + BAD_NEEDLES:
        ask("find(%r)" % (needle,), lambda chunk, needle=needle: chunk.find(needle))
    several = [[needle] for needle in packed[:14]]
    several.extend([first, second] for first, second in zip(packed, packed[1:9]))
    several.extend([packed[:3], packed[:1] * 2, tuple(packed[1:3]), packed[2:6][::-1]])
    several.extend([[needle[:2], needle] for needle in packed[-4:]])
    several.extend([[], (), None, [b"A"], [b"abc", b"A"], [b"A", b"abc"], [b"ab", "x", b"abc"],
                    [b"ABCD", b"x"], [[1]], [5], b"abc", [b"abc", b""], [b"abc", None]])
    for group in several:
        ask("holders(%r)" % (group,), lambda chunk, group=group: chunk.holders(group))
    ask("holders(iter)", lambda chunk: chunk.holders(iter(packed[:2])))
    fields = probe.fields()
    if len(fields) > most:
        fields = rng.sample(fields, most)
    wanted = list(fields)
    for path in fields:
        parts = path.split(".")
        wanted.extend(".".join(parts[:size]) for size in range(1, min(len(parts), 6)))
    wanted.extend(["no.such.field", "", "a", ".", "a.", "_time", "\ud800", "é"])
    wanted.extend(path + "." for path in fields[:2])
    wanted.extend(paths)
    for path in dict.fromkeys(wanted):
        ask("leaves(%r)" % (path,), lambda chunk, path=path: chunk.leaves(path))
        ask("stamps(%r)" % (path,), lambda chunk, path=path: chunk.stamps(path))
    keys = sorted(probe.top_keys())
    if len(keys) > most:
        keys = rng.sample(keys, most)
    for key in keys + ["no such key", "", "\udfff"]:
        ask("top_values(%r)" % (key,), lambda chunk, key=key: chunk.top_values(key))
    return asks


def agree(data, asks, handed=False):
    """Both readers answer the asks alike, one after the other, and have decompressed
    the same streams after each. `handed`: the native reader is known to leave this
    chunk to the Python reader."""
    ours, theirs = native.decode_chunk(data), codec.decode_chunk(data)
    assert type(ours) is native.NativeChunk
    assert type(ours.count) is int and ours.count == theirs.count
    assert type(ours.streams) is int and ours.streams == theirs.streams
    assert ours.opened() == theirs.opened() == [0]
    for what, call in asks:
        want, got = outcome(call, theirs), outcome(call, ours)
        assert alike(got, want), "%s: the native reader %s, the Python reader %s" % (
            what, brief(got), brief(want))
        assert ours.opened() == theirs.opened(), "the streams read after %s" % (what,)
    assert (ours._twin is not None) == handed, "which reader answered"
    ours.close()


def every_way(data, asks, seed=11, alone=14, handed=False):
    """`agree` with the asks in the order given, in two other orders, and with some of
    them as the first thing a chunk is asked."""
    rng = random.Random(seed)
    agree(data, asks, handed)
    for _ in range(2):
        mixed = list(asks)
        rng.shuffle(mixed)
        agree(data, mixed, handed)
    if not handed:
        for ask in rng.sample(asks, min(len(asks), alone)):
            agree(data, [ask])


def paths_of(events):
    """The paths `flatten` gives for some of the events (those of loose rows among them)."""
    found = {}
    for event in events[:400]:
        try:
            found.update(dict.fromkeys(flatten(event)))
        except RecursionError:
            pass
    return list(found)[:80]


def check_events(events, effort, version, seed=5, count=30, handed=False):
    """A chunk of these events answers alike from both readers, and the rows of the
    native reader are the events."""
    data = encoded(events, effort, version)
    assert data[4] == version
    rng = random.Random(seed)
    asks = asks_of(data, needles_for(events, rng, count), paths_of(events), seed)
    every_way(data, asks, seed, handed=handed)
    assert base.same(native.decode_chunk(data).rows(), list(events))
    return data


# --------------------------------------------------------------------------- events of other tests


def _times(name, shapes):
    return lambda: test_chunk_times._events(test_chunk_times.CASES[name][0], shapes)


def _many_groups(fields):
    def make():
        rng = random.Random(fields)
        names = ["f%03d" % number for number in range(fields)]
        orders = [list(names) for _ in range(5)]
        for order in orders[1:]:
            rng.shuffle(order)
        events = []
        for row in range(40):
            order = orders[row % len(orders)]
            cut = len(order) if row % len(orders) == 0 else len(order) - row % 3
            events.append(dict((name, "%s-%d" % (name, row) if row % 2 else row)
                               for name in order[:cut]))
        return events
    return make


def _tables_and_loose():
    events = streams.wide_events(2500)
    for row in range(0, len(events), 7):
        events[row]["extra"] = {"tags": ["t%d" % (row % 5), "x"][:row % 3]}
    events[100] = {"a": "a loose row", "only here": [1, [2]]}
    events[2000] = {"b": ["b in a list"], "only there": {"a": "nested, another path"}}
    return events


def _key_orders():
    rng = random.Random(7)
    keys = ["k%d" % number for number in range(12)]
    events = []
    for _ in range(60):
        rng.shuffle(keys)
        inner = keys[:5]
        events.append(dict([(key, {"in": dict((other, 1) for other in inner)})
                            for key in keys[:6]]))
    return events


def _not_numbers():
    return [{"v": float("nan"), "w": [float("inf"), -float("inf")], "x": 1.5}] * 3 + [
        {"v": float("inf")}, {"other": float("nan")}]


CORPORA = {
    "no events": lambda: [],
    "one event": lambda: [base.cloud_event(random.Random(1))],
    "one empty event": lambda: [{}],
    "empty events": lambda: [{}] * 5,
    "corpus 41": lambda: base.corpus(41, 60),
    "corpus 5": lambda: base.corpus(5, 300),
    "corpus 6": lambda: base.corpus(6, 1000),
    "corpus 9": lambda: base.corpus(9, 2500),
    "storage forms": lambda: base.forms_events(400),
    "storage forms, few": lambda: base.forms_events(23),
    "edge": lambda: list(base.EDGE_EVENTS),
    "edge, each three times": lambda: [dict(event) for event in base.EDGE_EVENTS] * 3,
    "awkward": streams.awkward_events,
    "lumpy": streams.lumpy_events,
    "wide": lambda: streams.wide_events(2500),
    "tables and loose rows": _tables_and_loose,
    "old": lambda: list(streams.OLD_EVENTS),
    "256 groups": _many_groups(256),
    "257 groups": _many_groups(257),
    "700 groups": _many_groups(700),
    "key orders": _key_orders,
    "not numbers": _not_numbers,
    "values": lambda: list(test_chunk_values.EVENTS),
    "long values": lambda: list(test_chunk_long.EVENTS),
    "long values, odd": test_chunk_long._odd_events,
    "quick": lambda: list(test_chunk_quick.EVENTS),
    "weighted": test_chunk_weighted._stored,
}
for _name in test_chunk_times.CASES:
    CORPORA["times: " + _name] = _times(_name, 1)
    CORPORA["times in three tables: " + _name] = _times(_name, 3)


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("effort", EFFORTS)
@pytest.mark.parametrize("name", sorted(CORPORA))
def test_the_events_of_the_codec_tests(name, effort, version):
    check_events(CORPORA[name](), effort, version)


@pytest.mark.parametrize("effort", EFFORTS)
def test_edge_events_one_by_one(effort):
    for event in base.EDGE_EVENTS + streams.AWKWARD:
        for events in ([event], [event] * 4):
            data = codec.encode_chunk(events, effort)
            agree(data, asks_of(data, needles_for(events, random.Random(2), 6), paths_of(events)))


@pytest.mark.parametrize("effort", EFFORTS)
def test_a_chunk_written_before_version_two(effort):
    data = base64.b64decode(streams.OLD_CHUNKS[effort])
    asks = asks_of(data, ["ana", "dev", "example", "1", "2019", "break", "lone", "getobject"],
                   ["user.name", "user.groups", "bytes", "ok", "ttl", "answers", "note"])
    every_way(data, asks)
    chunk = native.decode_chunk(data)
    assert chunk.count == 6 and base.same(chunk.rows(), streams.OLD_EVENTS)
    assert chunk.streams == 1 and chunk.opened() == [0]
    assert chunk.find(b"ana") == [0, 2] and chunk.loose_rows() == [5]
    assert chunk.leaves("bytes") == [[1024], [2 ** 70], [-0.5], [], [], []]


def test_the_forms_the_dense_effort_writes_are_all_read():
    """The events above use every storage form, so the comparisons above read them all."""
    assert base.forms(codec.encode_chunk(base.forms_events(400), "dense")) >= base.ALL_FORMS
    found = set()
    for seed in (1, 2, 3):
        found |= base.forms(codec.encode_chunk(tour(seed), "dense"))
    assert found >= base.ALL_FORMS, sorted(base.ALL_FORMS - found)


# --------------------------------------------------------------------------- lazy streams


@pytest.mark.parametrize("effort", EFFORTS)
def test_one_field_decompresses_only_its_stream(effort):
    events = streams.wide_events(2500)
    data = codec.encode_chunk(events, effort)
    homes = dict((name, streams.stream_of(data, name)) for name in "abc")
    chunk = native.decode_chunk(data)
    assert chunk.opened() == [0]                # decoding reads the head and nothing else
    want = [[event["b"]] for event in events]
    assert chunk.leaves("b") == want and chunk.opened() == [0, homes["b"]]
    assert chunk.leaves("b") == want and chunk.opened() == [0, homes["b"]]
    assert chunk.leaves("no.such.field") == [[] for _ in events]
    assert chunk.opened() == [0, homes["b"]]
    assert chunk.leaves("a") == [[event["a"]] for event in events]
    assert chunk.opened() == [0, homes["b"], homes["a"]]
    assert base.same(chunk.row(7), events[7])
    assert sorted(chunk.opened()) == list(range(chunk.streams))
    assert chunk.find(b"b1717") == [1717] and base.same(chunk.rows(), events)
    assert sorted(chunk.opened()) == list(range(chunk.streams))
    assert len(chunk.opened()) == chunk.streams         # each of them once


@pytest.mark.parametrize("effort", EFFORTS)
def test_a_search_reads_no_skeleton(effort):
    events = _tables_and_loose()
    data = codec.encode_chunk(events, effort)
    loose = base.directory(data)[6]
    chunk = native.decode_chunk(data)
    assert chunk.leaves("a") == [[event["a"]] if "a" in event else [] for event in events]
    assert sorted(chunk.opened()) == [0, streams.stream_of(data, "a"), loose[1]]
    chunk = native.decode_chunk(data)
    assert chunk.find(b"nested") == [2000] and chunk.find(b"zzzzzz") == []
    assert sorted(chunk.opened()) == [0] + list(range(2, chunk.streams))
    assert base.same(chunk.rows([2000, 100, 7]), [events[2000], events[100], events[7]])


# --------------------------------------------------------------------------- random events

NAMES = ["id", "name", "kind", "user", "time", "n", "size", "tags", "ok", "note", "src", "dst",
         "a", "b", "c", "a.b", "a b", "", "ключ", "\ud800key", '"', "\\", "\n", "\u0000hidden",
         "_time", "_id", "_all", "eventName", "detail", "K\u212a", "é", "x" * 40]
#: (digits of the fraction, the mark between day and time, what follows the time)
SPELLINGS = [(0, "T", "Z"), (3, "T", "Z"), (6, "T", "Z"), (9, "T", "Z"), (1, "T", "Z"),
             (3, "T", "+05:30"), (0, "T", "-08:00"), (0, " ", ""), (3, " ", " UTC"),
             (2, "t", "z"), (0, "T", ""), (4, "T", "+00:00")]
SPECIAL = [float("nan"), float("inf"), -float("inf"), -0.0, 0.0, 5e-324, 1.7976931348623157e308,
           1e22, 1e21, 1e16, 9007199254740993.0, 0.1, 1e-7, 2.5e-5, 123456789.123456789,
           4.35, 0.1 + 0.2, 1 / 3.0, 2 ** 53 + 2.0, -2.0 ** 63, 1e23, 9.999999999999999e22]
KINDS = ["const", "low", "runs", "mixed", "unique", "text", "hex", "HEX", "uuid", "token",
         "two shapes", "few ids", "serial", "walk", "size", "huge", "signed", "decimal", "ratio",
         "float", "wide float", "special", "whole float", "epoch", "clock", "moments",
         "two spellings", "flag", "none", "list", "numbers", "empty list", "anything", "pairs",
         "dicts", "long"]


def spelled(seconds, fraction, spelling):
    """A timestamp: seconds from 1970 and nanoseconds, written in one spelling."""
    digits, mark, tail = spelling
    day = datetime.date(1970, 1, 1) + datetime.timedelta(days=seconds // 86400)
    rest = seconds % 86400
    text = "%04d-%02d-%02d%s%02d:%02d:%02d" % (day.year, day.month, day.day, mark,
                                               rest // 3600, rest // 60 % 60, rest % 60)
    if digits:
        text += "." + ("%09d" % fraction)[:digits]
    return text + tail


def column(rng, kind):
    """A maker of the values of one field: a function of the row number."""
    if kind == "const":
        value = base.scalar(rng)
        return lambda row: value
    if kind in ("low", "runs", "few ids"):
        pool = [base.uuid(rng) if kind == "few ids" else rng.choice(base.WORDS) + str(number)
                for number in range(rng.randrange(2, 8))]
        if kind != "runs":
            return lambda row: rng.choice(pool)
        last = [pool[0]]

        def run(row):
            if rng.random() < 0.04:
                last[0] = rng.choice(pool)
            return last[0]
        return run
    if kind == "mixed":
        return lambda row: base.scalar(rng)
    if kind == "unique":
        return lambda row: "%s %d" % (rng.choice(base.WORDS), row)
    if kind == "text":
        return lambda row: " ".join(rng.choice(base.WORDS) for _ in range(rng.randrange(0, 12)))
    if kind == "long":
        return lambda row: rng.choice(base.WORDS) * rng.randrange(1, 200)
    if kind in ("hex", "HEX"):
        width = rng.choice([4, 8, 16, 32, 40, 64])
        digits = base.HEX if kind == "hex" else base.HEX.upper()
        return lambda row: "".join(rng.choice(digits) for _ in range(width))
    if kind == "uuid":
        return lambda row: base.uuid(rng)
    if kind == "token":
        width = rng.choice([12, 22, 40])
        letters = base.BASE62 + rng.choice(["", "-_", "+/", ".:+/ =", "-_"])
        prefix = rng.choice(["", "tok_", "AKIA", "S-"])
        return lambda row: prefix + rng.choice("abc") + "".join(rng.choice(letters)
                                                                for _ in range(width))
    if kind == "two shapes":
        return lambda row: base.uuid(rng) if row % 9 else "none-%d" % row
    if kind == "serial":
        start, step = rng.randrange(-50, 10 ** 6), rng.choice([1, 1, 7, -3, 1000])
        return lambda row: start + row * step
    if kind == "walk":
        at = [rng.randrange(10 ** 9)]

        def walk(row):
            at[0] += rng.randrange(-3, 90)
            return at[0]
        return walk
    if kind == "size":
        top = 10 ** rng.choice([1, 3, 6, 12, 18])
        return lambda row: rng.randrange(top)
    if kind == "huge":
        return lambda row: rng.choice([1, -1]) * rng.getrandbits(rng.choice([61, 62, 63, 64, 200]))
    if kind == "signed":
        return lambda row: rng.randrange(-10 ** 6, 10 ** 6)
    if kind == "decimal":
        digits = rng.randrange(1, 10)
        top = 10 ** rng.choice([3, 7, 12, 15])
        return lambda row: rng.randrange(-top, top) / 10.0 ** digits
    if kind == "ratio":
        return lambda row: rng.randrange(1000) / 1000.0
    if kind == "float":
        return lambda row: struct.unpack("<d", struct.pack("<Q", rng.getrandbits(64)))[0]
    if kind == "wide float":
        return lambda row: rng.choice([1, -1]) * rng.random() * 10.0 ** rng.randrange(-320, 309)
    if kind == "special":
        return lambda row: rng.choice(SPECIAL)
    if kind == "whole float":
        return lambda row: float(rng.randrange(10 ** 6))
    if kind == "epoch":
        return lambda row: 1331901005 + rng.randrange(5000) + rng.randrange(100) / 100.0
    if kind in ("clock", "moments", "two spellings"):
        spelling, other = rng.choice(SPELLINGS), rng.choice(SPELLINGS)
        at = [rng.choice([86400 * 20000, 86400 * 365 * 30, -86400 * 200, 0])]

        def moment(row):
            if kind == "clock":
                at[0] += rng.randrange(0, 90)
            else:
                at[0] = rng.randrange(-86400 * 3000, 86400 * 40000)
            used = other if kind == "two spellings" and row % 2 else spelling
            return spelled(at[0], rng.randrange(10 ** 9), used)
        return moment
    if kind == "flag":
        return lambda row: rng.choice([True, False, None])
    if kind == "none":
        return lambda row: None
    if kind == "list":
        pool = [rng.choice(base.WORDS) + str(number) for number in range(5)]
        return lambda row: [rng.choice(pool) for _ in range(rng.randrange(0, 4))]
    if kind == "numbers":
        return lambda row: [rng.randrange(100) for _ in range(rng.randrange(0, 5))]
    if kind == "empty list":
        return lambda row: []
    if kind == "anything":
        return lambda row: [base.scalar(rng) for _ in range(rng.randrange(0, 4))]
    if kind == "pairs":
        return lambda row: [[rng.choice(base.WORDS), rng.randrange(9)]
                            for _ in range(rng.randrange(0, 3))]
    assert kind == "dicts"
    return lambda row: [{"k": base.scalar(rng), "v": [row % 3]} for _ in range(rng.randrange(0, 3))]


def record(rng, depth=0):
    """A maker of objects: fields of random kinds, some of them objects again, some
    that repeat another field or follow from it; in a few orders of the keys."""
    names = rng.sample(NAMES, rng.randrange(1, 10 if depth == 0 else 4))
    makers = {}
    for name in names:
        if depth < 3 and rng.random() < 0.15:
            makers[name] = record(rng, depth + 1)
        else:
            makers[name] = column(rng, rng.choice(KINDS))
    follows = []
    for name in rng.sample(names, rng.randrange(0, min(3, len(names)) + 1)):
        how = rng.choice([lambda value: value, lambda value: value.upper(),
                          lambda value: value[:1], lambda value: len(value),
                          lambda value: value.lower() + "!",
                          lambda value: re.sub(r"\.\d+", "", value)])
        follows.append((name + rng.choice(["Copy", "_2", ".x"]), name, how))
    orders = [list(names)]
    for _ in range(rng.randrange(0, 4) if depth == 0 else rng.randrange(0, 2)):
        order = rng.sample(names, rng.randrange(1, len(names) + 1))
        orders.append(order)
    wild = rng.choice([0, 0, 0.02, 0.2])

    def make(row):
        out = {}
        for name in orders[0] if rng.random() < 0.6 else rng.choice(orders):
            out[name] = base.scalar(rng) if rng.random() < wild else makers[name](row)
        for name, source, how in follows:
            if type(out.get(source)) is str:
                out[name] = how(out[source])
        return out
    return make


def random_events(seed, count=None):
    rng = random.Random(seed)
    if count is None:
        count = rng.choice([0, 1, 2, 3, 5, 17, 60, 150, 150, 400, 400, 900])
    make = record(rng)
    loose = rng.choice([0, 0, 0.03, 0.3])
    events = []
    for row in range(count):
        roll = rng.random()
        if roll < loose:
            events.append(base.odd_event(rng) if rng.random() < 0.7
                          else {"only %d" % row: make(row), "x": [row, [row]]})
        elif roll < loose + 0.05 and events:
            twin = events[-rng.randrange(1, min(9, len(events) + 1))]
            events.append(json.loads(json.dumps(twin, ensure_ascii=False)))
        else:
            events.append(make(row))
    return events


def tour(seed, count=400):
    """Events with a field of every kind `column` makes, fields that repeat others or
    follow from them, and two timestamps of one instant; in two tables."""
    rng = random.Random(seed)
    makers = [(kind, column(rng, kind)) for kind in KINDS]
    clock = 86400 * 20500
    events = []
    for row in range(count):
        event = dict((kind, make(row)) for kind, make in makers)
        clock += rng.randrange(0, 90)
        event["stamp"] = spelled(clock, rng.randrange(10 ** 9), SPELLINGS[1])
        event["stamp, whole"] = spelled(clock, 0, SPELLINGS[0])
        event["low copy"] = event["low"]
        event["low upper"] = event["low"].upper()
        event["id of text"] = len(event["text"])
        if row % 5 == 0:
            event["extra"] = {"k": row, "tags": event["list"]}
        events.append(event)
    return events


RANDOM_SEEDS = list(range(100, 160))


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("effort", EFFORTS)
@pytest.mark.parametrize("seed", [1, 2, 3])
def test_a_field_of_every_kind(seed, effort, version):
    check_events(tour(seed), effort, version, seed=seed)


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("effort", EFFORTS)
@pytest.mark.parametrize("seed", RANDOM_SEEDS)
def test_random_events(seed, effort, version):
    check_events(random_events(seed), effort, version, seed=seed, count=20)


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_random_events_of_one_row_and_of_none(seed):
    for count in (0, 1, 2):
        for effort in EFFORTS:
            for version in VERSIONS:
                check_events(random_events(seed, count), effort, version, seed=seed, count=5)


def test_the_comparison_tells_types_apart():
    assert alike([1, "a", None, {"k": [1.5]}], [1, "a", None, {"k": [1.5]}])
    assert alike(float("nan"), float("nan")) and alike((1, [2]), (1, [2]))
    for left, right in ((1, 1.0), (1, True), (0.0, -0.0), ([1], (1,)), ({"a": 1, "b": 2},
                        {"b": 2, "a": 1}), ([1, 2], [1]), ("a", b"a"), ({1}, [1]), (None, False),
                        (2 ** 70, float(2 ** 70)), ([[]], [[[]]])):
        assert not alike(left, right), (left, right)


# --------------------------------------------------------------------------- deep nesting


def deep_events():
    def nested(depth, leaf):
        value = leaf
        for level in range(depth):
            value = {"d": value} if level % 2 else [value, level]
        return {"top": value}
    return [nested(3000, "bottom"), nested(3000, "Bottom"), nested(2999, None), nested(150, 1),
            nested(40, 2), nested(40, 3), {"flat": 1}]


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("effort", EFFORTS)
def test_rows_nested_deeper_than_json_reads_are_left_to_the_python_reader(effort, version):
    """A shape of more than about 200 containers: everything but the rows is answered by
    the library, the rows by the Python reader, and the streams are listed as that
    reader would have read them."""
    events = deep_events()
    data = encoded(events, effort, version)
    chunk = native.decode_chunk(data)
    assert chunk.find(b"bottom") == [0, 1] and chunk.find(b"1") == [0, 1, 2, 3, 4, 5, 6]
    assert chunk.leaves("flat") == [[], [], [], [], [], [], [1]]
    assert chunk.leaves("top")[:3] == [[], [], [2998]]
    assert chunk.leaves("top" + ".d" * 1500)[:3] == [["bottom", 0], ["Bottom", 0], []]
    reference = codec.decode_chunk(data)
    assert alike(chunk.top_values("top"), reference.top_values("top"))
    assert alike(chunk.holders([b"bottom"]), reference.holders([b"bottom"]))
    assert len(chunk.holders([b"bottom"])[0][0]) > 1000
    assert chunk.loose_rows() == reference.loose_rows() and chunk.fields() == reference.fields()
    assert chunk.declined is None and chunk._twin is None
    assert base.same(chunk.rows([1, 3, 4]), [events[1], events[3], events[4]])
    assert "nested" in chunk.declined and chunk._twin is not None
    assert base.same(chunk.rows(), events)
    asks = asks_of(data, ["bottom", "1", "2998", "d", "top", "zz"],
                   ["top" + ".d" * 1500, "top" + ".d" * 20, "flat", "top"], most=12)
    every_way(data, asks, handed=True)


def test_shapes_that_are_just_shallow_enough_stay_with_the_library():
    def nested(depth, leaf):
        value = leaf
        for level in range(depth):
            value = {"d": value} if level % 2 else [value, level]
        return {"top": value}
    for depth, handed in ((150, False), (190, False), (260, True)):
        events = [nested(depth, "x"), nested(depth, "y"), nested(depth, "z")]
        data = codec.encode_chunk(events, "dense")
        chunk = native.decode_chunk(data)
        assert base.same(chunk.rows(), events) and (chunk._twin is not None) == handed
        every_way(data, asks_of(data, ["x", "y", "1"], most=10), handed=handed)


def containers(value):
    """Every dict and list in a value, the value itself first."""
    found = []
    stack = [value]
    while stack:
        item = stack.pop()
        if type(item) is dict:
            found.append(item)
            stack.extend(item.values())
        elif type(item) is list:
            found.append(item)
            stack.extend(item)
    return found


@pytest.mark.parametrize("version", VERSIONS)
def test_every_row_is_a_new_object(version):
    """What `rows` and `row` give is the caller's to change: no row has a dict or a
    list of another row in it, and none of what the chunk gives the next time."""
    events = base.corpus(5, 120) + [dict(event) for event in base.EDGE_EVENTS] * 2
    events += [{"same": ["a", "b"], "nest": {"empty": {}, "none": [], "list": [[1], [2, [3]]]}}] * 9
    data = encoded(events, "dense", version)
    theirs = codec.decode_chunk(data).rows()
    assert alike(theirs, events)
    chunk = native.decode_chunk(data)
    some = list(range(0, len(events), 7)) * 2
    reads = ((lambda: chunk.rows(), theirs),
             (lambda: chunk.rows(some), [theirs[ordinal] for ordinal in some]),
             (lambda: [chunk.row(ordinal) for ordinal in some[:9]],
              [theirs[ordinal] for ordinal in some[:9]]))
    for read, expected in reads:
        rows = read()
        assert alike(rows, expected)
        found = containers(rows)
        assert len(found) > len(rows) and len(set(map(id, found))) == len(found)
        for item in found[1:]:
            if type(item) is dict:
                item.clear()
                item["changed"] = True
            else:
                del item[:]
        assert alike(read(), expected)
    assert chunk._twin is None


# --------------------------------------------------------------------------- numbers and streams


def spell_with_both(form, numbers):
    """The literals of some integers in one number form, from the library and from the
    Python reader: (0, the text) or (1, the words of the refusal)."""
    library = native._library()
    text = json.dumps(form).encode("ascii")
    packed = struct.pack("<%dq" % len(numbers), *numbers)
    ours = library.call(library.spell, text, len(text), packed, len(numbers))
    try:
        theirs = (0, codec._spell(form, numbers).encode("utf-8", "surrogatepass"))
    except (ValueError,) + codec._DAMAGE as error:
        theirs = (1, str(error).encode("utf-8"))
    return ours, theirs


def integers(rng, count, scale=1):
    """Integers of 64 bits of every size, many of them where a quotient by a power of
    ten is halfway between two doubles or between two shortest spellings."""
    out = []
    for _ in range(count):
        roll = rng.randrange(10)
        if roll == 0:
            number = rng.randrange(-10, 10)
        elif roll == 1:
            number = rng.getrandbits(rng.randrange(1, 64)) * rng.choice([1, -1])
        elif roll == 2:
            number = rng.choice([2 ** 53, 2 ** 53 + 1, 2 ** 53 - 1, 2 ** 62, -2 ** 62, 2 ** 63 - 1,
                                 -2 ** 63, 10 ** 18, 10 ** 17 + 1, 0, -1, 1, 9007199254740992])
        elif roll == 3:
            number = 10 ** rng.randrange(0, 19) + rng.randrange(-2, 3)
        elif roll == 4:
            number = rng.randrange(-10 ** 9, 10 ** 9)
        elif roll == 5:
            bits = rng.randrange(1, 12)
            whole = rng.getrandbits(rng.randrange(40, 60))
            number = whole * scale + scale * rng.randrange(2 ** bits) // 2 ** bits
        elif roll == 6:
            number = (2 ** rng.randrange(45, 62) + rng.randrange(-40, 40)) * rng.choice(
                [1, 5, 25, 125])
        elif roll == 7:
            number = rng.getrandbits(63) * rng.choice([1, -1])
        elif roll == 8:
            number = int(rng.random() * 10 ** rng.randrange(1, 19))
        else:
            number = (rng.getrandbits(53) | 1) * 5 ** rng.randrange(0, 5) * 2 ** rng.randrange(0, 8)
        out.append(max(-2 ** 63, min(2 ** 63 - 1, number)))
    return out


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_numbers_are_spelled_as_the_python_reader_spells_them(seed):
    """Whole numbers, decimals (the quotient of an integer and a power of ten, written
    as `repr` writes a float) and timestamps, huge and tiny."""
    rng = random.Random(seed)
    assert spell_with_both(["f", 1], [9007199254740992, 125, -5, 0])[0] == (
        0, b"900719925474099.2\n12.5\n-0.5\n0.0")
    for form in [["i"]] + [["f", digits] for digits in range(19)]:
        for _ in range(3):
            numbers = integers(rng, 3000, 10 ** form[1] if len(form) > 1 else 1)
            ours, theirs = spell_with_both(form, numbers)
            if ours != theirs:
                wrong = [(number, mine, good) for number, mine, good in zip(
                    numbers, ours[1].split(b"\n"), theirs[1].split(b"\n")) if mine != good]
                pytest.fail("%r: %d of %d differ, the first: %r" % (
                    form, len(wrong), len(numbers), wrong[:3]))
    for _ in range(60):
        digits = rng.randrange(0, 19)
        form = ["t", digits, rng.choice(["T", " ", "t", "x", ""]),
                rng.choice(["Z", "", "+05:30", " UTC", "z", "-08:00", "é"])]
        numbers = []
        for _ in range(800):
            seconds = rng.choice([
                rng.randrange(-62135596800, 253402300800), rng.randrange(0, 2 * 10 ** 9),
                rng.choice([0, -1, 1, 86399, 86400, -86400, -86401, 951782400, 951868800,
                            68169600, 4107542400, 253402300799, -62135596800, 253402300800]),
                86400 * rng.randrange(-719162, 2932897) + rng.choice([0, 86399])])
            number = seconds * 10 ** digits + rng.randrange(10 ** digits)
            if -2 ** 63 <= number < 2 ** 63:
                numbers.append(number)
        ours, theirs = spell_with_both(form, numbers)
        assert ours == theirs, form
    for form, numbers in ((["i"], []), (["f", 3], []), (["t", 0, "T", "Z"], []),
                          (["t", 0, "T", "Z"], [-2 ** 63, 2 ** 63 - 1, 2 ** 62]),
                          (["t", 9, "T", "Z"], [-2 ** 63, 2 ** 63 - 1])):
        ours, theirs = spell_with_both(form, numbers)
        assert ours == theirs, form
    for form in (["f", 19], ["f", -1], ["f", 1.0], ["f", "1"], ["f"], ["q"], ["t", 3],
                 ["t", 3, "T"], ["t", 3, 5, "Z"], ["t", 19, "T", "Z"], ["t", True, "T", "Z"]):
        ours, theirs = spell_with_both(form, [1, 2])
        assert ours[0] == theirs[0] == 1, form


def unpack_with_both(method, parameter, data, raw):
    """One stream decompressed by both: the bytes, or None for a refusal."""
    library = native._library()
    status, ours = library.call(library.unpack, method, parameter, data, len(data), raw)
    assert status in (0, 1), (status, ours)
    try:
        theirs = bytes(codec._unpack_stream(method, parameter, data, raw))
    except (ValueError,) + codec._DAMAGE:
        theirs = None
    return (ours if status == 0 else None), theirs


def test_streams_are_decompressed_as_the_python_reader_does():
    import lzma
    rng = random.Random(9)
    texts = [b"", b"a", b"abc" * 5000, bytes(rng.randrange(256) for _ in range(70000)),
             json.dumps(base.corpus(3, 200), ensure_ascii=True).encode("ascii"),
             bytes(1 << 20), b"\n".join(b"line %d" % row for row in range(40000))]
    cases = 0
    for text in texts:
        deflater = zlib.compressobj(6, zlib.DEFLATED, -15)
        packed = {
            (0, 0): text,
            (1, 0): zlib.compress(text, 6),
            (3, 0): deflater.compress(text) + deflater.flush(),
        }
        for bits in (12, 16, 20, 24, 27, 32):
            # Read with a dictionary of 2**bits bytes, written with one that is no larger.
            packed[(2, bits)] = lzma.compress(text, format=lzma.FORMAT_RAW, filters=[
                {"id": lzma.FILTER_LZMA2, "dict_size": 1 << min(bits, 24)}])
        for (method, parameter), stored in packed.items():
            ours, theirs = unpack_with_both(method, parameter, stored, len(text))
            assert ours == theirs == text, (method, parameter, len(text))
            tries = [(method, parameter, stored, len(text) + 1), (method, 7, stored, len(text)),
                     (method, parameter, stored, max(0, len(text) - 1)), (9, 0, stored, len(text)),
                     (method, parameter, stored + b"\x00", len(text)),
                     (method, parameter, stored + stored, len(text)),
                     (method, parameter, stored + stored, 2 * len(text)),
                     (method, 33, stored, len(text)), (method, 11, stored, len(text)),
                     (method, parameter, b"", len(text)), (method, parameter, stored, 0),
                     ((method + 1) % 4, 20, stored, len(text))]
            for cut in sorted(set([1, 2, 3, 5, 9, len(stored) // 2, len(stored) - 5,
                                   len(stored) - 4, len(stored) - 1])):
                if 0 < cut < len(stored):
                    tries.append((method, parameter, stored[:cut], len(text)))
                    tries.append((method, parameter, stored[:cut], min(len(text), cut)))
            for _ in range(25):
                if stored:
                    damaged = bytearray(stored)
                    damaged[rng.randrange(len(damaged))] ^= 1 << rng.randrange(8)
                    tries.append((method, parameter, bytes(damaged), len(text)))
            for again in tries:
                ours, theirs = unpack_with_both(*again)
                assert ours == theirs, (again[0], again[1], len(again[2]), again[3], len(text))
                cases += 1
    assert cases > 1500


def test_numbers_that_are_written_in_another_way_are_searched_alike():
    """A chunk of another writer could spell a number as this one never does. A search
    reads a number as JSON writes it again, and so do both readers; among them a number
    whose two shortest spellings are equally near (`...099.25`: `.2`, not `.3`)."""
    events = [{"v": 100.5 + row, "w": 25000.5 + row * 3, "x": 1125899906842624.5 + row,
               "s": "s%d" % row} for row in range(40)]
    events[9]["x"] = 0.30000000000000004
    plain = codec._write_two(codec._plan(events, "fast"), "fast",
                             lambda data, effort, quick=False: (0, 0, data))
    assert base.same(codec.decode_chunk(plain).rows(), events)
    swaps = [(b"101.5", b"1.0e2"), (b"102.5", b"10E+1"), (b"103.5", b"1.250"),
             (b"104.5", b"0.5e1"), (b"105.5", b"-0.00"), (b"106.5", b"1E-07"),
             (b"107.5", b"1e400"), (b"108.5", b"-1E-9"),
             (b"25003.5", b"2.5E+04"), (b"25006.5", b"250.350"), (b"25009.5", b"0.00001"),
             (b"1125899906842625.5", b"900719925474099.25"),
             (b"1125899906842626.5", b"4503599627370497.5"),
             (b"1125899906842627.5", b"5.960464477539e-08"),
             (b"0.30000000000000004", b"1333333333333333.25")]
    needles = ["100", "1005", "e2", "0e2", "10e", "125", "250", "5e1", "50", "00", "07", "1e",
               "e", "inf", "infinity", "nan", "400", "9", "25", "2504", "35", "1e", "05", "0992",
               "09925", "0993", "247", "2475", "596", "s1", "0", "7498", "7497", "4975", "2", "3",
               "33"]
    for old, new in swaps:
        # The same length, so that every size in the directory still fits.
        assert len(new) == len(old) and plain.count(b"\n" + old + b"\n") == 1, (old, new)

        def change(body, old=old, new=new):
            at = bytes(body).index(b"\n" + old + b"\n") + 1
            body[at:at + len(old)] = new
        damaged = base.resealed(plain, change)
        assert not base.same(codec.decode_chunk(damaged).rows(), events)
        agree(damaged, asks_of(damaged, needles, most=10))

    def change_all(body):
        for old, new in swaps:
            at = bytes(body).index(b"\n" + old + b"\n") + 1
            body[at:at + len(old)] = new
    damaged = base.resealed(plain, change_all)
    every_way(damaged, asks_of(damaged, needles, most=10))
    # A column is asked for the longest needle as it is written, and the leaves it
    # gives for the other needles as JSON writes them again.
    for group in ([b"33333", b"2"], [b"33333", b"3"], [b"1e400", b"inf"], [b"1e400", b"e"],
                  [b"e2", b"100"], [b"e2", b"0e"], [b"1e", b"07"], [b"000", b"05"], [b"25", b"e"],
                  [b"4975", b"8"], [b"4975", b"75"], [b"596", b"e"], [b"00", b"0"]):
        ours = native.decode_chunk(damaged).holders(group)
        assert alike(ours, codec.decode_chunk(damaged).holders(group)), group
    # The leaf that holds a 2 only in the digit that `repr` rounds to.
    held = [leaf for _, leaves, _ in native.decode_chunk(damaged).holders([b"33333", b"2"])
            for leaf in leaves]
    assert held == [1333333333333333.2]


# --------------------------------------------------------------------------- the module


@pytest.fixture
def fresh(monkeypatch):
    """The module as it is before anything was loaded, with nothing set."""
    monkeypatch.setattr(native, "_LOADED", {})
    monkeypatch.delenv(native.MODE_VARIABLE, raising=False)
    monkeypatch.delenv(native.LIBRARY_VARIABLE, raising=False)
    return monkeypatch


def test_which_reader_is_asked_for(fresh):
    data = codec.encode_chunk(base.corpus(2, 20))
    assert native.mode() == "auto" and native.available() is True
    assert native.library_path() == LIBRARY and os.path.basename(LIBRARY) in native._NAMES
    for value, mode in (("off", "off"), (" Require ", "require"), ("AUTO", "auto"), ("", "auto")):
        fresh.setenv(native.MODE_VARIABLE, value)
        assert native.mode() == mode and native.available() is (mode != "off")
        # The module reads a chunk whenever it is asked to: the mode is for who chooses.
        assert native.decode_chunk(data).count == 20
    fresh.setenv(native.MODE_VARIABLE, "sometimes")
    for call in (native.mode, native.available):
        with pytest.raises(ValueError, match="TRAILGREP_CHUNK_NATIVE"):
            call()


def test_a_library_that_is_not_there(fresh, tmp_path):
    data = codec.encode_chunk(base.corpus(2, 20))
    junk = tmp_path / "libtrailgrep_core.dylib"
    junk.write_bytes(b"not a library")
    for path in (str(tmp_path / "nothing.dylib"), str(junk), str(tmp_path)):
        fresh.setenv(native.LIBRARY_VARIABLE, path)
        fresh.setenv(native.MODE_VARIABLE, "auto")
        assert native.available() is False
        fresh.setenv(native.MODE_VARIABLE, "off")
        assert native.available() is False
        fresh.setenv(native.MODE_VARIABLE, "require")
        for call in (native.available, native.library_path, lambda: native.decode_chunk(data)):
            with pytest.raises(native.NativeError) as caught:
                call()
            assert path in str(caught.value) and "native/build.sh" in str(caught.value)
    # The variable names the one place to look, and what is there is used.
    fresh.setenv(native.LIBRARY_VARIABLE, LIBRARY)
    assert native.available() is True and native.library_path() == LIBRARY
    assert base.same(native.decode_chunk(data).rows(), base.corpus(2, 20))


def test_a_library_of_another_version_counts_as_absent(fresh):
    fresh.setattr(native, "_ABI", native._ABI + 1)
    assert native.available() is False
    fresh.setenv(native.MODE_VARIABLE, "require")
    with pytest.raises(native.NativeError, match="ABI version %d" % (native._ABI - 1)):
        native.available()
    with pytest.raises(native.NativeError):
        native.decode_chunk(codec.encode_chunk([{"a": 1}]))


def test_where_the_library_is_looked_for(fresh, tmp_path):
    import shutil
    name = os.path.basename(LIBRARY)
    module = tmp_path / "checkout" / "src" / "trailgrep" / "engine" / "chunk" / "native.py"
    fresh.setattr(native, "__file__", str(module))
    package = tmp_path / "checkout" / "src" / "trailgrep" / "_native"
    built = tmp_path / "checkout" / "native" / "target" / "release"
    places = native._places()
    assert [os.path.dirname(place) for place in places] == [str(package)] * 2 + [str(built)] * 2
    assert sorted(os.path.basename(place) for place in places[:2]) == sorted(native._NAMES)
    assert native.available() is False                      # nothing in either place
    built.mkdir(parents=True)
    shutil.copy(LIBRARY, str(built / name))
    fresh.setattr(native, "_LOADED", {})
    assert native.library_path() == str(built / name)       # as `native/build.sh` leaves it
    package.mkdir(parents=True)
    shutil.copy(LIBRARY, str(package / name))
    fresh.setattr(native, "_LOADED", {})
    assert native.library_path() == str(package / name)     # the package's own comes first
    assert native.decode_chunk(codec.encode_chunk([{"a": 1}])).rows() == [{"a": 1}]
    fresh.setenv(native.LIBRARY_VARIABLE, LIBRARY)          # and the variable before both
    assert native.library_path() == LIBRARY


def test_the_bytes_can_be_given_in_any_way(tmp_path):
    events = base.corpus(8, 120)
    data = codec.encode_chunk(events)
    padded = b"xxx" + data + b"yyyy"
    path = tmp_path / "chunk"
    path.write_bytes(padded)
    changing = bytearray(data)
    with open(str(path), "rb") as handle:
        mapped = mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ)
        chunks = [native.decode_chunk(data), native.decode_chunk(changing),
                  native.decode_chunk(memoryview(data)),
                  native.decode_chunk(memoryview(padded)[3:-4]),
                  native.decode_chunk(memoryview(mapped)[3:3 + len(data)]),
                  native.decode_chunk(mapped[3:3 + len(data)])]
        mapped.close()                          # nothing of the chunk is read from it later
    for at in range(len(changing)):
        changing[at] = 0
    for chunk in chunks:
        assert base.same(chunk.rows(), events) and chunk.find(b"zzzzqqqq") == []
    for bad in ("text", None, 5, 10 ** 12, [1, 2], object()):
        with pytest.raises(ValueError):
            native.decode_chunk(bad)
    for junk in (b"", b"TGCK", b"\x00" * 100, b"TGR1" + data[4:], data[:4] + b"\x09" + data[5:],
                 data[:4] + b"\x03" + data[5:], data[:-1], data + b"\x00", bytearray(b"TGCK\x02")):
        want, got = outcome(codec.decode_chunk, junk), outcome(native.decode_chunk, junk)
        assert got == want and got[1] == "ValueError", junk[:12]


def test_arguments_that_are_no_strings_go_to_the_python_reader():
    events = base.corpus(4, 80)
    data = codec.encode_chunk(events)
    for call in (lambda chunk: chunk.leaves(5), lambda chunk: chunk.leaves(None),
                 lambda chunk: chunk.leaves(b"eventName"), lambda chunk: chunk.leaves(["a"]),
                 lambda chunk: chunk.stamps(7), lambda chunk: chunk.stamps(("_time",)),
                 lambda chunk: chunk.stamps({}), lambda chunk: chunk.top_values(None),
                 lambda chunk: chunk.top_values(b"eventName"), lambda chunk: chunk.top_values([])):
        asks = [("find", lambda chunk: chunk.find(b"a")), ("odd", call),
                ("rows", lambda chunk: chunk.rows()), ("fields", lambda chunk: chunk.fields()),
                ("leaves", lambda chunk: chunk.leaves("eventName")), ("again", call),
                ("holders", lambda chunk: chunk.holders([b"run", b"a"]))]
        agree(data, asks, handed=True)
        agree(data, asks[1:], handed=True)


def test_a_closed_chunk_reads_nothing():
    data = codec.encode_chunk(base.corpus(4, 80))
    chunk = native.decode_chunk(data)
    assert chunk.count == 80 and len(chunk.rows()) == 80
    chunk.close()
    chunk.close()
    assert chunk.count == 80 and chunk.streams >= 2
    for call in (chunk.rows, chunk.opened, chunk.top_keys, chunk.loose_rows, chunk.fields,
                 lambda: chunk.row(0), lambda: chunk.find(b"a"), lambda: chunk.holders([b"a"]),
                 lambda: chunk.leaves("a"), lambda: chunk.stamps("a"),
                 lambda: chunk.top_values("a"), lambda: chunk.leaves(5)):
        with pytest.raises(ValueError, match="closed"):
            call()
    # One that was left to the Python reader closes as well.
    chunk = native.decode_chunk(data)
    assert chunk.top_values(None) == ({}, [], [])
    assert chunk._twin is not None and len(chunk.rows()) == 80
    chunk.close()
    with pytest.raises(ValueError, match="closed"):
        chunk.rows()
    # Chunks that are dropped give back what the library held, read or not.
    for number in range(3000):
        chunk = native.decode_chunk(data)
        if number % 3 == 0:
            chunk.find(b"a")
        if number % 7 == 0:
            chunk.close()
        del chunk
    gc.collect()
    assert native._library().panics() == 0


def test_chunks_are_read_from_many_threads():
    """One chunk from eight threads at once, and a chunk of its own for each thread
    beside it: every answer is the one the Python reader gave before."""
    events = base.forms_events(300) + base.corpus(12, 200)
    data = codec.encode_chunk(events)
    asks = asks_of(data, needles_for(events, random.Random(4), 20), paths_of(events), most=25)
    reference = codec.decode_chunk(data)
    wanted = [outcome(call, reference) for _, call in asks]
    shared = native.decode_chunk(data)
    wrong = []
    start = threading.Barrier(8)

    def work(seed):
        try:
            rng = random.Random(seed)
            own = native.decode_chunk(data)
            order = list(range(len(asks)))
            rng.shuffle(order)
            start.wait()
            for at in order:
                for chunk in (shared, own):
                    got = outcome(asks[at][1], chunk)
                    if not alike(got, wanted[at]):
                        wrong.append((asks[at][0], brief(got)))
            if seed % 2:
                own.close()
        except Exception as error:      # noqa: BLE001 - reported below
            wrong.append(("thread %d" % seed, repr(error)))

    threads = [threading.Thread(target=work, args=(seed,)) for seed in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not wrong, wrong[:3]
    assert sorted(shared.opened()) == sorted(reference.opened()) and shared._twin is None
    assert native._library().panics() == 0


# --------------------------------------------------------------------------- damaged bytes


def damage_asks(data, needles=("a", "e", "1", "0", "2026", "zzzz", "true", "x", "s", "t", "n")):
    """What a damaged chunk is asked: what the chunk answers without an error as long as
    it is whole, by the fields it had then and by those it names now."""
    probe = codec.decode_chunk(data)
    asks = [
        ("rows()", lambda chunk: chunk.rows()),
        ("rows(both ends)", lambda chunk: chunk.rows([chunk.count - 1, 0]) if chunk.count else []),
        ("rows(some)", lambda chunk: chunk.rows(range(0, min(chunk.count, 5000), 7))),
        ("top_keys()", lambda chunk: chunk.top_keys()),
        ("loose_rows()", lambda chunk: chunk.loose_rows()),
        ("fields()", lambda chunk: chunk.fields()),
        ("leaves of its fields", lambda chunk: [chunk.leaves(path) for path in chunk.fields()[:6]]),
        ("stamps of its fields", lambda chunk: [chunk.stamps(path) for path in chunk.fields()[:6]]),
        ("what its keys hold", lambda chunk: [chunk.top_values(key)
                                              for key in sorted(chunk.top_keys())[:6]]),
    ]
    packed = [needle.encode("ascii") for needle in needles]
    for needle in packed:
        asks.append(("find(%r)" % (needle,), lambda chunk, needle=needle: chunk.find(needle)))
    for group in [[needle] for needle in packed[:5]] + [packed[:2], packed[2:5], packed[5:7]]:
        asks.append(("holders(%r)" % (group,),
                     lambda chunk, group=group: chunk.holders(group)))
    for path in probe.fields()[:14] + ["no.such.field", "_time"]:
        asks.append(("leaves(%r)" % (path,), lambda chunk, path=path: chunk.leaves(path)))
        asks.append(("stamps(%r)" % (path,), lambda chunk, path=path: chunk.stamps(path)))
    for key in sorted(probe.top_keys())[:8] + ["no such key"]:
        asks.append(("top_values(%r)" % (key,), lambda chunk, key=key: chunk.top_values(key)))
    return asks


def read_damaged(data, asks, tally):
    """Both readers on bytes that may be damaged. Nothing but ValueError comes out of
    either, and what the Python reader refuses to open the native reader refuses to
    open. `tally` counts how the two compare beyond that."""
    def count(what):
        tally[what] = tally.get(what, 0) + 1

    theirs, ours = outcome(codec.decode_chunk, data), outcome(native.decode_chunk, data)
    for opened in (theirs, ours):
        assert opened[0] == "gives" or (opened[1] == "ValueError" and opened[2]), opened
    count("chunks")
    if theirs[0] == "raises":
        assert ours[0] == "raises", "the Python reader refuses (%s), the native one opens" % (
            theirs[2],)
        count("refused by both" if ours[2] == theirs[2] else "refused by both, in other words")
        return
    if ours[0] == "raises":
        count("refused by the native reader alone")
        tally.setdefault("refusals of the native reader alone", set()).add(ours[2])
        return
    theirs, ours = theirs[1], ours[1]
    count("opened by both")
    if ours._twin is not None:
        count("left to the Python reader at once")
    assert (ours.count, ours.streams) == (theirs.count, theirs.streams)
    # As long as neither has refused anything, both have read the same streams.
    in_step = True
    for what, call in asks:
        want, got = outcome(call, theirs), outcome(call, ours)
        for answer in (want, got):
            assert answer[0] == "gives" or (answer[1] == "ValueError" and answer[2]), (what, answer)
        count("answers")
        if want[0] == got[0] == "raises":
            count("answers refused by both")
        elif got[0] == "raises":
            count("answers refused by the native reader alone")
            tally.setdefault("where the native reader alone refuses", set()).add(
                what.split("(")[0] + ": " + got[2][:60])
        elif want[0] == "raises":
            count("answers refused by the Python reader alone")
            tally.setdefault("where the Python reader alone refuses", set()).add(
                what.split("(")[0] + ": " + want[2][:60])
        elif alike(got, want):
            count("answers alike")
            if in_step and ours.opened() != theirs.opened():
                count("streams read in another order")
                tally.setdefault("where the streams differ", []).append(
                    (what, ours.opened(), theirs.opened()))
        else:
            count("answers that differ")
            tally.setdefault("where the answers differ", []).append(
                (what, brief(got)[:150], brief(want)[:150]))
        in_step = in_step and want[0] == got[0] == "gives"
    if ours._twin is not None:
        count("left to the Python reader")
    ours.close()


def mangled(rng, body):
    """Change, cut out or put in a few bytes."""
    for _ in range(rng.choice([1, 1, 2, 5])):
        roll = rng.random()
        at = rng.randrange(len(body))
        if roll < 0.6:
            body[at] = rng.randrange(256)
        elif roll < 0.8:
            del body[at:at + rng.randrange(1, 9)]
        else:
            body[at:at] = bytes(rng.randrange(256) for _ in range(rng.randrange(1, 9)))


def with_directory(plain, edit):
    """A chunk whose streams are stored as they are, with its directory changed by
    `edit` and the lengths and the checksum made to fit again."""
    if plain[4] == 2:
        return streams.reheaded(plain, edit)
    raw, stored = struct.unpack_from("<II", plain, 11)
    assert plain[9] == 0 and raw == stored
    main, side = plain[29:29 + stored], plain[29 + stored:]
    size = struct.unpack_from("<I", main)[0]
    found = json.loads(main[4:4 + size].decode("utf-8", "surrogatepass"))
    edit(found)
    text = json.dumps(found, ensure_ascii=False, separators=(",", ":")).encode(
        "utf-8", "surrogatepass")
    main = struct.pack("<I", len(text)) + text + main[4 + size:]
    body = struct.pack("<BBII", 0, 0, len(main), len(main)) + plain[19:29] + main + side
    return plain[:5] + struct.pack("<I", zlib.crc32(body)) + body


#: Numbers that no chunk of these tests holds. The Python reader takes a count at its
#: word (a column of one value for 2**31 rows is a list of 2**31 rows to it), so these
#: are given to the native reader alone.
HUGE = [2 ** 22 + 1, 2 ** 24, 2 ** 24 + 1, 2 ** 28, 2 ** 31 - 1, 2 ** 31, 2 ** 32 - 1, 2 ** 32,
        2 ** 53, 2 ** 62, 2 ** 63 - 1, 2 ** 63, 2 ** 64 - 1, 2 ** 64, 10 ** 30, -2 ** 31, -2 ** 63,
        -2 ** 64, 10 ** 400]


def another(rng, old, huge=False):
    """Something else in the place of one value of a directory."""
    if type(old) is int:
        if huge:
            return rng.choice(HUGE)
        return rng.choice([0, 1, -1, old + 1, old - 1, old * 2, old // 2, 255, 256, 65535, 65536,
                           70000, 1.5, float(old), str(old), None, True, [old], [], {}])
    if type(old) is str:
        return rng.choice(["", old + "x", old[:-1], old.upper(), old * 2, "\ud800", 5, None, [old],
                           "h", "n", "e", "m", "p", "d", "c", "t", "i", "f", "q", "xyz", '"', "\\"])
    if type(old) is list:
        return rng.choice([[], old + old, old[:-1], old[1:], old[::-1], None, 0, "x", [old],
                           old + [0], old + [None], {}])
    return rng.choice([0, 1, [], [0], [1, 2], "x", True, False, None, 1.0])


def edit_somewhere(rng, huge=False):
    """An edit of a directory: a few of its values, at any depth, become others; with
    `huge`, a few of its numbers become huge."""
    def edit(found):
        slots = []
        stack = [found]
        while stack:
            item = stack.pop()
            if type(item) is list:
                slots.extend((item, at) for at in range(len(item))
                             if not huge or type(item[at]) is int)
                stack.extend(item)
        for _ in range(rng.choice([1, 1, 1, 2])):
            holder, at = rng.choice(slots)
            if at < len(holder):
                holder[at] = another(rng, holder[at], huge)
    return edit


def no_surprises(tally):
    """Beyond what `read_damaged` holds every chunk to: in these runs the two readers
    never gave answers that differ, never read other streams on the way to the same
    answers, and the native reader refused whatever the Python reader refused."""
    assert not tally.get("answers that differ"), tally["where the answers differ"][:3]
    assert not tally.get("streams read in another order"), tally["where the streams differ"][:3]
    assert not tally.get("answers refused by the Python reader alone"), sorted(
        tally["where the Python reader alone refuses"])[:3]
    assert native._library().panics() == 0


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("effort", EFFORTS)
def test_cut_flipped_and_longer_bytes_are_refused_in_the_same_words(effort, version):
    """Without a checksum that fits, nothing is read: both readers say the same."""
    events = base.corpus(41, 60)
    data = encoded(events, effort, version)
    asks = damage_asks(data)
    tally = {}
    for size in list(range(0, 64)) + list(range(64, len(data), 37)) + [len(data) - 1]:
        read_damaged(data[:size], asks, tally)
    for at in list(range(0, 40)) + list(range(40, len(data), 23)) + [len(data) - 1]:
        flipped = bytearray(data)
        flipped[at] ^= 0x40
        read_damaged(bytes(flipped), asks, tally)
    for junk in (data + b"\x00", data + b"\xff" * 9, data + data, b"", b"TGCK", b"\x00" * 100,
                 b"TGR1" + data[4:], data[:4] + b"\x09" + data[5:], data[:4] + b"\x03" + data[5:]):
        read_damaged(junk, asks, tally)
    assert tally == {"chunks": tally["chunks"], "refused by both": tally["chunks"]}
    assert tally["chunks"] > 500
    # The bytes of one version under the number of the other: the checksum fits (it
    # does not cover the number) and both refuse them, each in its words.
    other = encoded(events, effort, 3 - version)
    tally = {}
    for relabelled in (data[:4] + other[4:5] + data[5:], other[:4] + data[4:5] + other[5:]):
        read_damaged(relabelled, asks, tally)
    assert tally.get("refused by both", 0) + tally.get("refused by both, in other words", 0) == 2


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("effort", EFFORTS)
def test_damage_under_a_checksum_that_fits(effort, version):
    """Bytes changed, cut out and put in anywhere, and the checksum made to fit."""
    data = encoded(base.corpus(43, 80), effort, version)
    asks = damage_asks(data)
    rng = random.Random(4)
    tally = {}
    for _ in range(400):
        read_damaged(base.resealed(data, lambda body: mangled(rng, body)), asks, tally)
    assert tally["chunks"] == 400 and tally.get("refused by both", 0) + tally.get(
        "refused by both, in other words", 0) > 200
    no_surprises(tally)


#: Events for chunks that are damaged byte by byte, and how often each is damaged.
PLAIN = {"mixed": (lambda: base.corpus(47, 50), 1500),
         "forms": (lambda: base.forms_events(150), 1000),
         "every kind": (lambda: tour(1, 40), 600)}


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("name", sorted(PLAIN))
def test_damage_in_every_part_of_the_decompressed_streams(name, version):
    """A chunk whose streams are stored as they are, so that every byte of the directory
    and of the columns can be damaged on its own."""
    make, trials = PLAIN[name]
    events = make()
    plain = base.plain_chunk(events, version)
    assert plain[4] == version and base.same(native.decode_chunk(plain).rows(), events)
    asks = damage_asks(plain)
    rng = random.Random(8)
    tally = {}
    for trial in range(trials):
        def change(body):
            at = 20 + trial * (len(body) - 20) // trials
            body[at] = rng.choice([0, 0x22, 0x5c, 0x0a, 0x2c, 0x5b, 0x7b, 0xff, body[at] ^ 1])
        read_damaged(base.resealed(plain, change), asks, tally)
    assert tally["chunks"] == trials and tally["opened by both"] > trials // 2
    assert tally["answers refused by both"] > trials
    no_surprises(tally)


@pytest.mark.parametrize("effort", EFFORTS)
def test_damage_in_one_compressed_stream(effort):
    """Deflated streams, LZMA streams and the side area, each damaged under a checksum
    that fits: a field in another stream reads as before."""
    events = streams.lumpy_events()
    data = codec.encode_chunk(events, effort)
    spans = streams.regions(data)
    near, far = streams.stream_of(data, "near"), streams.stream_of(data, "far")
    want_near = [[event["near"]] for event in events]
    want_far = [[event["far"]] for event in events]
    asks = damage_asks(data)
    rng = random.Random(17)
    tally = {}
    for number, (first, end) in enumerate(spans[1:-1], 1):
        for _ in range(5):
            def change(body):
                at = rng.randrange(first - 9, end - 9)
                body[at] = body[at] ^ rng.choice([0x01, 0x10, 0xff])
            damaged = base.resealed(data, change)
            if number != near:
                assert native.decode_chunk(damaged).leaves("near") == want_near
            if number != far:
                assert native.decode_chunk(damaged).leaves("far") == want_far
            read_damaged(damaged, asks, tally)
    assert tally["answers refused by both"] > len(spans)
    no_surprises(tally)


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("name", sorted(PLAIN))
def test_directories_with_other_values(name, version):
    """Values of the directory, at any depth, replaced by others of any type: counts
    that are off by one, lists cut short, forms that do not exist."""
    events = PLAIN[name][0]()
    plain = base.plain_chunk(events, version)
    same = with_directory(plain, lambda found: None)
    assert base.same(native.decode_chunk(same).rows(), events)
    asks = damage_asks(plain)
    rng = random.Random(15)
    tally = {}
    for _ in range(PLAIN[name][1]):
        read_damaged(with_directory(plain, edit_somewhere(rng)), asks, tally)
    assert tally.get("refused by both", 0) + tally.get("refused by both, in other words",
                                                       0) > 100
    assert tally["answers"] > 2000
    no_surprises(tally)


class NoReader(object):
    """In the place of the Python reader: whatever is left to it is refused."""

    @staticmethod
    def decode_chunk(data):
        raise ValueError("corrupt chunk: left to the Python reader")


def peak_memory():
    """The most memory this process has held, in bytes."""
    import resource
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return peak if sys.platform == "darwin" else peak * 1024


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("name", sorted(PLAIN))
def test_huge_numbers_in_a_directory_cost_the_library_nothing(name, version, monkeypatch):
    """Counts, sizes and offsets of 2**24 to 10**400. The library refuses them or leaves
    the chunk to the Python reader (which is not asked here: it takes a count at its
    word), without making anything of such a size on the way."""
    monkeypatch.setattr(native, "codec", NoReader)
    events = PLAIN[name][0]()
    plain = base.plain_chunk(events, version)
    asks = damage_asks(plain)
    rng = random.Random(16)
    before = peak_memory()
    refused = answered = 0
    for _ in range(1500):
        damaged = with_directory(plain, edit_somewhere(rng, huge=True))
        opened = outcome(native.decode_chunk, damaged)
        if opened[0] == "raises":
            assert opened[1] == "ValueError" and opened[2], opened
            refused += 1
            continue
        for what, call in asks:
            got = outcome(call, opened[1])
            assert got[0] == "gives" or (got[1] == "ValueError" and got[2]), (what, got)
            refused += got[0] == "raises"
            answered += got[0] == "gives"
    assert refused > 1000 and answered > 1000
    assert peak_memory() - before < 1 << 30, "memory grew by %d MiB" % (
        (peak_memory() - before) >> 20)
    assert native._library().panics() == 0


def read_all(reader, data):
    """Read everything a chunk can give (as `reads` of the codec tests does, and more)."""
    chunk = reader.decode_chunk(data)
    chunk.rows()
    chunk.find(b"a")
    chunk.leaves("a")
    chunk.holders([b"a"])
    chunk.top_values("a")
    chunk.stamps("a")
    if chunk.count:
        chunk.row(chunk.count - 1)


def test_a_head_that_does_not_fit_its_streams_is_refused():
    """The edits of `test_chunk_codec_streams`: each of them is refused by both."""
    set_in = streams.set_in
    events = streams.wide_events(300)
    events[5] = {"a": "loose", "one off": 1}
    plan = codec._plan(events, "dense")
    data = codec._write_two(plan, "dense", lambda raw, effort, quick=False: (0, 0, raw))
    assert base.same(native.decode_chunk(streams.reheaded(data, lambda found: None)).rows(), events)
    found = base.directory(data)
    group = [record[1:3] for record in found[5]].index([0, 299])
    stream = found[5][group][4]
    edits = [
        set_in(5, group, 4, len(found[4]) + 1), set_in(5, group, 4, 1),
        set_in(5, group, 5, 10 ** 9), set_in(5, group, 6, 10 ** 9), set_in(5, group, 5, -1),
        set_in(5, group, 2, 298), set_in(5, group, 3, ["q"]), set_in(5, group, 3, ["e", group]),
        set_in(5, group, 0, ["somewhere", "else"]), set_in(4, stream - 1, 0, 7),
        set_in(4, stream - 1, 0, 2), set_in(4, stream - 1, 0, 3),
        set_in(4, stream - 1, 2, found[4][stream - 1][2] - 1),
        set_in(4, stream - 1, 4, found[4][stream - 1][4] + 1),
        set_in(4, 0, 4, found[4][0][4] - 1), set_in(6, 1, len(found[4]) + 5),
        set_in(6, 2, found[6][2] + 1), set_in(6, 0, 2), set_in(7, 3), set_in(7, 2),
        set_in(1, 0, found[1][0] + 1), set_in(2, 0, found[2][0] - 1), set_in(0, found[0] + 1),
        set_in(8, found[8] + 1), set_in(9, found[9] + 1), set_in(3, [2]), set_in(3, [0, 0]),
        set_in(3, None), lambda found: found.append(0), lambda found: found[5].pop(),
        lambda found: found[4].pop(),
    ]
    asks = damage_asks(data)
    tally = {}
    for number, edit in enumerate(edits):
        damaged = streams.reheaded(data, edit)
        for reader in (codec, native):
            with pytest.raises(ValueError):
                read_all(reader, damaged)
                pytest.fail("edit %d was read by %s" % (number, reader.__name__))
        read_damaged(damaged, asks, tally)
    no_surprises(tally)
    with pytest.raises(ValueError):
        native.decode_chunk(streams.reheaded(data, set_in(3, None))).leaves("a")


@pytest.mark.parametrize("writer", [codec._write_one, codec._write_two], ids=["one", "two"])
@pytest.mark.parametrize("pairs", [[(0, 0)], [(0, 1), (1, 0)], [(0, 1), (1, 2), (2, 0)]],
                         ids=["itself", "two", "three"])
def test_groups_given_by_each_other_are_refused(writer, pairs):
    events = [{"a": "x%d" % row, "b": "x%d" % row, "c": "x%d" % row} for row in range(20)]
    plan = codec._plan(events, "fast")
    assert base.same(native.decode_chunk(writer(plan, "fast")).rows(), events)
    for number, other in pairs:
        plan.packs[number] = None
        plan.repeats[number] = other
    damaged = writer(plan, "fast")
    for reader in (codec, native):
        with pytest.raises(ValueError):
            read_all(reader, damaged)
    tally = {}
    read_damaged(damaged, damage_asks(writer(codec._plan(events, "fast"), "fast")), tally)
    no_surprises(tally)


# --------------------------------------------------------------------------- real data


def real_rows(name):
    """The rows the engine stores for the first lines of a file of real events."""
    path = os.path.join(REAL, name)
    if not REAL or not os.path.isfile(path):
        pytest.skip("no %s in TRAILGREP_TEST_CORPUS" % name)
    from trailgrep.engine.chunk import rows as chunk_rows
    tokens, kinds = set(), {}
    out = []
    with open(path, encoding="utf-8") as handle:
        for line in itertools.islice(handle, SAMPLE_LINES):
            prepared = chunk_rows.prepare(json.loads(line), tokens, kinds)
            if prepared is not None:
                out.append(prepared.row)
    return out


REAL_NEEDLES = ["createkeypair", "not", "authorized", "accessdenied", "get", "system", "kube",
                "udp", "192", "2019", "error", "arn", "aws"]


@pytest.mark.parametrize("name", SAMPLES)
def test_chunks_of_real_events(name):
    """The first 24,000 events of a sample file, in chunks of the size the engine
    writes (8,000 rows) as the engine prepares and encodes them."""
    from trailgrep.engine.chunk.store import Formats
    formats = Formats()
    rows = real_rows(name)
    assert len(rows) > 1000
    for number, start in enumerate(range(0, len(rows), 8000)):
        events = rows[start:start + 8000]
        data = formats.encode(events, "dense")
        rng = random.Random(number)
        asks = asks_of(data, REAL_NEEDLES + needles_for(events, rng, 25), paths_of(events),
                       seed=number, most=40)
        if number == 0:
            every_way(data, asks, alone=8)
        else:
            agree(data, asks)
        assert base.same(native.decode_chunk(data).rows(), events)
    # The other effort and the other version, on fewer rows.
    events = rows[:2000]
    for data in (formats.encode(events, "fast"), codec._encode_one(events, "dense")):
        asks = asks_of(data, REAL_NEEDLES + needles_for(events, random.Random(9), 15),
                       paths_of(events), most=40)
        agree(data, asks)
        assert base.same(native.decode_chunk(data).rows(), events)


def real_segments():
    """The segment files of real data, when there are some."""
    folders = [REAL, os.environ.get("TRAILGREP_TEST_SEGMENTS", ""), os.path.join(REAL, SEGMENTS)]
    found = []
    for folder in folders:
        if folder and REAL and os.path.isdir(folder):
            found.extend(os.path.join(folder, name) for name in sorted(os.listdir(folder))
                         if name.endswith(".tgs"))
    return found


def test_chunks_of_real_segments():
    """Chunks as an index holds them: three of every segment file (the first, one in
    the middle and the last), read through the engine's own segment reader."""
    paths = real_segments()
    if not paths:
        pytest.skip("no segment files in TRAILGREP_TEST_CORPUS")
    from trailgrep.engine.chunk.segment import Segment
    from trailgrep.engine.chunk.store import Formats
    formats = Formats()
    read = 0
    for path in paths:
        segment = Segment(path, formats.open_index, sliced=formats.sliced)
        try:
            ordinals = [ordinal for ordinal, chunk in enumerate(segment.chunks) if chunk.rows]
            picked = sorted(set([ordinals[0], ordinals[len(ordinals) // 2], ordinals[-1]])) \
                if ordinals else []
            blobs = [bytes(segment.chunk_bytes(ordinal)) for ordinal in picked]
        finally:
            segment.close()
        for number, data in enumerate(blobs):
            assert data[:4] == b"TGCK"
            events = codec.decode_chunk(data).rows()
            asks = asks_of(data, REAL_NEEDLES + needles_for(events, random.Random(number), 20),
                           paths_of(events), seed=number, most=30)
            agree(data, asks)
            read += 1
    assert read >= len(paths)


def test_nothing_made_the_library_fail():
    """A panic in the library is caught and the chunk goes to the Python reader, so the
    answers above would still be right: it is counted, and the count is held to zero."""
    assert native._library().panics() == 0
