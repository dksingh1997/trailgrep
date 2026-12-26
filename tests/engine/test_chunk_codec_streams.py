"""Version 2 of the chunk format: a head that says where every column is, streams that
are decompressed when a column in them is first read, and version 1 still read as before."""

import base64
import json
import os
import random
import struct
import sys
import zlib

import pytest

from trailgrep.engine.chunk import codec
from trailgrep.engine.chunk.codec import decode_chunk, encode_chunk

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_chunk_codec import (EDGE_EVENTS, EFFORTS, WORDS, check_find, check_leaves,  # noqa: E402
                              corpus, directory, forms_events, leaf_texts, needles_of, reads,
                              resealed, round_trip, same)

# --------------------------------------------------------------------------- helpers


def sentence(rng, low=4, high=9):
    return " ".join(rng.choice(WORDS) for _ in range(rng.randrange(low, high)))


def wide_events(count, seed=5):
    """Events of one shape with three long text fields, each of them enough for a stream
    of its own, and a few short fields."""
    rng = random.Random(seed)
    return [{"a": "a%d %s" % (row, sentence(rng, 8, 14)),
             "b": "b%d %s" % (row, sentence(rng, 8, 14)),
             "c": "c%d %s" % (row, sentence(rng, 8, 14)),
             "kind": rng.choice(["read", "write", "list"]), "n": row, "ok": row % 3 == 0}
            for row in range(count)]


def stream_of(data, *keys):
    """The stream that holds the values of the field with these keys."""
    found = [record[4] for record in directory(data)[5]
             if record[0] == list(keys) and record[1] == 0]
    assert len(found) == 1
    return found[0]


def regions(data):
    """(first byte, end) of every stream of a version 2 chunk in its bytes, the head
    first, and of the side area last."""
    found = directory(data)
    at = 19
    out = []
    for stored in [struct.unpack_from("<I", data, 15)[0]] + [entry[2] for entry in found[4]]:
        out.append((at, at + stored))
        at += stored
    out.append((at, at + found[9]))
    assert out[-1][1] == len(data)
    return out


def outcome(call):
    """What a call gives, or the type of what it raises, spelled out with its types."""
    try:
        return repr(call())
    except Exception as error:      # noqa: BLE001 - the two versions are held to the same
        return type(error).__name__


def answers(chunk, events, needles, paths):
    """Everything a `Chunk` can be asked, for comparing two chunks of the same events."""
    rng = random.Random(3)
    some = sorted(rng.sample(range(len(events)), min(len(events), 17)))
    out = [chunk.count, outcome(chunk.rows), outcome(lambda: chunk.rows(some)),
           outcome(lambda: chunk.rows(reversed(some))), outcome(lambda: sorted(chunk.top_keys())),
           outcome(chunk.loose_rows), outcome(lambda: chunk.row(len(events))),
           outcome(lambda: chunk.row(-1))]
    out.extend(outcome(lambda: chunk.row(ordinal)) for ordinal in some)
    for needle in needles:
        out.append(outcome(lambda: chunk.find(needle.encode("ascii"))))
        out.append(outcome(lambda: chunk.holders([needle.encode("ascii")])))
    for first, second in zip(needles, needles[1:6]):
        out.append(outcome(lambda: chunk.holders([first.encode("ascii"),
                                                  second.encode("ascii")])))
    out.extend(outcome(lambda: chunk.leaves(path)) for path in paths)
    return out


def both_versions_agree(events, effort):
    """A version 1 and a version 2 chunk of the events answer everything alike."""
    old, new = codec._encode_one(events, effort), encode_chunk(events, effort)
    assert old[:5] == b"TGCK\x01" and new[:5] == b"TGCK\x02"
    rng = random.Random(21)
    needles = ["a", "0", "zz"]
    if any(leaf_texts(event, []) for event in events):
        needles = needles_of(events, rng, 25)
    paths = check_leaves(decode_chunk(new), events, extra=["no.such.field", "", "a"])
    before = answers(decode_chunk(old), events, needles, paths)
    after = answers(decode_chunk(new), events, needles, paths)
    for number, (left, right) in enumerate(zip(before, after)):
        assert left == right, "answer %d differs between the versions" % number
    assert same(decode_chunk(old).rows(), list(events))


AWKWARD = [
    {"u": "héllo wörld", "j": "日本語のログ", "e": "\U0001f600\U0001f680", "comb": "e\u0301",
     "rtl": "\u05e9\u05dc\u05d5\u05dd", "zw": "a\u200bb\u200d", "bom": "\ufeffx"},
    {"lone": "\ud800", "low": "\udc00x", "pair": "\ud83d\ude00", "mix": "a\udfffb\ud800",
     "\ud800key": "\udbff", "ключ": "значение", "": "", " ": " "},
    {"big": 10 ** 60, "neg": -10 ** 60, "u64": 2 ** 64, "i64": -2 ** 63, "max": 2 ** 63 - 1,
     "one": 1, "float": 1e308, "tiny": 5e-324, "nzero": -0.0, "exp": 1e22, "frac": 0.1 + 0.2},
    {"big": 2 ** 200 + 1, "neg": -1, "u64": 0, "i64": 2 ** 63, "max": -2 ** 64,
     "one": True, "float": -1e308, "tiny": 0.0, "nzero": 0, "exp": 1e21, "frac": 1.0},
    {"long": "x" * 70000 + " needle70k " + "y" * 70000, "words": "é" * 40000,
     "lines": "\n".join("line %d \"quoted\" \\ back" % row for row in range(3000))},
    {"nested": [[1, [2, [3, [4, [5]]]]], [], [[]], [[], [[]]], [{"k": [[{"z": []}]]}], "s", None],
     "lists": [[1, 2], [3], []], "flat": [1, "a", None, True, 1.5], "empty": [], "dicts": [{}]},
    {"nested": [[], [1], [[2]], {"k": {"k": {"k": [1, [2]]}}}], "lists": [["a"], ["b", "c"]],
     "flat": [], "empty": [[]], "dicts": [{"a": 1}, {"a": 2, "b": [3]}, {}]},
    {"a.b": 1, "a": {"b": 2}, "a b": 3, "\n": 4, '"': 5, "\\": 6, "\u0000hidden": ["x", "y"]},
]


def awkward_events():
    """Each awkward event three times (a table of each shape), cut differently now and
    then, with rows of a shape of their own (the loose rows) in between."""
    events = []
    for round_number in range(3):
        for number, event in enumerate(AWKWARD):
            events.append(dict(event))
            if (round_number + number) % 3 == 0:
                events.append({"only": {"here %d %d" % (round_number, number): [number, "é"]},
                               "big": 3 ** 150 + number, "s": "loose \ud800 %d" % number})
    return events


# --------------------------------------------------------------------------- round trips


@pytest.mark.parametrize("effort", EFFORTS)
def test_awkward_events_round_trip(effort):
    events = awkward_events()
    chunk = round_trip(events, effort)
    assert len(chunk.loose_rows()) == 8
    check_find(chunk, events, ["needle70k", "70k", "5e", "324", "hello", "llo", "0000000000",
                               "quoted", "2999", "loose", "true", "null", "zzzz", "k"])
    check_leaves(chunk, events, extra=["only", "nested.k", "nested.k.k.k", "no.such"])
    for ordinal in (0, 4, len(events) - 1):
        assert same(chunk.row(ordinal), events[ordinal])
    assert same(chunk.rows([9, 2, 2]), [events[9], events[2], events[2]])
    both_versions_agree(events, effort)


@pytest.mark.parametrize("effort", EFFORTS)
def test_edge_events_in_the_new_version(effort):
    events = EDGE_EVENTS + EDGE_EVENTS[::-1] + EDGE_EVENTS[::3]
    data = encode_chunk(events, effort)
    assert data[4] == 2
    chunk = round_trip(events, effort)
    check_leaves(chunk, events)
    both_versions_agree(events, effort)


@pytest.mark.parametrize("effort", EFFORTS)
def test_no_events(effort):
    data = encode_chunk([], effort)
    assert data[:5] == b"TGCK\x02"
    chunk = decode_chunk(data)
    assert chunk.count == 0 and chunk.rows() == [] and chunk.rows([]) == []
    assert chunk.find(b"a") == [] and chunk.holders([b"a"]) == []
    assert chunk.top_keys() == set() and chunk.loose_rows() == []
    assert chunk.streams == 2 and chunk.opened() == [0]
    with pytest.raises((IndexError, ValueError)):
        chunk.row(0)
    both_versions_agree([], effort)
    for at in range(len(data)):
        flipped = bytearray(data)
        flipped[at] ^= 1
        with pytest.raises(ValueError):
            reads(bytes(flipped))


@pytest.mark.parametrize("effort", EFFORTS)
@pytest.mark.parametrize("event", [
    {}, {"a": 1}, {"a": {"b": ["x", "y"]}, "n": None, "t": "one row é"},
    {"deep": [[[[{"k": [1, 2, [3]]}]]]], "big": 2 ** 80}], ids=["empty", "scalar", "nest", "deep"])
def test_one_event(effort, event):
    data = encode_chunk([event], effort)
    chunk = decode_chunk(data)
    assert chunk.count == 1 and same(chunk.rows(), [event]) and same(chunk.row(0), event)
    assert same(chunk.rows([0, 0]), [event, event])
    assert chunk.loose_rows() == [0]            # a shape that occurs once has no table
    check_leaves(chunk, [event], extra=["a", "a.b", "zzz"])
    check_find(chunk, [event], ["x", "one", "1", "2", "null", "q"])
    both_versions_agree([event], effort)
    both_versions_agree([event, event], effort)     # the smallest table


@pytest.mark.parametrize("effort", EFFORTS)
@pytest.mark.parametrize("seed,count", [(31, 1500), (32, 300), (33, 9)])
def test_both_versions_answer_alike(effort, seed, count):
    both_versions_agree(corpus(seed, count), effort)


def test_both_versions_answer_alike_for_every_storage_form():
    both_versions_agree(forms_events(400), "dense")


#: Six events as the code before version 2 wrote them (version 1), dense and fast.
OLD_EVENTS = [
    {"eventName": "GetObject", "user": {"name": "ana", "groups": ["dev", "ops"]}, "bytes": 1024,
     "eventTime": "2019-08-21T19:23:21Z", "ok": True},
    {"eventName": "PutObject", "user": {"name": "b\u00f6rje", "groups": []}, "bytes": 2 ** 70,
     "eventTime": "2019-08-21T19:23:25Z", "ok": False},
    {"eventName": "GetObject", "user": {"name": "ana", "groups": ["dev"]}, "bytes": -0.5,
     "eventTime": "2019-08-21T19:24:02Z", "ok": None},
    {"query": "example.org", "answers": [["a", 1], ["b", 2]], "ttl": [300, 60]},
    {"query": "\u65e5\u672c.example", "answers": [["c", 3], ["d", 4]], "ttl": []},
    {"one of a kind": {"deep": [1, [2, [3, {"x": "\ud800 lone"}]]]}, "note": "line\nbreak"},
]
OLD_CHUNKS = {
    "dense": (
        "VEdDSwEn/kUzAgxKAgAAggEAAAAAAAAAAAAAAADgAkkBegMAGQA+HD+oIt/3Ty2/i3c7fFB+CJ6doNOQk79grjjX"
        "Wd2EqFwmIzenGMQdMnwtsgzFORN1qDYO5LVyPCL6DMq6L2uysApJtOtE5BvREcKt6GwgLxXh5sK8i1+zVySbj0GO"
        "DTUsO8GOd+fkmKHzmglT+SvdqUMp59qEIDmLFchNgfTydJzZY8TxLurKbBi//loUsv2PEtJFlQo2E7wtenFu3e+v"
        "Au3hvBR8QwKGb5IgViXlZ6WCu+uaaF1UZC7vlN+5DRop3ZG08FGKUwbo/qop7LkWsrKuH2ASu7871KdZ6hueMbTc"
        "4676dgGf1Y1qwO5Z5UX8OmV5pAttoYXH26Hs/gLOTlfv8MZUaxf55kGIzcBYKOetYLvb25gkW51AuJcT0x/Q01YK"
        "+fL3zpyXF3ESNQtXrU2ywBARikmt+CrR2U6jp/KGFQJ/WeCa9NInW6USB8lJg0yrOZDwRkUtfWLL9p8huomnW9xs"
        "tiNxKSugbPI4ewaWn4PsNcv2AA=="),
    "fast": (
        "VEdDSwElVAohAQBVAgAAggEAAAAAAAAAAAAAAAB4AW2SMW7bQBREqZR7CmHqlbB/l6IkXiBdksKVGRWk9W3IokmF"
        "Ih0bgoDcIk2KNOlS5wK5i7vcIUNZhAu7Wcwfvj/kYhiNoihLbJYFm0HvtWo/5HcKi26vDaxYVM/zTVN3uz1sbJ1F"
        "8dgq9fPCxea0UG9h3cpmYcXDM+1Lp80jobzaf9WGuOfyab1ty1MQwd7xK66IzYRzhpZgoMIVeHCSPrAXwQ9idhbJ"
        "4ixkcEL/CT2cDOxAzM9iIL1j7jwhGEXRaPQOOYwYvtUEgwLGG6xhYi/Ox0Zk4WZLSbybyzwWCS7EtCduOsN7bT8W"
        "t3rVwuBT96JffHgny4lbTLxcyDL1IfVySfq1PXvDjlPnL9E2nZrrvNyrqbqyhD7kd7tSp3Vzw6Sn77+efvyenk0E"
        "50zivHFY6z0f12yO16GmZ4SV8LIo/v5pbpWiHw+oKx3X1+N8vN1Ua6QH8rpDmrEZ1hnsAQ9I8e/nt3FJFEe2duTv"
        "UbdKu9xU+rkqGs23OP4HKeqgrw=="),
}


@pytest.mark.parametrize("effort", EFFORTS)
def test_a_chunk_written_before_version_two_is_read(effort):
    data = base64.b64decode(OLD_CHUNKS[effort])
    assert data[:5] == b"TGCK\x01"
    chunk = decode_chunk(data)
    assert chunk.count == 6 and same(chunk.rows(), OLD_EVENTS)
    assert chunk.streams == 1 and chunk.opened() == [0]
    assert chunk.find(b"ana") == [0, 2] and chunk.find(b"lone") == [5]
    assert chunk.loose_rows() == [5]
    assert chunk.leaves("user.groups") == [["dev", "ops"], [], ["dev"], [], [], []]
    assert chunk.leaves("bytes") == [[1024], [2 ** 70], [-0.5], [], [], []]
    check_leaves(chunk, OLD_EVENTS)
    check_find(chunk, OLD_EVENTS, ["getobject", "object", "2019", "60", "300", "true", "d"])
    # The writer of version 1, which the tests keep, gives these events back the same way
    # and the new version answers as the old bytes do.
    again = decode_chunk(codec._encode_one(OLD_EVENTS, effort))
    fresh = decode_chunk(encode_chunk(OLD_EVENTS, effort))
    paths = ["user.name", "user.groups", "bytes", "ok", "ttl", "answers", "note", "zzz"]
    needles = ["ana", "dev", "example", "1", "2019", "break"]
    want = answers(chunk, OLD_EVENTS, needles, paths)
    assert answers(again, OLD_EVENTS, needles, paths) == want
    assert answers(fresh, OLD_EVENTS, needles, paths) == want


# --------------------------------------------------------------------------- lazy streams


@pytest.mark.parametrize("effort", EFFORTS)
def test_one_field_decompresses_only_its_stream(effort, monkeypatch):
    events = wide_events(2500)
    data = encode_chunk(events, effort)
    homes = dict((name, stream_of(data, name)) for name in "abc")
    everything = sum(struct.unpack_from("<I", data, 11)) + sum(
        entry[3] + entry[4] for entry in directory(data)[4])
    unpacked = []
    real = codec._unpack_stream

    def counting(method, parameter, stored, raw):
        unpacked.append(raw)
        return real(method, parameter, stored, raw)

    monkeypatch.setattr(codec, "_unpack_stream", counting)
    chunk = decode_chunk(data)
    # Decoding reads the head and nothing else.
    assert chunk.opened() == [0] and len(unpacked) == 1
    assert len(set(homes.values())) == 3 and 0 not in homes.values() and chunk.streams >= 5
    want = [[event["b"]] for event in events]
    assert chunk.leaves("b") == want
    assert chunk.opened() == [0, homes["b"]] and len(unpacked) == 2
    assert chunk.leaves("b") == want            # asked again: nothing is read again
    assert chunk.opened() == [0, homes["b"]] and len(unpacked) == 2
    # What was decompressed for the one field is a small part of the chunk.
    assert sum(unpacked) * 3 < everything
    assert chunk.leaves("no.such.field") == [[] for _ in events]
    assert len(unpacked) == 2
    assert chunk.leaves("a") == [[event["a"]] for event in events]
    assert chunk.opened() == [0, homes["b"], homes["a"]]
    # A row needs every column and the skeletons: every stream, each of them once.
    assert same(chunk.row(7), events[7])
    assert sorted(chunk.opened()) == list(range(chunk.streams))
    assert chunk.find(b"b1717") == [1717] and same(chunk.rows(), events)
    assert sorted(chunk.opened()) == list(range(chunk.streams))
    assert len(unpacked) == chunk.streams and sum(unpacked) == everything


@pytest.mark.parametrize("effort", EFFORTS)
def test_a_field_of_several_tables_and_loose_rows_reads_its_stream_and_theirs(effort):
    events = wide_events(2500)
    for row in range(0, len(events), 7):
        events[row]["extra"] = {"tags": ["t%d" % (row % 5), "x"][:row % 3]}     # a second table
    events[100] = {"a": "a loose row", "only here": [1, [2]]}                      # loose rows
    events[2000] = {"b": ["b in a list"], "only there": {"a": "nested, another path"}}
    data = encode_chunk(events, effort)
    chunk = decode_chunk(data)
    loose = directory(data)[6]
    assert loose[0] == 2 and loose[1] == chunk.streams - 1
    want = [[event["a"]] if "a" in event else [] for event in events]
    assert chunk.leaves("a") == want
    assert sorted(chunk.opened()) == [0, stream_of(data, "a"), loose[1]]
    assert 1 not in chunk.opened()              # the skeletons are for rows alone
    check_leaves(chunk, events)
    # A search for a word reads the text of every column, and still no skeleton.
    chunk = decode_chunk(data)
    assert chunk.find(b"nested") == [2000] and chunk.find(b"zzzzzz") == []
    assert sorted(chunk.opened()) == [0] + list(range(2, chunk.streams))
    assert same(chunk.rows([2000, 100, 7]), [events[2000], events[100], events[7]])


def test_small_groups_live_in_the_head_or_share_a_stream():
    events = wide_events(2500)
    for event in events:
        event["level"] = "Metadata"             # one value: a few bytes
    data = encode_chunk(events, "dense")
    assert stream_of(data, "level") == 0        # in the head
    shared = set(stream_of(data, name) for name in ("kind", "n", "ok"))
    assert len(shared) == 1 and 0 not in shared
    assert not shared & set(stream_of(data, name) for name in "abc")
    chunk = decode_chunk(data)
    assert chunk.leaves("level") == [["Metadata"] for _ in events]
    assert chunk.opened() == [0]
    assert chunk.leaves("ok") == [[event["ok"]] for event in events]
    assert chunk.leaves("n") == [[event["n"]] for event in events]
    assert chunk.opened() == [0] + list(shared)


def test_a_field_and_its_near_copy_share_a_stream():
    rng = random.Random(9)
    events = []
    for row in range(2500):
        message = "m%d %s" % (row, sentence(rng, 8, 14))
        events.append({"message": message, "other": "o%d %s" % (row, sentence(rng, 8, 14)),
                       "zcopy": message if row % 5 else "z%d %s" % (row, sentence(rng))})
    data = encode_chunk(events, "dense")
    assert stream_of(data, "zcopy") == stream_of(data, "message") != stream_of(data, "other")
    chunk = round_trip(events, "dense")
    check_leaves(chunk, events)
    apart = codec._KIN
    try:
        codec._KIN = 9.0                        # never: each of the three has its stream
        alone = encode_chunk(events, "dense")
    finally:
        codec._KIN = apart
    assert len(set(stream_of(alone, name) for name in ("message", "other", "zcopy"))) == 3
    assert len(data) < len(alone) * 0.85


@pytest.mark.parametrize("fields,width", [(256, 1), (257, 2), (700, 2)])
def test_many_groups(fields, width):
    """More groups than a byte counts: the head names them with two bytes, and a group
    is still found when its number shows up across two neighbours."""
    rng = random.Random(fields)
    names = ["f%03d" % number for number in range(fields)]
    orders = [list(names) for _ in range(5)]
    for order in orders[1:]:
        rng.shuffle(order)
    if fields > 257:
        orders[1][:4] = ["f256", "f001", "f257", "f000"]    # ... 00 01 | 01 00 | 01 01 | 00 00
        orders[1][4:] = [name for name in orders[1][4:] if name not in orders[1][:4]]
    events = []
    for row in range(40):
        order = orders[row % len(orders)]
        cut = len(order) if row % len(orders) == 0 else len(order) - row % 3
        events.append(dict((name, "%s-%d" % (name, row) if row % 2 else row)
                           for name in order[:cut]))
    data = encode_chunk(events, "dense")
    found = directory(data)
    assert len(found[5]) == fields and found[7] == width
    chunk = round_trip(events, "dense")
    check_leaves(chunk, events)
    check_find(chunk, events, ["f257", "f001", "39", "f699"])
    both_versions_agree(events, "fast")


# --------------------------------------------------------------------------- damage


def lumpy_events():
    """Events whose chunk has deflated streams, LZMA streams and a side area: a text
    that repeats far back (LZMA finds it, deflate does not) next to ordinary fields."""
    rng = random.Random(13)
    bases = ["".join(rng.choice("abcdefghijklmnopqrstuvwxyz ") for _ in range(500))
             for _ in range(160)]
    events = forms_events(900)
    for row, event in enumerate(events):
        event["far"] = "%s %d" % (rng.choice(bases), row)
        event["near"] = "n%d %s" % (row, sentence(rng, 20, 30))
    return events


def test_damage_in_any_stream_is_refused():
    events = lumpy_events()
    data = encode_chunk(events, "dense")
    found = directory(data)
    methods = set(entry[0] for entry in found[4])
    assert set([2, 3]) <= methods and found[9] > 0, "the chunk has not every kind of stream"
    assert same(decode_chunk(data).rows(), events)
    spans = regions(data)
    assert len(spans) == decode_chunk(data).streams + 1
    for first, end in spans:
        for at in sorted(set([first, first + 1, (first + end) // 2, end - 2, end - 1])):
            for bit in (0x01, 0x80):
                damaged = bytearray(data)
                damaged[at] ^= bit
                with pytest.raises(ValueError, match="checksum"):
                    decode_chunk(bytes(damaged))
        # A stream that is cut out, doubled or swapped for zeros.
        for damaged in (data[:first] + data[end:], data[:end] + data[first:],
                        data[:first] + bytes(end - first) + data[end:]):
            with pytest.raises(ValueError):
                decode_chunk(damaged)
    for size in [spans[-1][0], spans[-2][0], spans[1][0], len(data) - 1]:
        with pytest.raises(ValueError):
            decode_chunk(data[:size])


@pytest.mark.parametrize("effort", EFFORTS)
def test_damage_in_one_stream_under_a_valid_checksum(effort):
    """Bytes of one stream are changed and the checksum is made to fit. Whatever needs
    that stream raises ValueError or reads; a field in another stream reads as before."""
    events = lumpy_events()
    data = encode_chunk(events, effort)
    spans = regions(data)
    near, far = stream_of(data, "near"), stream_of(data, "far")
    assert near != far and 0 not in (near, far)
    want_near = [[event["near"]] for event in events]
    want_far = [[event["far"]] for event in events]
    rng = random.Random(17)
    refused = 0
    for number, (first, end) in enumerate(spans[1:-1], 1):
        for trial in range(6):
            def change(body):
                at = rng.randrange(first - 9, end - 9)
                body[at] = body[at] ^ rng.choice([0x01, 0x10, 0xff])
            damaged = resealed(data, change)
            if number != near:
                assert decode_chunk(damaged).leaves("near") == want_near
            if number != far:
                assert decode_chunk(damaged).leaves("far") == want_far
            try:
                reads(damaged)
            except ValueError as error:
                assert str(error)
                refused += 1
    assert refused > len(spans)


@pytest.mark.parametrize("writer", [codec._write_one, codec._write_two], ids=["one", "two"])
@pytest.mark.parametrize("pairs", [[(0, 0)], [(0, 1), (1, 0)], [(0, 1), (1, 2), (2, 0)]],
                         ids=["itself", "two", "three"])
def test_groups_given_by_each_other_are_refused(writer, pairs):
    events = [{"a": "x%d" % row, "b": "x%d" % row, "c": "x%d" % row} for row in range(20)]
    plan = codec._plan(events, "fast")
    assert same(decode_chunk(writer(plan, "fast")).rows(), events)
    for number, other in pairs:
        plan.packs[number] = None
        plan.repeats[number] = other
    with pytest.raises(ValueError):
        reads(writer(plan, "fast"))


def reheaded(data, edit):
    """A version 2 chunk whose streams are stored as they are, with its directory
    changed by `edit` and the lengths and the checksum made to fit again."""
    stored = struct.unpack_from("<I", data, 15)[0]
    main = data[19:19 + stored]
    size = struct.unpack_from("<I", main)[0]
    found = json.loads(main[4:4 + size].decode("utf-8", "surrogatepass"))
    edit(found)
    text = json.dumps(found, ensure_ascii=False, separators=(",", ":")).encode(
        "utf-8", "surrogatepass")
    main = struct.pack("<I", len(text)) + text + main[4 + size:]
    body = struct.pack("<BBII", 0, 0, len(main), len(main)) + main + data[19 + stored:]
    return data[:5] + struct.pack("<I", zlib.crc32(body)) + body


def set_in(*keys_and_value):
    """An edit of a directory: the value at these indexes becomes the last argument."""
    def edit(found):
        for key in keys_and_value[:-2]:
            found = found[key]
        found[keys_and_value[-2]] = keys_and_value[-1]
    return edit


def test_a_head_that_does_not_fit_its_streams_is_refused():
    events = wide_events(300)
    events[5] = {"a": "loose", "one off": 1}
    plan = codec._plan(events, "dense")
    data = codec._write_two(plan, "dense", lambda raw, effort, quick=False: (0, 0, raw))
    assert same(decode_chunk(reheaded(data, lambda found: None)).rows(), events)
    found = directory(data)
    group = [record[1:3] for record in found[5]].index([0, 299])        # a column of values
    stream = found[5][group][4]
    assert stream > 1 and found[6][0] == 1
    edits = [
        set_in(5, group, 4, len(found[4]) + 1),         # a stream the chunk has not
        set_in(5, group, 4, 1),                         # the stream of the skeletons
        set_in(5, group, 5, 10 ** 9),                   # text beyond the end of its stream
        set_in(5, group, 6, 10 ** 9),                   # the same in the aux area
        set_in(5, group, 5, -1),
        set_in(5, group, 2, 298),                       # fewer values than its cells hold
        set_in(5, group, 3, ["q"]),                     # a form that does not exist
        set_in(5, group, 3, ["e", group]),              # given by itself
        set_in(5, group, 0, ["somewhere", "else"]),     # another path than its cells have
        set_in(4, stream - 1, 0, 7),                    # a method that does not exist
        set_in(4, stream - 1, 0, 2),                    # stored bytes read as LZMA2
        set_in(4, stream - 1, 0, 3),                    # ... and as deflate
        set_in(4, stream - 1, 2, found[4][stream - 1][2] - 1),      # a stream cut short
        set_in(4, stream - 1, 4, found[4][stream - 1][4] + 1),      # more text than it has
        set_in(4, 0, 4, found[4][0][4] - 1),
        set_in(6, 1, len(found[4]) + 5),                # loose rows in a stream that is not
        set_in(6, 2, found[6][2] + 1),
        set_in(6, 0, 2),
        set_in(7, 3),                                   # group numbers of three bytes
        set_in(7, 2),
        set_in(1, 0, found[1][0] + 1),                  # a table with a row too many
        set_in(2, 0, found[2][0] - 1),                  # ... with a leaf position too few
        set_in(0, found[0] + 1),
        set_in(8, found[8] + 1),
        set_in(9, found[9] + 1),
        set_in(3, [2]),                                 # a rowmap of two bytes a row
        set_in(3, [0, 0]),                              # ... that knows of no loose row
        set_in(3, None),
        lambda found: found.append(0),
        lambda found: found[5].pop(),
        lambda found: found[4].pop(),
    ]
    for number, edit in enumerate(edits):
        with pytest.raises(ValueError):
            reads(reheaded(data, edit))
            pytest.fail("edit %d was read" % number)
    # A field asked of a chunk that lost its rowmap is refused as its rows are.
    with pytest.raises(ValueError):
        decode_chunk(reheaded(data, set_in(3, None))).leaves("a")
