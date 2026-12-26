"""The chunk codec: exact round trip of any JSON event, a search that never misses a row,
the leaves of one field without rebuilding rows, and damaged bytes that are refused."""

import json
import math
import random
import re
import struct
import zlib

import pytest

from trailgrep.core.flatten import flatten
from trailgrep.engine.chunk import codec
from trailgrep.engine.chunk.codec import Chunk, decode_chunk, encode_chunk

EFFORTS = ("dense", "fast")
ASCII_LOWER = dict((ord(upper), ord(upper) + 32) for upper in "ABCDEFGHIJKLMNOPQRSTUVWXYZ")


# --------------------------------------------------------------------------- helpers


def same(left, right):
    """Equal with exact types, key order, -0.0 and NaN; no recursion."""
    stack = [(left, right)]
    while stack:
        a, b = stack.pop()
        if type(a) is not type(b):
            return False
        if type(a) is dict:
            if list(a) != list(b):
                return False
            stack.extend(zip(a.values(), b.values()))
        elif type(a) is list:
            if len(a) != len(b):
                return False
            stack.extend(zip(a, b))
        elif type(a) is float:
            if repr(a) != repr(b):
                return False
        elif a != b:
            return False
    return True


def round_trip(events, effort):
    data = encode_chunk(events, effort)
    assert type(data) is bytes
    chunk = decode_chunk(data)
    assert isinstance(chunk, Chunk) and chunk.count == len(events)
    rows = chunk.rows()
    assert len(rows) == len(events)
    for ordinal, (row, event) in enumerate(zip(rows, events)):
        assert same(row, event), "row %d of %d came back changed (%s)" % (
            ordinal, len(events), effort)
    return chunk


def leaf_texts(value, out):
    """The text of every leaf as `find` is defined: strings with A-Z lowercased, numbers
    as JSON writes them, booleans as true and false. None has no text."""
    stack = [value]
    while stack:
        item = stack.pop()
        if type(item) is dict:
            stack.extend(item.values())
        elif type(item) is list:
            stack.extend(item)
        elif type(item) is str:
            out.append(item.translate(ASCII_LOWER))
        elif type(item) is bool:
            out.append("true" if item else "false")
        elif item is not None:
            out.append(json.dumps(item))
    return out


def reference_find(events, needle):
    """The slow definition of `find`: the rows with a leaf whose text holds the needle."""
    return [ordinal for ordinal, event in enumerate(events)
            if any(needle in text for text in leaf_texts(event, []))]


def check_find(chunk, events, needles, texts=None):
    if texts is None:
        texts = [leaf_texts(event, []) for event in events]
    for needle in needles:
        want = [ordinal for ordinal, row in enumerate(texts)
                if any(needle in text for text in row)]
        found = chunk.find(needle.encode("ascii"))
        assert found == sorted(set(found)), "find(%r) is not sorted and unique" % needle
        missed = sorted(set(want) - set(found))
        assert not missed, "find(%r) missed rows %r" % (needle, missed[:10])
        # Stronger than the contract, and what this codec does: no row too many.
        assert found == want, "find(%r) gave %d rows too many: %r" % (
            needle, len(found) - len(want), sorted(set(found) - set(want))[:10])


def typed(value):
    """A value with its types spelled out, for comparing lists of leaves."""
    return json.dumps(value, ensure_ascii=True, default=repr) + repr(
        [type(item).__name__ for row in value for item in row])


def check_leaves(chunk, events, extra=(), limit=None):
    flat = [flatten(event) for event in events]
    paths = sorted(set(path for row in flat for path in row))[:limit] + list(extra)
    for path in paths:
        want = [row.get(path, []) for row in flat]
        got = chunk.leaves(path)
        if got is None:
            continue
        assert typed(got) == typed(want), "leaves(%r) differs from flatten" % (path,)
    return paths


def directory(data):
    """The directory of a chunk, as the module docstring of the codec lays it out: of the
    main stream in version 1, of the head in version 2."""
    method, parameter, raw, stored = struct.unpack_from("<BBII", data, 9)
    start = 29 if data[4] == 1 else 19
    main = codec._unpack_stream(method, parameter, data[start:start + stored], raw)
    size = struct.unpack_from("<I", main)[0]
    return json.loads(main[4:4 + size].decode("utf-8", "surrogatepass"))


def nodes(data):
    """The node of every group of a chunk of either version."""
    found = directory(data)
    return list(found[4]) if data[4] == 1 else [record[3] for record in found[5]]


def forms(data):
    """The storage forms a chunk uses: its node kinds, with the mode of a dictionary, the
    form and manner of numbers, and what the positions of fixed-shape strings hold."""
    found = set()
    stack = nodes(data)
    while stack:
        node = stack.pop()
        kind = node[0]
        if kind == "d":
            found.add("d%d" % node[2])
            stack.append(node[4])
        elif kind == "n":
            found.add("n%s%d" % (node[1][0], node[2]))
        elif kind == "h":
            found.update("h-" + name for mark, name in zip(node[1], ("hex", "word", "plain"))
                         if mark in node[2])
        else:
            found.add(kind)
            if kind == "c":
                stack.append(node[1])
            elif kind == "m":
                stack.append(node[3])
            elif kind == "p":
                stack.extend(part for _, part in node[2])
    return found


ALL_FORMS = {"t", "c", "d0", "d1", "e", "m", "p", "h-hex", "h-word", "h-plain",
             "ni0", "ni1", "nf0", "nt1", "nt2"}
QUICK_FORMS = {"t", "c", "d0", "e"}             # what the effort "fast" writes


# --------------------------------------------------------------------------- corpora

HEX = "0123456789abcdef"
BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
WORDS = ["alpha", "Bravo", "CHARLIE", "delta-4", "écho", "fox trot", "golf_7", "日本語",
         "Request limit exceeded.", "", "a", "Zulu9", "x\ty", 'q"uote', "back\\slash",
         "line\nbreak", "nul\u0000char", "ctl\u001f", "sep\u2028", "é", "ß", "\ud800lone",
         "emoji\U0001f600", "two\ud83d\ude00halves", "K\u212a", "İstanbul"]


def uuid(rng):
    digits = "".join(rng.choice(HEX) for _ in range(32))
    return "%s-%s-4%s-%s-%s" % (digits[:8], digits[8:12], digits[13:16], digits[16:20],
                                digits[20:])


def stamp(rng, base, digits):
    seconds = base + rng.randrange(0, 4000)
    days, rest = divmod(seconds, 86400)
    text = "2026-%02d-%02dT%02d:%02d:%02d" % (
        1 + days // 28 % 12, 1 + days % 28, rest // 3600, rest % 3600 // 60, rest % 60)
    if digits:
        text += "." + "".join(rng.choice("0123456789") for _ in range(digits))
    return text + "Z"


def scalar(rng):
    kind = rng.randrange(12)
    if kind == 0:
        return None
    if kind == 1:
        return rng.random() < 0.5
    if kind == 2:
        return rng.randrange(-5, 6)
    if kind == 3:
        return rng.choice([0, 1, -1, 2 ** 31, -2 ** 63, 2 ** 64, 10 ** 30, -10 ** 40, 65535])
    if kind == 4:
        return rng.choice([0.0, -0.0, 1.0, 0.5, -2.25, 1e16, 1e-7, 1.7976931348623157e308,
                           5e-324, 3.141592653589793, 1331901005.51, 100.0])
    if kind == 5:
        return round(rng.uniform(-1000, 1000), rng.randrange(0, 4))
    if kind == 6:
        return "".join(rng.choice(HEX) for _ in range(16))
    if kind == 7:
        return "".join(rng.choice(BASE62 + " -_./") for _ in range(rng.randrange(0, 40)))
    return rng.choice(WORDS)


def cloud_event(rng):
    name = rng.choice(["RunInstances", "DescribeInstances", "GetCallerIdentity", "AssumeRole"])
    address = "%d.%d.%d.%d" % (rng.randrange(1, 255), rng.randrange(256), 10, rng.randrange(4))
    when = stamp(rng, 86400 * 40, 0)
    user = rng.choice(["backup", "Level6", "admin"])
    return {
        "eventID": uuid(rng) if rng.random() < 0.9 else uuid(rng)[:rng.randrange(20, 36)],
        "eventName": name,
        "eventTime": when,
        "sourceIPAddress": address if rng.random() < 0.95 else "ec2.amazonaws.com",
        "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::811596193553:user/" + user,
                         "accountId": "811596193553", "userName": user},
        "requestParameters": {"imageId": "ami-" + "".join(rng.choice(HEX) for _ in range(17)),
                              "maxCount": rng.choice([1, 10, 100]),
                              "tags": [rng.choice(WORDS) for _ in range(rng.randrange(0, 4))]},
        "responseElements": None,
        "errorMessage": rng.choice(["Request limit exceeded.", "Encoded: " + "".join(
            rng.choice(BASE62 + "-_") for _ in range(300))]),
        "ecs": {"event": {"action": name, "outcome": rng.choice(["success", "failure"])},
                "source": {"ip": address}, "user": {"name": user}, "related": {"ip": [address]}},
        "_time": when[:-1] + ".000Z",
        "_type": "aws:cloudtrail",
        "_id": "".join(rng.choice(HEX) for _ in range(16)),
        "\u0000spell": [when, name.lower()][:rng.randrange(0, 3)],
    }


def dns_event(rng):
    moment = 1331901005 + rng.randrange(0, 5000) + rng.randrange(100) / 100.0
    answers = [rng.choice(["10.0.0.1", "example.com", "ns1.Example.ORG", "ff02::1"])
               for _ in range(rng.randrange(0, 5))]
    return {
        "ts": moment,
        "uid": "C" + "".join(rng.choice(BASE62) for _ in range(rng.randrange(14, 18))),
        "id.orig_h": "192.168.%d.%d" % (rng.randrange(200, 204), rng.randrange(256)),
        "id.orig_p": rng.randrange(1024, 65536),
        "proto": "udp",
        "trans_id": rng.randrange(65536),
        "query": rng.choice(["WPAD", "*\u0000\u0000\u0000", "44.206.168.192.in-addr.arpa", ""]),
        "AA": rng.random() < 0.1,
        "Z": rng.randrange(2),
        "answers": answers,
        "TTLs": [float(rng.randrange(0, 86400)) for _ in answers],
        "rtt": rng.choice([None, 0.25, 1.5, 12]),
    }


def audit_event(rng):
    received = stamp(rng, 86400 * 300, 6)
    return {
        "auditID": uuid(rng).upper() if rng.random() < 0.02 else uuid(rng),
        "stage": rng.choice(["ResponseStarted", "ResponseComplete"]),
        "requestURI": "/api/v1/namespaces/%s/pods?timeout=%ds" % (
            rng.choice(["kube-system", "default"]), rng.randrange(600)),
        "user": {"username": "system:node:k8s-node-%d" % rng.randrange(3),
                 "groups": ["system:nodes", "system:authenticated"][:rng.randrange(1, 3)]},
        "sourceIPs": ["192.168.60.%d" % rng.randrange(10, 13)],
        "responseStatus": {"metadata": {}, "code": rng.choice([200, 201, 404])},
        "requestReceivedTimestamp": received,
        "stageTimestamp": received[:20] + "%06dZ" % rng.randrange(10 ** 6),
        "annotations": {"authorization.k8s.io/decision": "allow",
                        "authorization.k8s.io/reason": ""},
        "_time": received[:23] + "Z",
    }


def mixed_event(rng):
    return {"v": scalar(rng), "w": [scalar(rng) for _ in range(rng.randrange(0, 4))],
            "n": None, "pair": [{"k": scalar(rng)}, {"k": scalar(rng)}],
            "grid": [[rng.randrange(3), rng.randrange(3)], [scalar(rng)]],
            "deep": {"a": {"b": {"c": [scalar(rng), {"d": scalar(rng)}]}}},
            "a.b": scalar(rng), "a": {"b": scalar(rng)}, "": {"x": scalar(rng)}}


def odd_event(rng, depth=0):
    """A structure of its own: random keys, nesting and list lengths."""
    out = {}
    for _ in range(rng.randrange(0, 5)):
        key = rng.choice(WORDS + ["k%d" % rng.randrange(1000), "_all", "\u0000x"])
        roll = rng.random()
        if depth < 4 and roll < 0.2:
            out[key] = odd_event(rng, depth + 1)
        elif depth < 4 and roll < 0.4:
            out[key] = [odd_event(rng, depth + 1) if rng.random() < 0.3 else scalar(rng)
                        for _ in range(rng.randrange(0, 4))]
        else:
            out[key] = scalar(rng)
    return out


def corpus(seed, count):
    """Events of a few repeated shapes, with one-off shapes and repeated events between."""
    rng = random.Random(seed)
    makers = [cloud_event, cloud_event, dns_event, audit_event, mixed_event]
    events = []
    for _ in range(count):
        roll = rng.random()
        if roll < 0.08:
            events.append(odd_event(rng))
        elif roll < 0.14 and events:
            twin = events[-rng.randrange(1, min(9, len(events) + 1))]
            events.append(json.loads(json.dumps(twin, ensure_ascii=False)))
        else:
            events.append(rng.choice(makers)(rng))
    return events


def needles_of(events, rng, count):
    """Needles that occur in the events (cut from their leaves), and some that do not."""
    runs = []
    for event in rng.sample(events, min(len(events), 300)):
        for text in leaf_texts(event, []):
            runs.extend(re.findall("[a-z0-9]+", text))
    out = ["true", "false", "null", "nul", "0", "1", "e", "t", "n", "u0000", "0000", "u001f",
           "zzzzqqqq", "ami", "000z", "t0", "z", "2026", "c", "192", "168", "811596193553"]
    for _ in range(count):
        run = rng.choice(runs)
        start = rng.randrange(len(run))
        out.append(run[start:start + rng.choice([1, 2, 3, 4, 6, 8, 40])])
    return out


EDGE_EVENTS = [
    {},
    {"a": None},
    {"empty": {}, "none": [], "deep": {"x": {}, "y": [], "z": [[]], "w": [{}]}},
    {"t": True, "f": False, "one": 1, "fone": 1.0, "zero": 0, "fzero": 0.0, "nzero": -0.0},
    {"t": 1, "f": 0, "one": True, "fone": 1, "zero": False, "fzero": -0.0, "nzero": 0.0},
    {"big": 10 ** 40, "small": -10 ** 40, "u64": 2 ** 64, "i64": -2 ** 63, "max": 2 ** 63 - 1},
    {"floats": [1e308, 5e-324, 1e16, 1e-7, 0.1, 123456789.123456789, -1.5e-300, 1e22, 1e21]},
    {"s": "", "q": 'say "hi"', "b": "back\\slash", "n": "line\nbreak\r\n", "t": "tab\there",
     "c": "".join(chr(code) for code in range(0x20)), "del": "\u007f", "ls": "\u2028\u2029"},
    {"u": "héllo wörld", "j": "日本語", "e": "\U0001f600", "comb": "e\u0301", "bom": "\ufeff"},
    {"lone": "\ud800", "low": "\udc00x", "split": "\ud83d\ude00", "mix": "a\udfffb\ud800"},
    {"\ud800key": 1, "": 2, "a.b": 3, "a b": 4, "\n": 5, '"': 6, "\\": 7, "\u0000hidden": ["x"]},
    {"z": 1, "y": 2, "x": 3},
    {"x": 3, "y": 2, "z": 1},
    {"list": [1, "a", None, True, 1.5, {"k": [1, [2, [3, {"deep": []}]]]}, [], [[]], {}]},
    {"lists": [[1, 2], [3], []], "more": [["a"], ["b", "c"]], "flat": [1, 2, 3]},
    {"flat": [], "lists": [[1, 2], [3], []], "more": [["a"], ["b", "c"]]},
    {"flat": ["only one"]},
    {"flat": "not a list"},
    {"flat": {"now": "a dict"}},
    {"hex": "00ff", "uuid": "ec2063f7-3970-41e6-b61c-1ab93cb6e0d0", "when": "2019-08-21T19:23:21Z"},
    {"hex": "00FF", "uuid": "EC2063F7-3970-41E6-B61C-1AB93CB6E0D0", "when": "2019-08-21t19:23:21z"},
    {"hex": "xyz", "uuid": "ec2063f7-3970-41e6-b61c-1ab93cb6e0d", "when": "2019-02-30T25:61:61Z"},
    {"hex": 255, "uuid": None, "when": "2019-08-21T19:23:21.000000001+05:30"},
]


# --------------------------------------------------------------------------- round trip


@pytest.mark.parametrize("effort", EFFORTS)
def test_no_events(effort):
    chunk = round_trip([], effort)
    assert chunk.count == 0 and chunk.rows() == [] and chunk.rows([]) == []
    assert chunk.find(b"a") == [] and chunk.leaves("a") == []
    with pytest.raises(IndexError):
        chunk.row(0)


@pytest.mark.parametrize("effort", EFFORTS)
def test_edge_events_one_by_one_and_together(effort):
    for event in EDGE_EVENTS:
        round_trip([event], effort)
        round_trip([event, event, event], effort)
    chunk = round_trip(EDGE_EVENTS, effort)
    check_leaves(chunk, EDGE_EVENTS, extra=("nope", "", "a.b.c"))
    # Twice the same events: every skeleton now has a table instead of a loose row.
    chunk = round_trip(EDGE_EVENTS + EDGE_EVENTS, effort)
    check_leaves(chunk, EDGE_EVENTS + EDGE_EVENTS, extra=("nope", ""))


@pytest.mark.parametrize("effort", EFFORTS)
def test_types_are_kept_apart(effort):
    events = [{"v": value} for value in
              (True, 1, 1.0, False, 0, 0.0, -0.0, "1", "true", None, "null", "", [], {}, [1],
               [True], [1.0], ["1"], [None], 10 ** 20, 1e20, "1e+20")] * 3
    chunk = round_trip(events, effort)
    assert [type(row["v"]).__name__ for row in chunk.rows()[:8]] == [
        "bool", "int", "float", "bool", "int", "float", "float", "str"]
    assert math.copysign(1.0, chunk.row(6)["v"]) == -1.0
    assert math.copysign(1.0, chunk.row(5)["v"]) == 1.0


@pytest.mark.parametrize("effort", EFFORTS)
def test_not_a_number_and_infinity(effort):
    events = [{"v": float("nan"), "w": [float("inf"), -float("inf")], "x": 1.5}] * 3 + [
        {"v": float("inf")}, {"other": float("nan")}]
    chunk = round_trip(events, effort)
    assert math.isnan(chunk.row(0)["v"]) and chunk.row(1)["w"] == [float("inf"), -float("inf")]
    # In the text JSON gives them (NaN, Infinity) or the one Python does (nan, inf).
    for needle, rows in ((b"nan", [0, 1, 2, 4]), (b"inf", [0, 1, 2, 3]), (b"a", [0, 1, 2, 4]),
                         (b"nfinity", [0, 1, 2, 3])):
        assert set(rows) <= set(chunk.find(needle))


@pytest.mark.parametrize("effort", EFFORTS)
def test_key_order_is_kept_in_every_dict(effort):
    rng = random.Random(7)
    keys = ["k%d" % number for number in range(12)]
    events = []
    for _ in range(60):
        rng.shuffle(keys)
        inner = keys[:5]
        events.append(dict([(key, {"in": dict((other, 1) for other in inner)})
                            for key in keys[:6]]))
    chunk = round_trip(events, effort)
    for row, event in zip(chunk.rows(), events):
        assert list(row) == list(event)
        for key in row:
            assert list(row[key]["in"]) == list(event[key]["in"])


@pytest.mark.parametrize("effort", EFFORTS)
def test_very_deep_nesting(effort):
    """Deeper than the interpreter's recursion limit, built and compared without recursion."""
    def nested(depth, leaf):
        value = leaf
        for level in range(depth):
            value = {"d": value} if level % 2 else [value, level]
        return {"top": value}
    events = [nested(3000, "bottom"), nested(3000, "Bottom"), nested(2999, None), nested(150, 1),
              nested(40, 2), nested(40, 3), {"flat": 1}]
    chunk = round_trip(events, effort)
    assert same(chunk.rows([1, 3, 4]), [events[1], events[3], events[4]])
    assert chunk.find(b"bottom") == [0, 1] and chunk.find(b"1") == [0, 1, 2, 3, 4, 5, 6]
    assert chunk.leaves("flat") == [[], [], [], [], [], [], [1]]
    assert chunk.leaves("top")[:3] == [[], [], [2998]]
    assert chunk.leaves("top" + ".d" * 1500)[:3] == [["bottom", 0], ["Bottom", 0], []]
    flat = [flatten(event) for event in events[3:]]         # these are shallow enough for it
    for path in sorted(set(path for row in flat for path in row)):
        assert typed(chunk.leaves(path)[3:]) == typed([row.get(path, []) for row in flat])


@pytest.mark.parametrize("effort", EFFORTS)
def test_rows_are_new_objects(effort):
    events = [{"a": {"b": [1, 2]}, "c": [{"d": "x"}], "e": ["p", "q"]} for _ in range(5)]
    events.append({"one": {"off": [1, {"x": []}]}})
    chunk = decode_chunk(encode_chunk(events, effort))
    for fetch in (chunk.rows, lambda: chunk.rows(range(6)),
                  lambda: [chunk.row(i) for i in range(6)],
                  lambda: chunk.rows([5, 5, 0, 0])):
        rows = fetch()
        for row in rows:
            for value in row.values():
                if type(value) is dict:
                    value.clear()
                else:
                    value.append("changed")
            row["new"] = 1
        ids = [id(row) for row in rows]
        assert len(set(ids)) == len(ids)
    twice = chunk.rows([0, 0, 5, 5])
    assert twice[0] is not twice[1] and twice[0]["a"]["b"] is not twice[1]["a"]["b"]
    assert twice[0]["e"] is not twice[1]["e"] and twice[2]["one"] is not twice[3]["one"]
    assert same(chunk.rows(), events)
    leaves = chunk.leaves("e")
    leaves[0].append("changed")
    assert chunk.leaves("e")[0] == ["p", "q"] and same(chunk.rows(), events)


@pytest.mark.parametrize("effort", EFFORTS)
def test_rows_by_ordinal(effort):
    events = corpus(3, 300)
    chunk = decode_chunk(encode_chunk(events, effort))
    rng = random.Random(1)
    wanted = [rng.randrange(300) for _ in range(120)] + [0, 299, 299]
    assert same(chunk.rows(wanted), [events[ordinal] for ordinal in wanted])
    assert same(chunk.rows(iter([7])), [events[7]]) and same(chunk.row(299), events[299])
    assert same(chunk.rows(ordinal for ordinal in (2, 1)), [events[2], events[1]])
    for bad in (300, -1, 10 ** 9):
        with pytest.raises(IndexError):
            chunk.row(bad)
        with pytest.raises(IndexError):
            chunk.rows([0, bad])


@pytest.mark.parametrize("effort", EFFORTS)
@pytest.mark.parametrize("seed,count", [(11, 2500), (12, 700), (13, 40), (14, 3)])
def test_random_events_round_trip_search_and_leaves(effort, seed, count):
    events = corpus(seed, count)
    chunk = round_trip(events, effort)
    check_find(chunk, events, needles_of(events, random.Random(seed), 60))
    check_leaves(chunk, events, extra=("nope",))
    # A chunk decoded anew answers single rows and a search without the full decode.
    again = decode_chunk(encode_chunk(events, effort))
    check_find(again, events, ["backup", "4"])
    for ordinal in (0, count // 2, count - 1):
        assert same(again.row(ordinal), events[ordinal])


@pytest.mark.parametrize("effort", EFFORTS)
def test_many_shapes_and_only_one_off_shapes(effort):
    rng = random.Random(5)
    # 700 skeletons with two rows each (more tables than one byte counts), then one-offs.
    events = [{"k%d" % (number // 2): rng.randrange(10), "tail": "t%d" % number}
              for number in range(1400)]
    events += [{"solo%d" % number: [number, {"x": "Solo"}]} for number in range(300)]
    rng.shuffle(events)
    chunk = round_trip(events, effort)
    check_find(chunk, events, ["solo", "t13", "9", "x", "k1", "tail"])
    check_leaves(chunk, events, limit=40, extra=("tail", "solo7.x", "nope"))
    only = [{"solo%d" % number: number} for number in range(50)]
    chunk = round_trip(only, effort)
    check_find(chunk, only, ["4", "49", "solo"])
    assert chunk.leaves("solo7") == [[7] if number == 7 else [] for number in range(50)]


def test_wide_and_long_columns():
    rng = random.Random(9)
    wide = [dict(("f%03d" % field, rng.randrange(3)) for field in range(400)) for _ in range(30)]
    round_trip(wide, "dense")
    # More distinct values than two bytes count, and a list longer than the row count.
    long = [{"n": number, "s": "v%d" % (number % 70000), "l": [number % 7] * (number % 5)}
            for number in range(70500)]
    chunk = round_trip(long, "dense")
    assert chunk.find(b"v69999") == [69999] and chunk.find(b"70499") == [70499]
    assert chunk.leaves("l")[70499] == [70499 % 7] * 4


@pytest.mark.parametrize("effort", EFFORTS)
def test_the_same_events_give_the_same_bytes(effort):
    events = corpus(21, 400)
    first = encode_chunk(events, effort)
    assert encode_chunk(json.loads(json.dumps(events, ensure_ascii=False)), effort) == first
    assert encode_chunk(tuple(events), effort) == first
    assert encode_chunk(corpus(21, 400), effort) == first


def test_the_first_bytes_name_the_format():
    for effort in EFFORTS:
        data = encode_chunk([{"a": 1}], effort)
        assert data[:4] == b"TGCK" and data[4] == 2
        assert codec._encode_one([{"a": 1}], effort)[:5] == b"TGCK\x01"
    assert len(encode_chunk(corpus(2, 500), "dense")) < len(encode_chunk(corpus(2, 500), "fast"))


def test_dense_is_much_smaller_than_plain_json():
    events = corpus(31, 3000)
    plain = "\n".join(json.dumps(event, ensure_ascii=False) for event in events)
    packed = zlib.compress(plain.encode("utf-8", "surrogatepass"), 6)
    assert len(encode_chunk(events, "dense")) < 0.75 * len(packed)


@pytest.mark.parametrize("bad", [
    {"a": (1, 2)}, {"a": b"bytes"}, {"a": {1: "int key"}}, {1: "int key"}, {"a": [{"b": {2}}]},
    {"a": object()}, {"a": [1, (2,)]}, {None: 1}, {"a": {True: 1}}])
def test_values_that_json_does_not_have_are_refused(bad):
    for effort in EFFORTS:
        for events in ([bad], [bad, bad], [{"a": 1}, bad, {"a": 1}]):
            with pytest.raises(TypeError):
                encode_chunk(events, effort)


def test_other_bad_calls():
    with pytest.raises(TypeError):
        encode_chunk([["not", "a", "dict"]])
    with pytest.raises(TypeError):
        encode_chunk([{"a": 1}, None])
    with pytest.raises(ValueError):
        encode_chunk([{"a": 1}], effort="densest")
    loop = {"a": []}
    loop["a"].append(loop)
    with pytest.raises(ValueError):
        encode_chunk([loop])
    chunk = decode_chunk(encode_chunk([{"a": "Abc"}]))
    for needle in (b"", b"A", b"a b", b"a-b", "abc", b"\xc3\xa9", b"a\n"):
        with pytest.raises(ValueError):
            chunk.find(needle)


# --------------------------------------------------------------------------- search


def find_all(events, needles):
    for effort in EFFORTS:
        check_find(decode_chunk(encode_chunk(events, effort)), events, needles)


def test_find_in_escaped_strings():
    events = [
        {"m": 'say "hello" there'},          # 0: quotes are escaped around the word
        {"m": "tab\there"},                  # 1: `\there` in JSON, but the value has no `there`
        {"m": "C:\\new\\table"},             # 2: `\\new` in JSON: `new` is there, `nnew` is not
        {"m": "a\u0001b"},                   # 3: `\u0001` in JSON
        {"m": "line\nnext"},                 # 4: `\nnext` in JSON: `nnext` is not in the value
        {"m": "plain there new u0001b nnext tthere"},
        {"m": "back\\\\nslash"},             # 6: two backslashes, then `nslash`
        {"m": "q\"uote\\"},
    ] * 2
    find_all(events, ["hello", "there", "tthere", "here", "new", "nnew", "table", "ttable",
                      "u0001b", "u0001", "0001", "b", "nnext", "next", "n", "t", "u", "nslash",
                      "slash", "uote", "quote", "say", "c"])
    chunk = decode_chunk(encode_chunk(events))
    assert chunk.find(b"there") == [0, 5, 8, 13] and chunk.find(b"nnext") == [5, 13]


def test_find_in_numbers_and_booleans():
    events = [
        {"n": 12345, "f": 0.5, "b": True, "x": None},
        {"n": -12, "f": 1e16, "b": False, "x": None},
        {"n": 10 ** 25, "f": -0.0, "b": True, "x": "null and true"},
        {"n": 0, "f": 1.5e-7, "b": False, "x": 3},
        {"n": [1, 2.5, True, None, "s"], "f": 2.0, "b": None, "x": False},
    ] * 3
    find_all(events, ["234", "12345", "5", "05", "0", "1e", "16", "e", "true", "tru", "rue",
                      "false", "als", "null", "nul", "ull", "n", "u", "l", "12", "00000", "2",
                      "15", "7", "e16", "1e16", "s", "3", "25"])
    chunk = decode_chunk(encode_chunk(events))
    assert chunk.find(b"null") == [2, 7, 12]            # None is no leaf, the string is one
    assert chunk.find(b"true") == [0, 2, 4, 5, 7, 9, 10, 12, 14]
    assert chunk.find(b"1e") == [1, 6, 11] and chunk.find(b"05") == []


def test_find_lowercases_ascii_only():
    events = [
        {"s": "RunInstances"}, {"s": "runinstances"}, {"s": "RUNINSTANCES"},
        {"s": "ÀBC"}, {"s": "àbc"}, {"s": "K\u212aelvin"}, {"s": "kelvin"}, {"s": "İi"},
        {"s": "héllo wörld"}, {"s": "HÉLLO WÖRLD"}, {"s": "日本語abc日本語"}, {"s": "ΑΒΓabcΔ"},
        {"s": "\ud800abc\udfff"}, {"s": "straße"}, {"s": "STRASSE"},
    ] * 2
    find_all(events, ["runinst", "bc", "abc", "k", "kelvin", "elvin", "i", "llo", "w", "rld",
                      "h", "stra", "strasse", "e", "a"])
    chunk = decode_chunk(encode_chunk(events))
    assert chunk.find(b"runinst") == [0, 1, 2, 15, 16, 17]
    assert chunk.find(b"kelvin") == [6, 21]             # the Kelvin sign is not an ASCII K
    assert chunk.find(b"abc") == [10, 11, 12, 25, 26, 27]


def test_find_in_lists_and_in_two_columns():
    events = [
        {"tags": ["alpha", "Beta"], "copy": "alpha", "n": [1, 22, 333]},
        {"tags": [], "copy": "gamma", "n": []},
        {"tags": ["gamma"], "copy": "gamma", "n": [4]},
        {"tags": ["delta", "alpha", "beta"], "copy": "beta", "n": [22]},
        {"tags": [["nested", "Alpha"], {"k": ["beta"]}], "copy": "x", "n": [[5], [22]]},
    ] * 4
    find_all(events, ["alpha", "beta", "gamma", "delta", "nested", "22", "2", "333", "4", "x",
                      "a", "alphabeta", "betagamma", "aalpha", "k", "tags", "copy"])


def test_find_when_one_column_repeats_another_cut_differently():
    """The same values in the same order, as scalars in one field and as lists that are cut
    row by row in another: a hit must be given to the right row of each."""
    events = [{"one": "x%d" % row, "many": []} for row in range(6)]
    events[0]["many"] = ["x0", "x1", "x2"]
    events[3]["many"] = ["x3", "x4", "x5"]
    events += [{"one": "y", "many": ["y"]}, {"one": "z", "many": ["z"]}]
    find_all(events, ["x0", "x1", "x2", "x3", "x4", "x5", "x", "y", "z", "5"])
    chunk = decode_chunk(encode_chunk(events))
    assert chunk.find(b"x4") == [3, 4] and chunk.find(b"x2") == [0, 2]


def test_find_does_not_join_values_or_read_keys():
    events = [{"needlekey": "ab", "v": "cd"}, {"needlekey": "cd", "v": "ab"},
              {"other": {"needlekey": 1}}, {"other": {"needlekey": 2}},
              {"oneoff": {"needlekey": "ab"}}]
    for effort in EFFORTS:
        chunk = decode_chunk(encode_chunk(events, effort))
        assert chunk.find(b"ab") == [0, 1, 4] and chunk.find(b"cd") == [0, 1]
        assert chunk.find(b"bc") == [] and chunk.find(b"abcd") == [] and chunk.find(b"cdab") == []
        assert chunk.find(b"needlekey") == [] and chunk.find(b"oneoff") == []
        assert chunk.find(b"1") == [2] and chunk.find(b"2") == [3]


def test_find_reads_hidden_keys_constants_and_one_off_rows():
    events = [{"\u0000spell": ["2019-08-21T19:23:21Z", "Hidden Word"], "type": "aws:cloudtrail"}
              for _ in range(4)]
    events += [{"\u0000spell": ["other"], "type": "aws:cloudtrail"} for _ in range(3)]
    events.append({"single": {"shape": ["Lonely", 77, True, None]}})
    find_all(events, ["hidden", "word", "08", "21t19", "23", "z", "other", "cloudtrail", "aws",
                      "lonely", "77", "true", "null", "spell", "single", "shape"])
    chunk = decode_chunk(encode_chunk(events))
    assert chunk.find(b"hidden") == [0, 1, 2, 3] and chunk.find(b"lonely") == [7]
    assert chunk.find(b"cloudtrail") == [0, 1, 2, 3, 4, 5, 6]
    assert same(chunk.rows(), events)


def test_find_in_packed_columns():
    """Identifiers, addresses and timestamps, which the dense form may store as numbers."""
    rng = random.Random(17)
    events = []
    for row in range(600):
        when = stamp(rng, 86400 * 100, 3)
        events.append({
            "id": "".join(rng.choice(HEX) for _ in range(16)),
            "uuid": uuid(rng) if row % 50 else "not-a-uuid-%d" % row,
            "ami": "ami-" + "".join(rng.choice(HEX) for _ in range(17)),
            "ip": "10.%d.%d.%d" % (row % 3, rng.randrange(256), rng.randrange(256)),
            "when": when, "_time": when[:19] + "Z", "ts": 1331901005 + row + (row % 100) / 100.0,
            "port": rng.randrange(65536), "seq": row * 3, "twin": row // 2,
        })
    events[5]["id"] = events[4]["id"]
    events[7]["uuid"] = events[6]["uuid"].upper()
    rng = random.Random(18)
    needles = needles_of(events, rng, 150) + ["ami", "not", "uuid", "a", "f", "0", "4", "t", "z",
                                              "10", "1331901005", "133190", "005", "51"]
    find_all(events, needles)
    for effort in EFFORTS:
        chunk = decode_chunk(encode_chunk(events, effort))
        assert chunk.find(events[4]["id"].encode()) == [4, 5]
        assert chunk.find(events[9]["uuid"][:8].encode()) == [9]
        assert chunk.find(events[6]["uuid"][24:].encode()) == [6, 7]
        assert same(chunk.rows(), events)


def test_find_in_numbers_and_timestamps_stored_as_integers():
    """Timestamps of several spellings, whole numbers and decimals: a needle of letters
    finds the mark and the tail of a timestamp, and nothing in a number."""
    events = []
    for row in range(200):
        clock = "%02d:%02d:%02d" % (row // 60 % 24, row % 60, row * 7 % 60)
        events.append({
            "zulu": "2026-03-04T%sZ" % clock,
            "small": "2026-03-04t%s.%03dz" % (clock, row),
            "zoned": "2026-03-04 %s.%06d+05:30" % (clock, row * 37),
            "named": "2026-03-04T%s UTC" % clock,
            "whole": row * 1000 + 7, "minus": -row, "part": row / 8.0, "money": row + 0.25,
        })
    for effort in EFFORTS:
        data = encode_chunk(events, effort)
        kinds = forms(data)
        wanted = QUICK_FORMS if effort == "fast" else {"nt1", "ni1", "nf1"}
        assert kinds <= wanted if effort == "fast" else wanted <= kinds, kinds
        chunk = decode_chunk(data)
        check_find(chunk, events, ["t", "z", "utc", "u", "c", "tc", "e", "inf", "nan", "a", "0",
                                   "2026", "03", "04t", "t00", "59z", "30", "0530", "05", "7",
                                   "007", "199", "125", "25", "5", "875", "1000", "24", "x"])
        assert chunk.find(b"utc") == list(range(200)) and chunk.find(b"e") == []
        assert chunk.find(b"199007") == [199] and chunk.find(b"24875") == []    # 24.875
        for ordinal in (0, 77, 199):
            assert same(decode_chunk(data).row(ordinal), events[ordinal])
        assert same(decode_chunk(data).rows(range(0, 200, 9)), events[0:200:9])


# --------------------------------------------------------------------------- storage forms


ACTIONS = ["RunInstances", "DescribeInstances", "GetCallerIdentity", "AssumeRole", "ListBuckets"]


def forms_events(count):
    """Events with a field for every storage form of the dense effort."""
    rng = random.Random(77)
    events = []
    clock = 86400 * 200
    for row in range(count):
        clock += rng.randrange(0, 90)
        days, rest = divmod(clock, 86400)
        second = "2026-%02d-%02dT%02d:%02d:%02d" % (
            1 + days // 28 % 12, 1 + days % 28, rest // 3600, rest % 3600 // 60, rest % 60)
        action = rng.choice(ACTIONS)
        if events and rng.random() < 0.5:           # a request seen a few rows ago
            request = events[-rng.randrange(1, min(6, len(events) + 1))]["request"]
        else:
            request = uuid(rng)
        event = {
            "request": request,                                         # dictionary of hex
            "token": "tok_" + "".join(rng.choice(BASE62 + "-_") for _ in range(40)),
            "session": "S" + rng.choice("abc") + "".join(rng.choice(BASE62) for _ in range(20)),
            "trace": uuid(rng) if row % 9 else "none-%d" % row,         # two shapes
            "name": action, "copy": action,                             # one repeats the other
            "NAME": action.upper(), "initial": action[0],               # follow from it
            "level": "Metadata",                                        # one value
            "serial": 1000 + row * 7, "size": rng.randrange(10 ** 6),
            "ratio": rng.randrange(1000) / 1000.0,
            "time": "%s.%03dZ" % (second, rng.randrange(1000)), "seconds": second + "Z",
            "note": " ".join(rng.choice(WORDS) for _ in range(3)),
        }
        if row % 3 == 0:                                                # a second table
            event["extra"] = {"action": action.lower(), "tags": [action, "x"][:rng.randrange(3)]}
        events.append(event)
    return events


def test_every_storage_form_is_written_and_read():
    events = forms_events(400)
    assert forms(encode_chunk(events, "dense")) >= ALL_FORMS
    assert forms(encode_chunk(events, "fast")) == QUICK_FORMS
    rng = random.Random(3)
    needles = needles_of(events, rng, 200) + ["tok", "none", "metadata", "runinstances", "x",
                                              "s", "z", "t", "0", "2026", "assume", "a"]
    for effort in EFFORTS:
        data = encode_chunk(events, effort)
        chunk = round_trip(events, effort)
        check_find(chunk, events, needles)
        check_leaves(chunk, events, extra=("nope",))
        # The same from chunks decoded anew, where nothing else has been decoded before.
        for size in (1, 1, 2, 7, 40, 150, 399):
            wanted = [rng.randrange(len(events)) for _ in range(size)]
            assert same(decode_chunk(data).rows(wanted), [events[at] for at in wanted])
        check_find(decode_chunk(data), events, needles[:12])
        for path in ("extra.action", "NAME", "seconds", "request", "token", "extra.tags"):
            check_leaves(decode_chunk(data), events, limit=0, extra=(path,))


def test_find_in_a_field_that_follows_from_another():
    """`upper` and `team` are functions of `user`: the dense form stores them once for
    every distinct user. `extra.who` is one too, in the rows that have it."""
    events = []
    for row in range(300):
        number = row * 7 % 23
        event = {"user": "user%d" % number, "upper": "USER%d\tx" % number,
                 "team": "team%d" % (number % 4), "row": row}
        if row % 5 == 0:
            event["extra"] = {"who": "Extra %d" % number}
        events.append(event)
    data = encode_chunk(events)
    assert "m" in forms(data)
    find_all(events, ["user7", "user1", "user22", "team3", "extra", "x", "tx", "22", "7", "ser2",
                      "u", "who", "team", "299"])
    chunk = decode_chunk(data)
    assert chunk.find(b"user22") == [row for row in range(300) if row * 7 % 23 == 22]
    assert chunk.find(b"extra") == list(range(0, 300, 5))
    assert decode_chunk(data).row(35) == events[35] and decode_chunk(data).row(36) == events[36]
    assert decode_chunk(data).leaves("extra.who")[35] == ["Extra %d" % (35 * 7 % 23)]
    # A value that the other field does not decide stays a column of its own.
    events[17]["team"] = "team9"
    find_all(events, ["team9", "team3", "user4"])
    assert decode_chunk(encode_chunk(events)).find(b"team9") == [17]


# --------------------------------------------------------------------------- leaves


def test_leaves_follow_flatten():
    events = [
        {"a": 1, "b": {"c": "x", "d": [1, None, "y"]}, "l": [{"k": 1}, {"k": None}, {"k": [2, 3]}]},
        {"a": None, "b": {"c": True, "d": []}, "l": [{"k": 1.5}, {"k": "z"}, {"k": []}]},
        {"a": [1, [2, [3]]], "b": {"c": 0.0, "d": [None]},
         "l": [{"k": -0.0}, {"k": 1}, {"k": [None]}]},
        {"a": {"deeper": 1}, "b": "scalar now"},
        {"a.b": 1, "a": {"b": 2}, "": {"a": {"b": 3}}, "_all": ["skip"], "x": {"_all": "kept"}},
        {"a.b": 4, "a": {"b": [5, 6]}, "": {"a": {"b": 7}}, "_all": ["skip"], "x": {"_all": "k"}},
        {"": 1, "e": {"": 2, "f": {"": {"": 3}}}},
        {"\u0000hidden": ["one", "two"], "_time": "2026-12-20T10:00:00.000Z", "_type": "t"},
        {"\u0000hidden": [], "_time": "2026-12-20T10:00:01.000Z", "_type": "t"},
    ]
    for effort in EFFORTS:
        for repeat in (1, 2):
            used = events * repeat
            chunk = decode_chunk(encode_chunk(used, effort))
            paths = check_leaves(chunk, used, extra=("nope", "", "a.", ".a", "_all", "x", "b.d.e"))
            assert {"a", "b.c", "b.d", "l.k", "a.b", "x._all", "e.", "e.f..",
                    "\u0000hidden"} <= set(paths)
            assert chunk.leaves("a.b")[4:6] == [[1, 2, 3], [4, 5, 6, 7]]
            assert chunk.leaves("a.b")[-5:-3] == [[1, 2, 3], [4, 5, 6, 7]]
            assert chunk.leaves("_all") == [[] for _ in used]
            got = chunk.leaves("b.c")
            assert [type(row[0]).__name__ for row in got[:3]] == ["str", "bool", "float"]


# --------------------------------------------------------------------------- damaged bytes


def reads(data):
    """Read everything a chunk can give; only ValueError may come out."""
    chunk = decode_chunk(data)
    chunk.rows()
    chunk.find(b"a")
    chunk.leaves("a")
    if chunk.count:
        chunk.row(chunk.count - 1)


def resealed(data, change):
    """`data` with its body changed and the checksum made to fit again."""
    body = bytearray(data[9:])
    change(body)
    return data[:5] + struct.pack("<I", zlib.crc32(bytes(body))) + bytes(body)


@pytest.mark.parametrize("effort", EFFORTS)
def test_cut_and_flipped_bytes_are_refused(effort):
    data = encode_chunk(corpus(41, 60), effort)
    reads(data)
    for size in list(range(0, 64)) + list(range(64, len(data), 37)) + [len(data) - 1]:
        with pytest.raises(ValueError):
            reads(data[:size])
    for at in list(range(0, 40)) + list(range(40, len(data), 23)) + [len(data) - 1]:
        flipped = bytearray(data)
        flipped[at] ^= 0x40
        with pytest.raises(ValueError):
            reads(bytes(flipped))
    with pytest.raises(ValueError):
        reads(data + b"\x00")
    for junk in (b"", b"TGCK", b"\x00" * 100, b"TGR1" + data[4:], data[:4] + b"\x09" + data[5:]):
        with pytest.raises(ValueError) as caught:
            reads(junk)
        assert str(caught.value)
    with pytest.raises(ValueError, match="version"):
        reads(data[:4] + b"\x03" + data[5:])
    # The bytes of one version under the number of the other.
    old = codec._encode_one(corpus(41, 60), effort)
    for relabelled in (data[:4] + b"\x01" + data[5:], old[:4] + b"\x02" + old[5:]):
        with pytest.raises(ValueError):
            reads(relabelled)


@pytest.mark.parametrize("effort", EFFORTS)
def test_damage_under_a_valid_checksum_raises_nothing_but_value_error(effort):
    """A damaged body whose checksum fits: it is refused with ValueError or, when the
    damage happens to leave a readable chunk, read; no other error ever comes out."""
    data = encode_chunk(corpus(43, 80), effort)
    rng = random.Random(4)
    refused = 0
    for _ in range(400):
        def change(body):
            for _ in range(rng.choice([1, 1, 2, 5])):
                roll = rng.random()
                at = rng.randrange(len(body))
                if roll < 0.6:
                    body[at] = rng.randrange(256)
                elif roll < 0.8:
                    del body[at:at + rng.randrange(1, 9)]
                else:
                    body[at:at] = bytes(rng.randrange(256) for _ in range(rng.randrange(1, 9)))
        try:
            reads(resealed(data, change))
        except ValueError as error:
            assert str(error)
            refused += 1
    assert refused > 200


def plain_chunk(events, version):
    """A dense chunk of one format version whose streams are stored as they are."""
    if version == 2:
        return codec._write_two(codec._plan(events, "dense"), "dense",
                                lambda data, effort, quick=False: (0, 0, data))
    stored = codec._encode_one(events, "dense")
    main = codec._unpack_stream(*struct.unpack_from("<BBII", stored, 9)[:2],
                                stored[29:29 + struct.unpack_from("<I", stored, 15)[0]],
                                struct.unpack_from("<I", stored, 11)[0])
    side = stored[29 + struct.unpack_from("<I", stored, 15)[0]:]
    body = (struct.pack("<BBII", 0, 0, len(main), len(main))
            + struct.pack("<BBII", 0, 0, len(side), len(side)) + main + side)
    return b"TGCK\x01" + struct.pack("<I", zlib.crc32(body)) + body


@pytest.mark.parametrize("version", [1, 2])
@pytest.mark.parametrize("events", [corpus(47, 50), forms_events(150)], ids=["mixed", "forms"])
def test_damage_inside_the_decompressed_streams(events, version):
    """The same, on a chunk whose streams are stored as they are, so that every byte of
    the directory and of the columns can be damaged on its own."""
    plain = plain_chunk(events, version)
    assert plain[4] == version and same(decode_chunk(plain).rows(), events)
    rng = random.Random(8)
    refused = 0
    for trial in range(1500):
        def change(body):
            at = 20 + trial * (len(body) - 20) // 1500
            body[at] = rng.choice([0, 0x22, 0x5c, 0x0a, 0x2c, 0x5b, 0x7b, 0xff, body[at] ^ 1])
        try:
            reads(resealed(plain, change))
        except ValueError as error:
            assert str(error)
            refused += 1
    assert refused > 300, refused
