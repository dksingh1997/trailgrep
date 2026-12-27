"""Two answers that only the native chunk reader gives, and the search that uses them.

`NativeChunk.keys` says for every row of a chunk which of the distinct combinations of
leaves of some fields it has; a search then asks its matcher once for every combination
and not once for every row, and an aggregation makes its documents the same way.
`NativeChunk.times` gives a field of timestamps as nanoseconds. Neither may change an
answer:

* `keys` is held to `leaves` of the Python reader, row by row, with exact types, and
  must read the streams that reading those leaves reads;
* `times` is held to `fake._nanos`, which is how every engine reads a timestamp: where
  it gives numbers they are those, and it may always give nothing;
* a search gives the same hits, counts and aggregations with the two as without them,
  and with a library that does not have them.

The whole module is skipped when the library is not built (`native/build.sh`).
"""

import json
import os
import random
import sys
from types import SimpleNamespace

import pytest

from trailgrep.engine import PROFILES, open_engine
from trailgrep.engine.chunk import codec, native, search
from trailgrep.engine.fake import _nanos

try:
    LIBRARY = native.library_path()
except native.NativeError as error:
    pytest.skip("the native chunk reader is not built (run native/build.sh): %s" % error,
                allow_module_level=True)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_chunk_native as both                # noqa: E402
import test_chunk_times                         # noqa: E402
from test_chunk_engine import (compile_engine_filter, make_corpus,  # noqa: E402
                               random_filters)


# --------------------------------------------------------------------------- keys


def path_sets(data, events, seed):
    """Lists of paths to group a chunk by: one field, several, fields that some rows
    or no row have, a field twice, and names a column answers in no other way."""
    rng = random.Random(seed)
    paths = both.paths_of(events)
    fields = codec.decode_chunk(data).fields()
    known = list(dict.fromkeys(paths + fields))
    out = [[path] for path in rng.sample(known, min(len(known), 12))]
    for size in (2, 2, 3, 3, 4):
        if len(known) >= size:
            out.append(rng.sample(known, size))
    out.extend([["no.such.field"], [""], ["_time"], ["_id"], ["\ud800"], ["é", "a."]])
    if known:
        out.extend([[known[0], "no.such.field"], [known[0], known[0]],
                    [part for path in known[:2] for part in (path, path.split(".")[0])]])
    return out


def check_keys(data, events, seed=5):
    """`keys` of the native reader against `leaves` of the Python reader."""
    for paths in path_sets(data, events, seed):
        theirs = codec.decode_chunk(data)
        ours = native.decode_chunk(data)
        want = [both.outcome(lambda chunk, path=path: chunk.leaves(path), theirs)
                for path in paths]
        got = both.outcome(lambda chunk: chunk.keys(paths), ours)
        if any([found[0] == "raises" for found in want]):
            assert got[0] == "raises" or got[1] is None, (paths, got)
            continue
        assert got[0] == "gives", (paths, got)
        if got[1] is None:
            # Left to the Python reader, which is then asked row by row.
            assert ours._twin is not None, paths
            continue
        keys, numbers = got[1]
        columns = [found[1] for found in want]
        assert type(keys) is list and type(numbers) is list
        assert len(numbers) == theirs.count == ours.count
        firsts = []
        for row, number in enumerate(numbers):
            assert type(number) is int and 0 <= number < len(keys)
            assert both.alike(keys[number], [column[row] for column in columns]), (
                "row %d of %r: %s, the leaves are %s"
                % (row, paths, both.brief(keys[number]),
                   both.brief([column[row] for column in columns])))
            if number == len(firsts):
                firsts.append(row)
        # Numbered as the rows first have them, and no key that no row has.
        assert len(firsts) == len(keys), paths
        assert ours.opened() == theirs.opened(), "the streams read for %r" % (paths,)
        ours.close()


@pytest.mark.parametrize("version", both.VERSIONS)
@pytest.mark.parametrize("effort", both.EFFORTS)
@pytest.mark.parametrize("name", sorted(both.CORPORA))
def test_keys_of_the_events_of_the_codec_tests(name, effort, version):
    events = both.CORPORA[name]()
    check_keys(both.encoded(events, effort, version), events)


@pytest.mark.parametrize("version", both.VERSIONS)
@pytest.mark.parametrize("seed", both.RANDOM_SEEDS[::2])
def test_keys_of_random_events(seed, version):
    events = both.random_events(seed)
    check_keys(both.encoded(events, "dense", version), events, seed)


@pytest.mark.parametrize("seed", [1, 2])
def test_keys_of_a_field_of_every_kind(seed):
    events = both.tour(seed)
    check_keys(both.encoded(events, "dense", 2), events, seed)


def test_keys_tell_apart_what_differs_in_type_only():
    """`1`, `1.0`, `True` and `"1"` are four keys, and so are `0.0` and `-0.0`. What
    has no leaf (nothing, an empty list, a missing field) is one key, and a list is
    the key of its leaves."""
    values = (1, 1.0, True, "1", 0, False, 0.0, -0.0, None, [1], [1.0], [], "", [None, 1])
    events = [{"v": value, "w": "x"} for value in values] * 40 + [{"w": "x"}] * 3
    chunk = native.decode_chunk(codec.encode_chunk(events))
    keys, numbers = chunk.keys(["v"])
    told = [json.dumps(key) + repr([type(leaf) for leaf in key[0]]) for key in keys]
    assert len(set(told)) == len(told) == 10
    same = {}
    for row, number in enumerate(numbers):
        same.setdefault(number, set()).add(repr(events[row].get("v")))
    assert sorted(map(sorted, same.values())) == sorted(map(sorted, [
        {"1", "[1]", "[None, 1]"}, {"1.0", "[1.0]"}, {"True"}, {"'1'"}, {"0"}, {"False"},
        {"0.0"}, {"-0.0"}, {"None", "[]"}, {"''"}]))


def test_keys_take_what_they_cannot_say_to_the_caller():
    data = codec.encode_chunk(make_corpus(300, seed=2))
    chunk = native.decode_chunk(data)
    assert chunk.keys(["eventName", 7]) is None and chunk.keys([None]) is None
    assert chunk.keys(("eventName",))[1] == chunk.keys(["eventName"])[1]
    keys, numbers = chunk.keys([])
    assert keys == [[]] and numbers == [0] * 300
    empty = native.decode_chunk(codec.encode_chunk([]))
    assert empty.keys(["a"]) == ([], []) and empty.times("_time") is None
    chunk.close()
    with pytest.raises(ValueError):
        chunk.keys(["eventName"])
    with pytest.raises(ValueError):
        chunk.times("_time")


# --------------------------------------------------------------------------- times


def check_times(events, path="_time", told=None, version=2):
    """`times` gives the nanoseconds `_nanos` reads, or nothing. `told`: whether it
    must give them."""
    data = both.encoded(events, "dense", version)
    theirs = codec.decode_chunk(data)
    ours = native.decode_chunk(data)
    column = theirs.leaves(path)
    got = ours.times(path)
    if got is not None:
        assert type(got) is list and len(got) == theirs.count
        for row, (moment, leaves) in enumerate(zip(got, column)):
            assert len(leaves) == 1 and type(leaves[0]) is str, (row, leaves)
            assert type(moment) is int and moment == _nanos(leaves[0]), (row, leaves, moment)
        assert ours.opened() == theirs.opened()
    if told is not None:
        assert (got is not None) == told, (path, events[:2])
    ours.close()
    return got


@pytest.mark.parametrize("name", sorted(test_chunk_times.CASES))
@pytest.mark.parametrize("shapes", [1, 3])
@pytest.mark.parametrize("version", [1, 2])
def test_times_of_the_cases_of_the_time_tests(name, shapes, version):
    times, _ = test_chunk_times.CASES[name]
    events = test_chunk_times._events(times, shapes)
    whole = all([text is not None and _nanos(text) is not None for text in times])
    zulu = whole and all([text[-1] in "Zz" for text in times])
    # Read by the library when every row ends in Z; else it leaves them to the caller.
    got = check_times(events, told=zulu, version=version)
    # With a row that is kept whole the numbers of the column are not used (`stamps`).
    events[len(events) // 2]["only here"] = {"deep": [1, {"er": 2}]}
    assert check_times(events, told=zulu, version=version) == got


STAMPS = [
    "2026-12-20T10:00:00Z", "2026-12-20t10:00:00z", "2026-12-20 10:00:00Z",
    "2026-12-20T10:00:00.5Z", "2026-12-20T10:00:00.123456789Z", "2026-12-20T10:00:00.000000000Z",
    "2026-12-20T10:00:00.1234567891Z", "2026-12-20T10:00:00.123456789999999Z",
    "2026-12-20T10:00:00.9999999999Z", "2026-12-20T23:59:59.999999999Z",
    "1970-01-01T00:00:00Z", "1969-12-31T23:59:59.999999999Z", "1969-12-31T23:59:59Z",
    "2024-02-29T12:00:00Z", "2000-02-29T00:00:00Z", "1900-02-28T00:00:00Z",
    "1677-09-21T00:12:43.145224192Z", "1677-09-21T00:12:43.145224193Z",
    "2262-04-11T23:47:16.854775807Z", "2262-04-11T23:47:16.854775806Z",
    "1677-09-22T00:00:00Z", "1700-01-01T00:00:00Z", "2262-01-01T00:00:00Z",
    # What is no time, is beyond 64 bits, or is written another way.
    "0001-01-01T00:00:00Z", "1677-09-21T00:12:43.145224191Z", "2262-04-11T23:47:16.854775808Z",
    "1677-09-21T00:12:43Z", "2262-04-11T23:47:17Z", "2300-01-01T00:00:00Z", "1600-01-01T00:00:00Z",
    "0000-01-01T00:00:00Z", "9999-12-31T23:59:59Z", "10000-01-01T00:00:00Z",
    "2023-02-29T12:00:00Z", "1900-02-29T00:00:00Z", "2026-13-01T00:00:00Z", "2026-00-10T00:00:00Z",
    "2026-12-00T00:00:00Z", "2026-12-32T00:00:00Z", "2026-04-31T00:00:00Z",
    "2026-12-20T24:00:00Z", "2026-12-20T23:60:00Z", "2026-12-20T23:59:60Z",
    "2026-12-20T10:00:00", "2026-12-20T10:00:00+00:00", "2026-12-20T10:00:00-07:00",
    "2026-12-20T10:00:00.5+05:30", "2026-12-20T10:00:00.Z", "2026-12-20T10:00Z",
    "2026-12-20T10:00:00,5Z", "2026-12-20", "2026-12-20T", "20261220T100000Z",
    "2026-12-20T10:00:00 Z", " 2026-12-20T10:00:00Z", "2026-12-20T10:00:00Z ",
    "\t2026-12-20T10:00:00Z\n", "2026-12-20T10:00:00ZZ", "2026-12-20X10:00:00Z",
    "2026-12-20T10-00-00Z", "2026/12/20T10:00:00Z", "26-12-20T10:00:00Z",
    "2026-12-20T1:00:00Z", "2026-1-20T10:00:00Z", "+2026-12-20T10:00:00Z",
    "-2026-12-20T10:00:00Z", "2026-12-20T10:00:00.-5Z", "2026-12-20T10:00:00.5e3Z",
    "２０２６-12-20T10:00:00Z", "2026-12-20T10:00:00\u00a0Z", "2026-12-20T10:00:00.5\u0000Z",
    "2026-12-20T10:00:00\"Z", "2026-12-20T10:00:00\\Z", "2026-12-20T10:00:00\ud800Z",
    "yesterday", "", "Z", "1766224800", "null", "true",
]
NOT_TEXT = [1766224800, 1766224800.5, True, None, [1766224800], [None],
            ["2026-12-20T10:00:00Z", "2026-12-20T10:00:01Z"], {"at": "2026-12-20T10:00:00Z"}, []]
STRICT = 23     # the first of STAMPS, which the library reads


@pytest.mark.parametrize("rows", [1, 3])
def test_times_one_spelling_at_a_time(rows):
    for position, text in enumerate(STAMPS):
        events = [{"_time": text, "n": number} for number in range(rows)]
        got = check_times(events, told=position < STRICT)
        if got is None and _nanos(text) is not None:
            # The caller reads it as before.
            view = search._View(native.decode_chunk(codec.encode_chunk(events)),
                                SimpleNamespace(uid=5, origins=None), "t")
            assert view.times() == [_nanos(text)] * rows, text
    for value in NOT_TEXT:
        check_times([{"_time": value, "n": number} for number in range(rows)], told=False)
    # A list of one timestamp is one leaf, as it is for the caller that reads leaves.
    events = [{"_time": ["2026-12-20T10:00:00.25Z"], "n": number} for number in range(rows)]
    assert check_times(events, told=True) == [_nanos("2026-12-20T10:00:00.25Z")] * rows


def test_times_of_rows_that_differ():
    rng = random.Random(3)
    strict = STAMPS[:STRICT]
    for trial in range(40):
        texts = [rng.choice(strict) for _ in range(rng.choice([2, 7, 60]))]
        events = [{"_time": text, "n": number, **({"x": 1} if number % 3 else {})}
                  for number, text in enumerate(texts)]
        assert check_times(events, told=True) == [_nanos(text) for text in texts]
        # One row that is not read spoils it for the chunk, wherever it is.
        at = rng.randrange(len(events))
        events[at] = dict(events[at], _time=rng.choice(STAMPS[STRICT:] + NOT_TEXT))
        check_times(events, told=False)
        if trial % 4 == 0:
            del events[at]["_time"]
            check_times(events, told=False)


def test_times_of_another_field_and_of_none():
    events = [{"_time": "2026-12-20T10:00:%02dZ" % (n % 60), "seen": {"at": "2026-12-20T09:00:00.5Z"},
               "name": "n%d" % n} for n in range(200)]
    assert check_times(events, "seen.at", told=True) == [_nanos("2026-12-20T09:00:00.5Z")] * 200
    for path in ("name", "seen", "no.such.field", "", "\ud800", "_time."):
        check_times(events, path, told=False)
    chunk = native.decode_chunk(codec.encode_chunk(events))
    assert chunk.times(5) is None and chunk.times(None) is None


@pytest.mark.parametrize("seed", both.RANDOM_SEEDS[::6])
def test_times_of_random_events(seed):
    events = both.random_events(seed)
    data = both.encoded(events, "dense", 2)
    for path in codec.decode_chunk(data).fields()[:40] + ["_time"]:
        check_times(events, path)
    events = both.tour(seed, 120)
    for path in ("stamp", "stamp, whole", "text", "low"):
        check_times(events, path)


# --------------------------------------------------------------------------- damage


#: Events for chunks that are damaged, and how often for each kind of damage.
DAMAGED = {"mixed": lambda: both.base.corpus(43, 80),
           "forms": lambda: both.base.forms_events(120),
           "every kind": lambda: both.tour(1, 40)}
DAMAGE = {"directory": 400, "mangled": 200, "one byte": 200}


def asked(data, call):
    """What a call gives on a chunk of its own, so that nothing one call read is there
    for the next, and whether the chunk was handed to the Python reader for it."""
    chunk = native.decode_chunk(data)
    try:
        return both.outcome(call, chunk), chunk._twin is not None
    finally:
        chunk.close()


def held_to_leaves(data, paths, tally):
    """`keys` and `times` of a damaged chunk against `leaves` of the same library."""
    if both.outcome(native.decode_chunk, data)[0] == "raises":
        return
    tally["chunks"] += 1
    for wanted in [[path] for path in paths] + [paths[:2], paths[1:4], paths[::-1][:3]]:
        columns = [asked(data, lambda chunk, path=path: chunk.leaves(path))[0]
                   for path in wanted]
        refused = [got for got in columns if got[0] == "raises"]
        mine, handed = asked(data, lambda chunk: chunk.keys(wanted))
        told = (wanted, both.brief(mine), both.brief(refused[:1]))
        if mine == ("gives", None):
            assert handed or refused, told
            continue
        if refused:
            # Refused for what the first field that cannot be read is refused for.
            assert mine[0] == "raises" and mine[1:] == refused[0][1:], told
            tally["refused"] += 1
            continue
        assert mine[0] == "gives", told
        keys, numbers = mine[1]
        assert len(numbers) == len(columns[0][1]), told
        for row, number in enumerate(numbers):
            assert both.alike(keys[number], [got[1][row] for got in columns]), (wanted, row)
        tally["grouped"] += 1
    for path in paths:
        want = asked(data, lambda chunk: chunk.leaves(path))[0]
        got = asked(data, lambda chunk: chunk.times(path))[0]
        told = (path, both.brief(got), both.brief(want))
        if got == ("gives", None):
            continue
        if want[0] == "raises":
            assert got[0] == "raises" and got[1:] == want[1:], told
            continue
        assert got[0] == "gives" and len(got[1]) == len(want[1]), told
        for moment, leaves in zip(got[1], want[1]):
            assert len(leaves) == 1 and type(leaves[0]) is str, told
            assert _nanos(leaves[0]) == moment, told
        tally["times"] += 1


@pytest.mark.parametrize("kind", sorted(DAMAGE))
@pytest.mark.parametrize("name", sorted(DAMAGED))
def test_keys_and_times_of_a_damaged_chunk_say_what_leaves_says(name, kind):
    """A chunk with a byte changed, a run of bytes mangled or an entry of its directory
    edited. Where `leaves` gives the leaves of every field, `keys` groups the rows by
    them and `times` reads them or gives nothing; where `leaves` refuses a field, the
    two refuse the chunk in the same words. With several fields that is the first one
    that cannot be read, also when the chunk is damaged in two places."""
    events = DAMAGED[name]()
    for number in range(0, len(events), 9):
        # Rows of a shape of their own, which the chunk keeps whole.
        events[number] = dict(events[number],
                              **{"only %d" % number: {"deep": [number, {"er": [1, [2]]}]}})
    for number, event in enumerate(events):
        event.setdefault("_time", "2026-12-20T10:00:%02dZ" % (number % 60))
    plain = both.base.plain_chunk(events, 2)
    paths = codec.decode_chunk(plain).fields()[:8] + ["_time", "no.such"]
    rng = random.Random(21)
    trials = DAMAGE[kind]
    tally = {"chunks": 0, "refused": 0, "grouped": 0, "times": 0}
    for trial in range(trials):
        if kind == "one byte":
            def change(body):
                at = 20 + trial * (len(body) - 20) // trials
                body[at] = rng.choice([0, 0x22, 0x5c, 0x0a, 0x2c, 0x5b, 0x7b, 0xff,
                                       body[at] ^ 1])
            data = both.base.resealed(plain, change)
        elif kind == "mangled":
            data = both.base.resealed(plain, lambda body: both.mangled(rng, body))
        else:
            data = both.with_directory(plain, both.edit_somewhere(rng))
        held_to_leaves(data, paths, tally)
    assert tally["chunks"] > trials // 4 and tally["refused"] and tally["grouped"], tally
    assert native._library().panics() == 0


# --------------------------------------------------------------------------- the search


AGGS = [
    {"by": {"terms": {"field": "eventName", "size": 50}}},
    {"by": {"terms": {"field": "mixed", "size": 50}}},
    {"by": {"terms": {"field": "status", "size": 50},
            "aggs": {"who": {"terms": {"field": "userIdentity.userName", "size": 50}}}}},
    {"by": {"terms": {"field": "tags", "size": 50}},
     "most": {"max": {"field": "bytes"}}, "mean": {"avg": {"field": "latency"}}},
    {"by": {"terms": {"field": "readOnly", "size": 5}},
     "names": {"cardinality": {"field": "resources.ARN"}}},
    {"over": {"date_histogram": {"field": "_time", "fixed_interval": "1m"},
              "aggs": {"by": {"terms": {"field": "eventName", "size": 5}}}}},
    {"first": {"min": {"field": "_time"}}, "by": {"terms": {"field": "errorCode"}}},
]


def answers(engine, filters):
    out = []
    for number, query in enumerate(filters):
        order = ("desc", "asc")[number % 2]
        body = {"query": query, "size": 20, "track_total_hits": True,
                "sort": [{"_time": order}, {"_shard_doc": order}]}
        found = engine.search(["t"], body)
        out.append((found["hits"]["total"],
                    [json.dumps(hit["_source"], sort_keys=True) for hit in found["hits"]["hits"]]))
        if number % 5 == 0:
            body = {"query": query, "size": 0, "aggs": AGGS[number // 5 % len(AGGS)]}
            out.append(json.dumps(engine.search(["t"], body).get("aggregations"), sort_keys=True))
    for aggs in AGGS:
        found = engine.search(["t"], {"query": {"match_all": {}}, "size": 0, "aggs": aggs})
        out.append(json.dumps(found["aggregations"], sort_keys=True))
    return out


@pytest.fixture(scope="module")
def index(tmp_path_factory):
    events = make_corpus(1500, seed=13)
    for number, event in enumerate(events):
        if number % 97 == 0:
            event["only %d" % number] = {"deep": [number, {"er": [1, [2]]}]}   # kept whole
    filters = [compile_engine_filter(node, PROFILES["lean"]).es_query
               for node in random_filters(events, count=90, seed=17)]
    filters = [query for query in filters if query is not None]
    root = str(tmp_path_factory.mktemp("keys") / "chunks")
    writer = open_engine("chunk", root, chunk_rows=250, scan_workers=0)
    writer.create_index("t")
    for start in range(0, len(events), 500):
        writer.ingest("t", events[start:start + 500])
    writer.close()
    return root, filters


def searched(root, filters, workers=0):
    engine = open_engine("chunk", root, chunk_rows=250, scan_workers=workers, scan_min_rows=0)
    try:
        assert engine.reader == "native"
        return answers(engine, filters)
    finally:
        engine.close()


def test_a_search_asks_the_library_for_keys_and_times(index, monkeypatch):
    root, filters = index
    asked = {"keys": 0, "times": 0}
    keys, times = native.NativeChunk.keys, native.NativeChunk.times

    def counted_keys(self, paths):
        asked["keys"] += 1
        return keys(self, paths)

    def counted_times(self, path):
        asked["times"] += 1
        return times(self, path)

    monkeypatch.setattr(native.NativeChunk, "keys", counted_keys)
    monkeypatch.setattr(native.NativeChunk, "times", counted_times)
    searched(root, filters[:20])
    assert asked["keys"] > 20 and asked["times"] > 20


def test_a_search_gives_the_same_without_keys_and_times(index, monkeypatch):
    root, filters = index
    with_them = searched(root, filters)
    assert any([found[0]["value"] for found in with_them if type(found) is tuple])
    monkeypatch.setattr(native.NativeChunk, "keys", lambda self, paths: None)
    assert searched(root, filters) == with_them
    monkeypatch.setattr(native.NativeChunk, "times", lambda self, path: None)
    assert searched(root, filters) == with_them
    monkeypatch.undo()
    monkeypatch.setattr(native.NativeChunk, "times", lambda self, path: None)
    assert searched(root, filters) == with_them
    # And the Python reader, which has neither, says the same.
    monkeypatch.setenv(native.MODE_VARIABLE, "off")
    engine = open_engine("chunk", root, chunk_rows=250, scan_workers=0)
    try:
        assert engine.reader == "python"
        assert answers(engine, filters) == with_them
    finally:
        engine.close()


def test_a_field_that_differs_in_every_row_is_asked_through_the_needles(tmp_path, monkeypatch):
    """One event by a value that every event has its own of: the rows the needle
    leaves are asked, not each of the thousands of values. A field with few values
    is asked value by value, without a look at the rest of the chunk."""
    monkeypatch.setattr(search, "_CROWDED", 50)
    events = [{"_time": "2026-12-20T10:%02d:%02dZ" % (n // 60 % 60, n % 60), "_id": "c%05d" % n,
               "requestID": "req-%05d-%s" % (n, "ab"[n % 2]), "kind": "k%d" % (n % 7)}
              for n in range(600)]
    engine = open_engine("chunk", str(tmp_path), chunk_rows=300, scan_workers=0)
    engine.create_index("t")
    engine.ingest("t", events)
    found = {"find": 0, "asked": 0}
    find = native.NativeChunk.find
    narrow = search._Narrow

    def counted_find(self, needle):
        found["find"] += 1
        return find(self, needle)

    class Counted(narrow):
        def __init__(self, held):
            found["asked"] += 1
            narrow.__init__(self, held)

    monkeypatch.setattr(native.NativeChunk, "find", counted_find)
    monkeypatch.setattr(search, "_Narrow", Counted)

    def ids(query):
        found.update(find=0, asked=0)
        got = engine.search(["t"], {"query": query, "size": 700, "track_total_hits": True})
        return sorted([hit["_source"]["_id"] for hit in got["hits"]["hits"]])

    try:
        assert engine.reader == "native"
        one = {"match_phrase": {"requestID": "req-00417-b"}}
        assert ids(one) == ["c00417"]
        assert found["find"] >= 1 and found["asked"] <= 4, found
        few = {"match_phrase": {"kind": "k3"}}
        assert ids(few) == ["c%05d" % n for n in range(600) if n % 7 == 3]
        assert found["find"] == 0 and found["asked"] <= 14, found
        # Nothing to look for: every value is asked, as before.
        every = {"bool": {"must": [{"match_all": {}}], "must_not": [one]}}
        assert len(ids(every)) == 599
        assert found["find"] == 0 and found["asked"] >= 599, found
        # Without the limit the same search asks every value and finds the same.
        monkeypatch.setattr(search, "_CROWDED", 10 ** 9)
        assert ids(one) == ["c00417"]
        assert found["find"] == 0 and found["asked"] >= 300, found
    finally:
        engine.close()


def test_the_limit_of_values_asked_one_by_one_is_a_setting(monkeypatch):
    variable = search.GROUP_VALUES_VARIABLE
    assert variable == "TRAILGREP_CHUNK_GROUP_VALUES" and search.DEFAULT_GROUP_VALUES == 2048
    monkeypatch.delenv(variable, raising=False)
    assert search.group_values() == search.DEFAULT_GROUP_VALUES
    for text, value in (("0", 0), (" 500 ", 500), ("2048", 2048), ("-3", 0),
                        ("99999999", search.MOST_GROUP_VALUES), ("", 2048), ("many", 2048),
                        ("1.5", 2048)):
        monkeypatch.setenv(variable, text)
        assert search.group_values() == value, text


def test_worker_processes_give_the_same(index):
    root, filters = index
    assert searched(root, filters[::3], workers=2) == searched(root, filters[::3])


def test_a_library_without_the_two_calls_is_used_without_them(index, monkeypatch):
    """A library built before `keys` and `times` were added has the same version
    number: it is loaded, and the two say nothing."""
    root, filters = index
    with_them = searched(root, filters[:25])
    library = native._library()
    monkeypatch.setattr(library, "keys", None)
    monkeypatch.setattr(library, "times", None)
    chunk = native.decode_chunk(codec.encode_chunk(make_corpus(50, seed=1)))
    assert chunk.keys(["eventName"]) is None and chunk.times("_time") is None
    assert chunk.leaves("eventName")[0]
    assert searched(root, filters[:25]) == with_them
