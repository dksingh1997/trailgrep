"""The chunk engine, checked against the in-memory engine of the tests.

`FakeEngine` is the reference for what a search returns. For the same events and the same
search body the chunk engine must return the same hits (the same `_source` documents, in
the same order of time), the same number of hits when the body asks for it, and the same
aggregations. What it is allowed to do differently is written down in `compare`.

Every test that reads or writes an index runs twice: on the plain reference byte formats
and on the compact ones (`codec.py`, `tokenindex.py`). The second run is skipped while
those modules cannot be imported or are not in use.

The tricky events and queries, the corpus and the small helpers are also used by
test_chunk_parts.py.
"""

import calendar
import collections
import importlib
import json
import multiprocessing
import os
import pickle
import random
import re
import sys
import threading
import time

import pytest

from trailgrep.core.flatten import all_values
from trailgrep.engine import INDEX_PREFIX, PROFILES, EngineError, IndexCaps, open_engine
from trailgrep.engine import fake as fake_module
from trailgrep.engine.chunk import maintain
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.chunk.segment import SUFFIX
from trailgrep.engine.fake import FakeEngine

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "query"))
from test_query_enginefilter import (compile_engine_filter, fraction_filters,  # noqa: E402
                                     make_corpus, random_filters)

FLAVORS = ("reference", "compact")
PROFILE_SHAPES = ("full", "lean", "compact", "slim")
#: Events per chunk in these tests: small, so that a search has chunks to leave out.
ROWS = 50


# --------------------------------------------------------------------------- helpers


def open_chunk_engine(path, flavor, **options):
    """A chunk engine on the folder `path`, writing the byte formats named by `flavor`."""
    options.setdefault("chunk_rows", ROWS)
    if options["chunk_rows"] is None:
        del options["chunk_rows"]
    if flavor == "reference":
        return ChunkEngine(str(path), reference=True, **options)
    for module in ("trailgrep.engine.chunk.codec", "trailgrep.engine.chunk.tokenindex"):
        try:
            importlib.import_module(module)
        except Exception as err:  # the module is not finished
            pytest.skip("%s cannot be imported: %r" % (module, err))
    engine = ChunkEngine(str(path), **options)
    if not engine.formats.compact:
        pytest.skip("the compact formats are not in use")
    return engine


def load(engine, name, events, calls=None):
    """Ingest `events` in several calls, so that the index has several segments. `calls`
    are the numbers of events per call; one call when left out."""
    at = 0
    for size in calls or (len(events),):
        batch = events[at:at + size]
        assert engine.ingest(name, batch) == {"ingested": len(batch), "rejected": 0}
        at += size
    assert at == len(events), "the calls must add up to the events"


def pair_of(path, flavor, events, calls=None, name="t", **options):
    """`(fake, chunk engine)`, each with the index `name` holding `events`."""
    fake = FakeEngine()
    fake.create_index(name)
    fake.ingest(name, events)
    chunk = open_chunk_engine(path, flavor, **options)
    chunk.create_index(name)
    load(chunk, name, events, calls)
    return fake, chunk


def canon(value):
    """A value as text, in which 1, 1.0 and True differ and NaN is equal to NaN."""
    return json.dumps(value, sort_keys=True)


def show(value, limit=600):
    text = value if isinstance(value, str) else repr(value)
    return text if len(text) <= limit else "%s ... (%d characters)" % (text[:limit], len(text))


def answer(engine, indexes, body, start=None, end=None):
    """What a search returns, or `("refused", status, message)` when the engine refuses
    it. The chunk engine signs its messages with its own name; nothing else differs."""
    try:
        return engine.search(list(indexes), body, start, end)
    except EngineError as err:
        return ("refused", err.status, str(err).replace("chunk engine:", "fake engine:", 1))


def document(hit):
    return canon([hit["_index"], hit["_source"]])


def label_of(document_text):
    """The `_id` of a document made by `document`, or its text when it has none."""
    source = json.loads(document_text)[1]
    return str(source["_id"]) if "_id" in source else show(document_text, 120)


def every_match(fake, indexes, body, start=None, end=None):
    """Every hit of the body's query in the fake, oldest first."""
    found = fake.search(list(indexes), {"query": body.get("query", {"match_all": {}}),
                                        "size": 10000, "sort": [{"_time": "asc"}]}, start, end)
    assert found["hits"]["total"]["value"] <= 10000, "more matches than one page holds"
    return found["hits"]["hits"]


def by_time(hits):
    """The hits of a sorted search as `[(millisecond, documents)]`, in the order returned."""
    groups = []
    for hit in hits:
        if groups and groups[-1][0] == hit["sort"][0]:
            groups[-1][1].append(document(hit))
        else:
            groups.append((hit["sort"][0], [document(hit)]))
    return [(moment, sorted(documents)) for moment, documents in groups]


def compare(fake, chunk, body, indexes=("t",), start=None, end=None):
    """How the chunk engine's answer to one search differs from the fake's: a list of
    sentences, empty when it does not. These differences are allowed:

    - the events of one millisecond come in any order, so where `size` cuts a page inside
      a millisecond the two engines may return different events of it;
    - without `sort`, any `size` of the matching events are returned;
    - without `track_total_hits: true` and with `size` above 0 the number of hits may be
      a lower bound, marked `relation: gte`;
    - the tie-break value of `sort` is the engine's own;
    - an error is signed "chunk engine:" where the fake signs "fake engine:".
    """
    assert "search_after" not in body, "pages are compared by walking them"
    want = answer(fake, indexes, body, start, end)
    got = answer(chunk, indexes, body, start, end)
    if isinstance(want, tuple) or isinstance(got, tuple):
        if want == got:
            return []
        return ["the chunk engine answers %s, the fake %s" % (show(got), show(want))]
    problems = []
    wanted, found = want["hits"]["hits"], got["hits"]["hits"]
    matches = want["hits"]["total"]["value"]
    size = body.get("size", 10)
    total = got["hits"]["total"]
    if body.get("track_total_hits") is True or size == 0:
        if total != want["hits"]["total"]:
            problems.append("hits.total is %r, the fake says %r" % (total, want["hits"]["total"]))
    elif total.get("relation") not in ("eq", "gte") \
            or not len(found) <= total.get("value", -1) <= matches \
            or (total["relation"] == "eq" and total["value"] != matches):
        problems.append("hits.total is %r for %d matches and %d hits"
                        % (total, matches, len(found)))
    if len(found) != len(wanted):
        problems.append("%d hits, the fake returns %d" % (len(found), len(wanted)))
    elif "sort" in body:
        problems.extend(_compare_sorted(fake, indexes, body, start, end, wanted, found,
                                        len(found) == size and len(found) < matches))
    elif len(wanted) == matches:
        mine, theirs = sorted(map(document, found)), sorted(map(document, wanted))
        if mine != theirs:
            problems.append("the hits are not the fake's: missing %s, not expected %s" % (
                show(sorted(label_of(text) for text in set(theirs) - set(mine))),
                show(sorted(label_of(text) for text in set(mine) - set(theirs)))))
    else:
        pool = collections.Counter(document(hit)
                                   for hit in every_match(fake, indexes, body, start, end))
        strangers = collections.Counter(map(document, found)) - pool
        if strangers:
            problems.append("hits that do not match: %s" % show(sorted(map(label_of, strangers))))
    if canon(got.get("aggregations")) != canon(want.get("aggregations")):
        problems.append("aggregations are %s, the fake says %s"
                        % (show(canon(got.get("aggregations"))),
                           show(canon(want.get("aggregations")))))
    return problems


def _compare_sorted(fake, indexes, body, start, end, wanted, found, cut):
    times = [hit["sort"][0] for hit in found]
    if times != [hit["sort"][0] for hit in wanted]:
        return ["the times of the hits are %s, the fake's are %s"
                % (show(times), show([hit["sort"][0] for hit in wanted]))]
    if [len(hit["sort"]) for hit in found] != [len(hit["sort"]) for hit in wanted]:
        return ["the sort values do not have the fake's length"]
    problems = []
    theirs, mine = by_time(wanted), by_time(found)
    for position, ((moment, want_documents), (_, got_documents)) in enumerate(zip(theirs, mine)):
        if want_documents == got_documents:
            continue
        if cut and position == len(theirs) - 1:
            # The page ends inside this millisecond: any of its events may fill it.
            pool = collections.Counter(document(hit)
                                       for hit in every_match(fake, indexes, body, start, end)
                                       if hit["sort"][0] == moment)
            if not collections.Counter(got_documents) - pool:
                continue
        problems.append("the hits at %d ms are %s, the fake's are %s" % (
            moment, show(sorted(map(label_of, got_documents))),
            show(sorted(map(label_of, want_documents)))))
    return problems


def compare_many(fake, chunk, bodies, indexes=("t",), start=None, end=None, shown=4):
    """Fail with the first few bodies the two engines answer differently."""
    failed = []
    for body in bodies:
        problems = compare(fake, chunk, body, indexes, start, end)
        if problems:
            failed.append("body: %s\n  %s" % (show(json.dumps(body, sort_keys=True), 900),
                                              "\n  ".join(problems)))
    assert not failed, "%d of %d searches differ (start=%r, end=%r):\n\n%s" % (
        len(failed), len(bodies), start, end, "\n\n".join(failed[:shown]))


def walk(engine, indexes, query, size, order, after_page=None):
    """Every hit of a sorted search, read page by page with `search_after`, as
    `[(millisecond, document)]`. `after_page(number)` runs after each page."""
    found = []
    after = None
    pages = 0
    while True:
        body = {"query": query, "size": size,
                "sort": [{"_time": order}, {"_shard_doc": order}]}
        if after is not None:
            body["search_after"] = after
        hits = engine.search(list(indexes), body)["hits"]["hits"]
        if not hits:
            return found
        assert len(hits) <= size
        found.extend((hit["sort"][0], document(hit)) for hit in hits)
        after = hits[-1]["sort"]
        pages += 1
        assert pages <= 20000, "the walk does not end"
        if after_page is not None:
            after_page(pages)


def check_walk(found, expected, order):
    """Every expected hit exactly once, in the order of time."""
    times = [moment for moment, _ in found]
    assert times == sorted(times, reverse=order == "desc"), "the pages are not in time order"
    mine = collections.Counter(text for _, text in found)
    theirs = collections.Counter(document(hit) for hit in expected)
    assert mine == theirs, "returned %d hits for %d matches: never returned %s, returned " \
        "more than once or not expected %s" % (
            len(found), len(expected), show(sorted(map(label_of, theirs - mine))),
            show(sorted(map(label_of, mine - theirs))))
    assert times == sorted((hit["sort"][0] for hit in expected), reverse=order == "desc")


def millis(text):
    """Epoch milliseconds of a time written `2026-12-20T10:00:00.000Z`, with or without
    the fraction."""
    whole = calendar.timegm(time.strptime(text[:19], "%Y-%m-%dT%H:%M:%S"))
    return whole * 1000 + int((text[20:].rstrip("Z") + "000")[:3])


def stamp(ms):
    """`_time` for a number of milliseconds after 2026-12-20T10:00:00Z."""
    return "2026-12-20T%02d:%02d:%02d.%03dZ" % (10 + ms // 3600000, ms // 60000 % 60,
                                               ms // 1000 % 60, ms % 1000)


def slug(number, value):
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True)
    return "%03d-%s" % (number, re.sub(r"[^0-9A-Za-z]+", "-", text).strip("-")[:48])


def phrase(field, text):
    return {"match_phrase": {field: text}}


def term(field, value, insensitive=False):
    if insensitive:
        return {"term": {field: {"value": value, "case_insensitive": True}}}
    return {"term": {field: value}}


def wild(field, pattern, insensitive=False):
    if insensitive:
        return {"wildcard": {field: {"value": pattern, "case_insensitive": True}}}
    return {"wildcard": {field: pattern}}


def exists(field):
    return {"exists": {"field": field}}


def between(field, **bounds):
    return {"range": {field: bounds}}


def one_of(field, values):
    return {"terms": {field: values}}


# --------------------------------------------------------------------------- tricky events

LONG_TOKEN = "Z" * 300
HUGE_NUMBER = "7" * 300
KELVIN = "\u212a"          # the Kelvin sign: its lower case is the ASCII letter k
DOTTED_I = "\u0130"        # capital I with a dot: its lower case is i and a combining dot
LONG_S = "\u017f"          # the long s: equal to s when case is ignored, its own lower case
DOTLESS_I = "\u0131"       # the dotless i: equal to i when case is ignored
DEEP = {"leaf": "bottom of the well"}
for _ in range(12):
    DEEP = {"down": DEEP}


def saying(event, *more):
    """The event with an `_all` that holds its own values and `more`."""
    event = dict(event)
    event["_all"] = all_values(event) + list(more)
    return event


def _tricky_events():
    events = [
        # Ordinary events, in mixed case.
        {"_id": "plain", "_type": "aws:cloudtrail", "_file": "logs/2026/12/20/a.json.gz",
         "eventName": "GetObject", "status": 200, "latency": 1.5, "readOnly": True,
         "sourceIPAddress": "10.0.4.17",
         "userIdentity": {"userName": "Alice", "arn": "arn:aws:iam::111122223333:user/alice"}},
        {"_id": "plain-2", "_type": "okta:system", "_file": "logs/2026/12/20/b.json.gz",
         "eventName": "user.session.start", "status": 404, "latency": 0.25, "readOnly": False,
         "sourceIPAddress": "10.0.41.7", "userIdentity": {"userName": "bob"}},
        {"_id": "mixed-case", "_type": "AWS:CloudTrail", "_file": "Logs/Archive/A.JSON",
         "eventName": "CreateAccessKey", "note": "Access DENIED for User", "status": "200"},
        # An `_all` of the sender's own: more than the values, less, something else.
        saying({"_id": "all-more", "note": "hello world", "count": 7},
               "bonus words", "192.168.7.9"),
        saying({"_id": "all-more-twice", "note": "said twice"}, "said twice", "Bonus Again",
               "Bonus Again"),
        {"_id": "all-less", "note": "secret token here", "count": 5, "ip": "172.16.0.1",
         "_all": ["only this"]},
        {"_id": "all-other", "note": "apples", "_all": ["oranges and pears", "1 2 3"]},
        {"_id": "all-string", "note": "one", "_all": "a single string 10.9.8.7"},
        {"_id": "all-empty", "note": "invisible words", "_all": []},
        {"_id": "all-typed", "note": "typed entries", "_all": ["typed entries", 42, 2.5, True]},
        {"_id": "all-none", "note": "worked out here", "_all": None},
        # Timestamps in a dynamic field, written in odd ways. The first two are one instant.
        {"_id": "date-offset", "when": "2026-12-20t10:00:00.500+05:30"},
        {"_id": "date-zeros", "when": "2026-12-20T04:30:00.500000Z"},
        {"_id": "date-lower-z", "when": "2026-12-20T04:30:00z"},
        {"_id": "date-space", "when": "2026-12-20 04:30:01Z"},
        {"_id": "date-plain", "when": "2026-12-20T04:30:00Z"},
        {"_id": "date-nanos", "when": "2026-12-20T04:30:00.000000001Z"},
        {"_id": "date-text", "when": "2026-12-20 04:30:00"},
        {"_id": "date-no-colon", "when": "2026-12-20T04:30:00+0530"},
        {"_id": "date-day", "when": "2026-12-20"},
        {"_id": "date-nested", "seen": [{"at": "2026-12-20T10:00:00.250+00:00"},
                                        {"at": "never"}, {"at": "2026-12-20T04:30:00Z"}]},
        {"_id": "date-far", "when": "0001-01-01T00:00:00Z"},
        {"_id": "date-leap", "when": "2026-12-31T23:59:60Z"},
        {"_id": "date-long", "when": "2026-12-20T04:30:02.%sZ" % ("123456789" * 30)},
        {"_id": "date-long-all", "when": "2026-12-20T04:30:03.%sZ" % ("987654321" * 30),
         "_all": ["a long timestamp"]},
        {"_id": "time-offset", "_time": "2026-12-20t15:30:07.250+05:30", "note": "odd time"},
        {"_id": "time-space", "_time": "2026-12-20 10:00:08Z", "note": "odd time"},
        {"_id": "time-nanos", "_time": "2026-12-20T10:00:09.123456789Z", "note": "odd time"},
        {"_id": "time-early", "_time": " 2026-12-19T23:59:59.999Z ", "note": "odd time"},
        {"_id": "ingest", "_ingest_time": "2026-12-20T10:05:00.750Z"},
        {"_id": "ingest-odd", "_ingest_time": "2026-12-20t15:35:01.999+05:30"},
        {"_id": "ingest-bad", "_ingest_time": "yesterday"},
        # Strings of 255 bytes and more, and `_long`.
        {"_id": "long-255", "blob": "x" * 255},
        {"_id": "long-254", "blob": "y" * 254},
        {"_id": "long-words", "blob": "head " + "word " * 60 + "tail"},
        {"_id": "long-accents", "blob": "\u00e9" * 130},
        {"_id": "long-nested", "o": {"a": "q" * 300, "b": "short"}},
        {"_id": "long-given", "_long": ["a.b", "zzz"], "a": {"b": "short text"}},
        {"_id": "long-list", "blob": ["short", "w" * 256]},
        # Tokens of 255 bytes and more.
        {"_id": "token-300", "t": "pre %s post" % LONG_TOKEN},
        {"_id": "token-254", "t": "W" * 254},
        {"_id": "token-255", "t": "V" * 255},
        {"_id": "token-sharp", "t": "\u00df" * 128},
        # Numbers and booleans, which a search may ask for as text.
        {"_id": "num-int", "n": 5},
        {"_id": "num-float", "n": 5.0},
        {"_id": "num-text", "n": "5"},
        {"_id": "num-text-float", "n": "5.0"},
        {"_id": "num-hundred", "n": 100},
        {"_id": "num-hundred-float", "n": 100.0},
        {"_id": "num-true", "n": True},
        {"_id": "num-false", "n": False, "flag": False},
        {"_id": "num-text-true", "n": "true"},
        {"_id": "num-negative", "n": -5},
        {"_id": "num-zero", "n": 0, "z": -0.0},
        {"_id": "num-half", "n": 0.5},
        {"_id": "num-big", "n": 12345678901234567890},
        {"_id": "num-exp", "n": 1e+16},
        {"_id": "num-tiny", "n": 1e-05},
        {"_id": "num-list", "n": [1, 2.5, "3", True, None]},
        {"_id": "num-huge", "huge": int(HUGE_NUMBER)},
        {"_id": "num-inf", "weird": float("inf")},
        {"_id": "num-nan", "weird": float("nan")},
        # IP addresses and other runs of short numbers.
        {"_id": "ip-reversed", "addr": "17.4.0.10"},
        {"_id": "ip-port", "addr": "10.0.4.17:8080"},
        {"_id": "ip-v6", "addr": "2001:db8::1"},
        {"_id": "seq", "note": "1 2 3"},
        {"_id": "seq-apart", "note": "1 and 2 and 3"},
        {"_id": "seq-list", "note": ["1", "2", "3"]},
        {"_id": "seq-numbers", "note": [1, 2, 3]},
        {"_id": "seq-long", "note": "1 2 3 4 1234 5 6"},
        {"_id": "seq-underscore", "note": "7_8_9"},
        {"_id": "version", "v": "v1.2.3"},
        {"_id": "pair-float", "x": 10.5},
        # Mixed case and text outside ASCII.
        {"_id": "kelvin", "unit": "300" + KELVIN, "name": KELVIN + "elvin Scale",
         "_file": KELVIN + "ELVIN.log"},
        {"_id": "kelvin-type", "_type": KELVIN + "ind"},
        {"_id": "istanbul", "city": DOTTED_I + "stanbul", "_file": DOTTED_I + "ndex.log"},
        {"_id": "istanbul-type", "_type": DOTTED_I + "D"},
        {"_id": KELVIN + "-id", "note": "an id with the Kelvin sign"},
        {"_id": "accents", "note": "Caf\u00e9 D\u00e9j\u00e0-vu \u00c0\u00c9\u00ce"},
        {"_id": "german", "note": "Gr\u00f6\u00dfe STRASSE stra\u00dfe"},
        {"_id": "greek", "note": "\u03a3\u038a\u03a3\u03a5\u03a6\u039f\u03a3 "
                                 "\u03a3\u03af\u03c3\u03c5\u03c6\u03bf\u03c2"},
        {"_id": "cjk", "note": "\u65e5\u672c\u8a9e \u30c6\u30ad\u30b9\u30c8"},
        {"_id": "emoji", "note": "ok \U0001f44d done"},
        {"_id": "digits", "note": "\u0661\u0662\u0663 4\u096b6 \u0663 \u0664"},
        # The ids of these three hold no s and no i of their own.
        {"_id": "u017f-word", "word": LONG_S + "top"},
        {"_id": "u017f-type", "_type": LONG_S + "y" + LONG_S + "log"},
        {"_id": "u0131-word", "word": DOTLESS_I + "rmak"},
        {"_id": "surrogate", "broken": "bad \ud800 half"},
        {"_id": "escapes", "note": "line1\nline2\ttab \"quoted\" back\\slash \u2028 sep \x01 ctl",
         "_file": "dir\\name \"q\".log"},
        {"_id": "glob-chars", "_file": "what?*.txt", "note": "a*b c?d"},
        # Keys with dots, empty keys, keys that start with U+0000.
        {"_id": "dots", "a.b": 1, "a": {"b": 2, "b.c": "deep"}, "labels.env": "prod",
         "labels": {"env": "dev"}},
        {"_id": "empty-key", "": "lost", "x": {"": "under empty"}, "y": {"": {"z": "deeper"}}},
        {"_id": "empty-top", "": {"inner": "via empty", "_all": "ignored words"}},
        {"_id": "nul-key", "\x00x": "hidden name", "\x00": "bare nul", "\x00\x00f": ["twice"],
         "\x00l": 3, "\x00g": ["nul.path"], "plain": "p"},
        {"_id": "odd-keys", "key with space": "v1", "\u043a\u043b\u044e\u0447": "v2",
         "a-b": "v3", "UPPER": "v4"},
        # Arrays of objects, arrays in arrays.
        {"_id": "array", "resources": [
            {"ARN": "arn:aws:s3:::bucket-a", "type": "AWS::S3::Bucket"},
            {"ARN": "arn:aws:s3:::bucket-b/key", "type": "AWS::S3::Object",
             "tags": [{"k": "env", "v": "prod"}, {"k": "team", "v": ["sec", "ops"]}]}],
         "matrix": [[1, 2], [3, [4, 5]]], "tags": ["prod", "prod", "PCI"]},
        # `_type`, `_id` and `_file` that are not one string.
        {"_id": "type-list", "_type": ["a:b", "c:d"]},
        {"_id": "type-number", "_type": 7},
        {"_id": "type-star", "_type": "*"},
        {"_id": "type-empty", "_type": ""},
        {"_id": ["id-1", "id-2"], "note": "two ids"},
        {"note": "no id at all"},
        {"_id": {"sub": "nested id"}, "note": "an id that is an object"},
        {"_id": "file-list", "_file": ["one.log", "two.log"]},
        # Nothing much.
        {"_id": "empties", "a": None, "b": "", "c": [], "d": {}, "e": [None, ""],
         "f": {"g": None}},
        {"_id": "deep", "well": DEEP},
    ]
    out = []
    for number, event in enumerate(events):
        if "_time" not in event:
            # A quarter of a second apart; every ninth shares the time of the one before.
            step = number - 1 if number % 9 == 8 else number
            event = dict(event, _time=stamp(step * 250))
        out.append(event)
    return out


TRICKY_EVENTS = _tricky_events()
#: Seven events per chunk and four `ingest` calls: sixteen chunks in four segments.
TRICKY_ROWS = 7
TRICKY_CALLS = (30, 25, 28, len(TRICKY_EVENTS) - 83)

_NUMBER_TEXTS = ["5", "5.0", "5.00", "+5", "-5", "1e2", "1E2", "100", "100.0", "true", "false",
                 "True", "0", "-0", "0.0", "0.5", ".5", "1e16", "10000000000000000", "1e-05",
                 "0.00001", "12345678901234567890", "2.5", "3", "1", "abc"]


def _tricky_queries():
    queries = [{"match_all": {}}]
    add = queries.append
    # Words through `_all`, with an `_all` that says more, less or something else.
    for text in ("getobject", "GetObject", "access denied", "denied access", "bonus words",
                 "192.168.7.9", "168 7", "said twice", "bonus again", "only this", "secret token",
                 "172.16.0.1", "oranges and pears", "apples", "a single string", "10.9.8.7", "one",
                 "invisible", "typed entries", "42", "2.5", "true", "worked out here",
                 "cloudtrail", "alice", "arn aws iam", "111122223333 user", "plain", "---", ""):
        add(phrase("_all", text))
    add({"match_phrase": {"_all": {"query": "hello world"}}})
    add(term("_all", "bonus"))
    add(term("_all", "Bonus"))
    add(term("_all", "Bonus", True))
    add(term("_all", "bonus words"))
    add(one_of("_all", ["oranges", "bonus", "nothing"]))
    add(phrase("note", "secret token"))
    add(phrase("note", "apples"))
    add(phrase("note", "invisible words"))
    add(phrase("count", "5"))
    # Timestamps in a dynamic field, by every spelling.
    spellings = ("2026-12-20t10:00:00.500+05:30", "2026-12-20T04:30:00.5Z",
                 "2026-12-20T04:30:00.500000Z", "2026-12-20T04:30:00Z", "2026-12-20t04:30:00z",
                 "2026-12-20 04:30:01Z", "2026-12-20T04:30:01Z", "2026-12-20T10:00:01+05:30",
                 "2026-12-20 04:30:00", "2026-12-20T04:30:00+0530", "2026-12-20", "2026",
                 "0001-01-01T00:00:00Z", "2026-12-31T23:59:60Z", "2026-12-31T23:59:59Z",
                 "2026-12-20T04:30:02Z", "2026-12-20T04:30:03.987654321Z",
                 "2026-12-20T04:30:00.000000001Z")
    for text in spellings:
        add(phrase("when", text))
        add(term("when", text))
        add(phrase("_all", text))
    for text in ("04 30 00", "20t10", "20t04", "500000z", "00 500 05 30", "30 00 5z", "12 20",
                 "a long timestamp", "123456789123456789"):
        add(phrase("_all", text))
    add(phrase("seen.at", "2026-12-20T10:00:00Z"))
    add(phrase("seen.at", "2026-12-20T04:30:00Z"))
    add(phrase("seen.at", "never"))
    add(one_of("when", ["2026-12-20T04:30:00Z", "2026-12-20"]))
    add(wild("when", "2026*"))
    add(wild("_all", "20t*"))
    for bounds in ({"gte": "2026-12-20T04:30:00Z", "lt": "2026-12-20T04:30:01Z"},
                   {"gt": "2026-12-20T04:30:00.5Z"},
                   {"lte": "2026-12-20t10:00:00.500+05:30"},
                   {"gte": "2026-12-20T04:30:00.000000001Z", "lte": "2026-12-20T04:30:00.5Z"},
                   {"gte": "1677-09-22T00:00:00Z", "lte": "2262-04-11T00:00:00Z"},
                   {"gte": "2026-12-20"},
                   {"gte": "2026-12-20 04:30:00", "lte": "2026-12-20 04:30:00"},
                   {"lt": "2026-12-20T04:30:00Z"}, {"gte": "2026-12-20T04:30:00Z", "lte": "3"}):
        add(between("when", **bounds))
    add(between("seen.at", gte="2026-12-20T05:00:00Z"))
    # `_time` and `_ingest_time`.
    for bounds in ({"gte": "2026-12-20t15:30:07.250+05:30"}, {"gt": "2026-12-20T10:00:07.250Z"},
                   {"lt": "2026-12-20T10:00:00Z"}, {"lte": "2026-12-20T10:00:00.000Z"},
                   {"gte": "2026-12-20T10:00:09.123456789Z",
                    "lte": "2026-12-20T10:00:09.123456789Z"},
                   {"gt": "2026-12-20T10:00:09.123456788Z",
                    "lt": "2026-12-20T10:00:09.123456790Z"},
                   {"gte": "2026-12-20 10:00:08Z", "lt": "2026-12-20 10:00:09Z"},
                   {"gte": "2026-12-20T10:00:05Z", "lt": "2026-12-20T10:00:05Z"}):
        add(between("_time", **bounds))
    add(between("_ingest_time", gte="2026-12-20T10:05:01Z"))
    add(between("_ingest_time", lte="2026-12-20T10:05:00Z"))
    add(exists("_ingest_time"))
    add(exists("_time"))
    # Long values and `_long`.
    for path in ("blob", "o", "o.a", "o.b", "a.b", "zzz", "when", "a", "t"):
        add(term("_long", path))
    add(one_of("_long", ["o", "zzz", "nope"]))
    add(phrase("_long", "blob"))
    for path in ("blob", "o", "o.a", "o.b", "a", "t", "when", "huge"):
        add(exists(path))
    add(between("blob", gte="x"))
    add(between("blob", gte="w", lt="z"))
    add(between("blob", gte="short", lte="short"))
    for field, text in (("blob", "head word"), ("blob", "word tail"), ("blob", "head tail"),
                        ("_all", "tail"), ("blob", "x" * 255), ("_all", "x" * 200),
                        ("_all", "x" * 55), ("blob", "y" * 254), ("blob", "\u00e9" * 130),
                        ("blob", "short"), ("o.a", "q" * 300), ("_all", "q" * 100)):
        add(phrase(field, text))
    add(wild("blob", "x*"))
    add(wild("blob", "y*"))
    add(wild("_all", "xxx*"))
    add(wild("blob", "hea?"))
    # Tokens of 255 bytes and more are in no index; shorter ones are.
    for field, text in (("t", "pre"), ("t", "post"), ("t", "pre post"), ("t", LONG_TOKEN),
                        ("_all", "z" * 200), ("_all", "z" * 100), ("_all", "z" * 300),
                        ("t", "w" * 254), ("t", "v" * 255), ("t", "\u00df" * 128)):
        add(phrase(field, text))
    add(term("t", "w" * 254))
    add(term("t", "v" * 255))
    add(term("t", LONG_TOKEN.lower()))
    add(wild("t", "w*"))
    add(wild("t", "v*"))
    add(wild("t", "z*"))
    add(wild("t", "\u00df*"))
    add(wild("t", "p*"))
    # Numbers and booleans asked for as text.
    for text in _NUMBER_TEXTS:
        add(term("n", text))
        add(phrase("n", text))
    for value in (5, 5.0, 100, -5, 0, 2.5, 1e16, 12345678901234567890):
        add(term("n", value))
    add(one_of("n", ["5", "true", "abc"]))
    add(one_of("n", [5, 2.5]))
    add(one_of("n", []))
    add(term("n", "TRUE", True))
    for text in ("5", "5.0", "100.0", "1e+16", "1e", "true", "false", "0.5", "1e-05", "05",
                 "12345678901234567890", "inf", "nan", "infinity"):
        add(phrase("_all", text))
    for bounds in ({"gte": 5}, {"gt": 4.5, "lte": 100}, {"gte": "5", "lte": "5"}, {"lt": 0},
                   {"gte": 1e16}, {"gte": "1e2"}, {"gte": "a"}, {"gte": 0, "lte": 0},
                   {"gt": 12345678901234567889}, {"lt": "5.0"}):
        add(between("n", **bounds))
    for text in (HUGE_NUMBER, "7", "7" * 299):
        add(phrase("huge", text))
        add(term("huge", text))
    add(phrase("_all", "7" * 200))
    add(between("huge", gte=1))
    for text in ("inf", "1e400", "nan", "Infinity"):
        add(term("weird", text))
    add(between("weird", gte=1e308))
    add(exists("weird"))
    add(term("flag", "false"))
    add(phrase("z", "0"))
    add(phrase("z", "-0.0"))
    add(term("readOnly", "true"))
    add(term("status", "200"))
    add(phrase("status", "200"))
    add(term("status", 200))
    add(phrase("latency", "1.5"))
    add(phrase("latency", "1"))
    add(phrase("latency", "0.25"))
    # IP addresses and phrases of short numbers.
    for text in ("10.0.4.17", "10 0 4 17", "10.0.4", "0.4.17", "4.17", "4 17", "10.0", "0 4",
                 "17.4.0.10", "0.10", "4.0", "10.0.41.7", "41.7", "0.41", "1 2 3", "2 3", "1 2",
                 "3 4", "4 1234", "1234 5", "5 6", "3 4 1234 5", "7 8 9", "8 9", "7 9", "10 5",
                 "10.5", "1.2.3", "v1 2", "2001:db8::1", "db8 1", "17 8080", "8080", "1 3"):
        add(phrase("_all", text))
    for field, text in (("sourceIPAddress", "10.0.4.17"), ("sourceIPAddress", "10.0.4"),
                        ("sourceIPAddress", "0.41"), ("sourceIPAddress", "10"),
                        ("addr", "17 8080"), ("addr", "10.0.4.17"), ("addr", "0.10"),
                        ("note", "1 2 3"), ("note", "1 2"), ("note", "2 3"), ("note", "1"),
                        ("note", "7 8"), ("x", "10.5"), ("x", "10 5"), ("x", "10"),
                        ("v", "1.2.3"), ("v", "2 3"), ("v", "v1")):
        add(phrase(field, text))
    add(term("sourceIPAddress", "17"))
    add(term("note", "2"))
    add(one_of("sourceIPAddress", ["41", "17", "8"]))
    add(wild("sourceIPAddress", "1*"))
    add(wild("addr", "80?0"))
    add(between("sourceIPAddress", gte="10.0.4.17", lte="10.0.4.17"))
    # Mixed case and text outside ASCII.
    for field, text in (("name", "kelvin"), ("name", KELVIN + "elvin"), ("name", "KELVIN scale"),
                        ("name", "scale kelvin"), ("unit", "300k"), ("unit", "300" + KELVIN),
                        ("_all", "300k"), ("_all", "kelvin scale"), ("_all", "kind"),
                        ("city", DOTTED_I + "stanbul"), ("city", "i\u0307stanbul"),
                        ("city", "istanbul"), ("_all", DOTTED_I + "STANBUL"), ("_all", "i\u0307d"),
                        ("note", "caf\u00e9"), ("note", "CAF\u00c9"), ("note", "cafe"),
                        ("note", "d\u00e9j\u00e0 vu"), ("note", "\u00e0\u00e9\u00ee"),
                        ("note", "gr\u00f6\u00dfe"), ("note", "GR\u00d6SSE"),
                        ("note", "stra\u00dfe"), ("note", "strasse stra\u00dfe"),
                        ("note", "\u03c3\u03af\u03c3\u03c5\u03c6\u03bf\u03c2"),
                        ("note", "\u03a3\u038a\u03a3\u03a5\u03a6\u039f\u03a3"),
                        ("note", "\u65e5\u672c\u8a9e"), ("note", "\u30c6\u30ad\u30b9\u30c8"),
                        ("note", "ok done"), ("note", "\u0661\u0662\u0663"),
                        ("note", "4\u096b6"), ("note", "\u0663 \u0664"),
                        ("word", LONG_S + "top"), ("word", "stop"), ("word", DOTLESS_I + "rmak"),
                        ("broken", "bad half"), ("note", "line1 line2"),
                        ("note", "tab quoted"), ("note", "back slash"), ("note", "sep ctl"),
                        ("note", "access denied for user"), ("eventName", "createaccesskey"),
                        ("eventName", "user session start"), ("eventName", "session.start")):
        add(phrase(field, text))
    add(term("name", "kelvin"))
    add(term("name", "KELVIN"))
    add(term("name", "KELVIN", True))
    add(term("name", KELVIN + "ELVIN", True))
    add(term("unit", "300k"))
    add(term("city", "i\u0307stanbul"))
    add(term("city", DOTTED_I + "STANBUL", True))
    add(term("eventName", "GetObject"))
    add(term("eventName", "getobject"))
    add(term("eventName", "GetObject", True))
    add(one_of("eventName", ["getobject", "createaccesskey", "start"]))
    for field, pattern, insensitive in (
            ("name", "kel*", False), ("name", "*vin", False), ("name", "k?lvin", False),
            ("name", "KEL*", False), ("name", "KEL*", True), ("name", "*", False),
            ("unit", "300*", False), ("unit", "*k", False), ("unit", "*K", True),
            ("_all", "kelv*", False), ("_all", "KELV*", True), ("_all", "300?", False),
            ("city", "i*", False), ("city", "i\u0307st*", False), ("city", "*stanbul", False),
            ("city", DOTTED_I + "ST*", True), ("city", "ist*", True),
            ("note", "caf*", False), ("note", "*\u00e9", False), ("note", "gr\u00f6\u00df?", False),
            ("note", "STRA*", True), ("note", "stra?e", False), ("note", "\u65e5*", False),
            ("note", "quot*", False), ("note", "line?", False), ("note", "a*b", False),
            ("note", "*", False), ("note", "?", False), ("note", "den*", False),
            ("note", "DEN*", False), ("note", "DEN*", True), ("broken", "ha*", False),
            ("word", "s*", True), ("word", "S*", True), ("word", LONG_S + "*", False),
            ("word", "*top", True), ("word", "i*", True), ("word", "I*", True),
            ("word", DOTLESS_I + "*", False), ("_all", "s*p", True), ("_all", "st*", True),
            ("word", "st*", True), ("word", "ST?P", True), ("word", "sto*", False),
            ("word", "ir*", True), ("word", "IRM*", True), ("_all", "irm*", True),
            ("word", "irm*", False), ("word", "*rmak", True),
            ("eventName", "get*", False), ("eventName", "Get*", False),
            ("eventName", "GET*", True), ("eventName", "*key", False),
            ("eventName", "s?ssion", False), ("status", "2*", False), ("n", "5*", False),
            ("n", "tr*", False), ("_all", "acc*", False), ("_all", "*0", False),
            ("_all", "1?", False), ("_all", "\\*", False), ("_all", "bon?s", False)):
        add(wild(field, pattern, insensitive))
    # `_type`, `_id` and `_file`: compared as whole values.
    for value in ("aws:cloudtrail", "AWS:CloudTrail", "okta:system", "a:b", "c:d", "*", "", "7",
                  "aws", KELVIN + "ind", "kind", DOTTED_I + "D", LONG_S + "y" + LONG_S + "log"):
        add(term("_type", value))
        add(phrase("_type", value))
    for value in ("aws:cloudtrail", "AWS:CLOUDTRAIL", "kind", "KIND", "i\u0307d", "A:B", "syslog"):
        add(term("_type", value, True))
    add(one_of("_type", ["a:b", "okta:system", "nope"]))
    add(one_of("_type", []))
    for pattern, insensitive in (("aws:*", False), ("*:system", False), ("a?b", False),
                                 ("AWS:*", True), ("aws:*", True), ("\\*", False), ("*", False),
                                 ("k*", True), ("K*", True), (KELVIN + "*", False), ("*d", True),
                                 ("i*", True), ("s*", True), ("S*g", True), ("?", False),
                                 ("*:*", False), ("", False)):
        add(wild("_type", pattern, insensitive))
    add(exists("_type"))
    add(between("_type", gte="b"))
    add(between("_type", gte="a", lt="b"))
    add(between("_type", gte="A", lte="Z"))
    for value in ("plain", "PLAIN", "id-1", "id-2", "seq", KELVIN + "-id", "k-id", "nope", ""):
        add(term("_id", value))
        add(phrase("_id", value))
    add(term("_id", "PLAIN", True))
    add(term("_id", "K-ID", True))
    add(one_of("_id", ["plain", "seq", "id-2", "nope"]))
    for pattern, insensitive in (("num-*", False), ("*-2", False), ("plain?2", False),
                                 ("NUM-*", False), ("NUM-*", True), ("k*", True),
                                 ("*id*", False), ("date-l*", False), ("*", False)):
        add(wild("_id", pattern, insensitive))
    add(phrase("_id.sub", "nested id"))
    add(exists("_id.sub"))
    for value in ("logs/2026/12/20/a.json.gz", "Logs/Archive/A.JSON", "logs/archive/a.json",
                  "one.log", "two.log", KELVIN + "ELVIN.log", "kelvin.log", DOTTED_I + "ndex.log",
                  "dir\\name \"q\".log", "what?*.txt", "a.json.gz"):
        add(term("_file", value))
        add(phrase("_file", value))
    for value in ("LOGS/ARCHIVE/A.JSON", "kelvin.log", "KELVIN.LOG", "i\u0307ndex.log",
                  DOTTED_I + "NDEX.LOG", "ONE.LOG"):
        add(term("_file", value, True))
    add(one_of("_file", ["one.log", "logs/2026/12/20/b.json.gz", "nope"]))
    for pattern, insensitive in (("logs/*/a.json.gz", False), ("*.gz", False), ("LOGS/*", True),
                                 ("Logs/*", False), ("logs/*", False), ("*.LOG", True),
                                 ("kelvin*", True), (KELVIN + "ELVIN*", False), ("KELVIN*", False),
                                 ("i\u0307ndex*", True), (DOTTED_I + "NDEX*", True),
                                 ("dir\\\\name*", False), ("*\"q\"*", False),
                                 ("what\\?\\*.txt", False), ("what??.txt", False),
                                 ("what*", False), ("*o.log", False), ("*/12/??/?.json.gz", False)):
        add(wild("_file", pattern, insensitive))
    # Keys with dots, empty keys, keys that start with U+0000.
    for field, text in (("a.b", "1"), ("a.b", "2"), ("a.b.c", "deep"), ("labels.env", "prod"),
                        ("labels.env", "dev"), ("x.", "under empty"), ("y..z", "deeper"),
                        ("inner", "via empty"), ("_all", "ignored words"), ("_all", "lost"),
                        ("_all", "under empty"), ("\x00x", "hidden name"), ("\x00", "bare nul"),
                        ("\x00\x00f", "twice"), ("\x00l", "3"), ("\x00g", "nul path"),
                        ("_all", "hidden name"), ("_all", "nul path"), ("plain", "p"),
                        ("key with space", "v1"), ("\u043a\u043b\u044e\u0447", "v2"),
                        ("a-b", "v3"), ("UPPER", "v4"), ("upper", "v4"),
                        ("well.down.down.down.down.down.down.down.down.down.down.down.down.leaf",
                         "bottom of the well"), ("_all", "bottom of the well")):
        add(phrase(field, text))
    for path in ("a", "a.b", "a.b.c", "labels", "x", "x.", "y", "y.", "y..z", "inner", "\x00x",
                 "\x00", "\x00\x00f", "\x00f", "UPPER", "upper", "well", "well.down", "b", "c",
                 "d", "e", "f", "f.g", "status", "readOnly", "userIdentity", "userIdentity.arn",
                 "nope", "n", "flag"):
        add(exists(path))
    add(between("a.b", gte=2))
    add(term("\x00l", 3))
    # Arrays of objects.
    for field, text in (("resources.ARN", "bucket a"),
                        ("resources.ARN", "arn:aws:s3:::bucket-b/key"),
                        ("resources.ARN", "a arn"), ("resources.type", "AWS::S3::Object"),
                        ("resources.type", "s3 bucket"), ("resources.tags.v", "sec"),
                        ("resources.tags.v", "prod"), ("resources.tags.k", "env team"),
                        ("matrix", "4"), ("tags", "prod"), ("tags", "pci")):
        add(phrase(field, text))
    for path in ("resources", "resources.tags", "resources.tags.k", "matrix", "resources.ARN.x"):
        add(exists(path))
    add(between("matrix", gte=5))
    add(between("matrix", gt=5))
    add(wild("resources.ARN", "bucket*"))
    add(wild("resources.type", "s3"))
    add(one_of("resources.tags.v", ["ops", "nope"]))
    # Clauses put together.
    add({"bool": {}})
    add({"bool": {"must": exists("n")}})
    add({"bool": {"must": [exists("n")], "must_not": [term("n", "5")]}})
    add({"bool": {"must": [{"match_all": {}}], "must_not": [exists("n"), exists("note")]}})
    add({"bool": {"filter": [exists("note")], "should": [phrase("note", "1 2 3")]}})
    add({"bool": {"should": [phrase("note", "1 2 3"), term("n", "5"), wild("_id", "ip-*")]}})
    add({"bool": {"should": [exists("n"), exists("z"), term("n", "0")], "minimum_should_match": 2}})
    add({"bool": {"should": [exists("n"), exists("z"), term("n", "0")], "minimum_should_match": 3}})
    add({"bool": {"should": [exists("n"), exists("z")], "minimum_should_match": 3}})
    add({"bool": {"should": [exists("n"), exists("z")], "minimum_should_match": 0}})
    add({"bool": {"must": [exists("note")], "should": [term("n", "5")], "minimum_should_match": 1}})
    add({"bool": {"should": [], "minimum_should_match": 1}})
    add({"bool": {"must": [phrase("_all", "10.0.4.17")],
                  "must_not": [term("_type", "aws:cloudtrail")]}})
    add({"bool": {"must": [phrase("_all", "10.0.4.17"), phrase("_all", "8080")]}})
    add({"bool": {"filter": [term("_type", "aws:cloudtrail"), between("status", gte=200, lt=300)]}})
    add({"bool": {"should": [term("_type", "okta:system"), term("_id", "seq"),
                             {"bool": {"must": [exists("when")],
                                       "must_not": [phrase("when", "2026-12-20T04:30:00Z")]}}]}})
    add({"bool": {"must": [{"bool": {"should": [phrase("_all", "kelvin"), phrase("_all", "seq")]}},
                           between("_time", gte="2026-12-20T10:00:00Z")],
                  "must_not": {"bool": {"must": [term("_id", "kelvin")]}}}})
    add({"bool": {"must": [between("_time", gte=stamp(5000), lt=stamp(15000))],
                  "filter": [between("_time", gt=stamp(7000))]}})
    add({"bool": {"filter": [{"match_all": {}}, between("_time", lte=stamp(3500))]}})
    add({"bool": {"should": [between("_time", lt=stamp(2000)),
                             between("_time", gte=stamp(24000))]}})
    add({"bool": {"must": [phrase("_all", "nothing has this")], "should": [exists("n")]}})
    add({"bool": {"must": [one_of("n", ["5", "100"])], "must_not": [between("n", gte=6)]}})
    return queries


TRICKY_QUERIES = _tricky_queries()

#: Bodies both engines refuse, with the same status.
REFUSED = [
    {"query": {"fuzzy": {"note": "x"}}},
    {"query": {"term": {"a": "1", "b": "2"}}},
    {"query": exists("_all")},
    {"query": exists("_id")},
    {"query": between("_id", gte="a")},
    {"query": between("_all", gte="a")},
    {"query": between("n", gte=1, lt="9")},
    {"query": between("n", gte=True)},
    {"query": between("n", around=3)},
    {"query": between("_time", gte="soon")},
    {"query": between("_time", gte=5)},
    {"query": between("note", gte="x" * 255)},
    {"query": phrase("_time", "2026-12-20T10:00:00Z")},
    {"query": term("_time", "2026")},
    {"query": wild("_ingest_time", "2026*")},
    {"query": phrase("n", 5)},
    {"query": term("n", True)},
    {"query": term("n", {"value": "5", "boost": 2})},
    {"query": one_of("n", "5")},
    {"query": wild("n", 5)},
    {"query": term("", "x")},
    {"query": {"bool": {"must_not": [exists("n")]}}},
    {"query": {"bool": {"must": [exists("n")], "minimum_should_match": -1}}},
    {"query": {"bool": {"must": "n"}}},
    {"query": {"bool": {"mustnt": []}}},
    {"query": {"match_all": {"boost": 1}}},
    {"query": {"match_all": {}}, "size": 10001},
    {"query": {"match_all": {}}, "size": -1},
    {"query": {"match_all": {}}, "size": True},
    {"query": {"match_all": {}}, "from": 10},
    {"query": {"match_all": {}}, "track_total_hits": 100},
    {"query": {"match_all": {}}, "sort": [{"_id": "asc"}]},
    {"query": {"match_all": {}}, "sort": [{"_time": "up"}]},
    {"query": {"match_all": {}}, "sort": [{"_time": "asc"}, {"_shard_doc": "asc"}, {"n": "asc"}]},
    {"query": {"match_all": {}}, "search_after": [1]},
    {"query": {"match_all": {}}, "sort": [{"_time": "asc"}], "search_after": ["1"]},
    {"query": {"match_all": {}}, "sort": [{"_time": "asc"}], "search_after": [1, "x:1"]},
    {"query": {"match_all": {}}, "sort": [{"_time": "asc"}, {"_shard_doc": "asc"}],
     "search_after": [1, "nothing"]},
    {"query": {"match_all": {}}, "sort": [{"_time": "asc"}, {"_shard_doc": "asc"}],
     "search_after": [1, "t:zz"]},
    {"aggs": {"a": {"terms": {"field": "n"}}}, "aggregations": {"b": {"terms": {"field": "n"}}}},
    {"aggs": {"a": {"terms": {"field": "_all"}}}},
    {"aggs": {"a": {"terms": {"field": "_id"}}}},
    {"aggs": {"a": {"terms": {"field": "n", "size": 0}}}},
    {"aggs": {"a": {"terms": {"field": "n", "order": {"_term": "asc"}}}}},
    {"aggs": {"a": {"date_histogram": {"field": "n", "fixed_interval": "1m"}}}},
    {"aggs": {"a": {"date_histogram": {"field": "_time", "fixed_interval": "0s"}}}},
    {"aggs": {"a": {"date_histogram": {"field": "_time", "fixed_interval": "1w"}}}},
    {"aggs": {"a": {"date_histogram": {"field": "_time"}}}},
    {"aggs": {"a": {"sum": {"field": "_time"}}}},
    {"aggs": {"a": {"avg": {"field": "_type"}}}},
    {"aggs": {"a": {"cardinality": {"field": "_time"}}}},
    {"aggs": {"a": {"percentiles": {"field": "n", "percents": [101]}}}},
    {"aggs": {"a": {"min": {"field": "n"}, "aggs": {"b": {"max": {"field": "n"}}}}}},
    {"aggs": {"a": {"median": {"field": "n"}}}},
    {"aggs": {"a": {"date_histogram": {"field": "_time", "fixed_interval": "1ms"}}}},
    {"aggs": {"a": {"terms": {"field": "note", "size": 50}, "aggs": {
        "b": {"date_histogram": {"field": "_time", "fixed_interval": "1ms"}}}}}},
]


# --------------------------------------------------------------------------- fixtures


@pytest.fixture(params=FLAVORS)
def flavor(request):
    return request.param


@pytest.fixture()
def engine(tmp_path, flavor):
    """An engine on an empty folder."""
    return open_chunk_engine(tmp_path / "chunks", flavor)


class Corpus(object):
    """The seeded events of the query tests in both engines: the index `corpus` holds all
    of them, the index `part` the first `PART`."""

    SIZE = 500
    #: Five `ingest` calls: five segments, twelve chunks.
    CALLS = (130, 90, 110, 70, 100)
    PART = 170
    PART_CALLS = (100, 70)

    def __init__(self):
        self.events = make_corpus(self.SIZE)
        self.fake = FakeEngine()
        for name, events in (("corpus", self.events), ("part", self.events[:self.PART])):
            self.fake.create_index(name)
            self.fake.ingest(name, events)
        self.chunk = None
        self._queries = {}

    def queries(self, index, nodes, shapes=PROFILE_SHAPES):
        """The engine queries of some filters, compiled for each profile shape with the
        field kinds of the index; each distinct query once."""
        kinds = self.fake.field_types([index])
        found = {}
        for node in nodes:
            for shape in shapes:
                query = compile_engine_filter(node, PROFILES[shape], kinds).es_query
                found.setdefault(canon(query), query)
        return list(found.values())

    def random_queries(self):
        if "random" not in self._queries:
            self._queries["random"] = self.queries(
                "corpus", random_filters(self.events, count=150, seed=7))
        return self._queries["random"]

    def fraction_queries(self):
        """Every comparison in the shape of one profile, and every fifth in all four."""
        if "fraction" not in self._queries:
            nodes = fraction_filters()
            found = {}
            for query in self.queries("part", nodes, ("full",)) + self.queries("part", nodes[::5]):
                found.setdefault(canon(query), query)
            self._queries["fraction"] = list(found.values())
        return self._queries["fraction"]


_SHARED = []


def shared_corpus():
    """The one `Corpus` of a test run; test_chunk_parts.py reads it too."""
    if not _SHARED:
        _SHARED.append(Corpus())
    return _SHARED[0]


@pytest.fixture(scope="module")
def corpus_reference():
    return shared_corpus()


@pytest.fixture(scope="module", params=FLAVORS)
def corpus(request, tmp_path_factory, corpus_reference):
    """The corpus in a chunk engine. The tests that use this only read."""
    chunk = open_chunk_engine(tmp_path_factory.mktemp("corpus-" + request.param), request.param)
    chunk.create_index("corpus")
    load(chunk, "corpus", corpus_reference.events, Corpus.CALLS)
    chunk.create_index("part")
    load(chunk, "part", corpus_reference.events[:Corpus.PART], Corpus.PART_CALLS)
    assert chunk.describe("corpus")["num_published_splits"] >= 5
    assert chunk.storage("corpus")["chunk_count"] >= 10, "the corpus must fill several chunks"
    corpus_reference.chunk = chunk
    return corpus_reference


@pytest.fixture(scope="module", params=FLAVORS)
def tricky(request, tmp_path_factory):
    """`(fake, chunk engine)` with the tricky events. The tests that use this only read."""
    fake, chunk = pair_of(tmp_path_factory.mktemp("tricky-" + request.param), request.param,
                          TRICKY_EVENTS, TRICKY_CALLS, chunk_rows=TRICKY_ROWS)
    assert chunk.describe("t")["num_published_splits"] == len(TRICKY_CALLS)
    assert chunk.storage("t")["chunk_count"] >= 12
    return fake, chunk


def ids_differ(fake, chunk, index, query, order=None):
    """Like `compare`, for an index whose events all have an `_id` of their own: only
    the ids, the times and the number of hits are compared, which is much faster."""
    body = {"query": query, "size": 10000, "track_total_hits": True}
    if order is not None:
        body["sort"] = [{"_time": order}]
    want, got = answer(fake, [index], body), answer(chunk, [index], body)
    if isinstance(want, tuple) or isinstance(got, tuple):
        return None if want == got else "the chunk engine answers %s, the fake %s" % (
            show(got), show(want))
    mine = [hit["_source"]["_id"] for hit in got["hits"]["hits"]]
    theirs = [hit["_source"]["_id"] for hit in want["hits"]["hits"]]
    if got["hits"]["total"] != want["hits"]["total"] or sorted(mine) != sorted(theirs):
        return "%r, the fake says %r; missing %s, not expected %s" % (
            got["hits"]["total"], want["hits"]["total"],
            show(sorted(set(theirs) - set(mine)), 200), show(sorted(set(mine) - set(theirs)), 200))
    if order is not None and [hit["sort"] for hit in got["hits"]["hits"]] \
            != [hit["sort"] for hit in want["hits"]["hits"]]:
        return "the hits are not in the fake's order of time"
    return None


def assert_same_ids(fake, chunk, index, queries):
    failed = []
    for number, query in enumerate(queries):
        problem = ids_differ(fake, chunk, index, query, (None, "desc", "asc")[number % 3])
        if problem:
            failed.append("query: %s\n  %s"
                          % (show(json.dumps(query, sort_keys=True), 900), problem))
    assert not failed, "%d of %d queries differ:\n\n%s" % (
        len(failed), len(queries), "\n\n".join(failed[:4]))


# --------------------------------------------------------------------------- 1. the corpus


def test_every_event_comes_back_as_the_fake_stores_it(corpus):
    body = {"query": {"match_all": {}}, "size": 10000, "track_total_hits": True,
            "sort": [{"_time": "asc"}, {"_shard_doc": "asc"}]}
    assert not compare(corpus.fake, corpus.chunk, body, ["corpus"])
    assert not compare(corpus.fake, corpus.chunk, {"size": 10000}, ["corpus"])


def test_random_filters_find_the_events_the_fake_finds(corpus):
    queries = corpus.random_queries()
    assert len(queries) >= 250, "the four profile shapes must give different queries"
    assert_same_ids(corpus.fake, corpus.chunk, "corpus", queries)


def test_comparisons_with_fractions_find_the_events_the_fake_finds(corpus):
    queries = corpus.fraction_queries()
    assert len(queries) >= 700
    assert_same_ids(corpus.fake, corpus.chunk, "part", queries)


def test_two_indexes_are_searched_as_one(corpus):
    bodies = [{"query": query, "size": 10000, "track_total_hits": True,
               "sort": [{"_time": "desc"}, {"_shard_doc": "desc"}]}
              for query in corpus.random_queries()[::40]]
    bodies.append({"size": 0, "aggs": {"by": {"terms": {"field": "_type"}}}})
    bodies.append({"size": 7, "sort": [{"_time": "asc"}], "query": exists("status")})
    compare_many(corpus.fake, corpus.chunk, bodies, ["corpus", "part"])
    compare_many(corpus.fake, corpus.chunk, bodies[:3], ["part", "corpus"])
    # An index named twice is searched twice.
    compare_many(corpus.fake, corpus.chunk, bodies[:2] + bodies[-2:], ["part", "part"])


def test_the_default_chunk_size_gives_the_same_answers(tmp_path, flavor, corpus_reference):
    chunk = open_chunk_engine(tmp_path, flavor, chunk_rows=None)
    assert chunk.chunk_rows == maintain.CHUNK_ROWS == 8000
    chunk.create_index("corpus")
    load(chunk, "corpus", corpus_reference.events, (200, 300))
    assert chunk.storage("corpus")["chunk_count"] == 2
    assert_same_ids(corpus_reference.fake, chunk, "corpus",
                    corpus_reference.random_queries()[::8])


def test_a_chunk_is_cut_at_the_default_size(tmp_path, flavor):
    events = [{"_time": stamp(number * 20), "_id": "d%05d" % number, "n": number,
               "tag": "t%d" % (number % 7), "ip": "10.0.%d.%d" % (number // 250, number % 250)}
              for number in range(8200)]
    fake, chunk = pair_of(tmp_path, flavor, events, chunk_rows=None)
    assert chunk.storage("t")["chunk_count"] == 2 and chunk.storage("t")["events"] == 8200
    edge = events[8000]["_time"]
    compare_many(fake, chunk, [
        {"query": term("_id", "d08100"), "track_total_hits": True},
        {"query": phrase("ip", "10.0.32.150"), "track_total_hits": True},
        {"query": phrase("tag", "t3"), "size": 5, "sort": [{"_time": "desc"}]},
        {"query": between("_time", gte=events[7990]["_time"], lt=events[8010]["_time"]),
         "size": 100, "sort": [{"_time": "asc"}], "track_total_hits": True},
        {"query": between("_time", gte=edge), "size": 0},
        {"query": between("_time", lt=edge), "size": 0,
         "aggs": {"tags": {"terms": {"field": "tag"}}, "top": {"max": {"field": "n"}}}},
        {"size": 0},
    ])


def test_a_chunk_is_also_cut_at_a_size_in_bytes(tmp_path, flavor, corpus_reference):
    events = corpus_reference.events[:120]
    chunk = open_chunk_engine(tmp_path, flavor, chunk_rows=1000, chunk_bytes=3000)
    assert chunk.chunk_bytes == 3000
    chunk.create_index("corpus")
    load(chunk, "corpus", events, (70, 50))
    assert chunk.storage("corpus")["chunk_count"] > 6, "120 events of some 400 bytes each"
    fake = FakeEngine()
    fake.create_index("corpus")
    fake.ingest("corpus", events)
    assert_same_ids(fake, chunk, "corpus", corpus_reference.random_queries()[::10])
    assert pickle.loads(pickle.dumps(chunk)).chunk_bytes == 3000
    assert open_chunk_engine(tmp_path, flavor).chunk_bytes == maintain.CHUNK_BYTES


# --------------------------------------------------------------------------- 2. tricky events


@pytest.mark.parametrize("query", TRICKY_QUERIES,
                         ids=[slug(number, query) for number, query in enumerate(TRICKY_QUERIES)])
def test_a_tricky_query_finds_what_the_fake_finds(tricky, query):
    fake, chunk = tricky
    problems = []
    for more in ({"size": 1000, "track_total_hits": True},
                 {"size": 1000, "track_total_hits": True,
                  "sort": [{"_time": "desc"}, {"_shard_doc": "desc"}]},
                 {"size": 2, "sort": [{"_time": "asc"}]},
                 {"size": 0}):
        body = dict(more, query=query)
        problems.extend("%s: %s" % (sorted(more.items()), problem)
                        for problem in compare(fake, chunk, body))
    assert not problems, "query %s\n%s" % (json.dumps(query), "\n".join(problems))


@pytest.mark.parametrize("body", REFUSED,
                         ids=[slug(number, body) for number, body in enumerate(REFUSED)])
def test_a_body_the_fake_refuses_is_refused_with_the_same_status(tricky, body):
    fake, chunk = tricky
    want = answer(fake, ["t"], body)
    assert isinstance(want, tuple) and want[1] in (400, 500), "the fake accepts %r" % (body,)
    with pytest.raises(EngineError) as caught:
        chunk.search(["t"], body)
    assert caught.value.status == want[1]
    assert str(caught.value).replace("chunk engine:", "fake engine:", 1) == want[2]
    assert "fake engine" not in str(caught.value)


def test_the_tricky_events_come_back_as_the_fake_stores_them(tricky):
    fake, chunk = tricky
    body = {"size": 1000, "track_total_hits": True, "sort": [{"_time": "asc"}]}
    assert not compare(fake, chunk, body)
    found = chunk.search(["t"], body)["hits"]["hits"]
    assert len(found) == len(TRICKY_EVENTS)
    for hit in found:
        assert "_all" not in hit["_source"]
        assert hit["_index"] == INDEX_PREFIX + "t" and hit["_score"] is None


TRICKY_AGGS = [
    {"dates": {"terms": {"field": "when", "size": 50}}},
    {"dates": {"terms": {"field": "when", "size": 3, "order": {"_key": "desc"}}}},
    {"types": {"terms": {"field": "_type", "size": 50, "order": {"_key": "asc"}}}},
    {"tags": {"terms": {"field": "tags"}}, "arns": {"terms": {"field": "resources.ARN"}}},
    {"blobs": {"terms": {"field": "blob", "size": 50}},
     "distinct": {"cardinality": {"field": "blob"}}},
    {"flags": {"terms": {"field": "readOnly"}}, "other": {"terms": {"field": "flag"}}},
    {"notes": {"terms": {"field": "note", "size": 100, "order": {"_key": "asc"}}}},
    {"dotted": {"terms": {"field": "a.b"}}, "nul": {"terms": {"field": "\x00x"}},
     "under": {"terms": {"field": "x."}}, "matrix": {"stats": {"field": "matrix"}}},
    {"distinct": {"cardinality": {"field": "n"}}, "types": {"cardinality": {"field": "_type"}}},
    {"numbers": {"stats": {"field": "status"}}, "latency": {"avg": {"field": "latency"}},
     "matrix": {"percentiles": {"field": "matrix", "percents": [0, 50, 100]}}},
    {"ingested": {"date_histogram": {"field": "_ingest_time", "fixed_interval": "30s"}},
     "first": {"min": {"field": "_ingest_time"}}, "span": {"stats": {"field": "_ingest_time"}}},
    {"when": {"date_histogram": {"field": "_time", "fixed_interval": "1s"},
              "aggs": {"types": {"terms": {"field": "_type"}}}}},
    {"span": {"stats": {"field": "_time"}}, "first": {"min": {"field": "_time"}},
     "last": {"max": {"field": "_time"}}},
    {"days": {"date_histogram": {"field": "_time", "fixed_interval": "1d"}},
     "seconds": {"date_histogram": {"field": "_time", "fixed_interval": "5s"}}},
]


@pytest.mark.parametrize("aggs", TRICKY_AGGS,
                         ids=[slug(number, aggs) for number, aggs in enumerate(TRICKY_AGGS)])
def test_aggregations_over_the_tricky_events_are_the_fake_s(tricky, aggs):
    fake, chunk = tricky
    compare_many(fake, chunk, [
        {"size": 0, "aggs": aggs},
        {"size": 3, "aggs": aggs, "sort": [{"_time": "desc"}], "query": exists("note")},
        {"size": 0, "aggregations": aggs,
         "query": between("_time", gte=stamp(4000), lt=stamp(16000))},
    ])


def test_the_tricky_events_are_found_after_merges_and_a_deletion(tmp_path, flavor, monkeypatch):
    """A merge joins small chunks and a deletion writes a chunk again. The rows of such a
    chunk are kept with a note of which events they are; none of that may show in an
    answer."""
    monkeypatch.setattr(maintain, "CHUNK_ROWS", 20)
    monkeypatch.setattr(maintain, "SMALL_CHUNK", 10)
    fake, chunk = pair_of(tmp_path, flavor, TRICKY_EVENTS, TRICKY_CALLS, chunk_rows=TRICKY_ROWS)
    before = chunk.storage("t")["chunk_count"]

    def check(step):
        bodies = [{"query": query, "size": 1000, "track_total_hits": True,
                   "sort": [{"_time": "desc"}, {"_shard_doc": "desc"}]}
                  for query in TRICKY_QUERIES[::step]]
        bodies.extend({"size": 0, "aggs": aggs} for aggs in TRICKY_AGGS)
        bodies.append({"size": 1000, "track_total_hits": True, "sort": [{"_time": "asc"}]})
        compare_many(fake, chunk, bodies)
        assert not kinds_cover(chunk.field_types(["t"]), fake.field_types(["t"]))

    assert chunk.compact("t") >= 1
    merged = chunk.storage("t")
    assert merged["events"] == len(TRICKY_EVENTS) and 3 <= merged["chunk_count"] < before
    check(3)
    text = 'n:[0 TO 10] OR status:*'
    removed = fake.count_delete_query("t", text)
    assert removed >= 5 and chunk.count_delete_query("t", text) == removed
    fake.delete_matching("t", text)
    assert fake.mature("t") == removed
    chunk.delete_matching("t", text)
    assert chunk.describe("t")["num_published_docs"] == len(TRICKY_EVENTS) - removed
    check(4)
    chunk.compact("t")
    assert chunk.describe("t")["num_published_docs"] == len(TRICKY_EVENTS) - removed
    check(7)


# --------------------------------------------------------------------------- 3. aggregations

OKTA = term("_type", "okta:system")
NOTHING = phrase("_all", "no event says this")
NOTHING_AFTER_READING = {"bool": {"must": [exists("status")], "must_not": [exists("eventName")]}}
CORPUS_AGGS = [
    # terms: sizes, both orders, by count and by key
    ({"by": {"terms": {"field": "eventName"}}}, None),
    ({"by": {"terms": {"field": "eventName", "size": 1}}}, None),
    ({"by": {"terms": {"field": "eventName", "size": 3}}}, OKTA),
    ({"by": {"terms": {"field": "eventName", "size": 50}}}, None),
    ({"by": {"terms": {"field": "eventName", "size": 4, "order": {"_count": "asc"}}}}, None),
    ({"by": {"terms": {"field": "eventName", "size": 4, "order": {"_count": "desc"}}}}, None),
    ({"by": {"terms": {"field": "eventName", "size": 4, "order": {"_key": "asc"}}}}, None),
    ({"by": {"terms": {"field": "eventName", "size": 4, "order": {"_key": "desc"}}}}, None),
    ({"by": {"terms": {"field": "_type", "order": {"_key": "desc"}}}}, None),
    ({"by": {"terms": {"field": "status", "size": 20, "order": {"_key": "asc"}}}}, None),
    ({"by": {"terms": {"field": "latency", "size": 3, "order": {"_count": "asc"}}}}, None),
    ({"by": {"terms": {"field": "readOnly"}}}, None),
    ({"by": {"terms": {"field": "mixed", "size": 20}}}, None),
    ({"by": {"terms": {"field": "tags", "size": 20}}}, None),
    ({"by": {"terms": {"field": "resources.type"}}}, None),
    ({"by": {"terms": {"field": "sourceIPAddress", "size": 5}}}, None),
    ({"by": {"terms": {"field": "blob"}}}, None),
    ({"by": {"terms": {"field": "no.such.field"}}}, None),
    ({"by": {"terms": {"field": "labels.env"}},
      "also": {"terms": {"field": "client.ipAddress", "size": 2}}}, None),
    # terms in terms
    ({"by": {"terms": {"field": "_type"},
             "aggs": {"names": {"terms": {"field": "eventName", "size": 3}}}}}, None),
    ({"by": {"terms": {"field": "_type", "size": 2},
             "aggs": {"names": {"terms": {"field": "eventName", "size": 2,
                                          "order": {"_key": "asc"}},
                                "aggs": {"codes": {"terms": {"field": "status"}},
                                         "bytes": {"sum": {"field": "bytes"}}}}}}},
     exists("status")),
    # date_histogram alone, with sub-aggregations, and two widths in one body
    ({"over": {"date_histogram": {"field": "_time", "fixed_interval": "1m"}}}, None),
    ({"over": {"date_histogram": {"field": "_time", "fixed_interval": "5m"}}}, OKTA),
    ({"over": {"date_histogram": {"field": "_time", "fixed_interval": "30s"}}}, None),
    ({"over": {"date_histogram": {"field": "_time", "fixed_interval": "250ms"}}},
     between("_time", lt=stamp(60000))),
    ({"over": {"date_histogram": {"field": "_time", "fixed_interval": "1h"}}}, None),
    ({"over": {"date_histogram": {"field": "_time", "fixed_interval": "1d"}}}, None),
    ({"over": {"date_histogram": {"field": "_time", "fixed_interval": "2m"},
               "aggs": {"names": {"terms": {"field": "eventName", "size": 2}},
                        "low": {"min": {"field": "bytes"}}, "high": {"max": {"field": "bytes"}},
                        "mean": {"avg": {"field": "latency"}},
                        "users": {"cardinality": {"field": "userIdentity.userName"}}}}}, None),
    ({"over": {"date_histogram": {"field": "_time", "fixed_interval": "3m"},
               "aggs": {"first": {"min": {"field": "_time"}},
                        "last": {"max": {"field": "_time"}}}}}, None),
    ({"minutes": {"date_histogram": {"field": "_time", "fixed_interval": "1m"}},
      "five": {"date_histogram": {"field": "_time", "fixed_interval": "5m"}}}, None),
    ({"minutes": {"date_histogram": {"field": "_time", "fixed_interval": "60s"}},
      "again": {"date_histogram": {"field": "_time", "fixed_interval": "1m"},
                "aggs": {"types": {"terms": {"field": "_type"}}}}}, None),
    ({"five": {"date_histogram": {"field": "_time", "fixed_interval": "5m"},
               "aggs": {"minutes": {"date_histogram": {"field": "_time",
                                                       "fixed_interval": "1m"}}}}}, OKTA),
    ({"by": {"terms": {"field": "_type"},
             "aggs": {"over": {"date_histogram": {"field": "_time", "fixed_interval": "4m"},
                               "aggs": {"bytes": {"stats": {"field": "bytes"}}}}}}}, None),
    # numbers
    ({"low": {"min": {"field": "bytes"}}, "high": {"max": {"field": "bytes"}},
      "total": {"sum": {"field": "bytes"}}, "mean": {"avg": {"field": "bytes"}},
      "all": {"stats": {"field": "bytes"}}}, None),
    ({"low": {"min": {"field": "latency"}}, "high": {"max": {"field": "latency"}},
      "total": {"sum": {"field": "latency"}}, "mean": {"avg": {"field": "latency"}},
      "all": {"stats": {"field": "latency"}}}, OKTA),
    ({"delta": {"stats": {"field": "delta"}}, "status": {"stats": {"field": "status"}},
      "mixed": {"stats": {"field": "mixed"}}, "none": {"stats": {"field": "no.such.field"}},
      "text": {"sum": {"field": "eventName"}}, "missing": {"avg": {"field": "no.such.field"}}},
     None),
    # `_time`
    ({"first": {"min": {"field": "_time"}}, "last": {"max": {"field": "_time"}},
      "span": {"stats": {"field": "_time"}}}, None),
    ({"first": {"min": {"field": "_time"}}}, OKTA),
    ({"last": {"max": {"field": "_time"}},
      "over": {"date_histogram": {"field": "_time", "fixed_interval": "10m"}}}, None),
    # cardinality and percentiles
    ({"names": {"cardinality": {"field": "eventName"}},
      "types": {"cardinality": {"field": "_type"}},
      "ips": {"cardinality": {"field": "sourceIPAddress"}},
      "codes": {"cardinality": {"field": "status"}},
      "speeds": {"cardinality": {"field": "latency"}},
      "none": {"cardinality": {"field": "nope"}}}, None),
    ({"bytes": {"percentiles": {"field": "bytes"}}}, None),
    ({"bytes": {"percentiles": {"field": "bytes", "percents": [0, 10, 50, 99.9, 100]}},
      "speed": {"percentiles": {"field": "latency", "percents": [50]}},
      "none": {"percentiles": {"field": "nope"}}}, OKTA),
    # no matches at all
    ({"by": {"terms": {"field": "eventName"}},
      "over": {"date_histogram": {"field": "_time", "fixed_interval": "1m"}},
      "all": {"stats": {"field": "bytes"}}, "first": {"min": {"field": "_time"}},
      "names": {"cardinality": {"field": "eventName"}},
      "bytes": {"percentiles": {"field": "bytes"}}}, NOTHING),
    ({"by": {"terms": {"field": "eventName"}, "aggs": {"all": {"stats": {"field": "bytes"}}}},
      "over": {"date_histogram": {"field": "_time", "fixed_interval": "1m"}}},
     NOTHING_AFTER_READING),
]


@pytest.mark.parametrize("aggs, query", CORPUS_AGGS,
                         ids=[slug(number, aggs) for number, (aggs, _) in enumerate(CORPUS_AGGS)])
def test_aggregations_are_the_fake_s(corpus, aggs, query):
    body = {"size": 0, "aggs": aggs}
    if query is not None:
        body["query"] = query
    start = millis(corpus.events[120]["_time"]) // 1000
    end = millis(corpus.events[380]["_time"]) // 1000
    assert not compare(corpus.fake, corpus.chunk, body, ["corpus"])
    assert not compare(corpus.fake, corpus.chunk, body, ["corpus"], start, end)
    # Together with hits: the page and the aggregations come from one reading.
    for more in ({"size": 5, "sort": [{"_time": "desc"}, {"_shard_doc": "desc"}]},
                 {"size": 3, "sort": [{"_time": "asc"}], "track_total_hits": True},
                 {"size": 4}):
        assert not compare(corpus.fake, corpus.chunk, dict(body, **more), ["corpus"])


def test_too_many_buckets_are_refused_like_the_fake_refuses_them(corpus):
    for aggs in (
            {"over": {"date_histogram": {"field": "_time", "fixed_interval": "1ms"}}},
            {"over": {"date_histogram": {"field": "_time", "fixed_interval": "5ms"},
                      "aggs": {"by": {"terms": {"field": "eventName"}}}}},
            {"by": {"terms": {"field": "_type"}, "aggs": {
                "over": {"date_histogram": {"field": "_time", "fixed_interval": "40ms"}}}}}):
        body = {"size": 0, "aggs": aggs}
        want = answer(corpus.fake, ["corpus"], body)
        assert isinstance(want, tuple) and want[1] == 400 and "bucket limit" in want[2]
        with pytest.raises(EngineError) as caught:
            corpus.chunk.search(["corpus"], body)
        assert caught.value.status == 400
        assert str(caught.value) == want[2].replace("fake engine:", "chunk engine:", 1)
    # Just under the limit it is answered.
    under = {"size": 0, "query": between("_time", lt=stamp(60000)),
             "aggs": {"over": {"date_histogram": {"field": "_time", "fixed_interval": "1ms"}}}}
    assert not compare(corpus.fake, corpus.chunk, under, ["corpus"])


def test_a_number_written_as_integer_and_as_float_is_one_bucket_with_the_fake_s_key(tmp_path,
                                                                                    flavor):
    """The older event holds 200, the newer ones 200.0. Both engines put them in one
    bucket; the fake names it after the event that was ingested first."""
    events = [{"_time": stamp(1000), "_id": "a", "n": 200},
              {"_time": stamp(2000), "_id": "b", "n": 200.0},
              {"_time": stamp(3000), "_id": "c", "n": 200.0}]
    fake, chunk = pair_of(tmp_path, flavor, events, chunk_rows=1)
    assert not compare(fake, chunk, {"size": 0, "aggs": {"by": {"terms": {"field": "n"}}}})


def test_a_sum_of_fractions_is_the_fake_s_sum(tmp_path, flavor):
    """0.1 + 0.2 + 0.3 depends on the order of the additions in its last digit."""
    events = [{"_time": stamp(1000), "_id": "a", "x": 0.1},
              {"_time": stamp(2000), "_id": "b", "x": 0.2},
              {"_time": stamp(3000), "_id": "c", "x": 0.3}]
    fake, chunk = pair_of(tmp_path, flavor, events, chunk_rows=1)
    body = {"size": 0, "aggs": {"total": {"sum": {"field": "x"}},
                                "all": {"stats": {"field": "x"}},
                                "mean": {"avg": {"field": "x"}}}}
    assert not compare(fake, chunk, body)


def test_aggregations_read_events_in_the_order_they_came_in(tmp_path, flavor):
    """The events were not ingested in the order of their times, and a search reads the
    chunks by time. A sum of fractions and the spelling of a bucket's key still come out
    as in the fake, which reads the events in the order they were ingested; also after a
    merge, after a deletion, and over two indexes named in either order."""
    events = [{"_time": stamp(3000), "_id": "a", "x": 0.1, "n": 200},
              {"_time": stamp(1000), "_id": "b", "x": 0.2, "n": 200.0},
              {"_time": stamp(2000), "_id": "c", "x": 0.3, "n": 100.0},
              {"_time": stamp(500), "_id": "d", "x": 0.7, "n": 100},
              {"_time": stamp(2500), "_id": "e", "x": 1e16, "n": -0.0},
              {"_time": stamp(100), "_id": "f", "x": -1e16, "n": 0},
              {"_time": stamp(4000), "_id": "g", "x": 0.4, "n": 0.0}]
    aggs = {"total": {"sum": {"field": "x"}}, "mean": {"avg": {"field": "x"}},
            "all": {"stats": {"field": "x"}}, "by": {"terms": {"field": "n"}},
            "low": {"min": {"field": "n"}},
            "over": {"date_histogram": {"field": "_time", "fixed_interval": "2s"},
                     "aggs": {"total": {"sum": {"field": "x"}}}}}
    bodies = [{"size": 0, "aggs": aggs},
              {"size": 3, "aggs": aggs, "sort": [{"_time": "desc"}]},
              {"size": 2, "aggs": aggs, "sort": [{"_time": "asc"}], "track_total_hits": True},
              {"size": 0, "aggs": aggs, "query": between("x", gte=0.15)},
              {"size": 0, "aggs": aggs, "query": between("_time", gte=stamp(500), lt=stamp(3500))}]
    fake, chunk = pair_of(tmp_path, flavor, events, (2, 1, 3, 1), chunk_rows=1)
    fake.create_index("u")
    chunk.create_index("u")
    for engine in (fake, chunk):
        engine.ingest("u", events[4:] + events[:2])
    for indexes in (["t"], ["u"], ["t", "u"], ["u", "t"], ["t", "t"]):
        compare_many(fake, chunk, bodies, indexes)
    assert chunk.compact("t") >= 1 and chunk.storage("t")["chunk_count"] == 1
    for indexes in (["t"], ["t", "u"], ["u", "t"]):
        compare_many(fake, chunk, bodies, indexes)
    for engine in (fake, chunk):
        engine.delete_matching("t", '_id:"c"')
        engine.ingest("t", [{"_time": stamp(50), "_id": "h", "x": 0.3, "n": 100.0}])
    assert fake.mature("t") == 1
    for indexes in (["t"], ["t", "u"], ["u", "t"]):
        compare_many(fake, chunk, bodies, indexes)
    chunk.compact("t")
    compare_many(fake, chunk, bodies, ["u", "t"])


# --------------------------------------------------------------------------- 4. paging


@pytest.mark.parametrize("sort", [
    [{"_time": "asc"}, {"_shard_doc": "asc"}], [{"_time": "desc"}, {"_shard_doc": "desc"}],
    [{"_time": "desc"}, {"_shard_doc": "asc"}], [{"_time": {"order": "asc"}}, {"_doc": "desc"}],
    [{"_time": "asc"}], [{"_time": {"order": "desc"}}], "_time", ["_time", "_shard_doc"],
    {"_time": "desc"}], ids=lambda sort: slug(0, sort)[4:])
def test_sorted_hits_come_in_the_fake_s_order_of_time(corpus, sort):
    bodies = [{"query": query, "size": size, "sort": sort, "track_total_hits": True}
              for query in ({"match_all": {}}, OKTA, phrase("_all", "prod billing"))
              for size in (1, 7, 60, 10000)]
    compare_many(corpus.fake, corpus.chunk, bodies, ["corpus"])
    hit = corpus.chunk.search(["corpus"], {"size": 1, "sort": sort})["hits"]["hits"][0]
    assert hit["sort"][0] == millis(hit["_source"]["_time"])
    two_keys = isinstance(sort, list) and len(sort) == 2
    assert len(hit["sort"]) == (2 if two_keys else 1)
    if two_keys:
        assert isinstance(hit["sort"][1], str) and ":" in hit["sort"][1]


@pytest.mark.parametrize("order", ["asc", "desc"])
@pytest.mark.parametrize("size, query", [(1, OKTA), (7, {"match_all": {}}), (7, exists("status")),
                                         (1000, {"match_all": {}}), (33, phrase("_all", "aws"))],
                         ids=["1-okta", "7-all", "7-status", "1000-all", "33-aws"])
def test_pages_hold_every_match_exactly_once_in_time_order(corpus, size, query, order):
    expected = every_match(corpus.fake, ["corpus"], {"query": query})
    assert len(expected) > 100
    check_walk(walk(corpus.chunk, ["corpus"], query, size, order), expected, order)


@pytest.mark.parametrize("order", ["asc", "desc"])
@pytest.mark.parametrize("size", [1, 7, 1000])
def test_pages_over_the_tricky_events(tricky, size, order):
    fake, chunk = tricky
    for query in ({"match_all": {}}, exists("note")):
        check_walk(walk(chunk, ["t"], query, size, order),
                   every_match(fake, ["t"], {"query": query}), order)


@pytest.mark.parametrize("order", ["asc", "desc"])
@pytest.mark.parametrize("size, query", [(1, OKTA), (7, exists("status")), (50, {"match_all": {}})],
                         ids=["1", "7", "50"])
def test_a_page_after_one_sort_value_starts_at_the_next_millisecond(corpus, size, query, order):
    """With one sort key the rest of a millisecond is passed over, in both engines."""
    def times(engine):
        found, after = [], None
        while True:
            body = {"query": query, "size": size, "sort": [{"_time": order}]}
            if after is not None:
                body["search_after"] = after
            hits = engine.search(["corpus"], body)["hits"]["hits"]
            if not hits:
                return found
            found.append([hit["sort"][0] for hit in hits])
            after = hits[-1]["sort"]

    assert times(corpus.chunk) == times(corpus.fake)


@pytest.mark.parametrize("order", ["asc", "desc"])
def test_pages_over_two_indexes_that_hold_the_same_events(corpus, order):
    for size, query in ((7, OKTA), (1000, {"match_all": {}})):
        found = walk(corpus.chunk, ["part", "corpus"], query, size, order)
        check_walk(found, every_match(corpus.fake, ["part", "corpus"], {"query": query}), order)


def tied_events(count, ties):
    """`count` events a second apart, except that the events at the positions of each
    range in `ties` share one millisecond."""
    events = []
    for number in range(count):
        ms = number * 1000
        for group in ties:
            if number in group:
                ms = group[0] * 1000
        events.append({"_time": stamp(ms), "_id": "e%04d" % number, "n": number,
                       "kind": "k%d" % (number % 3)})
    return events


#: `(page size, events, positions that share a millisecond, pages read before the change)`:
#: the change comes when the last hit read is in the middle of a millisecond, at either
#: end of the events. Four `ingest` calls: the events of one millisecond are in one chunk.
PAGING_ACROSS = [(1, 150, (range(5, 10), range(140, 145)), 7),
                 (7, 150, (range(5, 10), range(140, 145)), 1),
                 (1000, 1100, (range(997, 1003), range(97, 103)), 1)]


def paging_pair(path, flavor, count, ties):
    events = tied_events(count, ties)
    quarter = count // 4
    return pair_of(path, flavor, events, (quarter,) * 3 + (count - 3 * quarter,))


@pytest.mark.parametrize("order", ["asc", "desc"])
@pytest.mark.parametrize("size, pages", [(1, 7), (7, 1), (1000, 1)], ids=["1", "7", "1000"])
def test_paging_goes_on_across_a_merge_when_no_events_share_a_millisecond(tmp_path, flavor, size,
                                                                          pages, order):
    fake, chunk = paging_pair(tmp_path, flavor, 1100 if size == 1000 else 150, ())
    before = chunk.describe("t")["num_published_splits"]
    merged = []

    def merge(page):
        if page == pages:
            merged.append(chunk.compact("t"))

    found = walk(chunk, ["t"], {"match_all": {}}, size, order, merge)
    assert merged and merged[0] >= 1 and chunk.describe("t")["num_published_splits"] < before
    check_walk(found, every_match(fake, ["t"], {}), order)


@pytest.mark.parametrize("order", ["asc", "desc"])
@pytest.mark.parametrize("size, count, ties, pages", PAGING_ACROSS, ids=["1", "7", "1000"])
def test_paging_goes_on_across_a_merge(tmp_path, flavor, size, count, ties, pages, order):
    """The merge comes after a page that ends inside a millisecond several events share."""
    fake, chunk = paging_pair(tmp_path, flavor, count, ties)
    before = chunk.describe("t")["num_published_splits"]
    merged = []

    def merge(page):
        if page == pages:
            merged.append(chunk.compact("t"))

    found = walk(chunk, ["t"], {"match_all": {}}, size, order, merge)
    assert merged and merged[0] >= 1 and chunk.describe("t")["num_published_splits"] < before
    check_walk(found, every_match(fake, ["t"], {}), order)


@pytest.mark.parametrize("order", ["asc", "desc"])
@pytest.mark.parametrize("size, count, ties, pages", PAGING_ACROSS, ids=["1", "7", "1000"])
def test_paging_goes_on_across_a_deletion_of_events_already_read(tmp_path, flavor, size, count,
                                                                 ties, pages, order):
    """Two events that the pages read so far have returned are deleted between two pages:
    every event still comes exactly once."""
    fake, chunk = paging_pair(tmp_path, flavor, count, ties)
    gone = (0, 2) if order == "asc" else (count - 1, count - 3)
    removed = []

    def delete(page):
        if page == pages:
            chunk.delete_matching("t", " OR ".join('_id:"e%04d"' % number for number in gone))
            removed.append(page)

    found = walk(chunk, ["t"], {"match_all": {}}, size, order, delete)
    assert removed and chunk.describe("t")["num_published_docs"] == count - 2
    check_walk(found, every_match(fake, ["t"], {}), order)


@pytest.mark.parametrize("order", ["asc", "desc"])
@pytest.mark.parametrize("size, count, ties, pages", PAGING_ACROSS[:2], ids=["1", "7"])
def test_paging_goes_on_across_a_deletion_of_events_not_yet_read(tmp_path, flavor, size, count,
                                                                 ties, pages, order):
    """Two events of the chunk the pages are in, which no page has returned yet, are
    deleted between two pages: every other event comes exactly once."""
    fake, chunk = paging_pair(tmp_path, flavor, count, ties)
    gone = ["e%04d" % number for number in ((30, 31) if order == "asc"
                                            else (count - 37, count - 36))]
    removed = []

    def delete(page):
        if page == pages:
            chunk.delete_matching("t", " OR ".join('_id:"%s"' % key for key in gone))
            removed.append(page)

    found = walk(chunk, ["t"], {"match_all": {}}, size, order, delete)
    assert removed and chunk.describe("t")["num_published_docs"] == count - 2
    expected = [hit for hit in every_match(fake, ["t"], {}) if hit["_source"]["_id"] not in gone]
    assert len(expected) == count - 2
    check_walk(found, expected, order)


# --------------------------------------------------------------------------- 5. totals


@pytest.mark.parametrize("counted", [None, False], ids=["unsaid", "false"])
def test_without_an_exact_count_the_total_is_a_lower_bound_and_the_hits_are_right(corpus,
                                                                                  counted):
    bodies = []
    for query in ({"match_all": {}}, OKTA, exists("status"), phrase("_all", "prod billing"),
                  between("status", gte=400), NOTHING, between("_time", gte=stamp(300000))):
        for size in (1, 10, 50, 600):
            for sort in (None, [{"_time": "desc"}], [{"_time": "asc"}, {"_shard_doc": "asc"}]):
                body = {"query": query, "size": size}
                if sort is not None:
                    body["sort"] = sort
                if counted is not None:
                    body["track_total_hits"] = counted
                bodies.append(body)
    compare_many(corpus.fake, corpus.chunk, bodies, ["corpus"])
    compare_many(corpus.fake, corpus.chunk, bodies[::5], ["corpus"],
                 millis(corpus.events[40]["_time"]) // 1000,
                 millis(corpus.events[444]["_time"]) // 1000)


def test_an_exact_count_is_the_fake_s(corpus):
    bodies = []
    for query in ({"match_all": {}}, OKTA, exists("status"), phrase("_all", "prod billing"),
                  between("status", gte=400), NOTHING, between("_time", gte=stamp(300000))):
        bodies.append({"query": query, "size": 0})
        bodies.append({"query": query, "size": 0, "track_total_hits": False})
        for size in (1, 10):
            bodies.append({"query": query, "size": size, "track_total_hits": True})
            bodies.append({"query": query, "size": size, "track_total_hits": True,
                           "sort": [{"_time": "desc"}]})
    compare_many(corpus.fake, corpus.chunk, bodies, ["corpus"])
    for body in bodies:
        assert corpus.chunk.search(["corpus"], body)["hits"]["total"]["relation"] == "eq"


# --------------------------------------------------------------------------- 6. time ranges


def chunk_edges(calls, rows):
    """The positions of the first and the last event of every chunk, for events that were
    ingested in `calls` and cut every `rows`."""
    edges, at = [], 0
    for size in calls:
        for first in range(0, size, rows):
            edges.append((at + first, at + min(first + rows, size) - 1))
        at += size
    return edges


def test_a_range_on_time_that_ends_on_a_chunk_boundary(corpus):
    events = corpus.events
    bodies = []
    for first, last in chunk_edges(Corpus.CALLS, ROWS)[1:9:2]:
        for position in (first, last):
            moment = events[position]["_time"]
            for key in ("gte", "gt", "lt", "lte"):
                bodies.append({"query": between("_time", **{key: moment}), "size": 0})
                bodies.append({"query": {"bool": {"filter": [OKTA,
                                                             between("_time", **{key: moment})]}},
                               "size": 5, "sort": [{"_time": "desc"}], "track_total_hits": True})
        low, high = events[first]["_time"], events[last]["_time"]
        for bounds in ({"gte": low, "lte": high}, {"gt": low, "lt": high}, {"gte": low, "lt": low},
                       {"gte": high, "lte": high}, {"gt": high, "lt": low},
                       {"gte": low[:-1] + "000001Z"}, {"lte": high[:-1] + "999999Z"}):
            bodies.append({"query": between("_time", **bounds), "size": 0})
            bodies.append({"query": between("_time", **bounds), "size": 1000,
                           "sort": [{"_time": "asc"}]})
            bodies.append({"query": between("_time", **bounds), "size": 0,
                           "aggs": {"by": {"terms": {"field": "_type"}}}})
    compare_many(corpus.fake, corpus.chunk, bodies, ["corpus"])


def test_start_and_end_bound_the_events(corpus):
    events = corpus.events
    first_second = millis(events[0]["_time"]) // 1000
    last_second = millis(events[-1]["_time"]) // 1000
    seconds = sorted(set(millis(events[position]["_time"]) // 1000
                         for edge in chunk_edges(Corpus.CALLS, ROWS)[2:8:2] for position in edge))
    spans = [(None, None), (first_second, None), (None, last_second), (None, last_second + 1),
             (first_second + 1, None), (last_second + 1, None), (None, first_second),
             (last_second + 5, last_second + 9), (first_second - 9, first_second),
             (seconds[2], seconds[2]), (seconds[3], seconds[1])]
    spans.extend((low, high) for low in seconds[:3] for high in seconds[3:])
    spans.extend((second, second + 1) for second in seconds)
    bodies = [{"size": 0}, {"query": {"match_all": {}}, "size": 10000, "track_total_hits": True},
              {"query": OKTA, "size": 20, "sort": [{"_time": "desc"}, {"_shard_doc": "desc"}]},
              {"query": between("_time", gte=events[100]["_time"], lt=events[400]["_time"]),
               "size": 0,
               "aggs": {"over": {"date_histogram": {"field": "_time", "fixed_interval": "1m"}}}},
              {"query": NOTHING, "size": 3}]
    for start, end in spans:
        compare_many(corpus.fake, corpus.chunk, bodies, ["corpus"], start, end)


def test_ranges_that_hold_nothing_find_nothing(corpus):
    events = corpus.events
    gap = stamp(millis(events[250]["_time"]) - millis(stamp(0)) + 1)
    assert events[250]["_time"] < gap < events[252]["_time"] and gap != events[251]["_time"]
    for bounds in ({"gte": gap, "lte": gap}, {"lt": events[0]["_time"]},
                   {"gt": events[-1]["_time"]},
                   {"gte": "2031-01-01T00:00:00Z"}, {"lt": "1999-01-01T00:00:00Z"},
                   {"gte": events[300]["_time"], "lt": events[200]["_time"]}):
        for body in ({"query": between("_time", **bounds), "size": 0},
                     {"query": between("_time", **bounds), "size": 10, "sort": [{"_time": "asc"}]},
                     {"query": between("_time", **bounds), "size": 10,
                      "aggs": {"all": {"stats": {"field": "bytes"}}}}):
            found = corpus.chunk.search(["corpus"], body)
            assert found["hits"]["total"] == {"value": 0, "relation": "eq"}
            assert not found["hits"]["hits"]
            assert not compare(corpus.fake, corpus.chunk, body, ["corpus"])


# --------------------------------------------------------------------------- 7. deletion


def remaining(fake, events, query_text, start=None, end=None, name="t"):
    """The events a deletion must leave, worked out by the fake's matcher."""
    asked = fake_module.parse_query_text(query_text)
    found = fake.search([name], {"query": asked, "size": 10000}, start, end)["hits"]["hits"]
    gone = set(hit["_source"]["_id"] for hit in found)
    return [event for event in events if event["_id"] not in gone], len(gone)


def ids_in(engine, name="t"):
    found = engine.search([name], {"size": 10000, "track_total_hits": True})
    assert found["hits"]["total"]["value"] == len(found["hits"]["hits"])
    return sorted(hit["_source"]["_id"] for hit in found["hits"]["hits"])


CHECKS = [{"size": 0, "aggs": {"by": {"terms": {"field": "eventName", "size": 20}},
                              "bytes": {"stats": {"field": "bytes"}},
                              "over": {"date_histogram": {"field": "_time",
                                                          "fixed_interval": "1m"}}}},
          {"query": OKTA, "size": 15, "sort": [{"_time": "desc"}], "track_total_hits": True},
          {"query": phrase("_all", "prod billing"), "size": 10000, "track_total_hits": True},
          {"query": exists("status"), "size": 9, "sort": [{"_time": "asc"}]},
          {"query": between("latency", gte=3), "size": 0},
          {"query": wild("userAgent", "aws*"), "size": 10000, "track_total_hits": True}]

DELETIONS = [
    ('eventName:"GetObject"', None, None),
    ('status:[400 TO *]', None, None),
    ('_type:"okta:system" AND NOT readOnly:"true"', None, None),
    ('*', "edge", "edge"),
    ('eventName:"GetObject" OR eventName:"ListBuckets"', "edge", None),
    ('_time:[2026-12-20T10\\:03\\:00Z TO 2026-12-20T10\\:05\\:00Z}', None, None),
    ('_time:[1797760900 TO 1797761100] AND status:*', None, None),
    ('sourceIPAddress:"10" AND (errorCode:* OR note:"access denied")', None, "edge"),
    ('_all:"no event says this"', None, None),
    ('*', None, None),
]


@pytest.mark.parametrize("text, start, end", DELETIONS,
                         ids=[slug(number, text) for number, (text, _, _) in enumerate(DELETIONS)])
def test_a_deletion_removes_what_it_counted_and_nothing_else(tmp_path, flavor, corpus_reference,
                                                             text, start, end):
    events = corpus_reference.events[:300]
    fake, chunk = pair_of(tmp_path, flavor, events, (120, 100, 80))
    # A chunk boundary, in whole seconds: `start` is inclusive, `end` is not.
    if start == "edge":
        start = millis(events[100]["_time"]) // 1000
    if end == "edge":
        end = millis(events[199]["_time"]) // 1000 + 1
    left, removed = remaining(fake, events, text, start, end)
    assert chunk.count_delete_query("t", text, start, end) == removed \
        == fake.count_delete_query("t", text, start, end)
    task = chunk.delete_matching("t", text, start, end)
    assert sorted(task) == ["create_timestamp", "opstamp"]
    assert chunk.describe("t")["num_published_docs"] == len(events) - removed
    assert ids_in(chunk) == sorted(event["_id"] for event in left)
    assert chunk.count_delete_query("t", text, start, end) == 0
    after = FakeEngine()
    after.create_index("t")
    after.ingest("t", left)
    compare_many(after, chunk, CHECKS)
    # Merging what is left changes nothing.
    chunk.compact("t")
    assert ids_in(chunk) == sorted(event["_id"] for event in left)
    compare_many(after, chunk, CHECKS)


def test_the_time_range_of_a_deletion_bounds_the_events(tmp_path, flavor):
    events = [{"_time": stamp(second * 1000 + extra), "_id": "s%02d-%03d" % (second, extra),
               "kind": "x"}
              for second in range(20) for extra in (0, 500, 999)]
    fake, chunk = pair_of(tmp_path, flavor, events, (25, 35), chunk_rows=8)
    base = millis(stamp(0)) // 1000
    assert chunk.count_delete_query("t", 'kind:"x"', base + 5, base + 9) == 12
    chunk.delete_matching("t", 'kind:"x"', base + 5, base + 9)
    left = [event for event in events if not "s05" <= event["_id"][:3] <= "s08"]
    assert ids_in(chunk) == [event["_id"] for event in left]
    # Open ends.
    chunk.delete_matching("t", "*", None, base + 2)
    chunk.delete_matching("t", "*", base + 18, None)
    left = [event for event in left if "s02" <= event["_id"][:3] <= "s17"]
    assert ids_in(chunk) == [event["_id"] for event in left]
    # A range that holds nothing, and one the wrong way round.
    chunk.delete_matching("t", "*", base + 100, base + 200)
    chunk.delete_matching("t", "*", base + 12, base + 10)
    assert ids_in(chunk) == [event["_id"] for event in left]
    # The range written in the query is as good as the arguments.
    chunk.delete_matching("t", "_time:[%d TO %d}" % (base + 10, base + 12))
    left = [event for event in left if not "s10" <= event["_id"][:3] <= "s11"]
    assert ids_in(chunk) == [event["_id"] for event in left]
    assert chunk.describe("t")["num_published_docs"] == len(left)


def test_delete_tasks_and_splits_report_what_was_done(tmp_path, flavor, corpus_reference):
    events = corpus_reference.events[:200]
    _, chunk = pair_of(tmp_path, flavor, events, (80, 70, 50))
    assert chunk.delete_tasks("t") == []
    splits = chunk.splits("t")
    assert len(splits) == 3 and sum(split["num_docs"] for split in splits) == 200
    texts = ['eventName:"GetObject"', '_all:"no event says this"', 'status:[500 TO *]',
             'eventName:"GetObject"', '*']
    stamps = []
    for number, text in enumerate(texts):
        before = time.time()
        task = chunk.delete_matching("t", text)
        assert sorted(task) == ["create_timestamp", "opstamp"]
        assert isinstance(task["opstamp"], int) and not isinstance(task["opstamp"], bool)
        assert int(before) <= task["create_timestamp"] <= time.time() + 1
        stamps.append(task["opstamp"])
        tasks = chunk.delete_tasks("t")
        assert [sorted(entry) for entry in tasks] \
            == [["create_timestamp", "opstamp", "query"]] * (number + 1)
        assert [entry["query"] for entry in tasks] == texts[:number + 1]
        assert [entry["opstamp"] for entry in tasks] == stamps
        left = chunk.describe("t")["num_published_docs"]
        splits = chunk.splits("t")
        assert sum(split["num_docs"] for split in splits) == left
        for split in splits:
            assert sorted(split) == ["create_timestamp", "delete_opstamp", "num_docs", "split_id",
                                     "state"]
            assert split["state"] == "Published" and split["num_docs"] > 0
            assert isinstance(split["split_id"], str) and split["split_id"]
            # Every part has had every task: the deletion is done when the call returns.
            assert split["delete_opstamp"] >= task["opstamp"]
        assert len(set(split["split_id"] for split in splits)) == len(splits)
    assert stamps == sorted(set(stamps)), "opstamps must grow"
    assert chunk.splits("t") == [] and chunk.describe("t")["num_published_docs"] == 0
    assert chunk.search(["t"], {"size": 5})["hits"]["hits"] == []
    # A copy of the engine, as another process has, sees the same tasks.
    assert pickle.loads(pickle.dumps(chunk)).delete_tasks("t") == chunk.delete_tasks("t")


def test_the_newest_delete_tasks_are_listed_oldest_first(tmp_path):
    """After more deletions than a hundred. The fake lists every task there ever was;
    this test asks only for what holds in both engines: the tasks listed are the newest
    ones, oldest first, and no fewer than a hundred of them."""
    events = [{"_time": stamp(number * 10), "_id": "f%03d" % number} for number in range(110)]
    fake, chunk = pair_of(tmp_path, "reference", events, (60, 50))
    texts = ['_id:"f%03d"' % number for number in range(104)]
    for text in texts:
        fake.delete_matching("t", text)
        chunk.delete_matching("t", text)
    assert [task["query"] for task in fake.delete_tasks("t")] == texts
    listed = chunk.delete_tasks("t")
    assert 100 <= len(listed) <= len(texts)
    assert [task["query"] for task in listed] == texts[-len(listed):]
    stamps = [task["opstamp"] for task in listed]
    assert stamps == sorted(set(stamps))
    assert ids_in(chunk) == ["f%03d" % number for number in range(104, 110)]
    assert all(split["delete_opstamp"] >= stamps[-1] for split in chunk.splits("t"))


def test_count_delete_query_counts_within_a_clause(tmp_path, flavor, corpus_reference):
    events = corpus_reference.events[:200]
    fake, chunk = pair_of(tmp_path, flavor, events, (120, 80))
    start, end = millis(events[30]["_time"]) // 1000, millis(events[170]["_time"]) // 1000
    for text in ('eventName:"GetObject"', '*', 'status:[200 TO 299] AND NOT _type:"okta:system"',
                 'note:*', '_time:[* TO 2026-12-20T10\\:02\\:00Z]'):
        for within in (None, OKTA, between("bytes", gte=1000),
                       {"bool": {"must": [exists("status")], "must_not": [term("status", "200")]}}):
            for low, high in ((None, None), (start, end), (start, None)):
                assert chunk.count_delete_query("t", text, low, high, within) \
                    == fake.count_delete_query("t", text, low, high, within), \
                    (text, within, low, high)
    assert chunk.describe("t")["num_published_docs"] == 200, "counting removes nothing"


@pytest.mark.parametrize("text", ["", "   ", "eventName", "eventName:GetObject", "NOT status:*",
                                  "status:[1 TO", '(eventName:"a"', 'eventName:"a" AND', None, 7])
def test_a_delete_query_the_fake_cannot_read_is_refused(tmp_path, flavor, text):
    fake, chunk = pair_of(tmp_path, flavor, [{"_time": stamp(0), "_id": "a", "eventName": "a"}])
    with pytest.raises(EngineError) as wanted:
        fake.delete_matching("t", text)
    for call in (chunk.delete_matching, chunk.count_delete_query):
        with pytest.raises(EngineError) as caught:
            call("t", text)
        assert caught.value.status == wanted.value.status == 400
        assert str(caught.value) == str(wanted.value).replace("fake engine:", "chunk engine:", 1)
    assert chunk.delete_tasks("t") == [] and ids_in(chunk) == ["a"]


def test_retention_removes_whole_old_chunks_and_the_old_events_of_a_chunk(tmp_path, flavor,
                                                                          corpus_reference):
    events = corpus_reference.events[:300]
    _, chunk = pair_of(tmp_path, flavor, events, (120, 100, 80))
    day = 86400
    assert chunk.retention("t") is None and chunk.apply_retention("t", now=2e9) == 0
    assert chunk.set_retention("t", 2) == 2 and chunk.retention("t") == 2

    def keep_from(position, extra_seconds=0):
        """Apply the retention at the moment the event at `position` is exactly two
        days old (and `extra_seconds` later), and check what is left."""
        cutoff = millis(events[position]["_time"]) // 1000 + extra_seconds
        left = [event for event in events if millis(event["_time"]) >= cutoff * 1000]
        had = chunk.describe("t")["num_published_docs"]
        assert chunk.apply_retention("t", now=cutoff + 2 * day) == had - len(left)
        assert ids_in(chunk) == [event["_id"] for event in left]
        assert chunk.describe("t")["num_published_docs"] == len(left)
        assert chunk.describe("t")["min_timestamp"] == millis(left[0]["_time"]) // 1000
        assert chunk.apply_retention("t", now=cutoff + 2 * day) == 0
        return left

    assert chunk.apply_retention("t", now=millis(events[0]["_time"]) // 1000 + 2 * day - 5) == 0
    keep_from(0)                      # the oldest event is exactly two days old: nothing goes
    keep_from(50)                     # one whole chunk
    keep_from(75)                     # the cutoff is inside a chunk
    keep_from(175, 1)                 # whole chunks of two segments, and a part of one
    left = keep_from(260)
    after = FakeEngine()
    after.create_index("t")
    after.ingest("t", left)
    compare_many(after, chunk, CHECKS)
    # A longer period keeps what is there; for ever keeps it too.
    assert chunk.set_retention("t", 3650) == 3650
    assert chunk.apply_retention("t", now=millis(events[-1]["_time"]) // 1000 + 5) == 0
    assert chunk.set_retention("t", None) is None and chunk.retention("t") is None
    assert chunk.apply_retention("t", now=9e9) == 0 and len(ids_in(chunk)) == len(left)
    # Everything is old.
    assert chunk.set_retention("t", 1) == 1
    assert chunk.apply_retention("t", now=millis(events[-1]["_time"]) // 1000 + day + 1) \
        == len(left)
    assert ids_in(chunk) == [] and chunk.describe("t")["min_timestamp"] is None


def test_retention_must_be_whole_days(engine):
    engine.create_index("kept", retention_days=7)
    engine.create_index("plain")
    assert engine.retention("kept") == 7 and engine.retention("plain") is None
    for bad in (0, -1, 1.5, "7", True, False, [7]):
        with pytest.raises(EngineError):
            engine.set_retention("kept", bad)
        with pytest.raises(EngineError):
            engine.create_index("other", retention_days=bad)
        assert not engine.index_exists("other")
    assert engine.retention("kept") == 7
    assert engine.set_retention("kept", 30) == 30 and engine.set_retention("plain", 1) == 1
    assert pickle.loads(pickle.dumps(engine)).retention("kept") == 30
    assert engine.set_retention("kept", None) is None and engine.retention("kept") is None


# --------------------------------------------------------------------------- 8. merging


def test_many_tiny_ingests_then_a_merge_change_no_answer(tmp_path, flavor, corpus_reference):
    events = corpus_reference.events[:330]
    fake = FakeEngine()
    fake.create_index("t")
    fake.ingest("t", events)
    chunk = open_chunk_engine(tmp_path, flavor)
    chunk.create_index("t")
    rng = random.Random(8)
    at = calls = 0
    while at < len(events):
        size = rng.randrange(1, 21)
        assert chunk.ingest("t", events[at:at + size])["ingested"] == len(events[at:at + size])
        at += size
        calls += 1
    assert calls > 25
    before = chunk.describe("t")
    assert before["num_published_docs"] == len(events)
    assert 1 < before["num_published_splits"] < calls, \
        "this test needs an index of several segments that has merged some on its own"
    bodies = CHECKS + [{"query": query, "size": 10000, "track_total_hits": True,
                        "sort": [{"_time": "asc"}]}
                       for query in corpus_reference.random_queries()[::12]]
    kinds = chunk.field_types(["t"])
    compare_many(fake, chunk, bodies)
    assert chunk.compact("t") >= 1
    after = chunk.describe("t")
    assert after["num_published_splits"] < before["num_published_splits"]
    assert after["num_published_docs"] == len(events)
    assert (after["min_timestamp"], after["max_timestamp"]) \
        == (before["min_timestamp"], before["max_timestamp"])
    compare_many(fake, chunk, bodies)
    assert chunk.field_types(["t"]) == kinds
    assert chunk.compact("t") == 0, "a second merge has nothing to do"
    assert chunk.describe("t") == after
    compare_many(fake, chunk, bodies)


def test_a_second_merge_has_nothing_to_do_when_many_chunks_were_small(tmp_path, flavor):
    """4,000 events in chunks of 50: five segments of sixteen chunks each."""
    events = [{"_time": stamp(number * 10), "_id": "b%05d" % number, "n": number}
              for number in range(4000)]
    chunk = open_chunk_engine(tmp_path, flavor)
    chunk.create_index("t")
    load(chunk, "t", events)
    assert chunk.describe("t")["num_published_splits"] > 1
    assert chunk.compact("t") >= 1
    settled = chunk.describe("t")
    assert settled["num_published_docs"] == 4000
    assert chunk.compact("t") == 0, "the first merge left %d segments that the second merged " \
        "again" % settled["num_published_splits"]
    assert chunk.describe("t") == settled


def test_merged_chunks_are_still_found_through_the_token_index(tmp_path, flavor, corpus_reference,
                                                               monkeypatch):
    """With the sizes a merge works to made small, a merge leaves several chunks, each
    made of several: the token index must name the new chunks."""
    monkeypatch.setattr(maintain, "CHUNK_ROWS", 60)
    monkeypatch.setattr(maintain, "SMALL_CHUNK", 30)
    events = corpus_reference.events[:240]
    fake = FakeEngine()
    fake.create_index("t")
    fake.ingest("t", events)
    chunk = open_chunk_engine(tmp_path, flavor, chunk_rows=12)
    chunk.create_index("t")
    load(chunk, "t", events, (50, 60, 40, 50, 40))
    before = chunk.storage("t")
    queries = corpus_reference.random_queries()[::8]
    assert_same_ids(fake, chunk, "t", queries)
    assert chunk.compact("t") >= 1
    after = chunk.storage("t")
    assert after["events"] == 240 and after["segments"] < before["segments"]
    assert 3 <= after["chunk_count"] < before["chunk_count"]
    assert_same_ids(fake, chunk, "t", queries)
    compare_many(fake, chunk, CHECKS)
    # And after a deletion and another merge.
    chunk.delete_matching("t", 'eventName:"GetObject" OR status:[500 TO *]')
    left, _ = remaining(fake, events, 'eventName:"GetObject" OR status:[500 TO *]')
    after = FakeEngine()
    after.create_index("t")
    after.ingest("t", left)
    assert_same_ids(after, chunk, "t", queries)
    chunk.compact("t")
    assert_same_ids(after, chunk, "t", queries)
    assert chunk.describe("t")["num_published_docs"] == len(left)


def test_an_index_may_hold_both_byte_formats(tmp_path, corpus_reference):
    """Segments written in the reference formats and in the compact ones in one index:
    read together, then merged."""
    events = corpus_reference.events[:240]
    fake = FakeEngine()
    fake.create_index("t")
    fake.ingest("t", events)
    plain = open_chunk_engine(tmp_path, "reference")
    plain.create_index("t")
    load(plain, "t", events[:120], (70, 50))
    compact = open_chunk_engine(tmp_path, "compact")
    load(compact, "t", events[120:], (60, 60))
    queries = corpus_reference.random_queries()[::6]
    assert_same_ids(fake, compact, "t", queries)
    compare_many(fake, compact, CHECKS)
    assert compact.compact("t") >= 1
    assert compact.describe("t")["num_published_docs"] == 240
    assert_same_ids(fake, compact, "t", queries)
    compare_many(fake, compact, CHECKS)


HISTORY_DELETIONS = ['eventName:"GetObject"', 'eventName:"ListBuckets"', 'note:"access denied"',
                     'status:"403"', 'labels.env:"prod"', 'sourceIPAddress:"10" AND errorCode:*',
                     '_type:"okta:system" AND readOnly:"true"']
HISTORY_CHECKS = CHECKS + [
    {"size": 0, "aggs": {"speed": {"stats": {"field": "latency"}},
                         "mean": {"avg": {"field": "latency"}},
                         "mixed": {"terms": {"field": "mixed", "size": 30}},
                         "delta": {"sum": {"field": "delta"}}}},
    {"size": 6, "sort": [{"_time": "desc"}, {"_shard_doc": "desc"}], "track_total_hits": True,
     "aggs": {"by": {"terms": {"field": "_type"},
                     "aggs": {"speed": {"sum": {"field": "latency"}}}}}},
]


class PagedSearch(object):
    """A sorted search over the index `t` that is read a page at a time while the index
    changes."""

    def __init__(self, fake, query, size, order):
        self.body = {"query": query, "size": size,
                     "sort": [{"_time": order}, {"_shard_doc": order}]}
        self.order = order
        #: The events that matched when the search began, and those deleted and
        #: ingested since.
        self.there = set(hit["_source"]["_id"] for hit in every_match(fake, ["t"], self.body))
        self.removed = set()
        self.added = set()
        self.found = []
        self.after = None
        self.done = False

    def read_a_page(self, chunk):
        body = dict(self.body)
        if self.after is not None:
            body["search_after"] = self.after
        hits = chunk.search(["t"], body)["hits"]["hits"]
        self.found.extend((hit["sort"][0], hit["_source"]["_id"]) for hit in hits)
        if hits:
            self.after = hits[-1]["sort"]
        self.done = not hits

    def check(self, steps):
        """Every event that was there all the time came exactly once, in the order of
        time. One that was deleted or ingested meanwhile may have come or not."""
        ids = [key for _, key in self.found]
        twice = sorted(key for key, count in collections.Counter(ids).items() if count > 1)
        lost = sorted(self.there - self.removed - set(ids))
        strangers = sorted(set(ids) - self.there - self.added)
        assert not twice and not lost and not strangers, \
            "the paged search %s returned %s twice, never returned %s and returned %s, " \
            "which never matched; the steps were: %s" % (
                json.dumps(self.body), show(twice), show(lost), show(strangers), ", ".join(steps))
        times = [moment for moment, _ in self.found]
        assert times == sorted(times, reverse=self.order == "desc"), self.body


@pytest.mark.parametrize("seed, rows", [(1, 9), (2, 5)])
def test_a_history_of_ingests_deletions_and_merges_ends_in_the_fake_s_answers(
        tmp_path, flavor, corpus_reference, monkeypatch, seed, rows):
    """Ingests, deletions and merges in a random order. After every step the index
    answers as the fake does, and the paged searches that are under way lose no event
    and return none twice."""
    rng = random.Random(seed)
    monkeypatch.setattr(maintain, "CHUNK_ROWS", rows * 3)
    monkeypatch.setattr(maintain, "SMALL_CHUNK", rows * 3 // 2)
    events = corpus_reference.events
    queries = corpus_reference.random_queries()
    fake = FakeEngine()
    fake.create_index("t")
    chunk = open_chunk_engine(tmp_path, flavor, chunk_rows=rows)
    chunk.create_index("t")
    at = finished = 0
    searches, steps = [], []
    for step in range(26):
        action = rng.choice(("ingest", "ingest", "ingest", "delete", "delete", "merge"))
        if action == "ingest":
            batch = events[at:at + rng.randrange(1, 36)]
            at += len(batch)
            fake.ingest("t", batch)
            assert chunk.ingest("t", batch) == {"ingested": len(batch), "rejected": 0}
            for search in searches:
                search.added.update(event["_id"] for event in batch)
            steps.append("ingest %d" % len(batch))
        elif action == "delete" and at:
            text = rng.choice(HISTORY_DELETIONS)
            if rng.random() < 0.4:
                text = " OR ".join('_id:"%s"' % events[rng.randrange(at)]["_id"]
                                   for _ in range(3))
            asked = {"query": fake_module.parse_query_text(text), "size": 10000}
            gone = set(hit["_source"]["_id"] for hit in fake.search(["t"], asked)["hits"]["hits"])
            steps.append("delete %s (%d)" % (text, len(gone)))
            assert chunk.count_delete_query("t", text) == len(gone), steps
            fake.delete_matching("t", text)
            assert fake.mature("t") == len(gone)
            chunk.delete_matching("t", text)
            for search in searches:
                search.removed.update(gone)
        elif action == "merge":
            steps.append("merge (%d)" % chunk.compact("t"))
            assert chunk.compact("t") == 0, "a second merge had something to do: %s" % steps
        left = ids_in(fake)
        assert ids_in(chunk) == left, steps
        assert chunk.describe("t")["num_published_docs"] == len(left), steps
        try:
            compare_many(fake, chunk, HISTORY_CHECKS[step % 2::2])
            assert_same_ids(fake, chunk, "t", rng.sample(queries, 3))
        except AssertionError as err:
            raise AssertionError("after the steps %s:\n%s" % (", ".join(steps), err))
        if left and len(searches) < 3:
            searches.append(PagedSearch(
                fake, rng.choice(({"match_all": {}}, exists("status"), OKTA)),
                rng.choice((1, 3, 8)), rng.choice(("asc", "desc"))))
        for search in list(searches):
            for _ in range(rng.randrange(1, 4)):
                search.read_a_page(chunk)
                if search.done:
                    search.check(steps)
                    searches.remove(search)
                    finished += 1
                    break
    for search in searches:
        while not search.done:
            search.read_a_page(chunk)
        search.check(steps)
        finished += 1
    assert finished >= 3 and any(step.startswith("merge") for step in steps)
    assert any(step.startswith("delete") for step in steps)


# --------------------------------------------------------------------------- 9. several at once


def test_threads_ingest_while_another_searches(tmp_path, flavor, corpus_reference):
    events = corpus_reference.events[:480]
    chunk = open_chunk_engine(tmp_path, flavor)
    chunk.create_index("t")
    writers, calls, size = 4, 12, 10
    failures, counts = [], []
    done = threading.Event()

    def write(number):
        try:
            mine = events[number * calls * size:(number + 1) * calls * size]
            for at in range(0, len(mine), size):
                assert chunk.ingest("t", mine[at:at + size]) == {"ingested": size, "rejected": 0}
        except BaseException as err:  # reported by the test below
            failures.append("writer %d: %r" % (number, err))

    def read():
        try:
            while not done.is_set():
                found = chunk.search(["t"], {"size": 0, "track_total_hits": True})
                counts.append(found["hits"]["total"]["value"])
                page = chunk.search(["t"], {"query": exists("status"), "size": 20,
                                            "sort": [{"_time": "desc"}, {"_shard_doc": "desc"}],
                                            "aggs": {"by": {"terms": {"field": "_type"}}}})
                times = [hit["sort"][0] for hit in page["hits"]["hits"]]
                assert times == sorted(times, reverse=True)
                ids = [hit["_source"]["_id"] for hit in page["hits"]["hits"]]
                assert len(ids) == len(set(ids)), "an event was returned twice: %r" % (ids,)
                chunk.describe("t")
                chunk.field_types(["t"])
        except BaseException as err:
            failures.append("reader: %r" % (err,))

    threads = [threading.Thread(target=write, args=(number,)) for number in range(writers)]
    reader = threading.Thread(target=read)
    reader.start()
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(120)
    done.set()
    reader.join(120)
    assert not failures, "\n".join(failures)
    assert not reader.is_alive() and not any(thread.is_alive() for thread in threads)
    assert counts and counts == sorted(counts), "a later search saw fewer events: %r" % (counts,)
    assert all(count % size == 0 for count in counts), "a search saw a part of one ingest call"
    assert chunk.describe("t")["num_published_docs"] == len(events)
    assert ids_in(chunk) == sorted(event["_id"] for event in events)
    fake = FakeEngine()
    fake.create_index("t")
    fake.ingest("t", events)
    compare_many(fake, chunk, CHECKS)


def test_threads_ingest_delete_and_merge_while_another_searches(tmp_path, flavor):
    """Three writers, a thread that deletes every fourth event again and again, one that
    merges, and a reader that must never see an event twice or a count that is not the
    number of its hits."""
    events = [{"_time": stamp(number * 10), "_id": "c%04d" % number,
               "kind": "x" if number % 4 == 0 else "y", "n": number} for number in range(600)]
    chunk = open_chunk_engine(tmp_path, flavor, chunk_rows=20)
    chunk.create_index("t")
    failures, seen = [], []
    done = threading.Event()

    def write(number):
        try:
            mine = events[number * 200:(number + 1) * 200]
            for at in range(0, 200, 8):
                assert chunk.ingest("t", mine[at:at + 8]) == {"ingested": 8, "rejected": 0}
        except BaseException as err:  # reported by the test below
            failures.append("writer %d: %r" % (number, err))

    def again_and_again(name, call):
        def run():
            try:
                while not done.is_set():
                    call()
            except BaseException as err:
                failures.append("%s: %r" % (name, err))
        return threading.Thread(target=run)

    def read():
        found = chunk.search(["t"], {"query": term("kind", "y"), "size": 1000,
                                     "sort": [{"_time": "asc"}, {"_shard_doc": "asc"}],
                                     "track_total_hits": True})
        ids = [hit["_source"]["_id"] for hit in found["hits"]["hits"]]
        assert len(ids) == len(set(ids)), "an event was returned twice"
        assert found["hits"]["total"] == {"value": len(ids), "relation": "eq"}
        seen.append(len(ids))

    writers = [threading.Thread(target=write, args=(number,)) for number in range(3)]
    others = [again_and_again("deleter", lambda: chunk.delete_matching("t", 'kind:"x"')),
              again_and_again("merger", lambda: chunk.compact("t")),
              again_and_again("reader", read)]
    for thread in others + writers:
        thread.start()
    for thread in writers:
        thread.join(120)
    done.set()
    for thread in others:
        thread.join(120)
    assert not failures, "\n".join(failures[:5])
    assert not any(thread.is_alive() for thread in writers + others)
    assert seen and seen == sorted(seen), "a later search saw fewer events: %r" % (seen,)
    chunk.delete_matching("t", 'kind:"x"')
    assert ids_in(chunk) == sorted(event["_id"] for event in events if event["kind"] == "y")
    assert chunk.count_delete_query("t", 'kind:"x"') == 0


def with_workers(engine):
    """Another engine on the folder of `engine` that hands every search which must read
    all chunks to two worker processes."""
    flavor = "compact" if engine.formats.compact else "reference"
    return open_chunk_engine(engine.root, flavor, scan_workers=2, scan_min_rows=0)


def test_worker_processes_give_the_fake_s_answers(corpus):
    fanned = with_workers(corpus.chunk)
    try:
        assert_same_ids(corpus.fake, fanned, "corpus", corpus.random_queries()[::8])
        bodies = []
        for number, (aggs, query) in enumerate(CORPUS_AGGS):
            body = {"size": 0, "aggs": aggs}
            if number % 2:
                body.update(size=4, sort=[{"_time": ("asc", "desc")[number // 2 % 2]}])
            if number % 3 == 0:
                body["track_total_hits"] = True
            if query is not None:
                body["query"] = query
            bodies.append(body)
        compare_many(corpus.fake, fanned, bodies, ["corpus"])
        compare_many(corpus.fake, fanned, bodies[::4], ["part", "corpus"])
        start = millis(corpus.events[120]["_time"]) // 1000
        end = millis(corpus.events[380]["_time"]) // 1000
        compare_many(corpus.fake, fanned, bodies[::3], ["corpus"], start, end)
        # Pages, with the exact count asked for on every page.
        for order in ("asc", "desc"):
            body = {"query": exists("status"), "size": 60, "track_total_hits": True,
                    "sort": [{"_time": order}, {"_shard_doc": order}]}
            found = []
            while True:
                page = fanned.search(["corpus"], body)
                assert page["hits"]["total"] == {"value": 401, "relation": "eq"}
                if not page["hits"]["hits"]:
                    break
                found.extend((hit["sort"][0], document(hit)) for hit in page["hits"]["hits"])
                body = dict(body, search_after=page["hits"]["hits"][-1]["sort"])
            check_walk(found, every_match(corpus.fake, ["corpus"], body), order)
    finally:
        fanned.close()


def test_worker_processes_give_the_fake_s_answers_on_the_tricky_events(tricky):
    fake, chunk = tricky
    fanned = with_workers(chunk)
    try:
        bodies = [{"query": query, "size": 1000, "track_total_hits": True,
                   "sort": [{"_time": "asc"}, {"_shard_doc": "asc"}]}
                  for query in TRICKY_QUERIES[::7]]
        bodies.extend({"query": query, "size": 0} for query in TRICKY_QUERIES[3::14])
        bodies.extend({"size": 0, "aggs": aggs} for aggs in TRICKY_AGGS)
        bodies.extend({"size": 2, "aggregations": aggs, "sort": [{"_time": "desc"}],
                       "query": exists("note")} for aggs in TRICKY_AGGS)
        compare_many(fake, fanned, bodies)
    finally:
        fanned.close()


def ingest_in_calls(engine, name, events, size):
    """What a second process does with its copy of the engine."""
    for at in range(0, len(events), size):
        batch = events[at:at + size]
        if engine.ingest(name, batch) != {"ingested": len(batch), "rejected": 0}:
            raise SystemExit(3)


def test_two_processes_ingest_into_one_index(tmp_path, flavor, corpus_reference):
    events = corpus_reference.events[:400]
    chunk = open_chunk_engine(tmp_path, flavor)
    chunk.create_index("t")
    context = multiprocessing.get_context("spawn")
    children = [context.Process(target=ingest_in_calls, args=(chunk, "t", events[at:at + 180], 9))
                for at in (0, 180)]
    for child in children:
        child.start()
    load(chunk, "t", events[360:], (10, 10, 10, 10))   # this process writes too
    for child in children:
        child.join(120)
    assert [child.exitcode for child in children] == [0, 0]
    assert chunk.describe("t")["num_published_docs"] == len(events)
    assert ids_in(chunk) == sorted(event["_id"] for event in events)
    fake = FakeEngine()
    fake.create_index("t")
    fake.ingest("t", events)
    compare_many(fake, chunk, CHECKS)
    # A new engine on the folder, as a process started later has, sees the same.
    assert ids_in(open_chunk_engine(tmp_path, flavor)) == ids_in(chunk)


def test_a_search_result_outlives_the_index(tmp_path, flavor, corpus_reference):
    events = corpus_reference.events[:200]
    fake, chunk = pair_of(tmp_path, flavor, events, (80, 70, 50))
    body = {"size": 10000, "track_total_hits": True, "sort": [{"_time": "asc"}],
            "aggs": {"by": {"terms": {"field": "eventName"}}}}
    held = chunk.search(["t"], body)
    other = pickle.loads(pickle.dumps(chunk))
    assert other.search(["t"], {"size": 0})["hits"]["total"]["value"] == 200
    chunk.delete_index("t")
    # The result is whole, and the engines answer that the index is gone.
    assert canon(held["aggregations"]) == canon(fake.search(["t"], body)["aggregations"])
    assert sorted(hit["_source"]["_id"] for hit in held["hits"]["hits"]) \
        == [event["_id"] for event in events]
    assert [hit["sort"] for hit in held["hits"]["hits"]] \
        == [hit["sort"] for hit in fake.search(["t"], body)["hits"]["hits"]]
    for engine in (chunk, other):
        with pytest.raises(EngineError) as caught:
            engine.search(["t"], body)
        assert caught.value.status == 404
        assert not engine.index_exists("t") and engine.list_indexes() == []
    # The name can be used again, and holds nothing of the old index.
    chunk.create_index("t")
    assert ids_in(chunk) == [] and ids_in(other) == []
    load(chunk, "t", events[:3])
    assert ids_in(other) == sorted(event["_id"] for event in events[:3])


def test_a_search_while_the_index_is_deleted_ends_in_an_answer_or_a_refusal(tmp_path, flavor,
                                                                            corpus_reference):
    events = corpus_reference.events[:150]
    chunk = open_chunk_engine(tmp_path, flavor)
    surprises, answered, refused = [], [], []
    stop = threading.Event()

    def read():
        while not stop.is_set():
            try:
                found = chunk.search(["t"], {"query": exists("status"), "size": 50,
                                             "sort": [{"_time": "desc"}], "track_total_hits": True})
                answered.append(found["hits"]["total"]["value"])
            except EngineError as err:
                refused.append(err.status)
            except BaseException as err:
                surprises.append(repr(err))
                return

    readers = [threading.Thread(target=read) for _ in range(2)]
    for reader in readers:
        reader.start()
    try:
        for _ in range(12):
            chunk.create_index("t")
            load(chunk, "t", events, (60, 50, 40))
            chunk.delete_index("t")
    finally:
        stop.set()
        for reader in readers:
            reader.join(60)
    assert not surprises, "a search raised something else than EngineError: %s" % surprises[:3]
    assert answered or refused


# --------------------------------------------------------------------------- 10. the contract


def test_the_engine_says_what_it_is(engine, tmp_path):
    assert engine.name == "chunk" and engine.process_safe is True
    assert engine.commits_immediately is True
    assert engine.root == os.path.abspath(str(tmp_path / "chunks"))
    made = open_engine("chunk", str(tmp_path / "chunks"))
    assert isinstance(made, ChunkEngine) and made.root == engine.root
    assert engine.health() is True and os.path.isdir(engine.root)


def test_health_is_false_where_no_folder_can_be(tmp_path):
    (tmp_path / "file").write_text("not a folder")
    blocked = ChunkEngine(str(tmp_path / "file" / "chunks"))
    assert blocked.health() is False
    assert not blocked.index_exists("main")
    # No index can be listed: an empty list or a refusal, and nothing else.
    try:
        assert blocked.list_indexes() == []
    except EngineError as err:
        assert err.status is None
    with pytest.raises(EngineError):
        blocked.create_index("main")


def test_create_index_keeps_an_existing_index_as_it_is(engine):
    engine.create_index("main", retention_days=9, profile="lean")
    engine.ingest("main", [{"_time": stamp(0), "_id": "a"}])
    engine.create_index("main")
    engine.create_index("main", retention_days=1, profile="slim", exist_ok=True)
    assert engine.retention("main") == 9 and engine.index_caps("main").profile == "lean"
    assert ids_in(engine, "main") == ["a"]
    with pytest.raises(EngineError) as caught:
        engine.create_index("main", exist_ok=False)
    assert caught.value.status == 400
    assert ids_in(engine, "main") == ["a"] and engine.list_indexes() == ["main"]


@pytest.mark.parametrize("name", ["", "Main", "9lives", "under_score", "dots.in.it", "a" * 64,
                                  "-lead", "spa ce", "../up", "a/b"])
def test_an_invalid_index_name_is_refused(engine, name):
    fake = FakeEngine()
    for call in (lambda e: e.create_index(name), lambda e: e.index_exists(name),
                 lambda e: e.search([name], {}), lambda e: e.ingest(name, []),
                 lambda e: e.delete_index(name)):
        with pytest.raises(EngineError) as wanted:
            call(fake)
        with pytest.raises(EngineError) as caught:
            call(engine)
        assert caught.value.status == wanted.value.status
    assert engine.list_indexes() == []
    assert not os.path.isdir(engine.root) or os.listdir(engine.root) == []


def test_an_unknown_profile_is_refused_and_a_known_one_is_kept(engine):
    with pytest.raises(EngineError, match="unknown index profile"):
        engine.create_index("main", profile="tiny")
    assert not engine.index_exists("main")
    for profile in PROFILE_SHAPES:
        engine.create_index("p-" + profile, profile=profile)
        assert engine.index_caps("p-" + profile) == IndexCaps(profile, True, True, True, None)
    engine.create_index("p-default")
    assert engine.index_caps("p-default") == IndexCaps("full", True, True, True, None)
    assert pickle.loads(pickle.dumps(engine)).index_caps("p-slim").profile == "slim"
    # Whatever the profile, every query form is answered.
    events = [{"_time": stamp(0), "_id": "a", "note": "some words here", "n": 5}]
    fake = FakeEngine()
    fake.create_index("t")
    fake.ingest("t", events)
    for profile in PROFILE_SHAPES:
        engine.ingest("p-" + profile, events)
        for query in (phrase("note", "words here"), term("n", "5"), wild("note", "wor*"),
                      phrase("_all", "some words"), exists("note"), between("n", gte=5)):
            found = engine.search(["p-" + profile], {"query": query})
            assert found["hits"]["total"]["value"] == 1 \
                == fake.search(["t"], {"query": query})["hits"]["total"]["value"]


def test_a_missing_index_is_status_404(engine):
    engine.create_index("here")
    calls = {
        "search": lambda: engine.search(["nope"], {}),
        "search of two": lambda: engine.search(["here", "nope"], {"size": 0}),
        "ingest": lambda: engine.ingest("nope", [{"_time": stamp(0)}]),
        "describe": lambda: engine.describe("nope"),
        "index_caps": lambda: engine.index_caps("nope"),
        "field_types": lambda: engine.field_types(["nope"]),
        "retention": lambda: engine.retention("nope"),
        "set_retention": lambda: engine.set_retention("nope", 3),
        "apply_retention": lambda: engine.apply_retention("nope", now=2e9),
        "delete_matching": lambda: engine.delete_matching("nope", "*"),
        "count_delete_query": lambda: engine.count_delete_query("nope", "*"),
        "delete_tasks": lambda: engine.delete_tasks("nope"),
        "splits": lambda: engine.splits("nope"),
        "commit_timeout": lambda: engine.commit_timeout("nope"),
        "delete_index": lambda: engine.delete_index("nope", missing_ok=False),
        "compact": lambda: engine.compact("nope"),
    }
    for name, call in sorted(calls.items()):
        with pytest.raises(EngineError) as caught:
            call()
        assert caught.value.status == 404, name
    engine.delete_index("nope")
    engine.delete_index("nope", missing_ok=True)
    assert not engine.index_exists("nope") and engine.list_indexes() == ["here"]
    assert not os.path.exists(os.path.join(engine.root, INDEX_PREFIX + "nope"))
    with pytest.raises(EngineError) as caught:
        engine.search([], {})
    assert caught.value.status is None
    assert engine.field_types([]) == {}


def test_list_indexes_names_this_deployment_s_indexes_only(engine):
    assert engine.list_indexes() == []
    for name in ("zeta", "alpha", "with-hyphen-2"):
        engine.create_index(name)
    root = engine.root
    # Another deployment's index, a folder without settings, a name that is none, a file.
    for folder in ("other-deployment-main", INDEX_PREFIX + "no-settings", INDEX_PREFIX + "Bad_Name",
                   "alpha", INDEX_PREFIX):
        os.makedirs(os.path.join(root, folder))
    for folder in ("other-deployment-main", INDEX_PREFIX + "Bad_Name", "alpha", INDEX_PREFIX):
        with open(os.path.join(root, folder, "index.json"), "w") as handle:
            json.dump({"v": 1, "profile": "full"}, handle)
    with open(os.path.join(root, INDEX_PREFIX + "a-file"), "w") as handle:
        handle.write("{}")
    assert engine.list_indexes() == ["alpha", "with-hyphen-2", "zeta"]
    assert not engine.index_exists("no-settings") and not engine.index_exists("a-file")
    assert engine.index_exists("zeta") and not engine.index_exists("main")
    with pytest.raises(EngineError) as caught:
        engine.search(["no-settings"], {})
    assert caught.value.status == 404
    engine.delete_index("zeta")
    assert engine.list_indexes() == ["alpha", "with-hyphen-2"]
    assert os.path.isdir(os.path.join(root, "other-deployment-main"))


def test_describe_counts_events_bytes_and_times(engine, corpus_reference):
    engine.create_index("t")
    empty = engine.describe("t")
    assert empty["num_published_docs"] == 0 and empty["size_published_splits"] == 0
    assert empty["min_timestamp"] is None and empty["max_timestamp"] is None
    assert set(empty) >= {"num_published_docs", "size_published_splits", "min_timestamp",
                          "max_timestamp"}
    events = corpus_reference.events[:130]
    load(engine, "t", events, (70, 60))
    found = engine.describe("t")
    assert found["num_published_docs"] == 130
    assert found["min_timestamp"] == millis(events[0]["_time"]) // 1000
    assert found["max_timestamp"] == millis(events[-1]["_time"]) // 1000
    folder = os.path.join(engine.root, INDEX_PREFIX + "t")
    # The segments: not the settings, the lock, or (in a bucket) the lease object.
    on_disk = sum(os.path.getsize(os.path.join(folder, name)) for name in os.listdir(folder)
                  if name.endswith(SUFFIX))
    assert found["size_published_splits"] == on_disk > 0
    assert all(isinstance(found[key], int) and not isinstance(found[key], bool)
               for key in ("num_published_docs", "size_published_splits", "min_timestamp",
                           "max_timestamp"))
    # The commit timeout is the one the index was made with, as in the fake.
    fake = FakeEngine()
    fake.create_index("t")
    assert engine.commit_timeout("t") == fake.commit_timeout("t") == 10.0
    engine.create_index("quick", commit_timeout_secs=3)
    assert engine.commit_timeout("quick") == 3.0
    assert isinstance(engine.commit_timeout("quick"), float)
    # Times before 1970 and a single event.
    engine.create_index("old")
    engine.ingest("old", [{"_time": "1969-12-31T23:59:58.500Z", "_id": "early"}])
    assert (engine.describe("old")["min_timestamp"],
            engine.describe("old")["max_timestamp"]) == (-2, -2)


def test_the_address_is_a_folder(tmp_path, flavor):
    folder = tmp_path / "data with space" / "chunks"
    plain = open_chunk_engine(folder, flavor)
    plain.create_index("main")
    plain.ingest("main", [{"_time": stamp(0), "_id": "a"}])
    options = {"reference": True} if flavor == "reference" else {}
    for url in ("file://" + str(folder), "file://" + str(folder).replace(" ", "%20"),
                "FILE://" + str(folder), "file:" + str(folder), str(folder) + os.sep,
                "  %s  " % folder):
        other = ChunkEngine(url, **options)
        assert other.root == str(folder), url
        assert other.list_indexes() == ["main"] and ids_in(other, "main") == ["a"]
    for url in ("http://127.0.0.1:7280", "https://search.example.com/chunks", "HTTP://localhost"):
        with pytest.raises(EngineError) as caught:
            ChunkEngine(url)
        assert caught.value.status is None and "folder" in str(caught.value)


def test_a_relative_address_is_under_the_working_folder(tmp_path, monkeypatch):
    monkeypatch.chdir(str(tmp_path))
    here = os.path.realpath(str(tmp_path))
    assert os.path.realpath(ChunkEngine("data/chunks").root) == os.path.join(here, "data", "chunks")
    for nothing in ("", None, "   "):
        assert os.path.realpath(ChunkEngine(nothing).root) \
            == os.path.join(here, "trailgrep-data", "chunks")
    assert ChunkEngine.default_url == "trailgrep-data/chunks"
    assert os.listdir(here) == [], "opening an engine writes nothing"


REJECTED = [{"_id": "no-time"}, {"_id": "bad-time", "_time": "yesterday"},
            {"_id": "number-time", "_time": 1797760800}, {"_id": "none-time", "_time": None},
            {"_id": "empty-time", "_time": ""},
            {"_id": "no-such-day", "_time": "2026-13-45T10:00:00Z"},
            {"_id": "list-time", "_time": ["2026-12-20T10:00:00Z"]},
            ["not", "an", "event"], "text", None, 5]


def test_events_without_a_valid_time_are_counted_as_rejected(engine):
    good = [{"_id": "good-%d" % number, "_time": stamp(number * 1000), "n": number}
            for number in range(5)]
    mixed = [good[0]] + REJECTED[:4] + good[1:3] + REJECTED[4:] + good[3:]
    fake = FakeEngine()
    fake.create_index("t")
    engine.create_index("t")
    wanted = fake.ingest("t", mixed)
    assert wanted == {"ingested": 5, "rejected": len(REJECTED)}
    assert engine.ingest("t", iter(mixed)) == wanted
    assert ids_in(engine) == sorted(event["_id"] for event in good)
    assert engine.ingest("t", REJECTED) == {"ingested": 0, "rejected": len(REJECTED)}
    assert engine.ingest("t", []) == {"ingested": 0, "rejected": 0}
    assert engine.ingest("t", (event for event in ())) == {"ingested": 0, "rejected": 0}
    assert engine.describe("t")["num_published_docs"] == 5
    assert not compare(fake, engine, {"size": 100, "track_total_hits": True,
                                      "sort": [{"_time": "asc"}]})


def test_commit_must_be_one_of_three_words_and_events_are_searchable_at_once(engine):
    engine.create_index("t")
    for number, commit in enumerate(("auto", "wait_for", "force")):
        engine.ingest("t", [{"_time": stamp(number), "_id": commit}], commit=commit)
        assert len(ids_in(engine)) == number + 1
    engine.ingest("t", [{"_time": stamp(9), "_id": "default"}])
    assert ids_in(engine) == ["auto", "default", "force", "wait_for"]
    for bad in ("now", "", None, "AUTO", True):
        with pytest.raises(EngineError):
            engine.ingest("t", [{"_time": stamp(5), "_id": "never"}], commit=bad)
        with pytest.raises(EngineError):
            engine.ingest("nope", [], commit=bad)
    assert len(ids_in(engine)) == 4


def kinds_cover(mine, theirs):
    """The fields whose kinds in `mine` do not hold all of the fake's."""
    return sorted(name for name, kinds in theirs.items()
                  if not kinds <= mine.get(name, frozenset()))


def test_field_types_name_at_least_the_kinds_the_fake_names(corpus):
    fake, chunk, events = corpus.fake, corpus.chunk, corpus.events
    theirs = fake.field_types(["corpus"])
    mine = chunk.field_types(["corpus"])
    assert not kinds_cover(mine, theirs)
    assert all(isinstance(kinds, frozenset) and kinds for kinds in mine.values())
    assert set().union(*mine.values()) <= {"text", "int", "float", "bool", "date"}
    assert "_all" not in mine
    # No field is made up, and a field with one kind of value has that kind only.
    assert set(mine) == set(theirs)
    assert mine["eventName"] == frozenset(["text"]) and mine["_time"] == frozenset(["date"])
    assert mine["bytes"] == theirs["bytes"] and mine["readOnly"] == frozenset(["bool"])
    for fields in (["status"], ["userIdentity.*"], ["*Name"], ["*"], ["user*", "status", "nope"],
                   ["requestParameters.*", "_t*"], ["nope"], [], ["*.*"], ["latency", "latency"]):
        wanted = fake.field_types(["corpus"], fields)
        found = chunk.field_types(["corpus"], fields)
        assert set(found) == set(wanted), fields
        assert found == dict((name, mine[name]) for name in wanted), fields
        assert chunk.field_types(["corpus"], iter(fields)) == found
    assert chunk.field_types(["corpus", "part"]) == mine
    # A time range: never a kind too few, never a field the index does not have.
    for position in (0, 60, 199, 333, 480):
        start = millis(events[position]["_time"]) // 1000
        for end in (start + 1, start + 40, None):
            inside = fake.field_types(["corpus"], None, start, end)
            found = chunk.field_types(["corpus"], None, start, end)
            assert not kinds_cover(found, inside), (start, end)
            assert all(kinds <= mine[name] for name, kinds in found.items())
            assert not kinds_cover(chunk.field_types(["corpus"], ["*Name", "status"], start, end),
                                   fake.field_types(["corpus"], ["*Name", "status"], start, end))
    last = millis(events[-1]["_time"]) // 1000
    assert chunk.field_types(["corpus"], None, last + 10, None) == {}
    assert chunk.field_types(["corpus"], None, None, millis(events[0]["_time"]) // 1000) == {}


def test_field_types_of_the_tricky_events(tricky):
    fake, chunk = tricky
    theirs, mine = fake.field_types(["t"]), chunk.field_types(["t"])
    assert not kinds_cover(mine, theirs)
    assert set(mine) == set(theirs), "a field that no event has, or one too few"
    for fields in (["when"], ["n"], ["\x00*"], ["a.*", "a"], ["_*"], ["x.", "y..z"], ["blob"]):
        assert not kinds_cover(chunk.field_types(["t"], fields), fake.field_types(["t"], fields))
        assert set(chunk.field_types(["t"], fields)) == set(fake.field_types(["t"], fields)), fields


def test_a_pickled_engine_works_on_the_same_folder(tmp_path, flavor, corpus_reference):
    events = corpus_reference.events[:120]
    fake, chunk = pair_of(tmp_path, flavor, events, (70, 50), chunk_rows=40)
    copy = pickle.loads(pickle.dumps(chunk))
    assert isinstance(copy, ChunkEngine) and copy is not chunk
    assert (copy.root, copy.chunk_rows, copy.timeout, copy.name) \
        == (chunk.root, 40, chunk.timeout, "chunk")
    assert copy.formats.compact == chunk.formats.compact == (flavor == "compact")
    compare_many(fake, copy, CHECKS)
    # What one writes the other reads, both ways.
    more = corpus_reference.events[120:150]
    fake.ingest("t", more)
    assert copy.ingest("t", more) == {"ingested": 30, "rejected": 0}
    compare_many(fake, chunk, CHECKS)
    copy.create_index("second")
    assert chunk.list_indexes() == ["second", "t"]
    chunk.delete_matching("t", 'eventName:"GetObject"')
    assert ids_in(copy) == ids_in(chunk) and len(copy.delete_tasks("t")) == 1
    again = pickle.loads(pickle.dumps(copy, protocol=2))
    assert ids_in(again) == ids_in(chunk)


def shape_of(value):
    """The keys and the kinds of values of an answer; a document is only called one."""
    if isinstance(value, dict):
        return dict((key, "a document" if key == "_source" else shape_of(inner))
                    for key, inner in value.items())
    if isinstance(value, list):
        return sorted(set(canon(shape_of(inner)) for inner in value))
    return type(value).__name__


def test_an_answer_has_the_shape_of_the_fake_s(tricky):
    fake, chunk = tricky
    for body in ({}, {"size": 3, "sort": [{"_time": "desc"}, {"_shard_doc": "desc"}]},
                 {"size": 3, "sort": [{"_time": "asc"}]}, {"size": 1, "track_total_hits": True},
                 {"size": 0, "aggs": {"notes": {"terms": {"field": "note"}},
                                      "span": {"stats": {"field": "n"}}}},
                 {"query": NOTHING, "aggs": {"first": {"min": {"field": "_time"}}}}):
        mine, theirs = chunk.search(["t"], body), fake.search(["t"], body)
        assert shape_of(mine) == shape_of(theirs), body
        assert mine["timed_out"] is False and mine["took"] >= 0
        assert mine["_shards"] == theirs["_shards"]


def test_a_returned_document_is_the_caller_s_own(tmp_path, flavor):
    events = [{"_time": stamp(number * 100), "_id": "d%d" % number, "note": "words %d" % number,
               "o": {"list": [1, 2, {"deep": "x"}]}} for number in range(7)]
    fake, chunk = pair_of(tmp_path, flavor, events, chunk_rows=3)
    body = {"size": 100, "sort": [{"_time": "asc"}], "track_total_hits": True,
            "aggs": {"deep": {"terms": {"field": "o.list.deep"}},
                     "notes": {"terms": {"field": "note"}}}}
    first = chunk.search(["t"], body)
    for hit in first["hits"]["hits"]:
        hit["_source"]["note"] = "changed"
        hit["_source"]["o"]["list"][2]["deep"] = "changed"
        hit["_source"]["o"]["list"].append(9)
        hit["_source"]["new"] = 1
        hit["sort"].append("mine")
    first["aggregations"]["deep"]["buckets"].append({"key": "mine", "doc_count": 1})
    assert not compare(fake, chunk, body), "a change to an answer changed the next answer"
    sources = [hit["_source"] for hit in chunk.search(["t"], body)["hits"]["hits"]]
    assert len(set(map(id, sources))) == len(sources)
    # Nor is an event that was given to `ingest` changed, or read again later.
    given = [{"_time": stamp(5000), "_id": "kept", "note": "as given", "o": {"list": [1]}}]
    copy = json.loads(json.dumps(given))
    fake.ingest("t", json.loads(json.dumps(given)))
    assert chunk.ingest("t", given) == {"ingested": 1, "rejected": 0}
    assert given == copy
    given[0]["o"]["list"].append(2)
    given[0]["note"] = "changed"
    assert not compare(fake, chunk, body)


def test_an_ingest_that_fails_half_way_stores_what_its_error_says(tmp_path, flavor):
    events = [{"_time": stamp(number * 100), "_id": "d%d" % number, "n": number}
              for number in range(8)]

    def failing():
        for event in events[:3]:
            yield event
        raise RuntimeError("the source failed")

    fake = FakeEngine()
    fake.create_index("t")
    fake.ingest("t", events)
    chunk = open_chunk_engine(tmp_path, flavor, chunk_rows=2)
    chunk.create_index("t")
    with pytest.raises(RuntimeError, match="the source failed") as failed:
        chunk.ingest("t", failing())
    # Three events were taken and no segment was written yet: none is stored, and the
    # error says so. They used to be written on the way out of the call that failed,
    # and a caller that then sent them again had them twice.
    assert (failed.value.accepted, failed.value.rejected) == (0, 0)
    assert ids_in(chunk) == []
    # The caller sends again what is not settled, and the index goes on working.
    load(chunk, "t", events[failed.value.accepted:], (3, 5))
    assert not compare(fake, chunk, {"size": 100, "sort": [{"_time": "asc"}],
                                     "track_total_hits": True,
                                     "aggs": {"total": {"sum": {"field": "n"}}}})


def test_an_empty_index_answers_like_the_fake(engine):
    fake = FakeEngine()
    fake.create_index("t")
    engine.create_index("t")
    bodies = [{}, {"size": 0}, {"size": 10, "sort": [{"_time": "desc"}]},
              {"query": phrase("_all", "x"), "track_total_hits": True},
              {"size": 0, "aggs": {"by": {"terms": {"field": "x"}},
                                   "all": {"stats": {"field": "x"}},
                                   "over": {"date_histogram": {"field": "_time",
                                                               "fixed_interval": "1m"}},
                                   "first": {"min": {"field": "_time"}},
                                   "middle": {"percentiles": {"field": "x"}},
                                   "distinct": {"cardinality": {"field": "x"}}}}]
    compare_many(fake, engine, bodies)
    assert engine.field_types(["t"]) == fake.field_types(["t"]) == {}
    assert engine.splits("t") == [] and engine.delete_tasks("t") == []
    assert engine.compact("t") == 0 and engine.count_delete_query("t", "*") == 0
    assert sorted(engine.delete_matching("t", "*")) == ["create_timestamp", "opstamp"]
    # An index that a deletion has emptied answers the same.
    events = [{"_time": stamp(number), "_id": "x%d" % number, "x": number} for number in range(5)]
    engine.ingest("t", events)
    assert engine.count_delete_query("t", "*") == 5
    engine.delete_matching("t", "*")
    compare_many(fake, engine, bodies)
    describe = engine.describe("t")
    assert describe["num_published_docs"] == 0 and describe["min_timestamp"] is None
    assert engine.splits("t") == [] and engine.compact("t") == 0


def test_times_long_before_1970_and_far_ahead(tmp_path, flavor):
    events = [{"_time": "1969-12-31T23:59:58.500Z", "_id": "early", "n": 1},
              {"_time": "1969-12-31T23:59:59.999999999Z", "_id": "edge", "n": 2},
              {"_time": "1970-01-01T00:00:00Z", "_id": "zero", "n": 3},
              {"_time": "1970-01-01T00:00:00.250Z", "_id": "after", "n": 4},
              {"_time": "1900-01-01T00:00:00Z", "_id": "old", "n": 5},
              {"_time": "1677-09-22T00:00:00Z", "_id": "oldest", "n": 6},
              {"_time": "2262-04-11T00:00:00Z", "_id": "newest", "n": 7}]
    fake, chunk = pair_of(tmp_path, flavor, events, (3, 4), chunk_rows=2)
    every = {"size": 100, "track_total_hits": True, "sort": [{"_time": "asc"}]}
    around = between("_time", gte="1969-12-31T00:00:00Z", lt="1970-01-02T00:00:00Z")
    bodies = [every, dict(every, sort=[{"_time": "desc"}, {"_shard_doc": "desc"}]), {"size": 0},
              dict(every, query=between("_time", lt="1970-01-01T00:00:00Z")),
              dict(every, query=between("_time", gte="1969-12-31T23:59:59Z",
                                        lte="1970-01-01T00:00:00Z")),
              {"size": 0, "query": around,
               "aggs": {"seconds": {"date_histogram": {"field": "_time", "fixed_interval": "1s"}},
                        "days": {"date_histogram": {"field": "_time", "fixed_interval": "1d"}}}},
              {"size": 0, "aggs": {"first": {"min": {"field": "_time"}},
                                   "last": {"max": {"field": "_time"}}}},
              {"size": 2, "sort": [{"_time": "asc"}]}, {"size": 2, "sort": [{"_time": "desc"}]}]
    compare_many(fake, chunk, bodies)
    for start, end in ((None, 0), (-2, 0), (-1, 1), (0, None), (-10 ** 10, None), (-1, -1)):
        compare_many(fake, chunk, bodies[:3], start=start, end=end)
    for order in ("asc", "desc"):
        check_walk(walk(chunk, ["t"], {"match_all": {}}, 2, order), every_match(fake, ["t"], {}),
                   order)
    found = chunk.describe("t")
    assert (found["min_timestamp"], found["max_timestamp"]) == (-9223286400, 9223286400)


ODD_NAMES = ["a\x00b", "q\"uote", "back\\slash", "new\nline", "k" * 300, "tab\tkey", "\u00e9cole",
             "a b.c d", "sl/ash", " ", "\ud800"]


def test_field_names_no_one_would_choose(tmp_path, flavor):
    events = [{"_time": stamp(0), "_id": "k1", "a\x00b": "inner nul key", "q\"uote": "quoted key",
               "back\\slash": "backslash key", "new\nline": "newline key", "k" * 300: "long key",
               "tab\tkey": 5, "\u00e9cole": "accent key", "a b": {"c d": "space key"},
               "sl/ash": "slash key"},
              {"_time": stamp(1), "_id": "k2", "a\x00b": 7, "q\"uote": [1, 2], "\u00e9cole": True,
               "": 5, " ": "space only key", "\ud800": "surrogate key"},
              {"_time": stamp(2), "_id": "k3", "x": 1}, {"_time": stamp(3), "_id": "k4", "x": 2}]
    fake, chunk = pair_of(tmp_path, flavor, events, (1, 3), chunk_rows=2)
    every = {"size": 100, "track_total_hits": True, "sort": [{"_time": "asc"}]}
    bodies = [every]
    for name in ODD_NAMES:
        bodies.append(dict(every, query=exists(name)))
        bodies.append(dict(every, query=phrase(name, "key")))
        bodies.append({"size": 0, "aggs": {"by": {"terms": {"field": name}}}})
    bodies.extend(dict(every, query=query) for query in (
        phrase("_all", "inner nul"), term("a\x00b", "7"), between("q\"uote", gte=2),
        phrase("_all", "surrogate key"), exists(""), term("", "5")))
    compare_many(fake, chunk, bodies)
    assert not kinds_cover(chunk.field_types(["t"]), fake.field_types(["t"]))
    assert set(chunk.field_types(["t"])) == set(fake.field_types(["t"]))
    chunk.compact("t")
    compare_many(fake, chunk, bodies)


def test_reserved_names_inside_a_value_are_fields_like_any_other(tmp_path, flavor):
    events = [{"_time": stamp(0), "_id": "outer",
               "": {"_id": "inner-id", "_type": "inner:type", "_file": "inner.log",
                    "note": "inner words"}},
              {"_time": stamp(1), "_id": "o2",
               "": [{"_id": "in-list"}, {"": {"_type": "deep:type"}}]},
              {"_time": stamp(2), "_id": "o3",
               "": {"_time": "2020-01-01T00:00:00Z", "_ingest_time": "2020-01-01T00:00:00Z",
                    "_long": ["zz"], "_all": ["zz words"]}},
              {"_time": stamp(3), "_id": "o4", "_type": {"a": "b"}, "_file": {"name": "a.log"},
               "_long": {"x": "y"}, "_ingest_time": {"z": "w"}},
              {"_time": stamp(4), "_id": "o5", "_time.x": "dotted", "_type.x": "t dotted"},
              {"_time": stamp(5), "_id": "o6", "x": 1}, {"_time": stamp(6), "_id": "o7", "x": 2}]
    fake, chunk = pair_of(tmp_path, flavor, events, (4, 3), chunk_rows=3)
    every = {"size": 100, "track_total_hits": True, "sort": [{"_time": "asc"}]}
    queries = [term("_id", "inner-id"), term("_id", "in-list"), term("_type", "inner:type"),
               term("_type", "deep:type"), term("_file", "inner.log"),
               phrase("_all", "inner words"), phrase("note", "inner"), term("_long", "zz"),
               phrase("_all", "zz words"), phrase("_type.a", "b"), phrase("_file.name", "a log"),
               phrase("_long.x", "y"), phrase("_ingest_time.z", "w"), phrase("_time.x", "dotted"),
               phrase("_type.x", "dotted"), exists("_type.a"), exists("_file.name"),
               wild("_id", "in*"), wild("_type", "*:type"), exists("_ingest_time"),
               between("_ingest_time", gte="2019-01-01T00:00:00Z"), phrase("_all", "b"),
               phrase("_all", "a log"), phrase("_all", "w")]
    bodies = [dict(every, query=query) for query in queries]
    bodies.append({"size": 0, "aggs": {"types": {"terms": {"field": "_type"}},
                                       "inner": {"terms": {"field": "_type.a"}},
                                       "first": {"min": {"field": "_ingest_time"}}}})
    compare_many(fake, chunk, bodies)
    chunk.compact("t")
    compare_many(fake, chunk, bodies)


def test_more_kinds_of_events_than_a_chunk_lists(tmp_path, flavor):
    assert maintain.MAX_TYPES < 70
    events = [{"_time": stamp(number * 10), "_id": "k%03d" % number,
               "_type": "type-%d" % (number % 70)} for number in range(210)]
    events += [{"_time": stamp(2100 + number * 10), "_id": "few%d" % number, "_type": "type-3"}
               for number in range(30)]
    fake, chunk = pair_of(tmp_path, flavor, events, (150, 90), chunk_rows=100)
    bodies = [{"query": query, "size": 100, "track_total_hits": True, "sort": [{"_time": "asc"}]}
              for query in (term("_type", "type-3"), term("_type", "type-69"),
                            term("_type", "nope"), term("_type", "TYPE-7", True),
                            wild("_type", "type-6*"), one_of("_type", ["type-1", "type-68"]),
                            {"bool": {"must_not": [term("_type", "type-3")]}})]
    bodies.append({"size": 0, "aggs": {"by": {"terms": {"field": "_type", "size": 100}},
                                       "distinct": {"cardinality": {"field": "_type"}}}})
    compare_many(fake, chunk, bodies)
    chunk.compact("t")
    compare_many(fake, chunk, bodies)


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0,
                    reason="needs a folder that this user cannot write to")
def test_a_folder_that_cannot_be_written_is_read_and_refuses_the_rest(tmp_path, flavor):
    events = [{"_time": stamp(number * 10), "_id": "r%03d" % number, "n": number}
              for number in range(40)]
    fake, chunk = pair_of(tmp_path, flavor, events[:30], (10, 10, 10), chunk_rows=7)
    folder = os.path.join(chunk.root, INDEX_PREFIX + "t")
    body = {"size": 100, "track_total_hits": True, "sort": [{"_time": "asc"}],
            "aggs": {"total": {"sum": {"field": "n"}}}}
    os.chmod(folder, 0o555)
    try:
        assert not compare(fake, chunk, body)
        assert chunk.count_delete_query("t", "n:[0 TO 3]") == 4
        assert chunk.describe("t")["num_published_docs"] == 30 and len(chunk.splits("t")) == 3
        for call in (lambda: chunk.ingest("t", events[30:]),
                     lambda: chunk.delete_matching("t", "n:[0 TO 3]"),
                     lambda: chunk.compact("t"),
                     lambda: chunk.set_retention("t", 3),
                     lambda: chunk.delete_index("t")):
            with pytest.raises(EngineError) as caught:
                call()
            assert caught.value.status is None
        # Nothing was done by halves.
        assert not compare(fake, chunk, body)
        assert chunk.delete_tasks("t") == [] and chunk.retention("t") is None
    finally:
        os.chmod(folder, 0o755)
    fake.ingest("t", events[30:])
    load(chunk, "t", events[30:])
    assert chunk.compact("t") >= 1
    assert not compare(fake, chunk, body)
    assert sorted(name for name in os.listdir(folder) if name.endswith(".tmp")) == []


def test_unfiltered_count_uses_only_the_current_live_segment_totals(engine, monkeypatch):
    from trailgrep.engine.chunk import search

    for index in ("a", "b"):
        engine.create_index(index)
        load(engine, index, [{"_time": stamp(n), "n": n} for n in range(120)], [60, 60])
    with monkeypatch.context() as patch:
        def unexpected(*args):
            pytest.fail("plain count enumerated the chunks")

        patch.setattr(search, "targets", unexpected)
        body = {"query": {"match_all": {}}, "size": 0, "track_total_hits": True}
        first = engine.search(["a", "b"], body)
        assert first["hits"]["hits"] == []
        assert first["hits"]["total"] == {"value": 240, "relation": "eq"}
        load(engine, "a", [{"_time": stamp(200), "n": 200}])
        engine.compact("a")
        assert engine.search(["a", "b"], body)["hits"]["total"]["value"] == 241
    assert engine.search(["a"], dict(body, query=term("n", 3)))["hits"]["total"]["value"] == 1
    assert len(engine.search(["b"], dict(body, size=3))["hits"]["hits"]) == 3
