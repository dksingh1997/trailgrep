"""The parts of the chunk engine, one at a time.

    rows.py       an event as a row, and a row as the document the query matchers read
    prune.py      what a query needs, which must never be more than the query asks for
    segment.py    one segment file
    store.py      the folder of an index
    maintain.py   writing, removing and merging segments

The in-memory engine of the tests is the reference here too: its documents (`fake._Doc`)
say what a row must give back, and its matchers (`fake.compile_query`) say which events a
query finds. The byte formats (`codec.py`, `tokenindex.py`) have tests of their own; where
a part works on encoded chunks these tests run on the reference formats and, when they can
be imported, on the compact ones.
"""

import collections
import decimal
import importlib
import json
import os
import random
import struct
import sys
import time
import zlib

import pytest

from trailgrep.core.flatten import flatten, leaf_to_str
from trailgrep.engine import INDEX_PREFIX, EngineError
from trailgrep.engine import fake as fake_module
from trailgrep.engine.chunk import maintain, prune, rows, search, segment
from trailgrep.engine.chunk.store import META_FILE, REFERENCE_VARIABLE, Formats, IndexFolder
from trailgrep.engine.fake import FakeEngine

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_chunk_engine import (REJECTED, TRICKY_EVENTS, TRICKY_QUERIES,  # noqa: E402
                               between, canon, exists, one_of, phrase, saying, shared_corpus,
                               show, stamp, term, wild)


# --------------------------------------------------------------------------- helpers


def compact_formats():
    """The compact byte formats; the test that asks is skipped while they cannot be used."""
    for module in ("trailgrep.engine.chunk.codec", "trailgrep.engine.chunk.tokenindex"):
        try:
            importlib.import_module(module)
        except Exception as err:  # the module is not finished
            pytest.skip("%s cannot be imported: %r" % (module, err))
    found = Formats(False)
    if not found.compact:
        pytest.skip("the compact formats are not in use")
    return found


@pytest.fixture(params=["reference", "compact"])
def formats(request):
    """The byte formats a part works with."""
    return Formats(True) if request.param == "reference" else compact_formats()


def new_folder(root, formats, name="t"):
    """The folder of a new, empty index."""
    folder = IndexFolder(str(root), name, formats)
    os.makedirs(folder.path)
    folder.write_meta({"v": 1})
    return folder


def write(folder, events, **options):
    """Write the events with one `SegmentWriter` and return the paths of its segments."""
    writer = maintain.SegmentWriter(folder, **options)
    for event in events:
        assert writer.add(event) is True
    return list(writer.close())


def plain_events(count, first=0):
    """Events a second apart, each with an `_id` and a number of its own."""
    return [{"_time": stamp(number * 1000), "_id": "p%04d" % number, "n": number,
             "_type": "kind:%d" % (number % 3), "word": "w%d" % (number % 5),
             "ip": "10.0.%d.%d" % (number % 7, number % 250)}
            for number in range(first, first + count)]


def segment_files(folder):
    return sorted(name for name in os.listdir(folder.path) if name.endswith(segment.SUFFIX))


def stored(folder):
    """`[(segment id, chunk uid, row)]` for every row of the live segments."""
    out = []
    for part in folder.live():
        for ordinal, info in enumerate(part.chunks):
            if not info.rows:
                assert part.chunk_bytes(ordinal) == b""
                continue
            chunk = folder.formats.decode(part.chunk_bytes(ordinal))
            assert chunk.count == info.rows
            out.extend((part.id, info.uid, row) for row in chunk.rows())
    return out


def ids_of(folder):
    return [row["_id"] for _, _, row in stored(folder)]


def search_keys(event):
    """What a search can ask the token index about an event, worked out from the document
    the fake makes of it: every token a phrase can match in it, the key of every two
    neighboring short numbers, the whole `_id` and `_file`, and the fields that hold a
    long value."""
    doc = fake_module._Doc(event, 0, "t")
    lists = list(doc.all_tokens)
    for path, leaves in doc.leaves.items():
        if path.startswith("_"):
            continue
        lists.extend(doc.text_tokens(path))
        # A number or a boolean is found by its text.
        lists.extend(fake_module._tokens(leaf_to_str(leaf)) for leaf in leaves
                     if not isinstance(leaf, str))
    keys = set()
    for found in lists:
        keys.update(token for token in found if token is not None)
        keys.update(rows.pair_keys(found))
    for name in ("_id", "_file"):
        keys.update(name + "=" + leaf for leaf in doc.raw_values(name))
    keys.update(rows.LONG_KEY + path for path in doc.long_values)
    return keys


def check_token_index(folder, events):
    """Every index key of every stored event leads to the chunk that holds it, and the
    footer of each chunk says what its rows are."""
    wanted = dict((event["_id"], search_keys(event)) for event in events)
    token_hash = folder.formats.token_hash
    seen = 0
    for part in folder.live():
        index = part.token_index()
        for ordinal, info in enumerate(part.chunks):
            if not info.rows:
                continue
            held = folder.formats.decode(part.chunk_bytes(ordinal)).rows()
            times = [rows.row_time(row) for row in held]
            assert (info.min_ns, info.max_ns) == (min(times), max(times))
            types = collections.Counter(value for row in held
                                        for value in rows.row_types(rows.visible(row)))
            assert info.types == dict(types) or info.types == {"*": info.rows}
            for row in held:
                seen += 1
                missing = [key for key in wanted[row["_id"]]
                           if not index.lookup(token_hash(key)) >> ordinal & 1]
                assert not missing, "the index does not lead to %s for %s" % (
                    row["_id"], show(sorted(missing)))
    return seen


# --------------------------------------------------------------------------- rows: leaves

KEYS = ["a", "b", "c", "a.b", "b.c", "", "a.", ".a", "_all", "_time", "_type", "x y", "\x00x",
        "A", 7]
LEAVES = [None, "", "text", "Mixed Case", 0, 1, -7, 2.5, 1.0, True, False,
          "2026-12-20T10:00:00Z", "x" * 300, float("inf"), decimal.Decimal("1.50")]


def random_value(rng, depth):
    roll = rng.random()
    if depth == 0 or roll < 0.4:
        return rng.choice(LEAVES)
    if roll < 0.75:
        return dict((rng.choice(KEYS), random_value(rng, depth - 1))
                    for _ in range(rng.randrange(0, 4)))
    made = [random_value(rng, depth - 1) for _ in range(rng.randrange(0, 4))]
    return tuple(made) if rng.random() < 0.1 else made


def random_event(rng):
    return dict((rng.choice(KEYS), random_value(rng, 4)) for _ in range(rng.randrange(1, 6)))


def paths_to_ask(event):
    """The paths the event has, and paths near them that it does not have."""
    found = list(flatten(event))
    asked = set(found)
    asked.update(["", "nope", "a", "a.b", "a.b.c", "_all", "_all.a", ".", "..", "a..b", "7"])
    for path in found:
        pieces = path.split(".")
        asked.update(".".join(pieces[:cut]) for cut in range(1, len(pieces)))
        asked.update([path + ".", path + ".a", "." + path, path[:-1], path.upper()])
    return sorted(asked)


def typed(leaves):
    """Leaves as text in which 1, 1.0, True and "1" differ."""
    return [(type(leaf).__name__, repr(leaf)) for leaf in leaves]


@pytest.mark.parametrize("seed", range(4))
def test_leaves_at_gives_what_flatten_gives_for_one_path(seed):
    rng = random.Random(seed)
    asked = 0
    for _ in range(150):
        event = random_event(rng)
        flat = flatten(event)
        for path in paths_to_ask(event):
            assert typed(rows.leaves_at(event, path)) == typed(flat.get(path, [])), \
                "path %r of %r" % (path, event)
            asked += 1
    assert asked > 2000


def test_leaves_at_reads_the_tricky_events_as_flatten_does():
    for event in TRICKY_EVENTS + shared_corpus().events[:60]:
        for source in (event, fake_module.stored_event(event)):
            flat = flatten(source)
            for path in paths_to_ask(source):
                assert typed(rows.leaves_at(source, path)) == typed(flat.get(path, [])), \
                    "path %r of %r" % (path, source)


def test_leaves_at_examples():
    event = {"a": {"b": 1, "c": [2, {"d": 3}, [4, None]]}, "a.b": "also", "": {"e": True},
             "_all": ["never"], "t": (5, 6), "o": decimal.Decimal("1.50"),
             "x": {"": "under empty", "_all": "kept"}}
    assert rows.leaves_at(event, "a.b") == [1, "also"]
    assert rows.leaves_at(event, "a.c") == [2, 4]
    assert rows.leaves_at(event, "a.c.d") == [3]
    assert rows.leaves_at(event, "a") == [] and rows.leaves_at(event, "a.c.d.e") == []
    assert rows.leaves_at(event, "e") == [True]
    assert rows.leaves_at(event, "_all") == [] and rows.leaves_at(event, "") == []
    assert rows.leaves_at(event, "t") == [5, 6] and rows.leaves_at(event, "o") == ["1.50"]
    assert rows.leaves_at(event, "x.") == ["under empty"]
    assert rows.leaves_at(event, "x._all") == ["kept"]


# --------------------------------------------------------------------------- rows: documents

#: Events about the keys a row keeps for itself, beside the tricky ones.
ROW_EVENTS = [
    saying({"_time": stamp(1), "_id": "own-keys", "\x00x": "mine", "\x00f": 1,
            "\x00g": ["a path"], "\x00l": "lower", "\x00\x00x": "two", "\x00": "bare"},
           "more words", "192.168.1.1"),
    {"_time": stamp(2), "_id": "less", "\x00x": "mine", "note": "three words here",
     "_all": ["three"]},
    {"_time": stamp(3), "_id": "folded", "note": "\u212aELVIN \u0130STANBUL", "_file": "\u212a.log",
     "_all": ["\u212aELVIN \u0130STANBUL", "\u212a.log", "\u0130 more"]},
    {"_time": stamp(4), "_id": "long-date",
     "when": "2026-12-20T04:30:02.%sZ" % ("5" * 300), "o": {"at": "2026-12-20T04:30:02.%sZ"
                                                            % ("6" * 300)}},
    {"_time": stamp(5), "_id": "long-date-list", "_long": ["given"],
     "when": "2026-12-20T04:30:02.%sZ" % ("5" * 300)},
    {"_time": stamp(6), "_id": "long-not-a-list", "_long": "when", "blob": "b" * 400},
    {"_time": "2026-12-20T10:00:07.000000000Z", "_ingest_time": "2026-12-20T10:00:09.999999999Z",
     "_id": "times"},
    {"_time": stamp(8)},
    {"_time": stamp(9), "_id": "own-numbers", "\x00o": 3, "\x00n": "seven", "\x00o\x00n": [1, 2]},
]


def facts_of(doc):
    """What the query matchers read from a document."""
    return {"source": canon(doc.source), "leaves": canon(doc.leaves),
            "all_tokens": set(tuple(tokens) for tokens in doc.all_tokens),
            "time_ns": doc.time_ns, "ingest_ns": doc.ingest_ns,
            "long_values": list(doc.long_values)}


def differences(event, row):
    """The names of the things a document made of `row` gives differently from the
    document the fake makes of `event`."""
    want = facts_of(fake_module._Doc(event, 7, "t"))
    got = facts_of(rows.LazyDoc(row, 7, "t"))
    return ["%s: %s, the fake has %s" % (name, show(got[name], 300), show(want[name], 300))
            for name in sorted(want) if got[name] != want[name]]


def test_a_row_gives_the_document_the_fake_makes_of_the_event():
    events = TRICKY_EVENTS + ROW_EVENTS + shared_corpus().events[:150]
    failed = []
    for event in events:
        tokens, kinds = set(), {}
        prepared = rows.prepare(event, tokens, kinds)
        assert prepared is not None
        problems = differences(event, prepared.row)
        if canon(rows.visible(prepared.row)) != canon(fake_module.stored_event(event)):
            problems.append("visible() is not the stored event")
        if prepared.time_ns != fake_module._Doc(event, 0, "t").time_ns:
            problems.append("time_ns is %r" % (prepared.time_ns,))
        if rows.row_time(prepared.row) != prepared.time_ns:
            problems.append("row_time is %r" % (rows.row_time(prepared.row),))
        types = [leaf for leaf in flatten(event).get("_type", []) if isinstance(leaf, str)]
        if prepared.types != types or rows.row_types(rows.visible(prepared.row)) != types:
            problems.append("types are %r, the event has %r" % (prepared.types, types))
        if problems:
            failed.append("%s\n  %s" % (show(event, 300), "\n  ".join(problems)))
    assert not failed, "%d of %d events:\n%s" % (len(failed), len(events), "\n".join(failed[:5]))


def test_a_row_read_back_from_a_chunk_gives_the_same_document(formats):
    events = TRICKY_EVENTS + ROW_EVENTS + shared_corpus().events[:150]
    made = [rows.prepare(event, set(), {}).row for event in events]
    failed = []
    for at in range(0, len(events), 9):
        chunk = formats.decode(formats.encode(made[at:at + 9]))
        assert chunk.count == len(made[at:at + 9])
        for event, row in zip(events[at:at + 9], chunk.rows()):
            problems = differences(event, row)
            if problems:
                failed.append("%s\n  %s" % (show(event, 300), "\n  ".join(problems)))
    assert not failed, "%d of %d events:\n%s" % (len(failed), len(events), "\n".join(failed[:5]))


def test_a_row_does_not_keep_all_and_keeps_the_event_s_own_keys_apart():
    event = ROW_EVENTS[0]
    row = rows.prepare(event, set(), {}).row
    assert "_all" not in row and "_all" not in rows.visible(row)
    assert rows.visible(row) == fake_module.stored_event(event)
    # The engine's own keys start with U+0000; a key of the event that does is kept
    # under a name that cannot be one of them.
    assert row[rows.EXTRA_ALL] == ["more words", "192.168.1.1"]
    own = [key for key in row if key.startswith("\x00") and not key.startswith("\x00\x00")]
    assert set(own) <= {rows.EXTRA_ALL, rows.FULL_ALL, rows.LONG_PATHS, rows.FOLDED}
    numbers = rows.prepare(ROW_EVENTS[-1], set(), {}).row
    assert rows.ROW_ORIGIN not in numbers and rows.ROW_NUMBER not in numbers
    assert rows.visible(numbers) == ROW_EVENTS[-1]
    assert len(row) == len(event) - 1 + len(own)
    # An `_all` that says less than the values is kept whole.
    less = rows.prepare(ROW_EVENTS[1], set(), {}).row
    assert less[rows.FULL_ALL] == ["three"]
    # An event that needs none of this is stored as it is.
    plain = {"_time": "2026-12-20T10:00:00Z", "_id": "a", "note": "some words", "n": 5}
    assert rows.prepare(plain, set(), {}).row == plain
    assert rows.visible(plain) is plain


def test_prepare_refuses_what_the_fake_rejects():
    fake = FakeEngine()
    fake.create_index("t")
    for event in REJECTED:
        tokens, kinds = set(), {}
        assert fake.ingest("t", [event]) == {"ingested": 0, "rejected": 1}
        assert rows.prepare(event, tokens, kinds) is None, event
        assert not tokens and not kinds, "a refused event left something behind"


def test_the_tokens_of_an_event_are_what_a_search_for_it_asks_the_index():
    failed = []
    events = TRICKY_EVENTS + ROW_EVENTS + shared_corpus().events[:150]
    for event in events:
        tokens = set()
        row = rows.prepare(event, tokens, {}).row
        wanted = search_keys(event)
        if not wanted <= tokens:
            failed.append("%s lacks %s" % (show(event, 200), show(sorted(wanted - tokens), 300)))
        # What a merge builds an index from again leads to the event too.
        again = rows.index_keys(row)
        if not wanted <= again:
            failed.append("%s: index_keys lacks %s"
                          % (show(event, 200), show(sorted(wanted - again), 300)))
    assert not failed, "%d of %d events:\n%s" % (len(failed), len(events), "\n".join(failed[:5]))


def test_the_kinds_of_an_event_cover_the_kinds_the_fake_names():
    failed = []
    for event in TRICKY_EVENTS + ROW_EVENTS + shared_corpus().events[:40]:
        fake = FakeEngine()
        fake.create_index("t")
        assert fake.ingest("t", [event])["ingested"] == 1
        wanted = fake.field_types(["t"])
        kinds = {}
        rows.prepare(event, set(), kinds)
        found = dict((path, frozenset(kind for kind, bit in segment.KIND_BITS.items()
                                      if bits & bit)) for path, bits in kinds.items())
        short = sorted(path for path, names in wanted.items()
                       if not names <= found.get(path, frozenset()))
        extra = sorted(set(found) - set(wanted))
        if short or extra:
            failed.append("%s: too few kinds for %r, fields the fake does not name %r"
                          % (show(event, 200), short, extra))
    assert not failed, "\n".join(failed[:5])


def test_pair_keys_name_neighboring_short_numbers():
    assert rows.pair_keys(["10", "0", "4", "17"]) == ["10.0", "0.4", "4.17"]
    assert rows.pair_keys(["1234", "5", "6"]) == ["5.6"]
    assert rows.pair_keys(["a", "1", None, "2", "3", "x4", "5"]) == ["2.3"]
    assert rows.pair_keys(["007", "1", "0001"]) == ["007.1"]
    assert rows.pair_keys([]) == [] and rows.pair_keys(["1"]) == []
    assert rows.tokens_of(["Hello World 10.0.4.17", "port:8080 1_2"]) == {
        "hello", "world", "10", "0", "4", "17", "10.0", "0.4", "4.17", "port", "8080", "1", "2",
        "1.2"}
    # No key reaches from one string into the next.
    assert "1.2" not in rows.tokens_of(["1", "2"])
    tokens = set()
    rows.prepare({"_time": stamp(0), "a": "x 1", "b": "2 y", "c": [3, 4]}, tokens, {})
    assert {"1", "2", "3", "4", "x", "y"} <= tokens
    assert not {"1.2", "2.3", "3.4"} & tokens


def test_agg_fields_names_every_field_once_in_the_order_met():
    aggs = {"by": {"terms": {"field": "x"},
                   "aggs": {"top": {"max": {"field": "y"}}, "again": {"min": {"field": "x"}}}},
            "over": {"date_histogram": {"field": "_time", "fixed_interval": "1m"},
                     "aggregations": {"n": {"cardinality": {"field": "z.w"}}}},
            "odd": {"terms": {"field": 5}}, "odder": "text"}
    assert rows.agg_fields(aggs) == ["x", "y", "_time", "z.w"]
    assert rows.agg_fields({}) == [] and rows.agg_fields(None) == []


# --------------------------------------------------------------------------- prune


class Known(object):
    """One event, and what a need can be asked about it."""

    def __init__(self, event):
        self.event = event
        self.tokens = set()
        prepared = rows.prepare(event, self.tokens, {})
        self.time_ns = prepared.time_ns
        self.row = prepared.row
        # The text of every leaf of the row: the event's values as they are stored, and
        # what the row keeps of an `_all` that says more.
        self.texts = [leaf_to_str(leaf).lower()
                      for leaves in flatten(prepared.row).values() for leaf in leaves]
        self.types = prepared.types
        self.doc = fake_module._Doc(event, 0, "t")

    def label(self):
        return str(self.event["_id"]) if "_id" in self.event else show(self.event, 80)


def holds(need, known):
    """A need, asked of one event as prune.py says what it means."""
    kind = need[0]
    if kind == "any":
        return True
    if kind == "none":
        return False
    if kind == "tok":
        return need[1] in known.tokens
    if kind == "sub":
        return any(need[1] in text for text in known.texts)
    if kind == "type":
        return need[1] in known.types
    if kind == "and":
        return all(holds(part, known) for part in need[1])
    if kind == "or":
        return any(holds(part, known) for part in need[1])
    raise AssertionError("a need of an unknown kind: %r" % (need,))


def unsound(queries, known):
    """`(query, event)` for every event a query finds and its need or its time bounds
    leave out."""
    lost = []
    compiled = 0
    for query in queries:
        try:
            matcher = fake_module.compile_query(query)
        except EngineError:
            continue  # refused by both engines before anything is read
        compiled += 1
        need = prune.need_of(query)
        low, high = prune.time_bounds(query)
        for one in known:
            if not matcher(one.doc):
                continue
            if not holds(need, one):
                lost.append("%s finds %s; its need %s does not hold"
                            % (show(json.dumps(query), 300), one.label(), show(need, 300)))
            elif (low is not None and one.time_ns < low) \
                    or (high is not None and one.time_ns >= high):
                lost.append("%s finds %s; its time bounds %r leave it out"
                            % (show(json.dumps(query), 300), one.label(), (low, high)))
    assert compiled > len(queries) * 0.8
    return lost


@pytest.fixture(scope="module")
def known_corpus():
    return [Known(event) for event in shared_corpus().events]


@pytest.fixture(scope="module")
def known_tricky():
    return [Known(event) for event in TRICKY_EVENTS]


def test_a_need_never_leaves_out_an_event_of_the_corpus_that_the_query_finds(known_corpus):
    corpus = shared_corpus()
    queries = corpus.random_queries() + corpus.fraction_queries()[::6]
    assert len(queries) > 350
    lost = unsound(queries, known_corpus)
    assert not lost, "%d matches are left out:\n%s" % (len(lost), "\n".join(lost[:8]))


def test_a_need_never_leaves_out_a_tricky_event_that_the_query_finds(known_tricky):
    lost = unsound(TRICKY_QUERIES, known_tricky)
    assert not lost, "%d matches are left out:\n%s" % (len(lost), "\n".join(lost[:12]))


def timed_queries(corpus):
    """Queries of the corpus under a range on `_time`, in the places a body can hold one."""
    events = corpus.events
    queries = []
    inner = corpus.random_queries()[::9]
    spans = [{"gte": events[100]["_time"], "lt": events[300]["_time"]},
             {"gt": events[100]["_time"], "lte": events[300]["_time"]},
             {"gte": events[250]["_time"]}, {"lt": events[250]["_time"]},
             {"gte": events[400]["_time"], "lte": events[400]["_time"]},
             {"gt": events[300]["_time"], "lt": events[100]["_time"]}]
    for number, query in enumerate(inner):
        span = between("_time", **spans[number % len(spans)])
        other = between("_time", **spans[(number + 2) % len(spans)])
        queries.append({"bool": {"filter": [span, query]}})
        queries.append({"bool": {"must": query, "filter": span}})
        queries.append({"bool": {"must": [{"bool": {"filter": [span]}}, other],
                                 "should": [query]}})
        queries.append({"bool": {"should": [span, query]}})
        queries.append({"bool": {"must": [query], "must_not": [span]}})
        queries.append({"bool": {"filter": [query, {"bool": {"should": [span, other]}}]}})
    queries.extend(between("_time", **span) for span in spans)
    return queries


def test_time_bounds_never_leave_out_an_event_the_query_finds(known_corpus):
    queries = timed_queries(shared_corpus())
    lost = unsound(queries, known_corpus)
    assert not lost, "%d matches are left out:\n%s" % (len(lost), "\n".join(lost[:8]))
    # The bounds are there to be used: a required range gives them.
    assert sum(1 for query in queries if prune.time_bounds(query) != (None, None)) \
        >= len(queries) // 3


def test_a_query_without_its_time_range_finds_the_same_events_inside_the_range(known_corpus):
    queries = timed_queries(shared_corpus())
    changed = 0
    for query in queries:
        stripped = prune.strip_time(query)
        if stripped is query:
            assert prune.time_bounds(query) == (None, None) or query == stripped
            continue
        changed += 1
        low, high = prune.time_bounds(query)
        matcher, plain = fake_module.compile_query(query), fake_module.compile_query(stripped)
        for one in known_corpus:
            inside = (low is None or one.time_ns >= low) and (high is None or one.time_ns < high)
            if inside:
                assert bool(plain(one.doc)) == bool(matcher(one.doc)), (query, one.label())
            else:
                assert not matcher(one.doc), (query, one.label())
    assert changed >= len(queries) // 3
    for query in ({"match_all": {}}, phrase("_all", "x"), {"bool": {"must_not": [exists("a")]}},
                  {"bool": {"should": [between("_time", gte=stamp(0))]}}, None, [], {}):
        assert prune.strip_time(query) is query


def moment(text):
    return fake_module._nanos(text)


def test_time_bounds_examples():
    low, high = "2026-12-20T10:00:05.250Z", "2026-12-20T10:00:09Z"
    assert prune.time_bounds(between("_time", gte=low, lt=high)) == (moment(low), moment(high))
    assert prune.time_bounds(between("_time", gt=low, lte=high)) \
        == (moment(low) + 1, moment(high) + 1)
    assert prune.time_bounds(between("_time", gte=low)) == (moment(low), None)
    assert prune.time_bounds(between("_time", lt=high)) == (None, moment(high))
    # The narrowest of several, wherever the query requires them.
    nested = {"bool": {"must": [between("_time", gte=low), phrase("_all", "x")],
                       "filter": {"bool": {"filter": [between("_time", gte=stamp(0), lt=high)]}}}}
    assert prune.time_bounds(nested) == (moment(low), moment(high))
    # A range that is not required, or is on another field, bounds nothing.
    for query in ({"bool": {"should": [between("_time", gte=low)]}},
                  {"bool": {"must_not": [between("_time", gte=low)]}},
                  between("_ingest_time", gte=low), between("when", gte=low),
                  {"match_all": {}}, phrase("_all", "x"), None, [], {}, {"range": 5},
                  {"range": {"_time": "soon"}}, between("_time", gte="soon")):
        assert prune.time_bounds(query) == (None, None), query


def test_a_need_holds_for_the_event_and_not_for_one_without_the_words():
    cases = [
        (phrase("_all", "Hello World"), {"note": "say hello world"}, {"note": "hello there"}),
        (phrase("note", "10.0.4.17"), {"note": "from 10.0.4.17"}, {"note": "17.4.0.10 10 0"}),
        (phrase("note", "hello"), {"note": "Hello"}, {"other": "bye"}),
        (term("_all", "bonus"), {"note": "Bonus points"}, {"note": "points"}),
        (term("n", "5"), {"n": 5}, {"n": 6}),
        (term("n", "5"), {"n": 5.0}, {"n": "six"}),
        (term("flag", "true"), {"flag": True}, {"flag": False}),
        (one_of("note", ["alpha", "beta"]), {"note": "beta"}, {"note": "gamma"}),
        (term("_type", "aws:cloudtrail"), {"_type": "aws:cloudtrail"}, {"_type": "okta:system"}),
        (phrase("_type", "a:b"), {"_type": ["x:y", "a:b"]}, {"_type": "a:c"}),
        (term("_id", "abc-1"), {"_id": "abc-1"}, {"_id": "abc-2"}),
        (term("_file", "logs/a.gz"), {"_file": "logs/a.gz"}, {"_file": "logs/b.gz"}),
        (term("_long", "blob"), {"blob": "x" * 300}, {"blob": "short"}),
        (wild("note", "den*"), {"note": "Access denied"}, {"note": "allowed"}),
        (wild("_file", "logs/*.gz"), {"_file": "logs/a.gz"}, {"_file": "tmp/a.zip"}),
        ({"bool": {"must": [phrase("_all", "alpha"), phrase("_all", "beta")]}},
         {"note": "alpha", "more": "beta"}, {"note": "alpha"}),
        ({"bool": {"filter": phrase("_all", "alpha"), "must_not": [phrase("_all", "beta")]}},
         {"note": "alpha"}, {"note": "gamma"}),
        ({"bool": {"should": [phrase("_all", "alpha"), term("_id", "b")]}},
         {"_id": "b"}, {"_id": "c", "note": "gamma"}),
        ({"bool": {"must": [exists("note")], "should": [phrase("_all", "alpha")],
                   "minimum_should_match": 1}}, {"note": "alpha"}, {"note": "gamma"}),
    ]
    for query, with_it, without in cases:
        need = prune.need_of(query)
        matcher = fake_module.compile_query(query)
        found = Known(dict(with_it, _time=stamp(0)))
        other = Known(dict(without, _time=stamp(0)))
        assert matcher(found.doc) and not matcher(other.doc), query
        assert holds(need, found), "%r: the need %r leaves the match out" % (query, need)
        assert not holds(need, other), "%r: the need %r narrows nothing" % (query, need)


def test_what_is_not_understood_needs_nothing():
    for query in ({"match_all": {}}, exists("note"), between("n", gte=5),
                  between("_time", gte=stamp(0)), {"bool": {}},
                  {"bool": {"must_not": [phrase("_all", "x")]}},
                  {"bool": {"must": [exists("a")], "should": [phrase("_all", "x")]}},
                  {"bool": {"should": [phrase("_all", "x"), exists("a")]}},
                  {"bool": {"should": [phrase("_all", "x")], "minimum_should_match": 0}},
                  phrase("_time", "2026-12-20T10:00:00Z"), wild("_time", "2026*"),
                  phrase("when", "2026-12-20T10:00:00Z"),
                  None, [], {}, "text", 5, {"term": "x"}, {"match_phrase": {}}, {"terms": {}},
                  {"terms": {"a": "b"}}, {"terms": {"a": [["x"]]}}, {"wildcard": {"a": 5}},
                  {"wildcard": {"_all": {"value": None}}}, {"match_phrase": {"_all": {"query": 5}}},
                  {"term": {"a": {"value": ["x"]}}}, {"term": {"a": True}}, {"bool": []},
                  {"bool": {"must": "x"}}, {"bool": {"must": [5]}}, {"fuzzy": {"a": "b"}},
                  {"term": {"a": "x"}, "match_all": {}}):
        assert prune.need_of(query) == prune.ANY, query
    assert prune.ANY == ("any",) and prune.NONE == ("none",)


def test_chunk_mask_reads_a_need_from_the_bitmaps_of_its_parts():
    tokens = {"a": 0b0011, "b": 0b0110, "c": 0b1000, "wide": 0b110000}
    types = {"t": 0b0101}

    def mask(need, everything=0b1111):
        return prune.chunk_mask(need, lambda token: tokens.get(token, 0),
                                lambda value: types.get(value, 0), everything)

    assert mask(prune.ANY) == 0b1111 and mask(prune.NONE) == 0
    assert mask(("tok", "a")) == 0b0011 and mask(("tok", "nope")) == 0
    assert mask(("tok", "wide")) == 0, "a chunk outside `everything` is never named"
    assert mask(("type", "t")) == 0b0101 and mask(("type", "u")) == 0
    assert mask(("sub", "anything")) == 0b1111, "only rows can answer `sub`"
    assert mask(("and", [("tok", "a"), ("tok", "b")])) == 0b0010
    assert mask(("and", [("tok", "a"), ("tok", "c")])) == 0
    assert mask(("and", [("tok", "a"), ("sub", "x"), ("type", "t")])) == 0b0001
    assert mask(("or", [("tok", "a"), ("tok", "c")])) == 0b1011
    assert mask(("or", [("tok", "a"), ("sub", "x")])) == 0b1111
    assert mask(("or", [("tok", "nope"), prune.NONE])) == 0
    assert mask(("and", [("or", [("tok", "a"), ("tok", "c")]), ("type", "t")])) == 0b0001
    assert mask(("tok", "a"), 0b0010) == 0b0010 and mask(prune.ANY, 0b0100) == 0b0100
    assert mask(("or", [("tok", "a"), ("tok", "b")]), 0) == 0


def test_first_of_keeps_one_part_of_an_and_that_asks_for_tokens():
    def tok(text):
        return ("tok", text)

    identifier = ("and", [tok("3038ebd2"), tok("c98a"), tok("4c65"), tok("9b6e"),
                          tok("e22506292313")])
    assert prune.first_of(identifier) == tok("e22506292313"), "the longest token"
    assert prune.first_of(("and", [tok("ab"), tok("cd")])) == tok("ab"), "the first of two"
    # What the token index is not asked for costs nothing and stays.
    assert prune.first_of(("and", [("type", "x"), tok("ab"), ("sub", "q"), tok("abcd")])) == \
        ("and", [("type", "x"), ("sub", "q"), tok("abcd")])
    # Every part of an "or" is asked for, and an "or" is as rare as its commonest part.
    either = ("or", [tok("createkeypair"), tok("runinstances")])
    assert prune.first_of(("and", [either, tok("us"), tok("west"), tok("2")])) == either
    assert prune.first_of(("and", [("or", [tok("x"), tok("longlonglong")]),
                                   tok("abc")])) == tok("abc")
    assert prune.first_of(("or", [("and", [tok("aa"), tok("bbbb")]), tok("c")])) == \
        ("or", [tok("bbbb"), tok("c")])
    assert prune.first_of(("and", [("or", [("and", [tok("x"), tok("yyyyy")]), tok("zzz")]),
                                   ("type", "t")])) == \
        ("and", [("type", "t"), ("or", [tok("yyyyy"), tok("zzz")])])
    for same in (prune.ANY, prune.NONE, tok("a"), ("type", "t"), ("sub", "x"),
                 ("or", [tok("a"), tok("bb")]), ("and", [("type", "t"), tok("abcd")]),
                 ("and", [("sub", "zz"), ("type", "x")])):
        assert prune.first_of(same) is same, same


def test_a_need_lets_through_no_chunk_that_its_first_part_does_not():
    rng = random.Random(7)
    words = ["a", "bb", "ccc", "dddd", "eeeee", "ffffff"]

    def some(depth):
        if depth == 0 or rng.random() < 0.35:
            return rng.choice([("tok", rng.choice(words)), ("tok", rng.choice(words)),
                               ("type", rng.choice("tu")), ("sub", "x")])
        return (rng.choice(["and", "or"]), [some(depth - 1) for _ in range(rng.randint(2, 4))])

    shorter = 0
    for _ in range(3000):
        need = some(3)
        tokens = dict((word, rng.getrandbits(8)) for word in words)
        types = {"t": rng.getrandbits(8), "u": rng.getrandbits(8)}

        def mask(part, everything=0xFF):
            return prune.chunk_mask(part, tokens.__getitem__, types.__getitem__, everything)

        first = prune.first_of(need)
        whole, begun = mask(need), mask(first)
        assert not whole & ~begun, (need, first)
        assert mask(need, begun) == whole, "asked again within what the first part left"
        assert set(prune.tokens_of(first)) <= set(prune.tokens_of(need))
        shorter += len(prune.tokens_of(first)) < len(prune.tokens_of(need))
    assert shorter > 1000


def test_row_candidates_are_the_rows_whose_text_holds_what_is_needed(formats):
    events = [{"_time": stamp(0), "note": "Alpha beta", "n": 5},
              {"_time": stamp(1), "note": "beta GAMMA", "ip": "10.0.4.17"},
              {"_time": stamp(2), "note": "\u212aelvin d\u00e9j\u00e0", "n": 55},
              {"_time": stamp(3), "note": "delta"}]
    chunk = formats.decode(formats.encode([rows.prepare(event, set(), {}).row
                                           for event in events]))

    def found(need, cache=None):
        return prune.row_candidates(need, chunk, cache)

    def keeps(need, wanted):
        """Rows that must be candidates; None stands for every row."""
        got = found(need)
        assert got is None or (got == sorted(got) and set(wanted) <= set(got)), (need, got)
        return got

    assert found(prune.ANY) is None and found(prune.NONE) == []
    assert keeps(("tok", "beta"), [0, 1]) == [0, 1]
    assert keeps(("tok", "gamma"), [1]) == [1]
    assert keeps(("sub", "amm"), [1]) == [1]
    assert keeps(("tok", "kelvin"), [2]) == [2], "the Kelvin sign is found by its lower case"
    assert keeps(("tok", "nothing"), []) == []
    # Needs a search of the text cannot answer keep every row.
    for need in (("tok", "10.0"), ("tok", "d\u00e9j\u00e0"), ("tok", "_id=x"), ("type", "t"),
                 ("tok", "")):
        assert found(need) is None, need
    assert keeps(("and", [("tok", "beta"), ("tok", "alpha")]), [0]) == [0]
    assert keeps(("and", [("tok", "beta"), ("type", "t"), ("tok", "10.0")]), [0, 1]) == [0, 1]
    assert found(("and", [("tok", "beta"), ("tok", "delta")])) == []
    assert found(("and", [("type", "t"), ("tok", "10.0")])) is None
    assert keeps(("or", [("tok", "alpha"), ("tok", "delta")]), [0, 3]) == [0, 3]
    assert found(("or", [("tok", "alpha"), ("type", "t")])) is None
    assert found(("or", [("tok", "nothing"), prune.NONE])) == []
    # A number is found by its digits, in a number and in text.
    assert set(keeps(("tok", "5"), [0])) >= {0, 2}
    # With a cache the answers are the same.
    cache = {}
    for need in (("tok", "beta"), ("and", [("tok", "beta"), ("tok", "alpha")]),
                 ("or", [("tok", "alpha"), ("tok", "delta")]), ("tok", "beta")):
        assert found(need, cache) == found(need)
    assert cache


def test_the_index_and_the_row_filter_keep_every_event_a_need_holds_for(tmp_path, formats,
                                                                        known_tricky,
                                                                        known_corpus):
    """Whatever a need says of an event (asked directly, as above), the token index, the
    `_type` lists and the search of a chunk's text say of it too."""
    known = known_tricky + known_corpus[:130]
    folder = new_folder(tmp_path, formats)
    assert len(write(folder, [one.event for one in known], chunk_rows=7, segment_chunks=64)) == 1
    part = folder.live()[0]
    index = part.token_index()
    token_hash = formats.token_hash
    chunks = [formats.decode(part.chunk_bytes(ordinal)) for ordinal in range(len(part.chunks))]
    assert sum(chunk.count for chunk in chunks) == len(known) and len(chunks) >= 30
    queries = TRICKY_QUERIES + shared_corpus().random_queries()[::4]
    lost = []
    asked = 0
    for query in queries:
        need = prune.need_of(query)
        if need == prune.ANY:
            continue
        asked += 1
        mask = prune.chunk_mask(need, lambda token: index.lookup(token_hash(token)),
                                part.types_mask, part.everything)
        candidates = {}
        for position, one in enumerate(known):
            if not holds(need, one):
                continue
            ordinal, row = divmod(position, 7)
            if not mask >> ordinal & 1:
                lost.append("%s: the chunk of %s is left out" % (show(need, 300), one.label()))
                continue
            if ordinal not in candidates:
                candidates[ordinal] = prune.row_candidates(need, chunks[ordinal], {})
            if candidates[ordinal] is not None and row not in candidates[ordinal]:
                lost.append("%s: the row of %s is left out" % (show(need, 300), one.label()))
    assert asked > 400
    assert not lost, "%d events are left out:\n%s" % (len(lost), "\n".join(lost[:8]))


# --------------------------------------------------------------------------- segment


def make_chunk(formats, events, uid):
    """`(info, bytes, tokens, kinds)` of one chunk with these events."""
    tokens, kinds = set(), {}
    made = [rows.prepare(event, tokens, kinds) for event in events]
    times = [one.time_ns for one in made]
    types = collections.Counter(value for one in made for value in one.types)
    info = segment.ChunkInfo(uid, 0, 0, len(made), min(times), max(times), dict(types))
    return info, formats.encode([one.row for one in made]), tokens, kinds


def small_segment(folder, formats, name="0001-one", **options):
    """A segment of three chunks, the second without rows. Returns its path and what
    went into it."""
    events = plain_events(7)
    events[1] = dict(events[1], _type="only:first")
    first = make_chunk(formats, events[:4], 11)
    last = make_chunk(formats, events[4:], 13)
    empty = segment.ChunkInfo(12, 0, 0, 0, 0, 0, {})
    index = formats.build([set(formats.token_hash(token) for token in first[2]), set(),
                           set(formats.token_hash(token) for token in last[2])])
    kinds = dict(first[3])
    for path, bits in last[3].items():
        kinds[path] = kinds.get(path, 0) | bits
    path = segment.write_segment(folder, name, [first[:2], (empty, b""), last[:2]], index, kinds,
                                 **options)
    return path, events, first, last, index, kinds


def test_a_segment_is_read_back_as_it_was_written(tmp_path, formats):
    folder = str(tmp_path)
    path, events, first, last, index, kinds = small_segment(
        folder, formats, replaces=["0000-old", "0000-older"], opstamp=42, created=1700000000.25)
    assert path == os.path.join(folder, "0001-one" + segment.SUFFIX)
    assert os.listdir(folder) == ["0001-one.tgs"], "nothing else is left in the folder"
    with open(path, "rb") as handle:
        assert handle.read(len(segment.MAGIC)) == segment.MAGIC
    found = segment.Segment(path, formats.open_index)
    assert (found.id, found.created, found.opstamp) == ("0001-one", 1700000000.25, 42)
    assert found.replaces == ["0000-old", "0000-older"] and found.kinds == kinds
    assert found.size == os.path.getsize(path) and found.path == path
    assert [info.uid for info in found.chunks] == [11, 12, 13]
    assert [info.rows for info in found.chunks] == [4, 0, 3] and found.rows == 7
    times = [fake_module._nanos(event["_time"]) for event in events]
    assert (found.chunks[0].min_ns, found.chunks[0].max_ns) == (times[0], times[3])
    assert (found.chunks[2].min_ns, found.chunks[2].max_ns) == (times[4], times[6])
    assert (found.min_ns, found.max_ns) == (times[0], times[6])
    assert found.everything == 0b101
    assert bytes(found.chunk_bytes(0)) == first[1] and bytes(found.chunk_bytes(2)) == last[1]
    assert bytes(found.chunk_bytes(1)) == b""
    assert [row["_id"] for row in formats.decode(found.chunk_bytes(2)).rows()] \
        == [event["_id"] for event in events[4:]]
    assert bytes(found.token_index_bytes()) == index
    lookup = found.token_index().lookup
    for token in first[2]:
        assert lookup(formats.token_hash(token)) & 0b001, token
    for token in last[2]:
        assert lookup(formats.token_hash(token)) & 0b100, token
    assert lookup(formats.token_hash("_id=p0000")) & 0b111 == 0b001
    assert lookup(formats.token_hash("w4")) & 0b111 == 0b100
    assert lookup(formats.token_hash("w0")) & 0b111 == 0b101
    assert found.token_index() is found.token_index()
    # The `_type` values of each chunk.
    assert found.chunks[0].types == {"kind:0": 2, "only:first": 1, "kind:2": 1}
    assert found.chunks[2].types == {"kind:0": 1, "kind:1": 1, "kind:2": 1}
    assert found.types_mask("kind:0") == 0b101 and found.types_mask("only:first") == 0b001
    assert found.types_mask("kind:1") == 0b100
    assert found.types_mask("kind:9") == 0 and found.types_mask("*") == 0
    found.close()
    found.close()


def test_in_time_names_the_chunks_that_can_hold_a_time(tmp_path, formats):
    path, events, _, _, _, _ = small_segment(str(tmp_path), formats)
    found = segment.Segment(path, formats.open_index)
    times = [fake_module._nanos(event["_time"]) for event in events]
    assert found.in_time(None, None) == 0b101
    # `low <= _time < high`: the first chunk holds times[0] to times[3].
    assert found.in_time(times[3], None) == 0b101 and found.in_time(times[3] + 1, None) == 0b100
    assert found.in_time(None, times[4]) == 0b001 and found.in_time(None, times[4] + 1) == 0b101
    assert found.in_time(None, times[0]) == 0 and found.in_time(None, times[0] + 1) == 0b001
    assert found.in_time(times[6], None) == 0b100 and found.in_time(times[6] + 1, None) == 0
    assert found.in_time(times[3] + 1, times[4]) == 0, "between two chunks"
    assert found.in_time(times[1], times[2]) == 0b001
    assert found.in_time(times[5], times[1]) == 0, "a range the wrong way round"
    assert found.in_time(0, 2 ** 62) == 0b101


def test_a_chunk_with_many_types_is_a_candidate_for_every_type(tmp_path):
    formats = Formats(True)
    info, blob, tokens, kinds = make_chunk(formats, plain_events(3), 5)
    info.types = {"*": 3}
    other = make_chunk(formats, plain_events(3, 3), 6)
    index = formats.build([set(), set()])
    path = segment.write_segment(str(tmp_path), "0001-any", [(info, blob), other[:2]], index, {})
    found = segment.Segment(path, formats.open_index)
    assert found.types_mask("anything") == 0b01 and found.types_mask("kind:0") == 0b11
    assert found.types_mask("kind:9") == 0b01


def test_a_segment_of_chunks_without_rows_holds_nothing(tmp_path):
    formats = Formats(True)
    empty = segment.ChunkInfo(3, 0, 0, 0, 0, 0, {})
    path = segment.write_segment(str(tmp_path), "0001-none", [(empty, b"")],
                                 formats.build([set()]), {})
    found = segment.Segment(path, formats.open_index)
    assert found.rows == 0 and found.everything == 0
    assert found.min_ns is None and found.max_ns is None
    assert found.in_time(None, None) == 0 and found.replaces == [] and found.opstamp == 0
    assert time.time() - 60 < found.created <= time.time()


def test_a_truncated_segment_file_is_refused(tmp_path):
    formats = Formats(True)
    path, _, _, _, _, _ = small_segment(str(tmp_path), formats)
    with open(path, "rb") as handle:
        data = handle.read()
    cut = str(tmp_path / ("cut" + segment.SUFFIX))
    assert len(data) > 200
    # Every length near the two ends, and some in between.
    sizes = set(range(40)) | set(range(40, len(data), 13)) | set(range(len(data) - 60, len(data)))
    for size in sorted(sizes):
        with open(cut, "wb") as handle:
            handle.write(data[:size])
        with pytest.raises(EngineError) as caught:
            segment.Segment(cut, formats.open_index)
        assert caught.value.status is None, "cut to %d of %d bytes" % (size, len(data))
    # Bytes after the end are refused too, and so is a file that is not there.
    with open(cut, "wb") as handle:
        handle.write(data + b"\x00")
    with pytest.raises(EngineError):
        segment.Segment(cut, formats.open_index)
    with pytest.raises(EngineError):
        segment.Segment(str(tmp_path / "missing.tgs"), formats.open_index)
    with pytest.raises(EngineError):
        segment.Segment(str(tmp_path), formats.open_index)


def test_a_segment_file_with_a_changed_footer_byte_is_refused(tmp_path):
    formats = Formats(True)
    path, _, first, last, index, _ = small_segment(str(tmp_path), formats)
    with open(path, "rb") as handle:
        data = handle.read()
    # The file is the magic, the chunks, the token index, the footer and its trailer.
    footer = len(segment.MAGIC) + len(first[1]) + len(last[1]) + len(index)
    assert data[footer - len(index):footer] == index and len(data) - footer > 24
    changed = str(tmp_path / ("changed" + segment.SUFFIX))
    # The magic, some bytes of the footer and every byte of the trailer.
    positions = list(range(len(segment.MAGIC))) + list(range(footer, len(data) - 24, 4)) \
        + list(range(len(data) - 24, len(data)))
    for number, position in enumerate(positions):
        damaged = bytearray(data)
        damaged[position] ^= (0x01, 0x80, 0x10)[number % 3]
        with open(changed, "wb") as handle:
            handle.write(bytes(damaged))
        with pytest.raises(EngineError):
            segment.Segment(changed, formats.open_index)
    # The file as it was written is still read.
    with open(changed, "wb") as handle:
        handle.write(data)
    assert segment.Segment(changed, formats.open_index).rows == 7


def test_a_segment_whose_footer_is_not_one_this_engine_writes_is_refused(tmp_path):
    """The footer is JSON, compressed with zlib; the last 24 bytes of the file say where
    it starts, how long it is and what its checksum is."""
    formats = Formats(True)
    path = small_segment(str(tmp_path), formats)[0]
    with open(path, "rb") as handle:
        data = handle.read()
    trailer = struct.Struct("<QII8s")
    start, length, _, end = trailer.unpack(data[-trailer.size:])
    footer = json.loads(zlib.decompress(data[start:start + length]).decode("utf-8"))
    assert footer["v"] == 1 and footer["id"] == "0001-one"

    def rewritten(changed):
        packed = zlib.compress(json.dumps(changed).encode("utf-8"))
        with open(path, "wb") as handle:
            handle.write(data[:start] + packed
                         + trailer.pack(start, len(packed), zlib.crc32(packed) & 0xffffffff, end))

    rewritten(footer)
    segment.Segment(path, formats.open_index).close()   # written again as it was, it is read
    without_chunks = dict((key, value) for key, value in footer.items() if key != "chunks")
    wrong = []
    for label, changed in (("version 2", dict(footer, v=2)), ("version '1'", dict(footer, v="1")),
                           ("no chunks", without_chunks),
                           ("a chunk of two numbers", dict(footer, chunks=[[1, 2]])),
                           ("no place for the token index", dict(footer, tix="nowhere")),
                           ("a list, not an object", [footer])):
        rewritten(changed)
        try:
            segment.Segment(path, formats.open_index).close()
            wrong.append("%s: read without an error" % label)
        except EngineError:
            pass
        except Exception as err:  # anything else is not what a caller of the engine expects
            wrong.append("%s: %r" % (label, err))
    assert not wrong, "not refused with EngineError: %s" % "; ".join(wrong)


def test_a_damaged_token_index_is_refused_or_still_leads_to_every_event(tmp_path, formats):
    """The token index of a segment is read from a file that can be damaged, like the
    chunks and the footer. One changed bit in it must not make a search lose events
    without a word: the segment is refused with EngineError, or every key still leads to
    its chunk."""
    folder = new_folder(tmp_path / "index", formats)
    events = plain_events(60)
    path = write(folder, events, chunk_rows=10)[0]
    with open(path, "rb") as handle:
        data = handle.read()
    part = folder.live()[0]
    index = bytes(part.token_index_bytes())
    # The token index is the last thing before the footer; the trailer says where that is.
    footer_start = struct.unpack("<Q", data[-24:-16])[0]
    start = footer_start - len(index)
    assert data[start:footer_start] == index and len(index) > 500
    keys = [(ordinal, formats.token_hash(key))
            for ordinal in range(len(part.chunks))
            for event in events[ordinal * 10:ordinal * 10 + 10] for key in search_keys(event)]
    lookup = part.token_index().lookup
    assert all(lookup(key) >> ordinal & 1 for ordinal, key in keys)
    damaged = str(tmp_path / ("damaged" + segment.SUFFIX))
    lost, other, tried = [], [], 0
    for at in range(start, footer_start, max(1, len(index) // 150)):
        changed = bytearray(data)
        changed[at] ^= 0x10
        with open(damaged, "wb") as handle:
            handle.write(bytes(changed))
        tried += 1
        try:
            found = segment.Segment(damaged, formats.open_index)
            lookup = found.token_index().lookup
            missing = sum(1 for ordinal, key in keys if not lookup(key) >> ordinal & 1)
            if missing:
                lost.append("byte %d: %d keys" % (at - start, missing))
        except EngineError:
            pass
        except Exception as err:  # anything else is not what a caller of the engine expects
            other.append("byte %d: %r" % (at - start, err))
    assert not other and not lost, \
        "of %d files with one changed bit in the token index, %d were read without an error " \
        "and no longer lead to every event (%s), and %d raised something else than " \
        "EngineError (%s)" % (tried, len(lost), show(lost[:6]), len(other), show(other[:3]))


def test_a_damaged_chunk_is_refused_when_it_is_read():
    """A chunk in the reference format with one byte changed: it is refused, or (where
    the byte carries nothing) read as it was, and never read as something else."""
    formats = Formats(True)
    blob = make_chunk(formats, plain_events(5), 1)[1]
    whole = formats.decode(blob).rows()
    assert [row["_id"] for row in whole] == ["p%04d" % number for number in range(5)]
    refused = 0
    for position in range(len(blob)):
        damaged = bytearray(blob)
        damaged[position] ^= 0x10
        try:
            found = formats.decode(bytes(damaged)).rows()
        except EngineError as err:
            assert err.status is None
            refused += 1
        else:
            assert found == whole, "byte %d changed and the chunk was read as %r" % (
                position, found)
    assert refused >= len(blob) - 4
    for size in (0, 3, 8, len(blob) // 2, len(blob) - 1):
        with pytest.raises(EngineError):
            formats.decode(blob[:size]).rows()


def test_names_of_segments_sort_by_the_time_they_were_made():
    first = segment.new_segment_id()
    time.sleep(0.003)
    second = segment.new_segment_id()
    assert first < second and len(set(segment.new_segment_id() for _ in range(200))) == 200
    uids = [segment.new_chunk_uid() for _ in range(200)]
    assert len(set(uids)) == 200 and all(2 ** 62 <= uid < 2 ** 112 for uid in uids)
    assert uids == sorted(uids), "a chunk written later has a larger number"


def test_a_segment_keeps_the_chunks_its_rows_were_first_written_in(tmp_path, formats):
    events = plain_events(6)
    plain = make_chunk(formats, events[:3], 21)
    joined = make_chunk(formats, events[3:], 22)
    joined[0].origins = [5, 9]
    path = segment.write_segment(str(tmp_path), "0002-two", [plain[:2], joined[:2]],
                                 formats.build([set(), set()]), {})
    found = segment.Segment(path, formats.open_index)
    assert [info.uid for info in found.chunks] == [21, 22]
    assert found.chunks[0].origins is None and found.chunks[1].origins == [5, 9]
    found.close()


# --------------------------------------------------------------------------- store


def test_the_folder_of_an_index_and_its_settings(tmp_path):
    formats = Formats(True)
    folder = IndexFolder(str(tmp_path), "my-index", formats)
    assert folder.path == os.path.join(str(tmp_path), INDEX_PREFIX + "my-index")
    assert folder.meta_path == os.path.join(folder.path, META_FILE) and META_FILE == "index.json"
    assert not folder.exists() and not os.path.exists(folder.path), "nothing is made by asking"
    with pytest.raises(EngineError) as caught:
        folder.meta()
    assert caught.value.status == 404
    with pytest.raises(EngineError) as caught:
        folder.live()
    assert caught.value.status == 404
    os.makedirs(folder.path)
    assert not folder.exists()
    # A folder without settings is no index either, and a look at it is not the look
    # at an empty index: a commit or a deletion took that for an index with nothing
    # in it (`test_engine_chunk_settings.py`).
    with pytest.raises(EngineError) as caught:
        folder.live()
    assert caught.value.status == 404
    settings = {"v": 1, "profile": "lean", "retention_days": None, "delete_tasks": [
        {"opstamp": 3, "query": "note:\"caf\u00e9\""}], "opstamp": 3}
    folder.write_meta(settings)
    assert folder.exists() and folder.meta() == settings
    assert os.listdir(folder.path) == [META_FILE], "no temporary file is left"
    assert IndexFolder(str(tmp_path), "my-index", formats).meta() == settings
    folder.write_meta({"v": 2})
    assert folder.meta() == {"v": 2}
    for name in ("", "Bad", "a_b", "../up", "a/b"):
        with pytest.raises(EngineError):
            IndexFolder(str(tmp_path), name, formats)


@pytest.mark.parametrize("text", ["", "{", "[]", "5", "\"text\"", "null"])
def test_settings_that_are_not_an_object_are_refused(tmp_path, text):
    folder = new_folder(tmp_path, Formats(True))
    with open(folder.meta_path, "w") as handle:
        handle.write(text)
    with pytest.raises(EngineError) as caught:
        folder.meta()
    assert caught.value.status is None


def test_the_lock_of_an_index_is_held_by_one_at_a_time(tmp_path):
    formats = Formats(True)
    folder = new_folder(tmp_path, formats)
    other = IndexFolder(str(tmp_path), "t", formats)
    with folder.locked() as held:
        assert held is True
        with other.locked(wait=False) as second:
            assert second is False
        with folder.locked(wait=False) as second:
            assert second is False
    with other.locked(wait=False) as held:
        assert held is True
    # The lock is given back when the block fails.
    with pytest.raises(RuntimeError):
        with folder.locked():
            raise RuntimeError("the work failed")
    with other.locked(wait=False) as held:
        assert held is True
    with pytest.raises(EngineError):
        with IndexFolder(str(tmp_path), "not-made", formats).locked():
            pass


def test_a_replaced_segment_is_not_live_and_a_sweep_removes_it(tmp_path, formats):
    folder = new_folder(tmp_path, formats)
    small_segment(folder.path, formats, "0001-a")
    small_segment(folder.path, formats, "0002-b")
    assert [part.id for part in folder.live()] == ["0001-a", "0002-b"]
    small_segment(folder.path, formats, "0003-c", replaces=["0001-a"])
    assert [part.id for part in folder.segments()] == ["0001-a", "0002-b", "0003-c"]
    assert [part.id for part in folder.live()] == ["0002-b", "0003-c"]
    assert segment_files(folder) == ["0001-a.tgs", "0002-b.tgs", "0003-c.tgs"]
    folder.sweep()
    assert segment_files(folder) == ["0002-b.tgs", "0003-c.tgs"]
    assert [part.id for part in folder.live()] == ["0002-b", "0003-c"]
    # One that replaces two, one of them already gone; and a sweep with nothing to do.
    small_segment(folder.path, formats, "0004-d", replaces=["0003-c", "0001-a"])
    assert [part.id for part in folder.live()] == ["0002-b", "0004-d"]
    folder.sweep()
    folder.sweep()
    assert segment_files(folder) == ["0002-b.tgs", "0004-d.tgs"]
    # Another object on the same folder, as another process has, sees the same.
    assert [part.id for part in IndexFolder(str(tmp_path), "t", formats).live()] \
        == ["0002-b", "0004-d"]


def test_a_folder_reads_each_segment_once_and_forgets_removed_ones(tmp_path):
    formats = Formats(True)
    folder = new_folder(tmp_path, formats)
    small_segment(folder.path, formats, "0001-a")
    small_segment(folder.path, formats, "0002-b")
    first = folder.live()
    assert [part.id for part in folder.live()] == ["0001-a", "0002-b"]
    assert all(one is other for one, other in zip(first, folder.live()))
    folder.remove(first[:1])
    folder.remove(first[:1])  # already gone
    assert [part.id for part in folder.live()] == ["0002-b"]
    # What is not a segment is not read.
    for name in ("notes.txt", "0003-c.tgs.123.abcd.tmp", "lock"):
        with open(os.path.join(folder.path, name), "wb") as handle:
            handle.write(b"not a segment")
    assert [part.id for part in folder.live()] == ["0002-b"]
    # A file with the name of a segment that cannot be read is an error, not a gap.
    with open(os.path.join(folder.path, "0004-bad" + segment.SUFFIX), "wb") as handle:
        handle.write(b"not a segment")
    with pytest.raises(EngineError):
        folder.live()
    with pytest.raises(EngineError):
        folder.segments()


def test_a_sweep_removes_old_temporary_files_only(tmp_path):
    formats = Formats(True)
    folder = new_folder(tmp_path, formats)
    small_segment(folder.path, formats, "0001-a")
    old = os.path.join(folder.path, "0002-b.tgs.99.abcd.tmp")
    fresh = os.path.join(folder.path, "0003-c.tgs.99.abcd.tmp")
    kept = os.path.join(folder.path, "old-notes.txt")
    for path in (old, fresh, kept):
        with open(path, "wb") as handle:
            handle.write(b"half written")
    long_ago = time.time() - 7200
    os.utime(old, (long_ago, long_ago))
    os.utime(kept, (long_ago, long_ago))
    folder.sweep()
    assert not os.path.exists(old) and os.path.exists(fresh) and os.path.exists(kept)
    assert segment_files(folder) == ["0001-a.tgs"]


def test_the_reference_formats_are_used_when_asked_for(monkeypatch):
    assert Formats(True).compact is False
    monkeypatch.setenv(REFERENCE_VARIABLE, "1")
    assert Formats().compact is False and Formats(None).compact is False
    monkeypatch.setenv(REFERENCE_VARIABLE, "0")
    assert Formats(True).compact is False
    plain = Formats(True)
    made = [rows.prepare(event, set(), {}).row for event in plain_events(3)]
    blob = plain.encode(made)
    assert blob[:4] == b"TGR1" and plain.decode(blob).rows() == made
    assert plain.decode(memoryview(blob)).count == 3
    index = plain.build([{plain.token_hash("a")}, {plain.token_hash("a"), plain.token_hash("b")}])
    assert index[:4] == b"TGX0"
    assert plain.open_index(index).lookup(plain.token_hash("a")) == 0b11
    assert plain.open_index(index).lookup(plain.token_hash("b")) == 0b10
    assert plain.open_index(index).lookup(plain.token_hash("c")) == 0
    for bad in (b"", b"TGR1", b"nonsense that is no chunk at all"):
        with pytest.raises(EngineError):
            plain.decode(bad)


def test_token_indexes_are_merged_and_moved(formats):
    token_hash = formats.token_hash
    one = formats.build([{token_hash("a")}, {token_hash("a"), token_hash("b")}])
    two = formats.build([{token_hash("b")}, set(), {token_hash("c")}])
    merged = formats.open_index(formats.merge([one, two]))
    assert merged.lookup(token_hash("a")) & 0b11111 == 0b00011
    assert merged.lookup(token_hash("b")) & 0b11111 == 0b00110
    assert merged.lookup(token_hash("c")) & 0b11111 == 0b10000
    # Chunks 0 and 1 become chunk 0, chunk 2 is dropped, chunks 3 and 4 become 1 and 2.
    moved = formats.remap(formats.merge([one, two]), [0, 0, -1, 1, 2], 3)
    if moved is not None:
        moved = formats.open_index(moved)
        assert moved.lookup(token_hash("a")) & 0b111 == 0b001
        assert moved.lookup(token_hash("b")) & 0b111 == 0b001
        assert moved.lookup(token_hash("c")) & 0b111 == 0b100


def test_the_compact_formats_read_what_the_reference_formats_wrote():
    formats = compact_formats()
    plain = Formats(True)
    made = [rows.prepare(event, set(), {}).row for event in plain_events(4)]
    assert formats.decode(plain.encode(made)).rows() == made
    index = plain.build([{plain.token_hash("a")}, {plain.token_hash("b")}])
    assert formats.open_index(index).lookup(plain.token_hash("b")) == 0b10
    # Indexes of two formats cannot be merged as bytes: the caller builds a new one.
    assert formats.merge([index, formats.build([{formats.token_hash("a")}])]) is None
    rebuilt = formats.open_index(maintain.rebuild_index(formats, [plain.encode(made), b""]))
    for key in rows.index_keys(made[0]):
        assert rebuilt.lookup(formats.token_hash(key)) & 0b01


# --------------------------------------------------------------------------- maintain


def test_a_writer_cuts_chunks_and_segments_at_the_sizes_it_was_given(tmp_path, formats):
    folder = new_folder(tmp_path, formats)
    events = plain_events(65)
    writer = maintain.SegmentWriter(folder, chunk_rows=10, segment_chunks=3)
    assert writer.written == [] and segment_files(folder) == []
    for event in events[:29]:
        assert writer.add(event) is True
    assert segment_files(folder) == [], "two chunks are not a segment yet"
    assert writer.add(events[29]) is True
    assert len(segment_files(folder)) == 1, "the third chunk fills a segment"
    for event in events[30:]:
        assert writer.add(event) is True
    paths = writer.close()
    assert len(paths) == 3 and sorted(os.path.basename(path) for path in paths) \
        == segment_files(folder)
    parts = [segment.Segment(path, formats.open_index) for path in paths]
    assert [[info.rows for info in part.chunks] for part in parts] \
        == [[10, 10, 10], [10, 10, 10], [5]]
    assert [part.rows for part in parts] == [30, 30, 5]
    assert all(part.replaces == [] and part.opstamp == 0 for part in parts)
    uids = [info.uid for part in parts for info in part.chunks]
    assert len(set(uids)) == 7
    assert sorted(ids_of(folder)) == [event["_id"] for event in events]
    held = [row["_id"] for row in formats.decode(parts[1].chunk_bytes(2)).rows()]
    assert held == [event["_id"] for event in events[50:60]], "rows keep the order they came in"
    assert check_token_index(folder, events) == 65
    for part in parts:
        assert set(part.kinds) == {"_time", "_id", "_type", "n", "word", "ip"}
        assert part.kinds["n"] == segment.KIND_BITS["int"]
        assert part.kinds["_time"] == segment.KIND_BITS["date"]
        assert part.kinds["word"] == segment.KIND_BITS["text"]
    assert maintain.SegmentWriter(folder, chunk_rows=10).close() == []
    assert len(segment_files(folder)) == 3


def test_a_writer_leaves_out_what_cannot_be_stored(tmp_path):
    folder = new_folder(tmp_path, Formats(True))
    writer = maintain.SegmentWriter(folder, chunk_rows=4)
    good = plain_events(6)
    taken = [writer.add(event) for event in good[:3] + REJECTED + good[3:]]
    assert taken == [True] * 3 + [False] * len(REJECTED) + [True] * 3
    assert len(writer.close()) == 1
    assert ids_of(folder) == [event["_id"] for event in good]
    assert [info.rows for info in folder.live()[0].chunks] == [4, 2]
    # Only events that cannot be stored: nothing is written.
    other = maintain.SegmentWriter(folder, chunk_rows=4)
    assert [other.add(event) for event in REJECTED] == [False] * len(REJECTED)
    assert other.close() == [] and len(segment_files(folder)) == 1


def test_a_writer_cuts_a_chunk_when_its_text_is_large(tmp_path, formats):
    folder = new_folder(tmp_path, formats)
    events = [dict(event, blob="word%d " % number * 40)
              for number, event in enumerate(plain_events(40))]
    assert len(write(folder, events, chunk_rows=1000, chunk_bytes=2000)) == 1
    sizes = [info.rows for info in folder.live()[0].chunks]
    assert len(sizes) >= 5 and max(sizes) <= 8 and sum(sizes) == 40
    assert ids_of(folder) == [event["_id"] for event in events]
    assert check_token_index(folder, events) == 40


def test_a_chunk_says_the_times_and_the_types_of_its_rows(tmp_path, formats):
    folder = new_folder(tmp_path, formats)
    order = [5, 2, 9, 0, 7, 3, 8, 1, 6, 4]
    events = [dict(plain_events(1, number)[0]) for number in order]
    events[1]["_type"] = ["a:b", "c:d", 7]
    events[3]["_type"] = "*"
    del events[4]["_type"]
    write(folder, events, chunk_rows=5)
    part = folder.live()[0]
    times = [fake_module._nanos(event["_time"]) for event in events]
    assert [(info.min_ns, info.max_ns) for info in part.chunks] \
        == [(min(times[:5]), max(times[:5])), (min(times[5:]), max(times[5:]))]
    # A `_type` that is the star makes the chunk a candidate for every type.
    assert part.chunks[0].types == {"*": 5}
    assert part.chunks[1].types == {"kind:0": 2, "kind:1": 2, "kind:2": 1}
    assert part.types_mask("a:b") == 0b01 and part.types_mask("kind:1") == 0b11
    assert check_token_index(folder, events) == 10


def test_a_chunk_with_more_types_than_it_lists_is_a_candidate_for_every_type(tmp_path):
    folder = new_folder(tmp_path, Formats(True))
    many = maintain.MAX_TYPES + 1
    events = [dict(event, _type="type-%d" % number)
              for number, event in enumerate(plain_events(many + 10))]
    write(folder, events, chunk_rows=many)
    part = folder.live()[0]
    assert part.chunks[0].types == {"*": many} and len(part.chunks[1].types) == 10
    assert part.types_mask("type-3") == 0b01 and part.types_mask("nope") == 0b01
    assert part.types_mask("type-%d" % (many + 2)) == 0b11


def test_whole_chunks_are_removed_without_being_read(tmp_path, formats):
    folder = new_folder(tmp_path, formats)
    events = plain_events(35)
    write(folder, events, chunk_rows=10)
    before = folder.live()[0]
    uids = [info.uid for info in before.chunks]
    index = bytes(before.token_index_bytes())
    kept_bytes = [bytes(before.chunk_bytes(ordinal)) for ordinal in (2, 3)]
    cutoff = fake_module._nanos(events[20]["_time"])
    read = []

    def pick(chunk, info):
        read.append(info.uid)
        return []

    removed = maintain.remove_rows(folder, lambda info: info.max_ns < cutoff,
                                   lambda part: part.everything, pick)
    assert removed == 20 and sorted(read) == sorted(uids[2:]), "only the chunks that stay"
    assert len(segment_files(folder)) == 1, "the old segment is gone"
    after = folder.live()[0]
    assert after.id != before.id and after.replaces == [before.id]
    assert (after.created, after.opstamp, after.kinds) \
        == (before.created, before.opstamp, before.kinds)
    assert [info.uid for info in after.chunks] == uids, "a chunk keeps its place and its uid"
    assert [info.rows for info in after.chunks] == [0, 0, 10, 5] and after.everything == 0b1100
    assert [bytes(after.chunk_bytes(ordinal)) for ordinal in (2, 3)] == kept_bytes
    assert bytes(after.token_index_bytes()) == index
    assert after.min_ns == cutoff
    assert ids_of(folder) == [event["_id"] for event in events[20:]]
    assert check_token_index(folder, events) == 15
    # Nothing more to remove: the segment stays as it is.
    assert maintain.remove_rows(folder, lambda info: info.max_ns < cutoff) == 0
    assert folder.live()[0].id == after.id


def test_picked_rows_are_removed_and_the_others_keep_their_order(tmp_path, formats):
    folder = new_folder(tmp_path, formats)
    events = plain_events(35)
    write(folder, events, chunk_rows=10)
    before = folder.live()[0]
    uids = [info.uid for info in before.chunks]
    asked = []

    def pick(chunk, info):
        asked.append(info.uid)
        return [ordinal for ordinal, row in enumerate(chunk.rows()) if row["n"] % 3 == 0]

    # Only the chunks named by the mask are looked into.
    removed = maintain.remove_rows(folder, lambda info: False, lambda part: 0b1011, pick)
    gone = [event["_id"] for event in events
            if event["n"] % 3 == 0 and not 20 <= event["n"] < 30]
    assert removed == len(gone) == 9 and sorted(asked) == sorted(uids[:2] + uids[3:])
    left = [event for event in events if event["_id"] not in gone]
    assert ids_of(folder) == [event["_id"] for event in left]
    after = folder.live()[0]
    assert after.replaces == [before.id] and len(segment_files(folder)) == 1
    assert [info.uid for info in after.chunks] == uids
    assert [info.rows for info in after.chunks] == [6, 7, 10, 3]
    assert bytes(after.chunk_bytes(2)) == bytes(before.chunk_bytes(2))
    assert check_token_index(folder, left) == len(left), "times and types are of the rows left"
    assert after.chunks[0].min_ns == fake_module._nanos(events[1]["_time"])
    # A chunk that loses every row holds nothing, and a segment that does is removed.
    removed = maintain.remove_rows(folder, lambda info: False, lambda part: 0b1000,
                                   lambda chunk, info: list(range(chunk.count)))
    assert removed == 3 and [info.rows for info in folder.live()[0].chunks] == [6, 7, 10, 0]
    assert maintain.remove_rows(folder, lambda info: True) == 23
    assert folder.live() == [] and segment_files(folder) == []


def test_removal_without_a_way_to_pick_rows_looks_into_no_chunk(tmp_path):
    folder = new_folder(tmp_path, Formats(True))
    events = plain_events(12)
    write(folder, events, chunk_rows=5)
    before = segment_files(folder)
    assert maintain.remove_rows(folder, lambda info: False) == 0
    assert maintain.remove_rows(folder, lambda info: False, lambda part: part.everything) == 0
    assert maintain.remove_rows(folder, lambda info: False, None,
                                lambda chunk, info: [0]) == 0
    assert segment_files(folder) == before and len(ids_of(folder)) == 12


def test_a_merge_keeps_every_row_and_what_the_index_knows(tmp_path, formats):
    folder = new_folder(tmp_path, formats)
    events = plain_events(60)
    for at in range(0, 60, 12):
        write(folder, events[at:at + 12], chunk_rows=5)
        time.sleep(0.002)  # the names of segments sort by the millisecond they were made
    assert len(segment_files(folder)) == 5
    assert maintain.compact(folder) == 0, "too few small segments to merge unasked"
    assert len(segment_files(folder)) == 5
    kinds = dict(folder.live()[0].kinds)
    assert maintain.compact(folder, force=True) == 1
    assert len(segment_files(folder)) == 1, "the merged segments are gone"
    merged = folder.live()[0]
    assert merged.rows == 60 and merged.kinds == kinds
    assert sorted(ids_of(folder)) == [event["_id"] for event in events]
    assert check_token_index(folder, events) == 60
    assert maintain.compact(folder, force=True) == 0
    assert folder.live()[0].id == merged.id


def test_small_segments_are_merged_unasked_once_enough_have_gathered(tmp_path, formats):
    folder = new_folder(tmp_path, formats)
    events = plain_events(maintain.COMPACT_AT * 3)
    for at in range(0, len(events) - 3, 3):
        write(folder, events[at:at + 3])
        assert maintain.compact(folder) == 0
    write(folder, events[-3:])
    assert len(segment_files(folder)) == maintain.COMPACT_AT
    assert maintain.compact(folder) == 1
    assert len(segment_files(folder)) == 1 and folder.live()[0].rows == len(events)
    assert sorted(ids_of(folder)) == [event["_id"] for event in events]
    assert check_token_index(folder, events) == len(events)


def test_automatic_merge_uses_live_backlog_to_override_pressure(tmp_path, formats, monkeypatch):
    from trailgrep.cluster import writerlimits

    folder = new_folder(tmp_path, formats)
    limit = maintain.COMPACT_AT + 1
    monkeypatch.setenv("TRAILGREP_MERGE_FORCE_SEGMENTS", str(limit))
    monkeypatch.setattr(writerlimits.telemetry, "pressure", lambda: True)
    monkeypatch.setattr(writerlimits, "disk_full", lambda *args: False)
    events = plain_events(limit)
    for event in events[:-1]:
        write(folder, [event])
    assert maintain.wants_merge(folder.live())
    assert maintain.compact(folder) == 0  # pressure, below the hard limit
    write(folder, events[-1:])
    assert len(folder.live()) == limit
    assert maintain.compact(folder) == 1
    assert len(folder.live()) == 1
    assert sorted(ids_of(folder)) == sorted(event["_id"] for event in events)


def test_a_merge_joins_small_chunks_and_leaves_large_ones_alone(tmp_path, formats, monkeypatch):
    monkeypatch.setattr(maintain, "CHUNK_ROWS", 20)
    monkeypatch.setattr(maintain, "SMALL_CHUNK", 10)
    folder = new_folder(tmp_path, formats)
    events = plain_events(100)
    write(folder, events[:36], chunk_rows=12)     # three chunks of twelve rows
    time.sleep(0.002)
    write(folder, events[36:76], chunk_rows=4)    # ten chunks of four
    time.sleep(0.002)
    write(folder, events[76:], chunk_rows=6)      # four chunks of six
    large = [info.uid for info in folder.live()[0].chunks]
    large_bytes = [bytes(folder.live()[0].chunk_bytes(ordinal)) for ordinal in range(3)]
    small = set(info.uid for part in folder.live()[1:] for info in part.chunks)
    assert maintain.compact(folder, force=True) == 1
    merged = folder.live()[0]
    assert len(segment_files(folder)) == 1 and merged.rows == 100
    assert [info.uid for info in merged.chunks[:3]] == large, "a large chunk keeps its uid"
    assert [bytes(merged.chunk_bytes(ordinal)) for ordinal in range(3)] == large_bytes
    joined = merged.chunks[3:]
    assert [info.rows for info in joined] == [20, 20, 24]
    assert not small & set(info.uid for info in joined), "a joined chunk is a new chunk"
    assert len(set(info.uid for info in merged.chunks)) == len(merged.chunks)
    assert sorted(ids_of(folder)) == [event["_id"] for event in events]
    assert check_token_index(folder, events) == 100
    # Removal after the merge, then a merge of what is left.
    removed = maintain.remove_rows(
        folder, lambda info: False, lambda part: part.everything,
        lambda chunk, info: [ordinal for ordinal, row in enumerate(chunk.rows())
                             if row["n"] % 2 == 0])
    assert removed == 50
    left = [event for event in events if event["n"] % 2]
    assert sorted(ids_of(folder)) == [event["_id"] for event in left]
    assert maintain.compact(folder, force=True) == 1, "the chunks of six rows are small now"
    assert sorted(ids_of(folder)) == [event["_id"] for event in left]
    assert check_token_index(folder, left) == 50


def numbered(folder):
    """`[(number, document)]` for every event of the index, as a search reads them. The
    number of an event breaks ties in a sorted search and says where a next page begins."""
    out = []
    for part in folder.live():
        for ordinal, info in enumerate(part.chunks):
            if not info.rows:
                continue
            chunk = folder.formats.decode(part.chunk_bytes(ordinal))
            docs = search.matching_rows(chunk, info, "t", prune.ANY, None)
            numbers = [doc.seq for doc in docs]
            assert len(docs) == info.rows and numbers == sorted(numbers), \
                "the rows of a chunk come in the order of their numbers"
            out.extend(zip(numbers, docs))
    return out


def test_an_event_keeps_its_number_through_removals_and_merges(tmp_path, formats, monkeypatch):
    monkeypatch.setattr(maintain, "CHUNK_ROWS", 20)
    monkeypatch.setattr(maintain, "SMALL_CHUNK", 10)
    folder = new_folder(tmp_path, formats)
    events = [event for event in plain_events(40) + ROW_EVENTS + TRICKY_EVENTS[:50]
              if isinstance(event.get("_id"), str)]
    keys = [canon(fake_module.stored_event(event)) for event in events]
    assert len(set(keys)) == len(keys) == len(set(event["_id"] for event in events)) > 90
    by_key = dict(zip(keys, events))
    for at in range(0, len(events), 33):
        write(folder, events[at:at + 33], chunk_rows=6)
        time.sleep(0.002)
    first = dict((canon(doc.source), number) for number, doc in numbered(folder))
    assert [first[key] for key in keys] == sorted(first.values()), \
        "the numbers go up in the order the events were written"
    assert len(set(first.values())) == len(events)
    assert all(info.origins is None for part in folder.live() for info in part.chunks)

    def check(left):
        found = numbered(folder)
        assert dict((canon(doc.source), number) for number, doc in found) \
            == dict((key, first[key]) for key in left)
        for _, doc in found:
            # What a query reads of the event is what it read before.
            assert facts_of(doc) == facts_of(fake_module._Doc(by_key[canon(doc.source)], 7, "t"))

    def drop(gone):
        return maintain.remove_rows(
            folder, lambda info: False, lambda part: part.everything,
            lambda chunk, info: [ordinal for ordinal, row in enumerate(chunk.rows())
                                 if canon(rows.visible(row)) in gone])

    assert drop(set(keys[::4])) == len(keys[::4])
    left = [key for number, key in enumerate(keys) if number % 4]
    check(left)
    assert maintain.compact(folder, force=True) >= 1
    check(left)
    joined = [info for part in folder.live() for info in part.chunks if info.origins]
    assert joined and max(len(info.origins) for info in joined) > 1, \
        "a merge of small chunks made a chunk of several"
    assert all(info.origins == sorted(info.origins) for info in joined)
    assert drop(set(left[1::3])) == len(left[1::3])
    left = [key for number, key in enumerate(left) if number % 3 != 1]
    check(left)
    maintain.compact(folder, force=True)
    check(left)
    assert check_token_index(folder, [by_key[key] for key in left]) == len(left)
    # An event written now has a number above every earlier one.
    write(folder, plain_events(5, first=500), chunk_rows=6)
    now = dict((canon(doc.source), number) for number, doc in numbered(folder))
    assert len(now) == len(left) + 5
    assert min(number for key, number in now.items() if key not in first) > max(first.values())


def test_a_merge_drops_chunks_that_hold_nothing(tmp_path, formats):
    folder = new_folder(tmp_path, formats)
    events = plain_events(30)
    write(folder, events, chunk_rows=10)
    assert maintain.remove_rows(folder, lambda info: info.min_ns
                                == fake_module._nanos(events[10]["_time"])) == 10
    assert [info.rows for info in folder.live()[0].chunks] == [10, 0, 10]
    assert maintain.compact(folder) == 0
    assert maintain.compact(folder, force=True) == 1
    part = folder.live()[0]
    assert all(info.rows for info in part.chunks) and part.rows == 20
    left = events[:10] + events[20:]
    assert sorted(ids_of(folder)) == [event["_id"] for event in left]
    assert check_token_index(folder, left) == 20
    assert maintain.compact(folder, force=True) == 0


def test_an_index_rebuilt_from_rows_leads_to_every_event(formats):
    events = TRICKY_EVENTS + ROW_EVENTS + plain_events(10)
    blobs, keys = [], []
    for at in range(0, len(events), 10):
        made = [rows.prepare(event, set(), {}).row for event in events[at:at + 10]]
        blobs.append(formats.encode(made))
        keys.append(set().union(*[search_keys(event) for event in events[at:at + 10]]))
    blobs.insert(2, b"")
    keys.insert(2, set())
    index = formats.open_index(maintain.rebuild_index(formats, blobs))
    for ordinal, tokens in enumerate(keys):
        missing = [key for key in tokens
                   if not index.lookup(formats.token_hash(key)) >> ordinal & 1]
        assert not missing, "chunk %d: %s" % (ordinal, show(sorted(missing)))
