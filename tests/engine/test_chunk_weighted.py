"""Aggregations worked out from distinct documents and the number of events each stands
for (`chunk/weighted.py`), against the reference, which reads one document per event.
The two must agree to the last digit and in the spelling of every key, or the counts
must decline and leave the work to the reference."""

import json
import random
from array import array
from collections import Counter

import pytest

from trailgrep.engine import EngineError, fake, open_engine
from trailgrep.engine.chunk import search, weighted
from trailgrep.engine.chunk.rows import ThinDoc
from trailgrep.engine.fake import FakeEngine

HOUR = 3600 * 10 ** 9
T0 = 1797760800 * 10 ** 9


def _things():
    """Documents that differ in what aggregations look at: strings, two spellings of
    one instant, whole numbers small and huge, booleans, lists with a value twice."""
    names = ["GetObject", "PutObject", "ConsoleLogin", "2026-12-20T10:00:00Z",
             "2026-12-20T10:00:00.000Z", "", "ß"]
    numbers = [0, 1, -7, 250, 2 ** 60, -(2 ** 61), 10 ** 30]
    out = []
    for at in range(40):
        leaves = {"eventName": [names[at % len(names)]],
                  "_type": ["aws:cloudtrail" if at % 3 else "k8s:audit"],
                  "tags": [["a", "b", "a"], ["b"], [], ["c", "a"]][at % 4]}
        if at % 5:
            leaves["n"] = [numbers[at % len(numbers)]]
        if at % 6 == 0:
            leaves["flag"] = [at % 4 == 0]
        if at % 9 == 0:
            leaves["n"] = [numbers[at % len(numbers)], 3, "text"]
        out.append(ThinDoc(leaves, None if at % 11 == 10 else T0 + (at % 7) * HOUR + at, None))
    return out


def _events(things, seed, count=600):
    """Which document each event is, in the order the events came in."""
    rng = random.Random(seed)
    return [rng.randrange(len(things)) if rng.random() < 0.7 else rng.randrange(5)
            for _ in range(count)]


def _reference(spec, things, codes):
    budget = [0]
    docs = [things[code] for code in codes]
    return dict((name, run(docs, budget)) for name, run in fake._compile_aggs(spec))


def _counted(spec, things, codes):
    runs = weighted.compile_aggs(spec)
    if runs is None:
        return None
    counts = Counter(codes)
    return weighted.aggregate(runs, [(things[code], counts[code])
                                     for code in dict.fromkeys(codes)])


def _text(answer):
    """An answer as text: `1` and `1.0` differ in it, and so does the order of keys."""
    return json.dumps(answer, ensure_ascii=False)


METRICS = {"total": {"sum": {"field": "n"}}, "mean": {"avg": {"field": "n"}},
           "least": {"min": {"field": "n"}}, "most": {"max": {"field": "n"}},
           "all": {"stats": {"field": "n"}}, "kinds": {"cardinality": {"field": "tags"}}}
SPECS = [
    {"names": {"terms": {"field": "eventName"}}},
    {"names": {"terms": {"field": "eventName", "size": 2}}},
    {"names": {"terms": {"field": "eventName", "size": 3, "order": {"_count": "asc"}}}},
    {"names": {"terms": {"field": "eventName", "order": {"_key": "asc"}}}},
    {"names": {"terms": {"field": "eventName", "size": 4, "order": {"_key": "desc"}}}},
    {"types": {"terms": {"field": "_type"}}, "tags": {"terms": {"field": "tags"}}},
    {"numbers": {"terms": {"field": "n", "size": 20}}, "flags": {"terms": {"field": "flag"}}},
    {"distinct": {"cardinality": {"field": "eventName"}},
     "types": {"cardinality": {"field": "_type"}}, "numbers": {"cardinality": {"field": "n"}}},
    dict(METRICS),
    {"first": {"min": {"field": "_time"}}, "last": {"max": {"field": "_time"}}},
    {"hours": {"date_histogram": {"field": "_time", "fixed_interval": "1h"}}},
    {"hours": {"date_histogram": {"field": "_time", "fixed_interval": "2h"}, "aggs": METRICS}},
    {"names": {"terms": {"field": "eventName", "size": 3}, "aggs": {
        "hours": {"date_histogram": {"field": "_time", "fixed_interval": "90m"},
                  "aggs": {"tags": {"terms": {"field": "tags", "size": 2}, "aggs": METRICS}}},
        "types": {"terms": {"field": "_type"}, "aggregations": {
            "first": {"min": {"field": "_time"}}}}}}},
]


@pytest.mark.parametrize("spec", SPECS, ids=[str(at) for at in range(len(SPECS))])
def test_counts_give_what_the_events_give(spec):
    things = _things()
    for seed in range(6):
        codes = _events(things, seed)
        got = _counted(spec, things, codes)
        assert got is not None
        assert _text(got) == _text(_reference(spec, things, codes)), seed
    for codes in ([], [3], [3] * 50):
        assert _text(_counted(spec, things, codes)) == _text(_reference(spec, things, codes))


def test_the_first_event_spells_a_number_key():
    """`1` and `1.0` are one bucket, spelled as the first event that has it spells it:
    the documents must be counted in the order their first events came in."""
    things = [ThinDoc({"n": [1]}, T0, None), ThinDoc({"n": [1.0]}, T0, None),
              ThinDoc({"n": [2.5]}, T0, None)]
    spec = {"numbers": {"terms": {"field": "n"}}}
    for codes, key in (([0, 1, 1, 2], "1"), ([1, 0, 0, 2], "1.0"), ([2, 1, 0, 1], "1.0")):
        got = _counted(spec, things, codes)
        assert _text(got) == _text(_reference(spec, things, codes))
        assert json.dumps(got["numbers"]["buckets"][0]["key"]) == key
        assert got["numbers"]["buckets"][0]["doc_count"] == 3


@pytest.mark.parametrize("what", ["min", "max"])
def test_the_least_and_the_most_of_fractions(what):
    things = [ThinDoc({"n": [value]}, T0, None) for value in (0.1, 7, -2.75, 7.0, 3)]
    spec = {"it": {what: {"field": "n"}}}
    for seed in range(4):
        codes = _events(things, seed, 80)
        assert _text(_counted(spec, things, codes)) == _text(_reference(spec, things, codes))


@pytest.mark.parametrize("spec, values", [
    ({"it": {"sum": {"field": "n"}}}, [1, 0.5]),               # a fraction in a sum
    ({"it": {"avg": {"field": "n"}}}, [0.1, 0.2, 0.3]),
    ({"it": {"stats": {"field": "n"}}}, [2, 2.0]),
    ({"it": {"min": {"field": "n"}}}, [1, float("nan")]),      # no order places it
    ({"it": {"max": {"field": "n"}}}, [1, float("inf")]),
    ({"it": {"max": {"field": "n"}}}, [0.5, 2 ** 70]),         # the reference adds them up
    ({"by": {"terms": {"field": "eventName"}, "aggs": {"it": {"sum": {"field": "n"}}}}},
     [1, 0.5]),
])
def test_what_the_counts_cannot_answer_is_declined(spec, values):
    """A sum of fractions depends on the order of its terms in its last digit. The
    counts say so (None) and the caller runs the reference over the events."""
    things = [ThinDoc({"n": [value], "eventName": ["GetObject"]}, T0, None) for value in values]
    assert weighted.compile_aggs(spec) is not None
    assert _counted(spec, things, [0, 1, 0, 1, 1][:len(values) + 2]) is None


@pytest.mark.parametrize("spec", [
    {"it": {"percentiles": {"field": "n"}}},
    {"it": {"stats": {"field": "_time"}}},
    {"by": {"terms": {"field": "eventName"}, "aggs": {"it": {"percentiles": {"field": "n"}}}}},
    {"it": {"something_else": {"field": "n"}}},
    {"it": "not an aggregation"},
])
def test_an_aggregation_that_reads_event_by_event_is_not_compiled(spec):
    assert weighted.compile_aggs(spec) is None


def test_a_whole_number_beyond_a_float_is_left_out_as_the_reference_leaves_it_out():
    # One stored event with such a number must not fail every aggregate over its field:
    # the reference leaves the value out, as it leaves text out, and the counts hand a
    # field that holds one to the reference.
    things = [ThinDoc({"n": [10 ** 400]}, T0, None), ThinDoc({"n": [1]}, T0, None)]
    plain = [ThinDoc({"n": ["text"]}, T0, None), ThinDoc({"n": [1]}, T0, None)]
    for what in ("sum", "min", "stats"):
        spec = {"it": {what: {"field": "n"}}}
        expected = _reference(spec, things, [0, 1, 1])
        assert expected == _reference(spec, plain, [0, 1, 1])
        assert _counted(spec, things, [0, 1, 1]) in (None, expected)


def test_the_limit_on_buckets_is_the_reference_s(monkeypatch):
    monkeypatch.setattr(fake, "MAX_BUCKETS", 6)
    things = [ThinDoc({"eventName": ["name%d" % at]}, T0 + at * HOUR, None) for at in range(9)]
    codes = list(range(9)) * 3
    for spec in ({"names": {"terms": {"field": "eventName"}}},
                 {"hours": {"date_histogram": {"field": "_time", "fixed_interval": "1h"}}},
                 {"few": {"terms": {"field": "_type"}},
                  "hours": {"date_histogram": {"field": "_time", "fixed_interval": "2h"},
                            "aggs": {"names": {"terms": {"field": "eventName"}}}}}):
        with pytest.raises(EngineError) as expected:
            _reference(spec, things, codes)
        with pytest.raises(EngineError) as got:
            _counted(spec, things, codes)
        assert str(got.value) == str(expected.value)
        assert got.value.status == expected.value.status == 400
    small = {"names": {"terms": {"field": "eventName"}}}
    assert _text(_counted(small, things, codes[:5])) == _text(_reference(small, things, codes[:5]))


INDEX = "weighted"


@pytest.fixture(autouse=True)
def nothing_remembered():
    """No search of another test has said which aggregations the counts decline."""
    search._ONE_BY_ONE.clear()
    yield
    search._ONE_BY_ONE.clear()


def _stored(count=900):
    """Events whose times do not follow the order they arrive in, with a number that
    is `1` in some chunks and `1.0` in others."""
    out = []
    for number in range(count):
        minute = (number * 37) % 240
        out.append({"_id": "w%05d" % number,
                    "_time": "2026-12-22T%02d:%02d:%02d.000Z" % (8 + minute // 60, minute % 60,
                                                                 number % 60),
                    "eventName": ["GetObject", "PutObject", "ConsoleLogin", "AssumeRole"][number % 4],
                    "bytes": number % 13 * 100,
                    "ratio": 1.0 if number < 300 else 1 if number < 600 else number % 5 / 4.0,
                    "user": {"name": "user%d" % (number % 6)}})
    return out


BODIES = [
    {"size": 0, "aggs": {"names": {"terms": {"field": "eventName"}}}},
    {"size": 0, "aggs": {"ratios": {"terms": {"field": "ratio", "order": {"_key": "asc"}}}}},
    {"size": 0, "aggs": {"users": {"terms": {"field": "user.name", "size": 3}, "aggs": {
        "sent": {"sum": {"field": "bytes"}}, "mean": {"avg": {"field": "bytes"}},
        "names": {"cardinality": {"field": "eventName"}}}}}},
    {"size": 0, "aggs": {"hours": {"date_histogram": {"field": "_time", "fixed_interval": "1h"},
                                   "aggs": {"sent": {"stats": {"field": "bytes"}}}}}},
    {"size": 5, "sort": [{"_time": "desc"}], "track_total_hits": True,
     "query": {"match_phrase": {"eventName": "PutObject"}},
     "aggs": {"users": {"terms": {"field": "user.name"}},
              "first": {"min": {"field": "_time"}}, "last": {"max": {"field": "_time"}}}},
    {"size": 0, "query": {"match_phrase": {"eventName": "nothing has this"}},
     "aggs": {"names": {"terms": {"field": "eventName"}}, "sent": {"sum": {"field": "bytes"}}}},
]
#: Bodies the counts decline: answered by the reference over one document per event.
DECLINED = [
    {"size": 0, "aggs": {"mean": {"avg": {"field": "ratio"}}}},
    {"size": 0, "aggs": {"users": {"terms": {"field": "user.name"},
                                   "aggs": {"sum": {"sum": {"field": "ratio"}}}}}},
    {"size": 0, "aggs": {"spread": {"percentiles": {"field": "bytes"}}}},
]


@pytest.mark.parametrize("workers", [0, 2])
def test_a_search_aggregates_from_counts(tmp_path, monkeypatch, workers):
    """The engine's answers with aggregations, in one process and with worker
    processes that return their chunks in any order: equal to the reference in every
    digit and key, whether the counts answered or declined."""
    events = _stored()
    engine = open_engine("chunk", str(tmp_path / "chunks"), chunk_rows=64,
                         scan_workers=workers, scan_min_rows=0)
    known = FakeEngine()
    for one in (engine, known):
        one.create_index(INDEX)
        for start in range(0, len(events), 150):
            one.ingest(INDEX, events[start:start + 150])
    answered = []
    real = search.aggregate

    def spy(runs, pairs):
        out = real(runs, pairs)
        answered.append(out is not None)
        return out

    monkeypatch.setattr(search, "aggregate", spy)
    try:
        for round_ in range(2):
            for body in BODIES + DECLINED:
                del answered[:]
                got = engine.search([INDEX], body)
                expected = known.search([INDEX], body)
                assert _text(got["aggregations"]) == _text(expected["aggregations"]), body
                assert got["hits"]["total"] == expected["hits"]["total"], body
                # What the counts decline when they meet a fraction is read once
                # more event by event, and from then on event by event at once.
                expected_calls = [True] if body in BODIES else [False] if not round_ else []
                if weighted.compile_aggs(body["aggs"]) is None:
                    expected_calls = []
                assert answered == expected_calls, body
            engine.compact(INDEX)       # the same again from merged chunks
    finally:
        engine.close()


@pytest.mark.parametrize("workers", [0, 2])
def test_sparse_single_field_groups_match_reference(tmp_path, workers):
    events = _stored(180)
    for number, event in enumerate(events):
        if number % 4:
            event["labels"] = ["a", "a", "b"] if number % 2 else "b"
    engine = open_engine("chunk", str(tmp_path), chunk_rows=30,
                         scan_workers=workers, scan_min_rows=0)
    reference = FakeEngine()
    try:
        for db in (engine, reference):
            db.create_index(INDEX)
            db.ingest(INDEX, events)
        body = {"size": 0, "aggs": {"groups": {"terms": {"field": "labels"}}}}
        expected = reference.search([INDEX], body)["aggregations"]
        assert engine.search([INDEX], body)["aggregations"] == expected
    finally:
        engine.close()


# ------------------------------------------------- a few numbers for a chunk, not one
#                                                   for each of its events


def _chunks_of(engine):
    return [(segment, ordinal) for segment in engine._folder(INDEX).read_view().live()
            for ordinal in range(len(segment.chunks))]


def _numbers(data):
    out = array("I")
    out.frombytes(data)
    return list(out)


@pytest.mark.parametrize("merged", [False, True])
@pytest.mark.parametrize("seed", [1, 2, 3])
def test_weighed_chunks_aggregate_as_their_events_do(tmp_path, merged, seed):
    """What a worker or a node sends of a chunk when it is asked to weigh, taken in
    any order of the chunks, gives the aggregations its events one by one give; and so
    does what a node that runs older code sends, among the others."""
    engine = open_engine("chunk", str(tmp_path), chunk_rows=64, scan_workers=0)
    engine.create_index(INDEX)
    events = _stored()
    try:
        for start in range(0, len(events), 150):
            engine.ingest(INDEX, events[start:start + 150])
        if merged:
            engine.compact(INDEX)       # a chunk then holds events of several others
        chunks = _chunks_of(engine)
        assert len(chunks) > 8 or merged
        random.Random(seed).shuffle(chunks)
        for body in BODIES:
            spec = body["aggs"]
            job = search.Job(fake.plan_search(body), body, engine.formats.decode,
                             engine.formats.token_hash)
            plain, weighed, mixed = (search._Thin(spec), search._Thin(spec, True),
                                     search._Thin(spec, True))
            events_read = 0
            for number, (segment, ordinal) in enumerate(chunks):
                one = search.scan_chunk(job, segment, ordinal, INDEX, False, False, False)
                two = search.scan_chunk(job, segment, ordinal, INDEX, False, False, False, True)
                assert one[0] == two[0] and (one[1] is None) == (two[1] is None)
                if one[1] is None:
                    continue
                events_read += one[0]
                assert len(one[1]) == 3 and len(two[1]) == 4
                codes, weights = _numbers(two[1][1]), _numbers(two[1][3])
                assert len(codes) == len(weights) and sum(weights) == one[0]
                assert 0 not in weights and len(_numbers(one[1][1])) == one[0]
                # A merged chunk holds the events of several chunks, each a stretch.
                assert (len(two[1][2]) > 1) == merged and len(two[1][2]) == len(one[1][2])
                plain.absorb(one[1][0], one[1][1], one[1][2], 0)
                weighed.absorb(two[1][0], two[1][1], two[1][2], 0, two[1][3])
                older = number % 2
                mixed.absorb(*((one[1][:3] + (0,)) if older else (two[1][:3] + (0, two[1][3]))))
            want = _text(plain.aggregated(spec))
            assert _text(weighed.aggregated(spec)) == want, body
            assert _text(mixed.aggregated(spec)) == want, body
            for thin in (weighed, mixed):
                assert len(thin.codes) == len(thin.weights)
                assert sum(thin.weights) == len(plain.codes) == events_read
            assert len(weighed.codes) <= events_read
            if body is BODIES[0]:
                # Four names: a few documents for a stretch, far fewer than its events.
                assert len(weighed.codes) <= 4 * len(weighed.marks) < 100
                assert events_read == 900
    finally:
        engine.close()


def test_events_that_go_on_after_a_chunk_was_weighed():
    """The events of two chunks that were written as one stretch are weighed chunk by
    chunk: the second chunk's documents are then there once more, and are added up."""
    spec = {"names": {"terms": {"field": "eventName"}}}
    names = ["a", "b", "a", "c", "b", "b", "a"]

    def filled(weigh, cut):
        thin = search._Thin(spec, weigh)
        thin._mark(7)
        for at, name in enumerate(names):
            if at == cut:
                thin.settle()
                thin._mark(7)       # the same stretch goes on: no new mark
            thin._take(None, None, ((name,),), True)
        return thin

    want = _text(filled(False, 99).aggregated(spec))
    for cut in range(len(names) + 1):
        thin = filled(True, cut)
        assert _text(thin.aggregated(spec)) == want
        assert len(thin.marks) == 1 and sum(thin.weights) == len(names)
        assert len(thin.codes) <= 6


def test_weighed_events_are_not_given_one_by_one():
    spec = {"names": {"terms": {"field": "eventName"}}}
    thin = search._Thin(spec, True)
    thin._mark(1)
    thin._take(None, None, (("a",),), True)
    exported = thin.export()
    assert len(exported) == 4 and _numbers(exported[3]) == [1]
    with pytest.raises(ValueError):
        thin.docs
    # Weights for a search that reads its events one by one, or not one per document.
    with pytest.raises(ValueError):
        search._Thin(spec).absorb(exported[0], exported[1], exported[2], 0, exported[3])
    with pytest.raises(ValueError):
        search._Thin(spec, True).absorb(exported[0], exported[1], exported[2], 0,
                                        exported[3] * 2)
    assert len(search._Thin(spec).export()) == 3


@pytest.mark.parametrize("workers", [0, 2])
def test_a_search_holds_a_few_numbers_for_a_chunk(tmp_path, monkeypatch, workers):
    """Counting 900 events by a field of four values: the search holds a document for
    each value of each chunk, in one process and with worker processes, not 900."""
    engine = open_engine("chunk", str(tmp_path), chunk_rows=64, scan_workers=workers,
                         scan_min_rows=0)
    engine.create_index(INDEX)
    engine.ingest(INDEX, _stored())
    held = []
    real = search._Thin.aggregated

    def spy(self, spec):
        held.append((self.weigh, len(self.codes), sum(self.weights)))
        return real(self, spec)

    monkeypatch.setattr(search._Thin, "aggregated", spy)
    try:
        chunks = len(_chunks_of(engine))
        got = engine.search([INDEX], BODIES[0])
        assert sum(bucket["doc_count"] for bucket in got["aggregations"]["names"]["buckets"]) == 900
        assert held == [(True, held[0][1], 900)] and held[0][1] <= 4 * chunks < 900
    finally:
        engine.close()


def test_what_the_counts_decline_is_read_once_more_and_remembered(tmp_path, monkeypatch):
    engine = open_engine("chunk", str(tmp_path), chunk_rows=64, scan_workers=0)
    known = FakeEngine()
    for one in (engine, known):
        one.create_index(INDEX)
        one.ingest(INDEX, _stored())
    passes = []
    real = search._run

    def spy(plan, body, sources, decode, token_hash, fan, started, weigh, declined):
        passes.append((weigh, declined))
        return real(plan, body, sources, decode, token_hash, fan, started, weigh, declined)

    monkeypatch.setattr(search, "_run", spy)
    monkeypatch.setattr(search, "_ONE_BY_ONE_KEPT", 2)
    try:
        def asked(body):
            del passes[:]
            got = engine.search([INDEX], body)
            want = known.search([INDEX], body)
            assert _text(got["aggregations"]) == _text(want["aggregations"])
            return list(passes)

        fractions = DECLINED[0]
        assert asked(BODIES[0]) == [(True, False)]
        assert asked(fractions) == [(True, False), (False, True)]
        assert asked(fractions) == [(False, True)]
        assert asked(BODIES[0]) == [(True, False)]              # others are not held back
        assert asked(DECLINED[2]) == [(False, False)]           # never weighed at all
        assert len(search._ONE_BY_ONE) == 1
        # No more than a fixed number of them is remembered: the oldest is forgotten.
        for name in ("one", "two", "three"):
            more = {"size": 0, "aggs": {name: {"sum": {"field": "ratio"}}}}
            assert asked(more) == [(True, False), (False, True)]
        assert len(search._ONE_BY_ONE) == 2
        assert asked(fractions) == [(True, False), (False, True)]
    finally:
        engine.close()
