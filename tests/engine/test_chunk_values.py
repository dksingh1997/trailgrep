"""A clause on the text of the whole event is asked of single values.

`{"match_phrase": {"_all": ...}}` is true when one entry of the event's `_all`
satisfies it, and nearly every entry is a value of the event. The chunk engine asks
such a clause of the values that hold its words, once per distinct value, and reads
only the rows that hold the words in no single value (`search._taken`). These tests
check the answers against the in-memory engine on events made to sit between the two
cases, in both chunk formats, in one process and with worker processes, and that the
rows the shortcut is for are in fact not read.
"""

import json

import pytest

from trailgrep.engine import open_engine
from trailgrep.engine.chunk import search as chunk_search
from trailgrep.engine.fake import FakeEngine

INDEX = "values"
#: The same events without the few that carry an `_all` of their own. A chunk with such
#: a row is read by row, so this is the index where the values answer.
PLAIN = "plain"
LONG = "ab12" * 80          # one token of 320 characters: `_all` holds it in parts of 200


def _events():
    out = []
    names = ["ConsoleLogin", "GetObject", "PutObject", "AccessDenied", "AccessDeniedException"]
    for number in range(420):
        event = {
            "eventName": names[number % 5],
            "sourceIPAddress": "10.%d.62.253" % (number % 4),
            "n": number,
            "ratio": number / 8.0,
            "ok": number % 3 == 0,
            "user": {"name": "user-%d" % (number % 6), "groups": ["admin", "ops"][:number % 3]},
            "message": "User user-%d is not authorized to perform action %d" % (number % 6,
                                                                               number % 9),
            "_time": "2026-12-20T10:%02d:%02d.000Z" % (number // 60 % 60, number % 60),
            "_type": "aws:cloudtrail",
            "_id": "id-%04d" % number,
            "_file": "logs/AccessDenied/part-%d.json" % (number % 2),
            "_ingest_time": "2026-12-24T08:00:00Z",
        }
        if number % 7 == 0:
            # The words are there, but in two values: no phrase across them.
            event["first"], event["second"] = "not authorized", "to perform"
        if number % 11 == 0:
            # A timestamp that is searched in the spelling the engine gives back.
            event["seen"] = "2026-12-20T12:00:%02d+02:00" % (number % 60)
        if number % 13 == 0:
            event["blob"] = LONG + str(number % 2)
        if number % 17 == 0:
            event["city"] = ["\u0130stanbul", "\u212aelvin", "Mi\u017ft"][number % 3]
        if number % 19 == 0:
            event["_all"] = ["only this text", "accessdenied 10.9.62.253"]     # says less
        if number % 23 == 0:
            event["\x00odd"] = "AccessDenied in an odd key"
            event[""] = {"inner": "AccessDenied under no name"}
        if number % 29 == 0:
            event["_time"] = "2026-12-20T15:%02d:00+05:30" % (number % 60)    # as written
        out.append(event)
    return out


EVENTS = _events()
PLAIN_EVENTS = [event for event in EVENTS if "_all" not in event]

QUERIES = [
    {"match_phrase": {"_all": "AccessDenied"}},
    {"term": {"_all": "accessdenied"}},
    {"match_phrase": {"_all": "10.1.62.253"}},
    {"match_phrase": {"_all": "62.253"}},
    {"match_phrase": {"_all": "not authorized to perform"}},
    {"match_phrase": {"_all": "authorized to perform action 3"}},
    {"match_phrase": {"_all": "user-3"}},
    {"match_phrase": {"_all": "admin"}},
    {"match_phrase": {"_all": "true"}},
    {"match_phrase": {"_all": "17"}},
    {"match_phrase": {"_all": "2.5"}},
    {"match_phrase": {"_all": "2026-12-20T10:00:07Z"}},
    {"match_phrase": {"_all": "2026-12-20T12:00:11+02:00"}},
    {"match_phrase": {"_all": "2026-12-20T10:00:11Z"}},
    {"match_phrase": {"_all": "15:29:00+05:30"}},
    {"match_phrase": {"_all": LONG[:200]}},
    {"match_phrase": {"_all": LONG[200:] + "1"}},
    {"match_phrase": {"_all": "stanbul"}},
    {"term": {"_all": "kelvin"}},
    {"wildcard": {"_all": {"value": "mis*", "case_insensitive": True}}},
    {"wildcard": {"_all": {"value": "*denied*", "case_insensitive": True}}},
    {"wildcard": {"_all": {"value": "accessd*"}}},
    {"wildcard": {"_all": {"value": "*"}}},
    {"terms": {"_all": ["accessdenied", "admin"]}},
    {"match_phrase": {"_all": "only this text"}},
    {"match_phrase": {"_all": "part"}},
    {"match_phrase": {"_all": "id-0042"}},
    {"match_phrase": {"_all": "odd key"}},
    {"match_phrase": {"_all": "under no name"}},
    {"bool": {"must": [{"match_phrase": {"_all": "AccessDenied"}},
                       {"match_phrase": {"_all": "10.2.62.253"}}]}},
    {"bool": {"must": [{"match_phrase": {"_all": "AccessDenied"}}],
              "must_not": [{"match_phrase": {"_all": "user-1"}}]}},
    {"bool": {"must": [{"match_all": {}}], "must_not": [{"match_phrase": {"_all": "ops"}}]}},
    {"bool": {"should": [{"match_phrase": {"_all": "ConsoleLogin"}},
                         {"match_phrase": {"_all": "not authorized to perform action 4"}}],
              "minimum_should_match": 1}},
    {"bool": {"must": [{"match_phrase": {"_all": "AccessDenied"}},
                       {"term": {"eventName": "accessdenied"}}]}},
    {"bool": {"must": [{"match_phrase": {"_all": "user-2"}}],
              "filter": [{"range": {"n": {"gte": 100, "lt": 300}}}]}},
    {"bool": {"must": [{"match_phrase": {"_all": "user-2"}}],
              "filter": [{"range": {"_time": {"gte": "2026-12-20T10:01:30Z",
                                              "lt": "2026-12-20T10:04:10Z"}}}]}},
    {"bool": {"must": [{"match_phrase": {"_all": "user-2"}}, {"exists": {"field": "user"}}]}},
    {"bool": {"must": [{"match_phrase": {"_all": "user-2"}}, {"exists": {"field": "seen"}}]}},
    {"bool": {"must": [{"bool": {"should": [{"term": {"_all": "getobject"}},
                                            {"term": {"_all": "putobject"}}]}},
                       {"match_phrase": {"_all": "10.0.62.253"}}]}},
]

SHAPES = [
    {"size": 1000, "track_total_hits": True},
    {"size": 9, "track_total_hits": True, "sort": [{"_time": "desc"}, {"_shard_doc": "desc"}]},
    {"size": 0, "aggs": {"names": {"terms": {"field": "eventName", "size": 5}}}},
]


def _load(engine, name, events, step=89):
    engine.create_index(name)
    for start in range(0, len(events), step):
        engine.ingest(name, events[start:start + step])


@pytest.fixture(scope="module", params=["compact", "reference"])
def engines(request, tmp_path_factory):
    root = str(tmp_path_factory.mktemp("values"))
    options = {"chunk_rows": 64, "scan_workers": 0}
    if request.param == "reference":
        options["reference"] = True
    chunk = open_engine("chunk", root, **options)
    fake = FakeEngine()
    for engine in (chunk, fake):
        _load(engine, INDEX, EVENTS)
        _load(engine, PLAIN, PLAIN_EVENTS)
    fanned = open_engine("chunk", root, scan_workers=2, scan_min_rows=0, **dict(
        (key, value) for key, value in options.items() if key != "scan_workers"))
    yield chunk, fanned, fake, request.param
    fanned.close()


def _hits(found):
    return sorted(json.dumps(hit["_source"], sort_keys=True) for hit in found["hits"]["hits"])


def _differences(fake, chunk, body, name=INDEX):
    want, got = fake.search([name], body), chunk.search([name], body)
    out = []
    if want["hits"]["total"] != got["hits"]["total"]:
        out.append("total %r, the fake says %r" % (got["hits"]["total"], want["hits"]["total"]))
    if want.get("aggregations") != got.get("aggregations"):
        out.append("aggregations %r, the fake says %r"
                   % (got.get("aggregations"), want.get("aggregations")))
    if "sort" in body:
        if [hit["_source"] for hit in want["hits"]["hits"]] != \
                [hit["_source"] for hit in got["hits"]["hits"]]:
            out.append("another page")
    elif body.get("size", 0) >= 1000 and _hits(want) != _hits(got):
        out.append("other hits")
    return out


@pytest.mark.parametrize("number", range(len(QUERIES)))
def test_a_clause_on_the_whole_event_answers_as_the_rows_do(engines, number):
    chunk, fanned, fake, _ = engines
    for shape in SHAPES:
        body = dict(shape, query=QUERIES[number])
        for name in (PLAIN, INDEX):
            assert not _differences(fake, chunk, body, name), (name, body)
            assert not _differences(fake, fanned, body, name), (name, body)


def test_the_queries_find_what_they_are_meant_to(engines):
    """The events are made so that the cases between "a value takes the clause" and
    "the row does not hold the words" all occur; a query that finds nothing, or
    everything, would test none of them."""
    _, _, fake, _ = engines
    found = [fake.search([INDEX], {"query": query, "size": 0, "track_total_hits": True})
             ["hits"]["total"]["value"] for query in QUERIES]
    assert 0 < found[0] < len(EVENTS)
    assert found[0] == found[1]
    assert 0 < found[2] < found[3]
    assert 0 < found[4] < len(EVENTS)
    assert all(0 < found[at] < len(EVENTS) for at in (5, 6, 7, 8, 9, 10))
    # A timestamp in a field is searched as it was written and as the engine spells
    # it; the time of the event is not searched.
    assert found[11] == 1 and found[12] == 1 and found[13] == 1 and found[14] == 0
    assert found[15] >= 1 and found[16] >= 1
    # The capital I with a dot keeps its dot in lower case, so no word is in it.
    assert found[17] == 0 and found[18] >= 1 and found[19] >= 1
    assert found[24] >= 1 and found[25] == 0 and found[26] == 0
    assert found[27] >= 1 and found[28] >= 1
    assert all(0 < found[at] < len(EVENTS) for at in range(29, len(QUERIES))), found[29:]


def _rows_read(chunk, monkeypatch, body):
    """How many rows a search builds to find its matches (not to return them)."""
    read = []
    docs = chunk_search._View.docs

    def counted(self, rows):
        read.append(self.count if rows is None else len(rows))
        return docs(self, rows)

    monkeypatch.setattr(chunk_search._View, "docs", counted)
    found = chunk.search([PLAIN], body)
    monkeypatch.undo()
    return found["hits"]["total"]["value"], sum(read)


#: More rows than the values cannot answer for: those with a letter outside ASCII that
#: is an ASCII letter when case is ignored, those with keys the engine is not sure of,
#: and those of a shape so rare in their chunk that they are not kept by column.
_READ_ANYWAY = len(PLAIN_EVENTS) // 4


def test_rows_that_a_value_settles_are_not_read(engines, monkeypatch):
    """An address that is a value of every match, and whose numbers are in every
    other row too. In the compact format, where a search can ask the values, the count
    reads only the few rows the values cannot answer for. The reference format has no
    columns and reads every row that holds the numbers."""
    chunk, _, fake, formats = engines
    body = {"query": {"match_phrase": {"_all": "10.1.62.253"}}, "size": 0,
            "track_total_hits": True}
    want = fake.search([PLAIN], body)["hits"]["total"]["value"]
    total, read = _rows_read(chunk, monkeypatch, body)
    assert total == want and want > 90
    if formats == "compact":
        assert read <= _READ_ANYWAY
    else:
        assert read == len(PLAIN_EVENTS)


def test_a_word_of_digits_reads_the_rows_no_value_takes(engines, monkeypatch):
    """A timestamp is also searched in the spelling it is stored in, which the row
    does not keep, so a clause that such a spelling could satisfy (digits only) reads
    the rows that hold the digits in no value that takes it."""
    chunk, _, fake, formats = engines
    body = {"query": {"term": {"_all": "17"}}, "size": 0, "track_total_hits": True}
    want = fake.search([PLAIN], body)["hits"]["total"]["value"]
    total, read = _rows_read(chunk, monkeypatch, body)
    assert total == want and want >= 5
    holding = sum(1 for event in PLAIN_EVENTS if "17" in json.dumps(event))
    if formats == "compact":
        assert read < holding


def test_only_the_rows_between_are_read(engines, monkeypatch):
    """`AccessDenied` is a value of a fifth of the events and a part of other values
    in the rest (`AccessDeniedException`, the name of the object, which is not
    searched). A row with a value that takes the word is not read, and neither is a
    row whose values hold the word and do not take it."""
    chunk, _, fake, formats = engines
    body = {"query": {"match_phrase": {"_all": "AccessDenied"}}, "size": 0,
            "track_total_hits": True}
    want = fake.search([PLAIN], body)["hits"]["total"]["value"]
    total, read = _rows_read(chunk, monkeypatch, body)
    assert total == want
    assert 0 < want < len(PLAIN_EVENTS) // 2
    if formats == "compact":
        assert read <= _READ_ANYWAY
    else:
        assert read == len(PLAIN_EVENTS)      # the name of the object holds the word


def test_a_chunk_with_an_all_of_its_own_is_read_by_row(engines):
    """An event that came with an `_all` that says less than its values is found by
    that `_all` only: its values must not answer for it."""
    chunk, _, fake, _ = engines
    for text, expected in (("only this text", True), ("10.9.62.253", True)):
        body = {"query": {"match_phrase": {"_all": text}}, "size": 1000, "track_total_hits": True}
        want = fake.search([INDEX], body)
        got = chunk.search([INDEX], body)
        assert want["hits"]["total"] == got["hits"]["total"]
        assert (want["hits"]["total"]["value"] > 0) is expected
        assert _hits(want) == _hits(got)
    kept = [event for event in EVENTS if "_all" in event]
    body = {"query": {"bool": {"must": [{"match_phrase": {"_all": "ConsoleLogin"}},
                                        {"terms": {"_id": [event["_id"] for event in kept]}}]}},
            "size": 0, "track_total_hits": True}
    assert chunk.search([INDEX], body)["hits"]["total"] == \
        fake.search([INDEX], body)["hits"]["total"]
    assert fake.search([INDEX], body)["hits"]["total"]["value"] == 0


def test_the_clauses_on_the_whole_event_are_found_in_a_query():
    find = chunk_search._all_clauses
    one = find({"match_phrase": {"_all": "AccessDenied"}})
    assert one is not None and [clause.needles for clause in one] == [[b"accessdenied"]]
    # A timestamp in the spelling it is stored in can satisfy a clause of digits, `t`
    # and `z`, but not an address: it never has three numbers in a row.
    dates = dict((text, find({"match_phrase": {"_all": text}})[0].dates)
                 for text in ("AccessDenied", "10.1.62.253", "10:00", "2026", "20t10", "443 z"))
    assert dates == {"AccessDenied": False, "10.1.62.253": False, "10:00": True,
                     "2026": True, "20t10": True, "443 z": True}
    assert find({"term": {"_all": "443"}})[0].dates is True
    two = find({"bool": {"must": [{"match_phrase": {"_all": "not authorized"}},
                                  {"term": {"eventName": "X"}}],
                         "must_not": [{"term": {"_all": "ops"}}]}})
    assert two is not None
    assert [clause.needles for clause in two] == [[b"not", b"authorized"], [b"ops"]]
    # No clause on `_all`, a clause that names no word, a choice of words, and a kind
    # of clause this engine does not know: the rows answer.
    assert find({"term": {"eventName": "X"}}) is None
    assert find({"wildcard": {"_all": {"value": "*"}}}) is None
    assert find({"terms": {"_all": ["a", "b"]}}) is None
    assert find({"match_phrase": {"_all": "\u00e9t\u00e9"}}) is None
    assert find({"bool": {"must": [{"match_phrase": {"_all": "x"}},
                                   {"query_string": {"query": "y"}}]}}) is None
    assert find({"bool": {"must": [{"match_phrase": {"_all": "x"}},
                                   {"exists": {"field": "_all"}}]}}) is None


def test_which_values_are_entries_of_the_whole_event():
    gives = chunk_search._gives_entries
    value, entry_as_is, not_searched, unsure = 1, 2, 0, 3
    assert gives(("eventName",)) == value and gives(("user", "name")) == value
    assert gives(("user", "_time")) == value      # only the top-level field is left out
    assert gives(("\x00x",)) == entry_as_is       # what a row keeps beside its values
    for path in (("_time",), ("_id",), ("_file",), ("_ingest_time",), ("_long",),
                 ("\x00g",), ("\x00i",), ("\x00o",), ("\x00n",)):
        assert gives(path) == not_searched, path
    for path in (("_all",), ("",), ("", "inner"), ("\x00l",), ("\x00f",),
                 ("\x00\x00\x00odd",), (), ("_time", "zone"), ("\x00x", "below"), (7,)):
        assert gives(path) == unsure, path
    entry = chunk_search._entry_of
    assert entry("a") == "a" and entry("") is None and entry(None) is None
    assert entry(True) == "true" and entry(False) == "false"
    assert entry(17) == "17" and entry(2.5) == "2.5" and entry(1e22) == "1e+22"
    assert entry([1]) is None and entry({}) is None
