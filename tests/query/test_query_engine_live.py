"""The query layer against a live Quickwit 0.9.3 node.

Creates temporary indexes (one per index profile, plus a small probe index), ingests the
seeded corpus of test_query_enginefilter.py, and repeats the unit-test checks on the real
engine: the exact/superset invariant of the filter compiler, the executor against the
predicate, and aggregation pushdown against the in-memory stages. It also compares the
real engine with `FakeEngine` query by query, so every assumption the fake makes about
Quickwit is checked. Failures list the filter AST, the engine query and the differing ids.

Further down: the kinds of value per field (`field_types`) against the fake, the measured
table of timestamp strings, paging past one page of 10,000 with many events on one
timestamp across two indexes, value expansion on the lean and compact profiles against
the full one, the events as the engine hands them back against `stored_event`, the time
aggregates (`min` and `max` of `_time`) through the executor, equality on a timestamp in
several spellings, `count(f)` and `values(f)` through the executor, and `explain` against
what `execute` then does.

"The predicate's matches" are computed on the events as the engine hands them back: a
timestamp string comes back in UTC (`trailgrep.engine.fake.stored_event`).

Run (needs the node; skipped by default):

    cd <project root> && \\
        /usr/bin/python3 -m pytest tests/query/test_query_engine_live.py -m integration -q -s

`TRAILGREP_LIVE_DRY_RUN=1` runs the same code against a `FakeEngine` instead of the node. That
proves nothing about Quickwit; it only checks that this file runs.
"""

import dataclasses
import importlib
import os
import time

import pytest

from trailgrep.core.flatten import all_values, long_value_paths
from trailgrep.core.timeutil import parse_rfc3339
from trailgrep.engine import PROFILES, EngineError, open_engine
from trailgrep.engine.fake import FakeEngine, stored_event
from trailgrep.query import ast
from trailgrep.query.enginefilter import compile_engine_filter, same_instant

from test_query_enginefilter import (ALL_DATES, DATE_DOCS, DATE_NODES, LONG_DOCS, LONG_NODES,  # noqa: E402
                                     ODD_DATES, ODD_NODES, WRAPPED_DATES, WRAPPED_NODES, check_filter,
                                     fraction_filters, make_corpus, random_filters, search_ids)
from test_query_pushdown import (COUNTS, ESTIMATES, STATS, TIMECHARTS, TIMES, TOPS,  # noqa: E402
                                 VALUE_LISTS, close)

pytestmark = pytest.mark.integration

execute_module = importlib.import_module("trailgrep.query.execute")
execute = execute_module.execute
T, V, Q = ast.Term, ast.Value, ast.Query
DRY_RUN = os.environ.get("TRAILGREP_LIVE_DRY_RUN") == "1"
PROFILE_NAMES = ["full", "lean", "compact"]
PROBE_INDEX = "itest-query-probe"
SPECIAL_INDEX = "itest-query-special"
#: Values of 255 bytes or more, strings in timestamp form, other spellings of a timestamp
#: that the engine keeps as dates, and timestamps of years it cannot hold.
SPECIAL = LONG_DOCS + DATE_DOCS + ODD_DATES + WRAPPED_DATES
SPECIAL_NODES = LONG_NODES + DATE_NODES + ODD_NODES + WRAPPED_NODES
PAGE_INDEXES = ("itest-query-page-a", "itest-query-page-b")
PAGE_EVENTS = 12500


def probe(key, second, **fields):
    event = {"_id": key, "_time": "2026-12-20T10:00:%02d.000Z" % second, "_type": "probe"}
    event.update(fields)
    return event


PROBES = [
    probe("int", 1, n=200), probe("float", 2, n=200.0), probe("frac", 3, n=12.5), probe("neg", 4, n=-200),
    probe("str", 5, n="200"), probe("strfrac", 6, n="12.5"), probe("word", 7, n="abc"),
    probe("yes", 8, b=True), probe("no", 9, b=False), probe("yesstr", 10, b="true"),
    probe("date", 11, when="2026-12-20T10:00:00Z"), probe("datems", 12, when="2026-12-20T10:00:00.500Z"),
    probe("k254", 13, edge="k" * 254), probe("k255", 14, edge="k" * 255), probe("k256", 15, edge="k" * 256),
    probe("words", 16, edge=("word " * 60).strip()),          # 299 bytes of short tokens
    probe("gap", 17, gap="head %s tail" % ("z" * 300)),
    probe("empty", 18, e=""), probe("null", 19, e=None), probe("dash", 20, e="--"),
    probe("deep", 21, o={"a": {"b": 1}}),
    probe("multi", 22, m=["a b", "c"]), probe("dup", 23, d=["x", "x", "y"]), probe("mixarr", 24, mx=[5, "7"]),
    probe("tie1", 30, t=1), probe("tie2", 30, t=2), probe("after", 31, t=3),
    probe("upper", 32, u="Hello World"),
    probe("w1", 33, w=-3), probe("w2", 34, w=-2), probe("w3", 35, w=2),
    probe("dateoff", 36, when2="2026-12-20T10:00:00+05:30"), probe("datelow", 37, when2="2026-12-20t10:00:00z"),
    probe("datespace", 38, when2="2026-12-20 10:00:00Z"), probe("datetext", 39, when2="in 2026"),
    # The table measured on the engine: one field with timestamps, text and a number.
    probe("d1", 40, ts="2026-12-20T10:00:00Z"), probe("d2", 41, ts="2026-12-20T10:00:00.500Z"),
    probe("d3", 42, ts="2025-01-02T03:04:05+05:30"), probe("s1", 43, ts="2026 was a year"),
    probe("n1", 44, ts=2026), probe("t1", 45, ts="2026-12-20"), probe("t2", 46, ts="2026-12-20 10:00:00"),
    # One field per form whose kind was not measured (`field_types` is printed for these).
    probe("klow", 50, k_low="2026-12-20t10:00:00z"), probe("kspace", 51, k_space="2026-12-20 10:00:00Z"),
    probe("kodd", 52, k_odd="2026-12-20x10:00:00Z"), probe("knosec", 53, k_nosec="2026-12-20T10:00Z"),
    probe("kzone", 54, k_zone="2026-12-20T10:00:00+0530"), probe("knozone", 55, k_nozone="2026-12-20T10:00:00"),
    probe("knanos", 56, k_nanos="2026-12-20T10:00:00.123456789Z"), probe("klong", 57, k_long="x" * 300),
    probe("kleap", 58, k_leap="2026-12-31T23:59:60Z"),
    # Years the engine cannot hold: measured to come back as three other instants.
    probe("wzero", 47, wr="0001-01-01T00:00:00Z"), probe("wearly", 48, wr="1650-01-01T00:00:00Z"),
    probe("wlate", 49, wr="2300-01-01T00:00:00Z"), probe("w1800", 59, wr="1800-06-01T00:00:00Z"),
]


def on_ts(query):
    return {"bool": {"filter": [query, {"exists": {"field": "ts"}}]}}


#: The table measured on Quickwit 0.9.3 for the field `ts`: the query and the ids it returned.
#: The engine and the fake must both return them.
DATE_TABLE = [
    ("a year in timestamp bounds", {"range": {"ts": {"gte": "2026-01-01T00:00:00Z", "lt": "2027-01-01T00:00:00Z"}}},
     ["d1", "d2", "t1", "t2"]),
    ("a day in timestamp bounds", {"range": {"ts": {"gte": "2026-12-20T00:00:00Z", "lt": "2026-12-21T00:00:00Z"}}},
     ["d1", "d2"]),
    ("one instant", {"range": {"ts": {"gte": "2026-12-20T10:00:00Z", "lte": "2026-12-20T10:00:00Z"}}}, ["d1"]),
    ("one instant with a fraction",
     {"range": {"ts": {"gte": "2026-12-20T10:00:00.500Z", "lte": "2026-12-20T10:00:00.500Z"}}}, ["d2"]),
    ("one instant, written with another offset",
     {"range": {"ts": {"gte": "2025-01-01T21:34:05Z", "lte": "2025-01-01T21:34:05Z"}}}, ["d3"]),
    ("text bounds 2026..2027", {"range": {"ts": {"gte": "2026", "lt": "2027"}}}, ["n1", "s1", "t1", "t2"]),
    ("text bounds 2026-0..2026-:", {"range": {"ts": {"gte": "2026-0", "lt": "2026-:"}}}, ["t1", "t2"]),
    ("number bounds 2026..2027", {"range": {"ts": {"gte": 2026, "lt": 2027}}}, ["n1"]),
    ("phrase of a timestamp", {"match_phrase": {"ts": "2026-12-20T10:00:00Z"}}, ["d1", "d2"]),
    ("term of a timestamp", {"term": {"ts": "2026-12-20T10:00:00Z"}}, ["d1", "d2"]),
    ("phrase 2026", {"match_phrase": {"ts": "2026"}}, ["n1", "s1", "t1", "t2"]),
    ("phrase 2026-12-20", {"match_phrase": {"ts": "2026-12-20"}}, ["t1", "t2"]),
    ("_all phrase 2026", on_ts({"match_phrase": {"_all": "2026"}}), ["d1", "d2", "n1", "s1", "t1", "t2"]),
]
DATE_KEYS = [2026, "2026-12-20", "2026-12-20T10:00:00.5Z", "2026 was a year", "2025-01-01T21:34:05Z",
             "2026-12-20T10:00:00Z", "2026-12-20 10:00:00"]

#: Query forms the compiler emits whose behaviour on Quickwit was assumed when the fake was
#: written. The real engine and the fake must return the same ids for each.
MODEL = [
    ("phrase 200 on numbers and text", {"match_phrase": {"n": "200"}}),
    ("phrase 200.0", {"match_phrase": {"n": "200.0"}}),
    ("phrase 12.5", {"match_phrase": {"n": "12.5"}}),
    ("phrase 12 (a token of 12.5)", {"match_phrase": {"n": "12"}}),
    ("phrase -200", {"match_phrase": {"n": "-200"}}),
    ("phrase true on booleans and text", {"match_phrase": {"b": "true"}}),
    ("string bounds 200..200", {"range": {"n": {"gte": "200", "lte": "200"}}}),
    ("number bounds 200..200", {"range": {"n": {"gte": 200, "lte": 200}}}),
    ("float bounds 12.5..12.5", {"range": {"n": {"gte": 12.5, "lte": 12.5}}}),
    ("number bounds [12, 13)", {"range": {"n": {"gte": 12, "lt": 13}}}),
    ("number bounds (-201, -200]", {"range": {"n": {"gt": -201, "lte": -200}}}),
    ("string bound from a", {"range": {"n": {"gte": "a"}}}),
    ("string bound below 3", {"range": {"n": {"lt": "3"}}}),
    ("string bounds true..true on booleans", {"range": {"b": {"gte": "true", "lte": "true"}}}),
    ("number bound on booleans", {"range": {"b": {"gte": 0}}}),
    ("guard on lean: any string", {"range": {"n": {"gte": ""}}}),
    ("guard on full: any token", {"wildcard": {"n": {"value": "*"}}}),
    ("wildcard * on booleans", {"wildcard": {"b": {"value": "*"}}}),
    ("exists on numbers", {"exists": {"field": "n"}}),
    ("exists on booleans", {"exists": {"field": "b"}}),
    ("phrase equal to an RFC 3339 string", {"match_phrase": {"when": "2026-12-20T10:00:00Z"}}),
    ("phrase of one token of an RFC 3339 string", {"match_phrase": {"when": "2026"}}),
    ("string bounds on an RFC 3339 string",
     {"range": {"when": {"gte": "2026-12-20T10:00:00Z", "lte": "2026-12-20T10:00:00Z"}}}),
    ("exists on an RFC 3339 string", {"exists": {"field": "when"}}),
    ("exists with values of 254 to 299 bytes", {"exists": {"field": "edge"}}),
    ("range with values of 254 to 299 bytes", {"range": {"edge": {"gte": "k"}}}),
    ("prefix range inside a 299-byte value", {"range": {"edge": {"gte": "word", "lt": "wore"}}}),
    ("phrase of a 254-byte token", {"match_phrase": {"edge": "k" * 254}}),
    ("phrase of a 255-byte token", {"match_phrase": {"edge": "k" * 255}}),
    ("phrase of a 256-byte token", {"match_phrase": {"edge": "k" * 256}}),
    ("phrase inside a 299-byte value", {"match_phrase": {"edge": "word word"}}),
    ("phrase across a dropped 300-byte token", {"match_phrase": {"gap": "head tail"}}),
    ("phrase beside a dropped 300-byte token", {"match_phrase": {"gap": "head"}}),
    ("exists on an empty string, null and --", {"exists": {"field": "e"}}),
    ("string bounds --..--", {"range": {"e": {"gte": "--", "lte": "--"}}}),
    ("exists on an object", {"exists": {"field": "o"}}),
    ("exists on an inner object", {"exists": {"field": "o.a"}}),
    ("exists on a leaf path", {"exists": {"field": "o.a.b"}}),
    ("phrase across two array values", {"match_phrase": {"m": "b c"}}),
    ("phrase inside one array value", {"match_phrase": {"m": "a b"}}),
    ("number bounds on a mixed array", {"range": {"mx": {"gte": 5, "lte": 5}}}),
    ("string bounds on a mixed array", {"range": {"mx": {"gte": "7", "lte": "7"}}}),
    ("term on _id", {"term": {"_id": "int"}}),
    ("term on _type", {"term": {"_type": "probe"}}),
    ("wildcard on _type", {"wildcard": {"_type": {"value": "*ROB*", "case_insensitive": True}}}),
    ("range on _type", {"range": {"_type": {"gte": "prob", "lt": "proc"}}}),
    ("case-insensitive wildcard", {"wildcard": {"u": {"value": "HEL*", "case_insensitive": True}}}),
    ("value range is case-sensitive", {"range": {"u": {"gte": "hello world", "lte": "hello world"}}}),
    ("_all phrase of a number", {"match_phrase": {"_all": "12.5"}}),
    ("_all phrase of a boolean", {"match_phrase": {"_all": "false"}}),
    ("_all wildcard", {"wildcard": {"_all": {"value": "hel*", "case_insensitive": True}}}),
    ("_time whole seconds", {"range": {"_time": {"gte": "2026-12-20T10:00:30Z", "lt": "2026-12-20T10:00:31Z"}}}),
    ("match none", {"bool": {"must": [{"match_all": {}}], "must_not": [{"match_all": {}}]}}),
    ("not, with match_all", {"bool": {"must": [{"match_all": {}}], "must_not": [{"exists": {"field": "n"}}]}}),
    ("should with a minimum", {"bool": {"should": [{"exists": {"field": "n"}}, {"exists": {"field": "b"}}],
                                        "minimum_should_match": 1}}),
    # A fractional bound on a column of whole numbers (t: 1, 2, 3; w: -3, -2, 2). The fake
    # reads it as its integer part, inclusive, when `integer_columns` is on.
    ("whole column, gt 1.5", {"range": {"t": {"gt": 1.5}}}),
    ("whole column, gte 1.5 lte 2.5", {"range": {"t": {"gte": 1.5, "lte": 2.5}}}),
    ("whole column, lt 2.5", {"range": {"t": {"lt": 2.5}}}),
    ("whole column, gt \"1.5\" as a string", {"range": {"t": {"gt": "1.5"}}}),
    ("whole column, lt -2.5", {"range": {"w": {"lt": -2.5}}}),
    ("whole column, gt -2.5", {"range": {"w": {"gt": -2.5}}}),
    ("whole column, gt 1.0 sent as 1", {"range": {"t": {"gt": 1}}}),
    ("guarded: gt 1.5 and gt 1", {"bool": {"filter": [{"range": {"t": {"gt": 1.5}}}, {"range": {"t": {"gt": 1}}}]}}),
    ("guarded: lt -2.5 and lt -2", {"bool": {"filter": [{"range": {"w": {"lt": -2.5}}}, {"range": {"w": {"lt": -2}}}]}}),
    ("guarded: 1.5..1.5 and (1, 2)", {"bool": {"filter": [{"range": {"t": {"gte": 1.5, "lte": 1.5}}},
                                                          {"range": {"t": {"gt": 1, "lt": 2}}}]}}),
    ("guarded string bound: gt \"1.5\" and any string",
     {"bool": {"filter": [{"range": {"t": {"gt": "1.5"}}}, {"range": {"t": {"gte": ""}}}]}}),
    ("guarded string bound on mixed values",
     {"bool": {"filter": [{"range": {"n": {"gt": "12.4"}}}, {"range": {"n": {"gte": ""}}}]}}),
    ("text bounds pass a timestamp over", {"range": {"when": {"gte": "2026-0", "lt": "2026-:"}}}),
    # The forms the compiler emits for a field that may hold dates.
    ("every date of a field", {"range": {"ts": ALL_DATES}}),
    ("the dates from a day on", {"range": {"ts": {"gte": "2026-12-20T00:00:00Z", "lte": ALL_DATES["lte"]}}}),
    ("the dates up to an hour", {"range": {"ts": {"gte": ALL_DATES["gte"], "lt": "2026-12-20T11:00:00Z"}}}),
    ("the dates of a year", {"range": {"ts": {"gte": "2025-01-01T00:00:00Z", "lt": "2026-01-01T00:00:00Z"}}}),
    # Measured: bounds outside the engine's range find no date, only the text between them.
    ("bounds 0001..9999 find no date", {"range": {"ts": {"gte": "0001-01-01T00:00:00Z", "lte": "9999-12-31T23:59:59Z"}}}),
    ("bounds 1600..2400 find no date", {"range": {"ts": {"gte": "1600-01-01T00:00:00Z", "lte": "2400-01-01T00:00:00Z"}}}),
    ("a lower bound alone", {"range": {"ts": {"gte": "1700-01-01T00:00:00Z"}}}),
    # Years the engine cannot hold wrap around: the value is found where it wrapped to.
    ("every date, wrapped years included", {"range": {"wr": ALL_DATES}}),
    ("0001-01-01 is found in 1754", {"range": {"wr": {"gte": "1754-01-01T00:00:00Z", "lt": "1755-01-01T00:00:00Z"}}}),
    ("1650-01-01 is found in 2234", {"range": {"wr": {"gte": "2234-01-01T00:00:00Z", "lt": "2235-01-01T00:00:00Z"}}}),
    ("2300-01-01 is found in 1715", {"range": {"wr": {"gte": "1715-01-01T00:00:00Z", "lt": "1716-01-01T00:00:00Z"}}}),
    # Measured in the second live run: a bound or a phrase outside the range wraps around too.
    ("bounds 0001..9999 are 1754..1816", {"range": {"wr": {"gte": "0001-01-01T00:00:00Z", "lte": "9999-12-31T23:59:59Z"}}}),
    ("a phrase of a year the engine cannot hold", {"match_phrase": {"wr": "0001-01-01T00:00:00Z"}}),
    ("bounds nearer the ends of the range", {"range": {"ts": {"gte": "1677-09-21T00:12:44Z", "lte": "2262-04-11T23:47:16Z"}}}),
    ("an upper bound alone", {"range": {"ts": {"lt": "2100-01-01T00:00:00Z"}}}),
    ("the dates of one second", {"range": {"ts": {"gte": "2026-12-20T10:00:00Z", "lt": "2026-12-20T10:00:01Z"}}}),
    ("the dates of one second, other offset",
     {"range": {"ts": {"gte": "2025-01-01T21:34:05Z", "lt": "2025-01-01T21:34:06Z"}}}),
    ("timestamp bounds with an offset",
     {"range": {"ts": {"gte": "2026-12-20T15:30:00+05:30", "lte": "2026-12-20T15:30:00+05:30"}}}),
    ("any string, on a field with dates", {"range": {"ts": {"gte": ""}}}),
    ("a wildcard on a field with dates", {"wildcard": {"ts": {"value": "2026*"}}}),
    ("exists on a field with dates", {"exists": {"field": "ts"}}),
    ("phrase with a fraction matches the second", {"match_phrase": {"ts": "2026-12-20T10:00:00.500Z"}}),
    ("_all tokens of a timestamp", on_ts({"match_phrase": {"_all": "20t10 00 00z"}})),
    # Which spellings are dates (a date has no tokens): measured, `DATE_FORM` follows it.
    ("spellings that stay text", {"match_phrase": {"when2": "2026"}}),
    ("spellings that are dates, by their second",
     {"range": {"when2": {"gte": "2026-12-20T04:30:00Z", "lt": "2026-12-20T10:00:01Z"}}}),
    ("term on _long", {"term": {"_long": "edge"}}),
    ("terms on _long", {"terms": {"_long": ["gap", "nope"]}}),
    ("exists or _long", {"bool": {"should": [{"exists": {"field": "edge"}}, {"term": {"_long": "edge"}}],
                                  "minimum_should_match": 1}}),
]

#: Printed, never asserted: forms we do not rely on, and response shapes.
SHOW = [
    ("timestamp forms in the value column", {"query": {"range": {"when2": {"gte": "2026", "lt": "2027"}}}, "size": 50}),
    ("a bool with only must_not (never sent)", {"query": {"bool": {"must_not": [{"exists": {"field": "n"}}]}}, "size": 50}),
    ("hits.total without track_total_hits", {"query": {"match_all": {}}, "size": 1}),
    ("terms on mixed numbers and text", {"size": 0, "aggs": {"x": {"terms": {"field": "n", "size": 20}}}}),
    ("terms on booleans and text", {"size": 0, "aggs": {"x": {"terms": {"field": "b", "size": 20}}}}),
    ("terms with a repeated array value", {"size": 0, "aggs": {"x": {"terms": {"field": "d", "size": 20}}}}),
    ("terms on RFC 3339 strings", {"size": 0, "aggs": {"x": {"terms": {"field": "when", "size": 20}}}}),
    ("terms on timestamps, text and a number", {"size": 0, "aggs": {"x": {"terms": {"field": "ts", "size": 20}}}}),
    ("terms on other spellings of a timestamp", {"size": 0, "aggs": {"x": {"terms": {"field": "when2", "size": 20}}}}),
    ("terms on a value of 300 bytes", {"size": 0, "aggs": {"x": {"terms": {"field": "k_long", "size": 20}}}}),
    ("true count of a query", {"query": {"match_all": {}}, "size": 1, "track_total_hits": True}),
    ("terms on _id, which has no value column", {"size": 0, "aggs": {"x": {"terms": {"field": "_id", "size": 1}}}}),
    ("terms on _type cut at size 1", {"size": 0, "aggs": {"x": {"terms": {"field": "_type", "size": 1}}}}),
    ("terms on a dynamic field cut at size 1", {"size": 0, "aggs": {"x": {"terms": {"field": "t", "size": 1}}}}),
    ("terms on wrapped years", {"size": 0, "aggs": {"x": {"terms": {"field": "wr", "size": 20}}}}),
    # Not relied on: how fine a `range` on a date value is, and `terms` in key order (which
    # would make a `values()` list of more than 100 values the same as a row scan's).
    ("one instant to the nanosecond", {"query": {"range": {"k_nanos": {
        "gte": "2026-12-20T10:00:00.123456789Z", "lte": "2026-12-20T10:00:00.123456789Z"}}}, "size": 50}),
    ("one nanosecond earlier", {"query": {"range": {"k_nanos": {
        "gte": "2026-12-20T10:00:00.123456788Z", "lte": "2026-12-20T10:00:00.123456788Z"}}}, "size": 50}),
    ("the millisecond of that instant", {"query": {"range": {"k_nanos": {
        "gte": "2026-12-20T10:00:00.123Z", "lt": "2026-12-20T10:00:00.124Z"}}}, "size": 50}),
    ("terms in key order", {"size": 0, "aggs": {"x": {"terms": {"field": "u", "size": 2, "order": {"_key": "asc"}}}}}),
    ("terms in key order on numbers", {"size": 0, "aggs": {"x": {"terms": {"field": "t", "size": 2, "order": {"_key": "asc"}}}}}),
    ("terms on an empty string, null and --", {"size": 0, "aggs": {"x": {"terms": {"field": "e", "size": 20}}}}),
    ("stats over mixed numbers and text", {"size": 0, "aggs": {"x": {"stats": {"field": "n"}}}}),
    ("stats over nothing", {"size": 0, "aggs": {"x": {"stats": {"field": "nope"}}}}),
    ("percentiles", {"size": 0, "aggs": {"x": {"percentiles": {"field": "t", "percents": [50, 95.5]}}}}),
    ("cardinality of _type", {"size": 0, "aggs": {"x": {"cardinality": {"field": "_type"}}}}),
    ("date_histogram with empty buckets", {"size": 0, "aggs": {"x": {"date_histogram": {
        "field": "_time", "fixed_interval": "5s"}}}}),
    ("date_histogram of 500ms", {"query": {"exists": {"field": "t"}}, "size": 0, "aggs": {"x": {
        "date_histogram": {"field": "_time", "fixed_interval": "500ms"}}}}),
]


def instant(event):
    return parse_rfc3339(event["_time"])


def run_stages(records, stages, *more):
    """`run_stages`, with every time spelled as `execute` returns it (the engine's way)."""
    from trailgrep.query.stages import run_stages as in_memory
    table = in_memory(records, stages, *more)
    if table.rows is not None:
        table.rows = execute_module._as_engine_time(table.rows)
    if table.events is not None:
        table.events = execute_module._as_engine_time(table.events)
    return table


def as_stored(events):
    """The events as the engine hands them back, in the order given."""
    return [stored_event(event) for event in events]


class Live(object):
    def __init__(self, engine, fake, events, names):
        self.engine, self.fake, self.events, self.names = engine, fake, events, names
        #: Newest first, as the engine hands them back: what the stages see on a row scan.
        self.newest_first = as_stored(sorted(events, key=instant, reverse=True))
        self.stored = as_stored(events)


def total_of(response):
    total = (response.get("hits") or {}).get("total")
    return total.get("value") if isinstance(total, dict) else total


def load(engine, name, events, profile=None):
    engine.delete_index(name)
    engine.create_index(name, commit_timeout_secs=5, profile=profile)
    docs = []
    for event in events:
        doc = dict(event)
        doc["_all"] = all_values(event)
        paths = long_value_paths(event)   # as ingest does
        if paths:
            doc["_long"] = paths
        docs.append(doc)
    assert engine.ingest(name, docs, commit="force") == {"ingested": len(docs), "rejected": 0}
    seen, deadline = None, time.time() + 60
    while time.time() < deadline:
        seen = total_of(engine.search([name], {"query": {"match_all": {}}, "size": 0,
                                               "track_total_hits": True}))
        if seen == len(docs):
            return
        time.sleep(0.5)
    raise AssertionError("index %s shows %r of %d events after 60 seconds" % (name, seen, len(docs)))


@pytest.fixture(scope="module")
def live():
    if DRY_RUN:
        engine = FakeEngine()
        engine.integer_columns = True
        engine.lazy_totals = True
    else:
        engine = open_engine()  # the provider TRAILGREP_ENGINE names, the built-in one when unset
        assert engine.health(), \
            "no search engine answers (TRAILGREP_LIVE_DRY_RUN=1 runs without one)"
    events = make_corpus()
    names = dict((profile, "itest-query-%s" % profile) for profile in PROFILE_NAMES)
    fake = FakeEngine()
    fake.integer_columns = True   # read fractional bounds on whole-number columns like the engine
    try:
        for profile in PROFILE_NAMES:
            load(engine, names[profile], events, profile)
            load(fake, names[profile], events, profile)
        for name, docs in ((PROBE_INDEX, PROBES), (SPECIAL_INDEX, SPECIAL)):
            load(engine, name, docs)
            load(fake, name, docs)
        yield Live(engine, fake, events, names)
    finally:
        for name in list(names.values()) + [PROBE_INDEX, SPECIAL_INDEX]:
            engine.delete_index(name)


def refusal(err):
    return "status %r: %s" % (getattr(err, "status", None), str(err)[:300])


def report(title, problems, checked):
    assert not problems, "%s: %d of %d differ\n\n%s" % (
        title, len(problems), checked, "\n\n".join(problems[:12]))


# --------------------------------------------------------------------------- filters


def _gives(caps, promised):
    """True when an index under a profile's name answers at least what the profile
    promises. Quickwit gives exactly that; an engine that checks rows
    itself (the chunk engine) answers every form under any profile."""
    return (caps.profile == promised.profile
            and caps.field_tokens >= promised.field_tokens
            and caps.all_positions >= promised.all_positions
            and caps.long_paths >= promised.long_paths
            and (caps.columns is None or (promised.columns is not None
                                          and set(promised.columns) <= set(caps.columns))))


@pytest.mark.parametrize("profile", PROFILE_NAMES)
def test_live_filters_keep_the_invariant(live, profile):
    """Exactly the predicate's matches when the compiler says `exact`, a superset otherwise."""
    name = live.names[profile]
    caps = live.engine.index_caps(name)
    assert _gives(caps, PROFILES[profile]), \
        "the profile read back from the engine is %r" % (caps,)
    filters = random_filters(live.events, count=300, seed=7) + fraction_filters()
    kinds = live.engine.field_types([name])
    # With the kinds the engine reports, and (for a part) as if it could not tell them.
    runs = [(node, kinds) for node in filters] + [(node, None) for node in filters[:120]]
    problems = []
    for node, known in runs:
        try:
            problem = check_filter(live.engine, name, live.events, node, caps, known)
        except EngineError as err:
            problem = "filter: %r\nes query: %r\nthe engine refused it, %s" % (
                node, compile_engine_filter(node, caps, known).es_query, refusal(err))
        if problem:
            problems.append("kinds %s\n%s" % ("unknown" if known is None else "from the engine", problem))
    report("invariant on the %s profile" % profile, problems, len(runs))


def test_live_long_values_and_timestamp_strings(live):
    """Values of 255 bytes or more (found through `_long`) and strings in timestamp form
    (kept as dates, without tokens, and handed back in UTC; years the engine cannot hold
    wrap around): the invariant, and the fake against the engine."""
    caps = live.engine.index_caps(SPECIAL_INDEX)
    assert caps.long_paths, "the index has no _long field: %r" % (caps,)
    kinds = live.engine.field_types([SPECIAL_INDEX])
    problems = []
    for node in SPECIAL_NODES:
        for known in (kinds, None):
            compiled = compile_engine_filter(node, caps, known)
            try:
                problem = check_filter(live.engine, SPECIAL_INDEX, SPECIAL, node, caps, known)
                real = sorted(search_ids(live.engine, SPECIAL_INDEX, compiled.es_query, len(SPECIAL)))
            except EngineError as err:
                problems.append("filter: %r\nes query: %r\nthe engine refused it, %s" % (
                    node, compiled.es_query, refusal(err)))
                continue
            model = sorted(search_ids(live.fake, SPECIAL_INDEX, compiled.es_query, len(SPECIAL)))
            if problem:
                problems.append("kinds %s\n%s" % ("unknown" if known is None else "from the engine", problem))
            elif real != model:
                problems.append("filter: %r\nes query: %r\nQuickwit: %s\nthe fake: %s" % (
                    node, compiled.es_query, real, model))
    report("long values and timestamp strings", problems, 2 * len(SPECIAL_NODES))


def test_live_events_come_back_as_the_fake_stores_them(live, capsys):
    """What the predicate is checked against: the `_source` of a hit. Deduced from the first
    live run (an event written `2026-12-20t10:00:00z` was accepted by `=2026-12-20T10:00:00Z`):
    a timestamp string comes back in UTC, and `_time` without trailing fraction zeros. Every
    string of every event must come back as `stored_event` says; other differences are printed."""
    from trailgrep.core.flatten import flatten
    problems, lines, checked = [], [], 0
    for name, events in ((PROBE_INDEX, PROBES), (SPECIAL_INDEX, SPECIAL), (live.names["full"], live.events[:300])):
        want = {}
        for event in events:
            want.setdefault(event["_id"], []).append(flatten(stored_event(event)))
        body = {"query": {"match_all": {}}, "size": 1000, "sort": [{"_time": {"order": "desc"}}]}
        for label, engine in (("Quickwit", live.engine), ("the fake", live.fake)):
            hits = engine.search([name], body)["hits"]["hits"]
            for hit in hits:
                source = hit["_source"]
                got_leaves = flatten(source)
                # Two of the special events share an id: take the one with the same fields.
                candidates = want.get(source.get("_id")) or []
                same = [leaves for leaves in candidates
                        if set(leaves) - set(["_all", "_long"]) == set(got_leaves) - set(["_all", "_long"])]
                if not candidates:
                    continue
                checked += 1
                want_leaves = (same or candidates)[0]
                for path in sorted(set(got_leaves) | set(want_leaves)):
                    if path in ("_all", "_long"):
                        continue
                    got, wanted = got_leaves.get(path), want_leaves.get(path)
                    if got == wanted:
                        continue
                    line = "%s %s %s, %s: returned %r, stored_event says %r" % (
                        label, name, source.get("_id"), path, got, wanted)
                    strings = [leaf for leaf in (got or []) + (wanted or []) if isinstance(leaf, str)]
                    (problems if strings else lines).append(line[:400])
    with capsys.disabled():
        print("\n\n_source against stored_event, differences in values that are not strings "
              "(%d):\n  %s\n" % (len(lines), "\n  ".join(lines[:20])))
    report("events as the engine hands them back", problems, checked)


@pytest.mark.parametrize("profile", PROFILE_NAMES)
def test_live_fake_engine_returns_the_same_ids(live, profile):
    """FakeEngine is the stand-in for Quickwit in every unit test, so it must agree with it."""
    name = live.names[profile]
    caps = PROFILES[profile]
    filters = random_filters(live.events, count=300, seed=41)
    kinds = live.engine.field_types([name])
    problems, checked = [], 0
    for node in filters:
        # The query for unknown kinds (with the date clauses) and, where it is another
        # one, the query for the kinds the engine reports.
        forms = [compile_engine_filter(node, caps)]
        known = compile_engine_filter(node, caps, kinds)
        if known.es_query != forms[0].es_query:
            forms.append(known)
        for compiled in forms:
            checked += 1
            try:
                real = set(search_ids(live.engine, name, compiled.es_query, len(live.events)))
            except EngineError as err:
                problems.append("filter: %r\nes query: %r\nthe engine refused it, %s" % (
                    node, compiled.es_query, refusal(err)))
                continue
            model = set(search_ids(live.fake, name, compiled.es_query, len(live.events)))
            if real != model:
                problems.append("filter: %r\nes query: %r\nexact: %r\nonly in Quickwit (%d): %s\n"
                                "only in the fake (%d): %s" % (
                                    node, compiled.es_query, compiled.exact, len(real - model),
                                    sorted(real - model)[:10], len(model - real), sorted(model - real)[:10]))
    report("fake engine against Quickwit on the %s profile" % profile, problems, checked)


def quickwit_only(live):
    """Skip on another provider. Some tests here record what Quickwit itself answers to
    a raw query, which is what the fake engine copies. Another engine answers the
    compiled filters and pipelines correctly, which the differential tests in this file
    check on it, without sharing those answers."""
    name = getattr(live.engine, "name", "quickwit")
    if name not in ("quickwit", "fake"):
        pytest.skip("records Quickwit's own answers to raw queries; the engine here is %s"
                    % name)


def test_live_probes_of_assumed_behaviour(live, capsys):
    """One query per behaviour the fake assumes. Prints what Quickwit returned for each."""
    quickwit_only(live)
    def found(engine, query):
        response = engine.search([PROBE_INDEX], {"query": query, "size": 100})
        return sorted(hit["_source"]["_id"] for hit in response["hits"]["hits"])

    lines, problems = [], []
    for label, query in MODEL:
        model = found(live.fake, query)
        try:
            real = found(live.engine, query)
        except EngineError as err:
            real = "refused, " + refusal(err)
        lines.append("%-45s %s" % (label, real))
        if real != model:
            problems.append("probe: %s\nes query: %s\nQuickwit: %s\nthe fake: %s" % (
                label, repr(query)[:400], real, model))
    for label, body in SHOW:
        try:
            response = live.engine.search([PROBE_INDEX], body)
            shown = {"total": (response.get("hits") or {}).get("total"),
                     "ids": [hit["_source"]["_id"] for hit in response["hits"]["hits"]]}
            if "aggregations" in response:
                shown = response["aggregations"]
        except EngineError as err:
            shown = "refused, " + refusal(err)
        lines.append("%-45s %r" % (label, shown))

    # Sort values and what `search_after` does with hits that share the last sort value.
    late = {"range": {"_time": {"gte": "2026-12-20T10:00:30Z", "lt": "2026-12-20T10:00:32Z"}}}
    sorts = (("one sort key", [{"_time": {"order": "desc"}}]),
             ("with _shard_doc", [{"_time": {"order": "desc"}}, {"_shard_doc": {"order": "desc"}}]))
    for how, sort in sorts:
        body = {"query": late, "size": 2, "sort": sort}
        pages = {}
        for label, engine in (("Quickwit", live.engine), ("the fake", live.fake)):
            try:
                first = engine.search([PROBE_INDEX], body)["hits"]["hits"]
                rest = engine.search([PROBE_INDEX], dict(body, search_after=first[-1]["sort"]))["hits"]["hits"]
                pages[label] = sorted(hit["_source"]["_id"] for hit in first + rest)
                lines.append("paging through a tie, %s, %-9s page 1 %r, sort values %r, page 2 %r" % (
                    how, label, [hit["_source"]["_id"] for hit in first], [hit.get("sort") for hit in first],
                    [hit["_source"]["_id"] for hit in rest]))
            except (EngineError, KeyError, IndexError) as err:
                pages[label] = "failed: %r" % (err,)
                lines.append("paging through a tie, %s, %-9s failed: %r" % (how, label, err))
        if pages["Quickwit"] != pages["the fake"]:
            problems.append("paging through a tie, %s\nQuickwit read: %s\nthe fake read: %s" % (
                how, pages["Quickwit"], pages["the fake"]))
    with capsys.disabled():
        print("\n\nWhat Quickwit returned for each probe:\n  " + "\n  ".join(lines) + "\n")
    report("assumed engine behaviour", problems, len(MODEL))


# --------------------------------------------------------------------------- executor


@pytest.mark.parametrize("profile", PROFILE_NAMES)
def test_live_execute_returns_exactly_the_predicate(live, profile, monkeypatch):
    from trailgrep.query.predicate import compile_predicate
    name = live.names[profile]
    filters = random_filters(live.events, count=120, seed=99)
    problems = []
    for node in filters:
        predicate = compile_predicate(same_instant(node))
        want = set(event["_id"] for event in live.stored if predicate(event))
        try:
            result = execute(Q(node, (), (name,)), live.engine, None, None, limit=100000)
        except EngineError as err:
            problems.append("filter: %r\nes query: %r\nthe engine refused it, %s" % (
                node, compile_engine_filter(node, PROFILES[profile]).es_query, refusal(err)))
            continue
        got = [event["_id"] for event in result.events]
        named = all(event.get("_index") == name for event in result.events)
        if set(got) != want or len(got) != len(set(got)) or result.meta["partial"] \
                or result.meta["more"] or not named or (result.meta["exact"] and result.meta["matched"] != len(want)):
            problems.append("filter: %r\nes query: %r\nmeta: %r\nmissing (%d): %s\nextra (%d): %s\n"
                            "returned twice: %d" % (
                                node, compile_engine_filter(node, PROFILES[profile]).es_query,
                                result.meta, len(want - set(got)), sorted(want - set(got))[:10],
                                len(set(got) - want), sorted(set(got) - want)[:10],
                                len(got) - len(set(got))))
    report("execute on the %s profile" % profile, problems, len(filters))

    # Paging: many small pages over a corpus where one event in six shares its timestamp.
    monkeypatch.setattr(execute_module, "MIN_PAGE", 97)
    monkeypatch.setattr(execute_module, "MAX_PAGE", 97)
    result = execute(Q(ast.MatchAll(), (), (name,)), live.engine, None, None, limit=100000)
    got = [event["_id"] for event in result.events]
    assert len(got) == len(set(got)), "%d events were returned twice while paging" % (len(got) - len(set(got)))
    missing = sorted(set(event["_id"] for event in live.events) - set(got))
    assert not missing, "paging lost %d events, for example %s; notes: %r" % (
        len(missing), missing[:10], result.meta["notes"])
    times = [parse_rfc3339(event["_time"]) for event in result.events]
    assert times == sorted(times, reverse=True), "events are not newest first"
    start, end = 1797760800 + 600, 1797760800 + 1200     # ten minutes inside the corpus
    low, high = parse_rfc3339("2026-12-20T10:10:00Z"), parse_rfc3339("2026-12-20T10:20:00Z")
    inside = [event["_id"] for event in live.events if low <= instant(event) < high]
    ranged = execute(Q(ast.MatchAll(), (), (name,)), live.engine, start, end, limit=100000)
    assert sorted(event["_id"] for event in ranged.events) == sorted(inside)


SAME_INSTANT = [
    # (the query, the index, the ids expected): any spelling of an instant finds its events.
    ("_time=2026-12-20T10:00:11Z", PROBE_INDEX, ["date"]),
    ("_time=2026-12-20T10:00:11.000Z", PROBE_INDEX, ["date"]),
    ("_time=2026-12-20T15:30:11+05:30", PROBE_INDEX, ["date"]),
    ('_time="2026-12-20t10:00:11.0z"', PROBE_INDEX, ["date"]),
    ("_time=2026-12-20T10:00:30.000Z", PROBE_INDEX, ["tie1", "tie2"]),
    ("_time=2026-12-20T10:00:11.500Z", PROBE_INDEX, []),
    ("_time!=2026-12-20T10:00:11.000Z t=*", PROBE_INDEX, ["after", "tie1", "tie2"]),
    ("ts=2026-12-20T10:00:00Z", PROBE_INDEX, ["d1"]),
    ("ts=2026-12-20T10:00:00.000Z", PROBE_INDEX, ["d1"]),
    ("ts=2026-12-20T15:30:00+05:30", PROBE_INDEX, ["d1"]),
    ("ts=2026-12-20T10:00:00.500Z", PROBE_INDEX, ["d2"]),
    ("ts=2026-12-20T12:00:00.5+02:00", PROBE_INDEX, ["d2"]),
    ("ts=2025-01-02T03:04:05+05:30", PROBE_INDEX, ["d3"]),
    ("ts=2025-01-01T21:34:05.000Z", PROBE_INDEX, ["d3"]),
    ("ts!=2026-12-20T15:30:00.000+05:30 ts=*", PROBE_INDEX, ["d2", "d3", "n1", "s1", "t1", "t2"]),
    ("ts=2026-12-20", PROBE_INDEX, ["t1"]),
    ("when2=2026-12-20T10:00:00.000Z", PROBE_INDEX, ["datelow", "datespace"]),
    ("when2=2026-12-20T04:30:00Z", PROBE_INDEX, ["dateoff"]),
    ("k_leap=2026-12-31T23:59:60Z", PROBE_INDEX, ["kleap"]),
    ("k_nanos=2026-12-20T10:00:00.123456789Z", PROBE_INDEX, ["knanos"]),
    ("k_nanos=2026-12-20T10:00:00.123Z", PROBE_INDEX, []),
    ("wr=0001-01-01T00:00:00Z", PROBE_INDEX, ["wzero"]),
    ("wr=1754-08-30T22:43:41.128654848Z", PROBE_INDEX, ["wzero"]),
    ("_type=probe ts=2026-12-20T10:00:00.000Z", PROBE_INDEX, ["d1"]),
]


def test_live_equality_on_a_timestamp_compares_instants(live):
    """`=`, `!=` and `in (...)` on `_time` and on a field the engine holds as a date: every
    RFC 3339 spelling of an instant finds the events at that instant, on Quickwit and on
    the fake."""
    from trailgrep.query import parse
    problems = []
    cases = [(parse(text), name, want, text) for text, name, want in SAME_INSTANT]
    cases.append((Q(ast.InValues("_time", ("2026-12-20T10:00:11.000Z", "2026-12-20T15:30:12+05:30")), (), (PROBE_INDEX,)),
                  PROBE_INDEX, ["date", "datems"], "_time in two spellings"))
    cases.append((Q(ast.InValues("ts", ("2026-12-20T15:30:00.000+05:30", "2026-12-20", "2026-12-20t10:00:00.5z")),
                    (), (PROBE_INDEX,)), PROBE_INDEX, ["d1", "d2", "t1"], "ts in three spellings"))
    for query, name, want, text in cases:
        query = Q(query.filter, query.stages, (name,))
        for label, engine in (("Quickwit", live.engine), ("the fake", live.fake)):
            try:
                result = execute(query, engine, None, None, limit=1000)
            except EngineError as err:
                problems.append("%s on %s: the engine refused it, %s" % (text, label, refusal(err)))
                continue
            got = sorted(event["_id"] for event in result.events)
            if got != want or result.meta["partial"]:
                problems.append("%s on %s\nexpected: %s\nreturned: %s\nmeta: %r" % (
                    text, label, want, got, result.meta))
    report("equality on a timestamp", problems, 2 * len(cases))


# --------------------------------------------------------------------------- pushdown

PUSHDOWN_FILTERS = [ast.MatchAll(), T("eventName", "=", V("GetObject")),
                    ast.And((T("_type", "=", V("aws:cloudtrail")), ast.Exists("status")))]


def same_table(result, want):
    if result.columns != want.columns or len(result.rows) != len(want.rows):
        return False
    return all(len(got) == len(row) and all(close(a, b) for a, b in zip(got, row))
               for got, row in zip(result.rows, want.rows))


#: Time aggregates the executor sends as `min` and `max` of `_time`; the last two under a
#: date histogram, which was not measured.
TIME_AGGS = [
    ("min of _time", {"size": 0, "aggs": {"x": {"min": {"field": "_time"}}}}),
    ("max of _time", {"size": 0, "aggs": {"x": {"max": {"field": "_time"}}}}),
    ("min of _time over nothing", {"query": {"term": {"_id": "nope"}}, "size": 0,
                                   "aggs": {"x": {"min": {"field": "_time"}}}}),
    ("max of _time under terms", {"size": 0, "aggs": {"g": {"terms": {"field": "_type", "size": 10}, "aggs": {
        "x": {"max": {"field": "_time"}}}}}}),
    ("min and max of _time under two terms", {"size": 0, "aggs": {"g": {"terms": {"field": "_type", "size": 10}, "aggs": {
        "h": {"terms": {"field": "eventName", "size": 100}, "aggs": {
            "x": {"min": {"field": "_time"}}, "y": {"max": {"field": "_time"}}}}}}}}),
    ("max of _time under a date histogram", {"size": 0, "aggs": {"t": {
        "date_histogram": {"field": "_time", "fixed_interval": "600s"},
        "aggs": {"x": {"max": {"field": "_time"}}}}}}),
    ("min of _time under a date histogram and terms", {"size": 0, "aggs": {"t": {
        "date_histogram": {"field": "_time", "fixed_interval": "600s"},
        "aggs": {"g": {"terms": {"field": "_type", "size": 10}, "aggs": {"x": {"min": {"field": "_time"}}}}}}}}),
]


def metric_values(container, path=""):
    """`{path: value}` for every metric of an aggregation response, buckets by key."""
    out = {}
    for name, body in sorted(container.items()):
        if not isinstance(body, dict):
            continue
        if "buckets" in body:
            for bucket in body["buckets"]:
                key = bucket.get("key")
                if isinstance(key, float) and key == int(key):
                    key = int(key)       # a histogram key: milliseconds, as a float or not
                out.update(metric_values(bucket, "%s%s[%s]/" % (path, name, key)))
        elif "value" in body:
            out[path + name] = body["value"]
    return out


def test_live_time_aggregates_answer_in_nanoseconds(live, capsys):
    """`min` and `max` of `_time`: nanoseconds since the epoch as a float, at the millisecond
    of the event (measured alone and under `terms`). The fake must give the same numbers."""
    name = live.names["full"]
    lines, problems = [], []
    for label, body in TIME_AGGS:
        model = metric_values(live.fake.search([name], body)["aggregations"])
        try:
            real = metric_values(live.engine.search([name], body)["aggregations"])
        except EngineError as err:
            problems.append("%s: the engine refused it, %s" % (label, refusal(err)))
            continue
        lines.append("%-48s %s" % (label, repr(sorted(real.items())[:2])[:200]))
        if sorted(real) != sorted(model):
            problems.append("%s: Quickwit has %d values, the fake %d; only in one: %s" % (
                label, len(real), len(model), sorted(set(real) ^ set(model))[:5]))
            continue
        for path in sorted(real):
            got, want = real[path], model[path]
            same = got == want if got is None or want is None else abs(got - want) < 500000   # half a millisecond
            if not same or (got is not None and not isinstance(got, float)):
                problems.append("%s, %s: Quickwit %r, the fake %r" % (label, path, got, want))
    newest = max(live.events, key=instant)
    whole = live.engine.search([name], {"size": 0, "aggs": {"x": {"max": {"field": "_time"}}}})["aggregations"]["x"]["value"]
    millis = int(round((instant(newest) - parse_rfc3339("1970-01-01T00:00:00Z")).total_seconds() * 1000))
    if whole is None or int(round(whole / 1000000.0)) != millis:
        problems.append("max of _time is %r, the newest event is at %d ms (%s)" % (whole, millis, newest["_time"]))
    with capsys.disabled():
        print("\n\nmin and max of _time on Quickwit:\n  " + "\n  ".join(lines) + "\n")
    report("time aggregates", problems, len(TIME_AGGS) + 1)


def test_live_first_last_and_count_are_whole_whatever_the_scan_limit(live):
    """The wrong answer of the first live run: over more events than `max_scan`, the count
    and the first and last time must come from the engine, and anything computed from a
    read that stopped early must say so."""
    name = live.names["full"]
    A = ast.Agg
    problems = []
    whole = (ast.Stats((A("min", "_time", None, "first"), A("max", "_time", None, "last"), A("count", None, None, "n"))),)
    panel = (ast.Stats((A("count", None, None, "events"), A("latest", None, None, "last_seen")), ("_type",)),
             ast.Sort((ast.SortKey("events", True),)))
    for label, stages in (("first, last and count", whole), ("count and latest() by _type", panel)):
        want = run_stages(live.newest_first, stages)
        result = execute(Q(ast.MatchAll(), stages, (name,)), live.engine, None, None, max_scan=100)
        meta = result.meta
        if result.rows != want.rows or not meta["pushdown"] or not meta["exact"] or meta["partial"] \
                or meta["more"] or meta["notes"] or meta["matched"] != len(live.events) or meta["engine_queries"] != 1:
            problems.append("%s\nmeta: %r\nrows: %r\nexpected: %r" % (label, meta, result.rows[:4], want.rows[:4]))
    # A stage the engine cannot answer, over more events than may be read.
    values = (ast.Stats((A("mode", "eventName", None, "names"), A("count", None, None, "n"))),)
    result = execute(Q(ast.MatchAll(), values, (name,)), live.engine, None, None, max_scan=100)
    meta = result.meta
    note = "Read the newest 100 of %s matching events (the scan limit is 100)" % "{:,}".format(len(live.events))
    # Which events are the newest 100 is the engine's choice when the 100th shares its timestamp.
    tied = instant(live.newest_first[99]) == instant(live.newest_first[100])
    if not meta["partial"] or meta["exact"] or not meta["more"] or meta["scanned"] != 100 \
            or meta["matched"] != len(live.events) or not any(text.startswith(note) for text in meta["notes"]) \
            or len(result.rows) != 1 or result.rows[0][-1] != 100 \
            or (not tied and result.rows != run_stages(live.newest_first[:100], values).rows):
        problems.append("a scan that stops at 100 events\nmeta: %r\nrows: %r" % (meta, result.rows))
    report("results that cover every event, or say that they do not", problems, 3)


@pytest.mark.parametrize("profile", PROFILE_NAMES)
def test_live_pushdown_equals_the_in_memory_stages(live, profile, capsys):
    from trailgrep.query.predicate import compile_predicate
    name = live.names[profile]
    problems, estimates, checked = [], [], 0
    for node in PUSHDOWN_FILTERS:
        predicate = compile_predicate(node)
        matching = [event for event in live.newest_first if predicate(event)]
        for stage in STATS + TIMECHARTS + TOPS + ESTIMATES + TIMES + COUNTS + VALUE_LISTS:
            checked += 1
            want = run_stages(matching, [stage])
            model = execute(Q(node, (stage,), (name,)), live.fake, None, None, limit=100000)
            try:
                result = execute(Q(node, (stage,), (name,)), live.engine, None, None, limit=100000)
            except EngineError as err:
                problems.append("filter: %r\nstage: %r\nthe engine refused it, %s" % (node, stage, refusal(err)))
                continue
            header = "filter: %r\nstage: %r\nmeta: %r" % (node, stage, result.meta)
            said = execute_module.explain(Q(node, (stage,), (name,)), live.engine, None, None)
            if said["pushdown"] != result.meta["pushdown"]:
                problems.append("%s\nexplain says pushdown is %r: %r" % (header, said["pushdown"], said))
            if result.meta["pushdown"] != model.meta["pushdown"]:
                problems.append("%s\npushdown is %r on Quickwit and %r on the fake" % (
                    header, result.meta["pushdown"], model.meta["pushdown"]))
            elif result.meta["approximate"]:
                if not same_table(result, want):
                    estimates.append("%r over %r\n    engine %r\n    memory %r" % (
                        stage, node, result.rows[:3], want.rows[:3]))
            elif not same_table(result, want):
                differing = [(got, row) for got, row in zip(result.rows, want.rows) if got != row][:3]
                problems.append("%s\ncolumns: engine %r, memory %r\nrows: engine %d, memory %d\n"
                                "first differing rows (engine, memory): %r" % (
                                    header, result.columns, want.columns, len(result.rows),
                                    len(want.rows), differing))
    with capsys.disabled():
        print("\n\n%s profile: %d of the estimated results (dc, percentiles) differ from the exact "
              "ones, which is allowed:\n  %s\n" % (profile, len(estimates), "\n  ".join(estimates[:8])))
    report("pushdown on the %s profile" % profile, problems, checked)


KEY_TERMS = [
    # (a filter on a `stats ... by` key that an index without tokens per field cannot answer, the key)
    (T("sourceIPAddress", "=", V("10.1.0.0/16")), "sourceIPAddress"),
    (T("sourceIPAddress", ":", V("*10.1*")), "sourceIPAddress"),
    (T("sourceIPAddress", "=", V("10.*")), "sourceIPAddress"),
    (T("eventName", ":", V("getobject")), "eventName"),
    (T("eventName", "=", V("*Object*")), "eventName"),
    (T("userAgent", ":", V("aws-cli")), "userAgent"),
    (T("userAgent", "=", V("*Python*")), "userAgent"),
    (ast.Not(T("userAgent", ":", V("python"))), "userAgent"),
    (ast.And((T("_type", "=", V("aws:cloudtrail")), T("eventName", ":", V("get*")))), "eventName"),
]


@pytest.mark.parametrize("profile", PROFILE_NAMES)
def test_live_terms_on_group_keys_are_asked_of_the_groups(live, profile, monkeypatch, capsys):
    """A term the engine cannot answer per field, on a field that is a `stats ... by` key:
    the aggregation is pushed down and the groups that fail the term are dropped. The
    table must be the one the rows give, on Quickwit and on the fake, and `explain` must
    say what happened. Run without the lists of values that can make such a term exact,
    so that the terms really are asked of the groups."""
    from trailgrep.query.predicate import compile_predicate
    monkeypatch.setattr(execute_module, "MAX_EXPANSIONS", 0)
    name = live.names[profile]
    problems, lines = [], []
    for node, key in KEY_TERMS:
        keep = compile_predicate(node)
        matching = [event for event in live.newest_first if keep(event)]
        for stage in (ast.Stats((ast.Agg("count", None, None, "events"),), (key,)),
                      ast.Stats((ast.Agg("count", None, None, "events"), ast.Agg("dc", "sourceIPAddress", None, "sources"),
                                 ast.Agg("values", "_type", None, "types")), (key,))):
            want = run_stages(matching, [stage])
            query = Q(node, (stage,), (name,))
            model = execute(query, live.fake, None, None, limit=100000)
            try:
                result = execute(query, live.engine, None, None, limit=100000)
                said = execute_module.explain(query, live.engine, None, None)
            except EngineError as err:
                problems.append("filter: %r\nstage: %r\nthe engine refused it, %s" % (node, stage, refusal(err)))
                continue
            meta = result.meta
            header = "filter: %r\nstage: %r\nmeta: %r" % (node, stage, meta)
            lines.append("%-5s %2d requests %4d ms  %s by %s" % (
                "engine" if meta["pushdown"] else "rows", meta["engine_queries"], meta["total_ms"],
                repr(node)[:70], key))
            if meta["pushdown"] != model.meta["pushdown"] or said["pushdown"] != meta["pushdown"]:
                problems.append("%s\npushdown is %r on Quickwit, %r on the fake, and explain says %r" % (
                    header, meta["pushdown"], model.meta["pushdown"], said["pushdown"]))
            elif not same_table(result, want) and not meta["approximate"]:
                differing = [(got, row) for got, row in zip(result.rows, want.rows) if got != row][:3]
                problems.append("%s\nrows: engine %d, memory %d\nfirst differing rows (engine, memory): %r" % (
                    header, len(result.rows), len(want.rows), differing))
            elif meta["pushdown"] and (not meta["exact"] or meta["partial"] or meta["scanned"]
                                       or meta["matched"] != len([e for e in matching if key in flat(e)])):
                problems.append("%s\npushed down, but not exact and whole (%d events match and hold %s)" % (
                    header, len([e for e in matching if key in flat(e)]), key))
    with capsys.disabled():
        print("\n\nTerms on group keys, %s profile:\n  %s\n" % (profile, "\n  ".join(lines)))
    if profile != "full" and not any(line.startswith("engine") for line in lines):
        problems.append("no term on a key was pushed down on the %s profile" % profile)
    report("terms on group keys, %s profile" % profile, problems, 2 * len(KEY_TERMS))


def flat(event):
    from trailgrep.core.flatten import flatten
    return flatten(event)


# --------------------------------------------------------------------------- field kinds


def test_live_field_kinds(live, capsys):
    """`field_types` on the engine against the fake's, which is computed from the events.

    Fails when the engine misses a kind that an event holds (the compiler would then leave
    out a clause it needs) or differs on a form that was measured. Prints the rest: kinds
    the engine reports beyond the events, and the fields that hold spellings of a timestamp."""
    lines, problems = [], []
    measured = {"t": {"int"}, "n": {"int", "float", "text"}, "b": {"bool", "text"}, "u": {"text"},
                "e": {"text"}, "when": {"date"}, "o.a.b": {"int"}, "m": {"text"}, "mx": {"int", "text"},
                "ts": {"date", "int", "text"}, "when2": {"date", "text"}, "k_low": {"date"},
                "k_space": {"date"}, "k_odd": {"date"}, "k_leap": {"date"}, "k_nanos": {"date"},
                "k_nosec": {"text"}, "k_nozone": {"text"}, "k_zone": {"text"}}
    names = [PROBE_INDEX, SPECIAL_INDEX] + [live.names[profile] for profile in PROFILE_NAMES]
    for name in names:
        try:
            real = live.engine.field_types([name])
        except EngineError as err:
            problems.append("field_types of %s: the engine refused it, %s" % (name, refusal(err)))
            continue
        model = live.fake.field_types([name])
        for field in sorted(set(real) | set(model)):
            got, want = real.get(field, frozenset()), model.get(field, frozenset())
            if got == want:
                continue
            line = "%s %s: Quickwit %s, the events %s" % (name, field, sorted(got), sorted(want))
            unmeasured = field.startswith("_") or field == "k_long"
            if want - got and not unmeasured:
                problems.append("a kind is missing: " + line)
            else:
                lines.append(line)
        if name == PROBE_INDEX:
            for field, want in sorted(measured.items()):
                if want is not None and real.get(field) != want:
                    problems.append("%s %s: measured %s, now %s" % (
                        name, field, sorted(want), sorted(real.get(field, []))))
            lines.extend("%s %s (spellings of a timestamp): Quickwit %s, the fake %s" % (
                name, field, sorted(real.get(field, [])), sorted(model.get(field, [])))
                for field in sorted(set(real) | set(model)) if field.startswith("k_") or field in ("when2", "wr"))
            for absent in ("o", "o.a", "nope"):
                if absent in real:
                    problems.append("%s %s: expected no entry, got %s" % (name, absent, sorted(real[absent])))
    # Named fields, a wildcard, several indexes, and the time range.
    try:
        engine = live.engine
        if engine.field_types([PROBE_INDEX], ["t", "nope"]) != {"t": frozenset(["int"])}:
            problems.append("fields=[t, nope] returned %r" % (engine.field_types([PROBE_INDEX], ["t", "nope"]),))
        if "o.a.b" not in engine.field_types([PROBE_INDEX], ["o.*"]):
            problems.append("fields=[o.*] returned %r" % (engine.field_types([PROBE_INDEX], ["o.*"]),))
        both = engine.field_types([PROBE_INDEX, SPECIAL_INDEX], ["when"])
        if not both.get("when", frozenset()) >= frozenset(["date", "int", "text"]):
            problems.append("two indexes: when is %r" % (both,))
        base = 1797760800   # 2026-12-20T10:00:00Z; `t` has values at seconds 30 and 31
        inside = engine.field_types([PROBE_INDEX], ["t", "n"], base + 30, base + 32)
        if inside.get("t") != frozenset(["int"]):
            problems.append("a range that holds t returned %r" % (inside,))
        lines.append("a range without n and with t (may name n as well): %r" % (inside,))
        lines.append("a range without any event: %r" % (engine.field_types([PROBE_INDEX], ["t"], base + 600, base + 900),))
    except EngineError as err:
        problems.append("field_types with fields or a time range: the engine refused it, %s" % refusal(err))
    with capsys.disabled():
        print("\n\nField kinds, where Quickwit and the events differ or nothing was measured:\n  "
              + "\n  ".join(lines) + "\n")
    report("field kinds", problems, len(names))


def test_live_timestamp_table(live):
    """The table measured on Quickwit 0.9.3 for one field holding timestamps, text and a
    number: the engine and the fake both return it."""
    quickwit_only(live)
    def found(engine, query):
        response = engine.search([PROBE_INDEX], {"query": query, "size": 100})
        return sorted(hit["_source"]["_id"] for hit in response["hits"]["hits"])

    problems = []
    for label, query, want in DATE_TABLE:
        model = found(live.fake, query)
        try:
            real = found(live.engine, query)
        except EngineError as err:
            real = "refused, " + refusal(err)
        if real != want or model != want:
            problems.append("row: %s\nes query: %r\nmeasured: %s\nQuickwit: %s\nthe fake: %s" % (
                label, query, want, real, model))
    body = {"size": 0, "aggs": {"x": {"terms": {"field": "ts", "size": 20}}}}
    keys = {}
    for label, engine in (("Quickwit", live.engine), ("the fake", live.fake)):
        try:
            buckets = engine.search([PROBE_INDEX], body)["aggregations"]["x"]["buckets"]
            keys[label] = sorted(((repr(bucket.get("key")), bucket.get("doc_count")) for bucket in buckets))
            if any("key_as_string" in bucket for bucket in buckets):
                keys[label].append(("key_as_string", sorted(str(b.get("key_as_string")) for b in buckets)))
        except (EngineError, KeyError) as err:
            keys[label] = "failed: %r" % (err,)
    want = sorted((repr(key), 1) for key in DATE_KEYS)
    if keys["Quickwit"] != want or keys["the fake"] != want:
        problems.append("group keys of ts\nmeasured: %s\nQuickwit: %s\nthe fake: %s" % (
            want, keys["Quickwit"], keys["the fake"]))
    # Through the executor: every filter of the unit tests over the same seven values.
    from trailgrep.query.predicate import compile_predicate
    special = as_stored(SPECIAL)
    for node in DATE_NODES:
        predicate = compile_predicate(same_instant(node))     # `=` on a timestamp compares instants
        want_ids = sorted(event["_id"] for event in special if predicate(event))
        try:
            result = execute(Q(node, (), (SPECIAL_INDEX,)), live.engine, None, None, limit=1000)
        except EngineError as err:
            problems.append("filter: %r\nthe engine refused it, %s" % (node, refusal(err)))
            continue
        if sorted(event["_id"] for event in result.events) != want_ids:
            problems.append("filter: %r\nmeta: %r\nexpected: %s\nreturned: %s" % (
                node, result.meta, want_ids, sorted(event["_id"] for event in result.events)))
    # A group-by on the field is not pushed down: the rows are grouped as they come back.
    stage = ast.Stats((ast.Agg("count", None, None, "count"),), ("when",))
    newest = as_stored(sorted(SPECIAL, key=instant, reverse=True))
    grouped = execute(Q(ast.MatchAll(), (stage,), (SPECIAL_INDEX,)), live.engine, None, None)
    if grouped.meta["pushdown"] or grouped.rows != run_stages(newest, [stage]).rows:
        problems.append("stats count() by when\nmeta: %r\nrows: %r\nexpected: %r" % (
            grouped.meta, grouped.rows, run_stages(newest, [stage]).rows))
    report("timestamp strings", problems, len(DATE_TABLE) + len(DATE_NODES) + 2)


# --------------------------------------------------------------------------- paging past a page


def paging_corpus():
    """More matching events than one page of 10,000, 400 on every second, alternating
    between two indexes. Returns `[(index, event)]`."""
    names = ("bob",) * 6 + ("alice",)
    placed = []
    for n in range(PAGE_EVENTS):
        second = n // 400
        event = {"_id": "p%05d" % n, "_time": "2026-12-20T11:%02d:%02d.000Z" % (second // 60, second % 60),
                 "_type": "page", "errorCode": "AccessDenied" if n % 6 else "Throttled",
                 "user": {"name": names[n % 7]}, "n": n}
        if n % 7 == 6 and n % 2 == 0:
            event["note"] = "seen with bob"   # the engine returns it for user.*:bob, the predicate does not
        placed.append((PAGE_INDEXES[n % 2], event))
    return placed


@pytest.fixture(scope="module")
def paged(live):
    placed = paging_corpus()
    try:
        for name in PAGE_INDEXES:
            load(live.engine, name, [event for index, event in placed if index == name])
        yield placed
    finally:
        for name in PAGE_INDEXES:
            live.engine.delete_index(name)


PAGE_FILTERS = [("everything", ast.MatchAll()),
                ("an exact filter", T("errorCode", "=", V("AccessDenied"))),
                ("a filter checked after the engine", T("user.*", ":", V("bob")))]


def test_live_paging_past_one_page_across_two_indexes(live, paged, monkeypatch):
    """`limit` above 10,000: every matching event once, newest first, from both indexes,
    with 400 events on each timestamp; `matched` is the true total and `more` is honest."""
    from trailgrep.query.predicate import compile_predicate
    home = dict((event["_id"], index) for index, event in paged)
    events = [event for _, event in paged]
    problems = []

    def read(node, limit, start=None, end=None, indexes=PAGE_INDEXES):
        return execute(Q(node, (), tuple(indexes)), live.engine, start, end, limit=limit)

    def faults(label, result, want, limit):
        got = [event["_id"] for event in result.events]
        out = []
        if len(got) != len(set(got)):
            out.append("%d events returned twice" % (len(got) - len(set(got))))
        if len(got) != min(limit, len(want)):
            out.append("%d events returned, %d expected" % (len(got), min(limit, len(want))))
        if set(got) - set(want):
            out.append("%d events that do not match, for example %s" % (
                len(set(got) - set(want)), sorted(set(got) - set(want))[:5]))
        if limit >= len(want) and set(want) - set(got):
            out.append("%d events lost, for example %s" % (
                len(set(want) - set(got)), sorted(set(want) - set(got))[:5]))
        # Instants, not text: the engine hands `_time` back without trailing fraction zeros.
        times = [instant(event) for event in result.events]
        newest = sorted((instant(event) for event in events if event["_id"] in want), reverse=True)
        if times != newest[:len(times)]:
            out.append("not the newest events in newest-first order")
        shown = [event["_time"] for event in result.events[:50]]
        if shown != [stored_event({"_time": text})["_time"] for text in shown]:
            out.append("_time is not in the form stored_event gives, for example %r" % (shown[:2],))
        wrong = [event["_id"] for event in result.events if event.get("_index") != home[event["_id"]]]
        if wrong:
            out.append("%d events with a wrong or missing _index, for example %s" % (len(wrong), wrong[:5]))
        if result.meta["partial"]:
            out.append("marked partial")
        if result.meta["more"] != (limit < len(want)):
            out.append("more is %r with %d of %d matching events returned" % (
                result.meta["more"], len(got), len(want)))
        if result.meta["exact"] and result.meta["matched"] != len(want):
            out.append("matched is %r for an exact filter with %d matching events" % (
                result.meta["matched"], len(want)))
        if not result.meta["exact"] and not len(got) <= result.meta["matched"] <= len(want):
            out.append("matched is %r with %d returned and %d matching" % (
                result.meta["matched"], len(got), len(want)))
        return ["%s, limit %d: %s\nmeta: %r" % (label, limit, fault, result.meta) for fault in out]

    for label, node in PAGE_FILTERS:
        predicate = compile_predicate(node)
        want = set(event["_id"] for event in events if predicate(event))
        assert len(want) > 10000, "%s matches %d events: not past one page" % (label, len(want))
        for limit in (50000, 10500, 10000):
            try:
                problems.extend(faults(label, read(node, limit), want, limit))
            except EngineError as err:
                problems.append("%s, limit %d: the engine refused it, %s" % (label, limit, refusal(err)))
    # One index alone, and a time range inside the two (start inclusive, end exclusive).
    alone = set(event["_id"] for index, event in paged if index == PAGE_INDEXES[0])
    problems.extend(faults("one index", read(ast.MatchAll(), 50000, indexes=PAGE_INDEXES[:1]), alone, 50000))
    base = 1797764400   # 2026-12-20T11:00:00Z
    inside = set(event["_id"] for event in events if "2026-12-20T11:00:05" <= event["_time"] < "2026-12-20T11:00:09")
    problems.extend(faults("four seconds", read(ast.MatchAll(), 50000, base + 5, base + 9), inside, 50000))
    # Many small pages: every page ends inside a run of 400 events on one timestamp.
    monkeypatch.setattr(execute_module, "MIN_PAGE", 97)
    monkeypatch.setattr(execute_module, "MAX_PAGE", 97)
    for label, node in PAGE_FILTERS:
        predicate = compile_predicate(node)
        want = set(event["_id"] for event in events if predicate(event) and event["_id"] in inside)
        problems.extend(faults(label + ", pages of 97", read(node, 50000, base + 5, base + 9), want, 50000))
        problems.extend(faults(label + ", pages of 97", read(node, 500, base + 5, base + 9), want, 500))
    report("paging past one page", problems, 3 * len(PAGE_FILTERS) + 2 + 2 * len(PAGE_FILTERS))


# --------------------------------------------------------------------------- value expansion

EXPANSION_NODES = [
    T("eventName", ":", V("getobject")), T("userAgent", ":", V("aws-cli")), T("userAgent", ":", V("*cli*")),
    T("userAgent", "=", V("aws-cli*")), T("userAgent", "=", V("*Python*")), T("userAgent", ":", V("aws* python*")),
    T("sourceIPAddress", "=", V("10.1.0.0/16")), T("eventName", ":", V("nosuchname")),
    ast.Not(T("eventName", ":", V("getobject"))), ast.Not(T("userAgent", "=", V("*Python*"))),
    ast.Or((T("eventName", ":", V("getobject")), T("errorCode", ":", V("accessdenied")))),
    ast.And((T("userAgent", ":", V("python")), ast.Not(T("eventName", ":", V("get*"))))),
]


@pytest.mark.parametrize("profile", ["lean", "compact"])
def test_live_value_expansion_equals_the_full_profile(live, profile, capsys):
    """Field terms on an index without tokens per field: replaced by the values that
    satisfy them, so exact, counted and grouped by the engine, like on the full profile."""
    from trailgrep.query.predicate import compile_predicate
    name, full = live.names[profile], live.names["full"]
    stage = ast.Stats((ast.Agg("count", None, None, "count"),), ("eventName",))
    problems, lines = [], []
    for node in EXPANSION_NODES:
        predicate = compile_predicate(node)
        matching = [event for event in live.newest_first if predicate(event)]
        want = sorted(event["_id"] for event in matching)
        try:
            here = execute(Q(node, (), (name,)), live.engine, None, None, limit=100000)
            there = execute(Q(node, (), (full,)), live.engine, None, None, limit=100000)
            grouped = execute(Q(node, (stage,), (name,)), live.engine, None, None)
        except EngineError as err:
            problems.append("filter: %r\nthe engine refused it, %s" % (node, refusal(err)))
            continue
        model = execute(Q(node, (), (name,)), live.fake, None, None, limit=100000)
        header = "filter: %r\nmeta: %r" % (node, here.meta)
        got = sorted(event["_id"] for event in here.events)
        if got != want or got != sorted(event["_id"] for event in there.events):
            problems.append("%s\n%d events on %s, %d on full, %d expected" % (
                header, len(got), profile, len(there.events), len(want)))
        elif not here.meta["exact"] or here.meta["notes"] or here.meta["matched"] != len(want):
            problems.append("%s\nnot answered exactly by the engine (the fake: exact %r, notes %r)" % (
                header, model.meta["exact"], model.meta["notes"]))
        if not grouped.meta["pushdown"] or grouped.rows != run_stages(matching, [stage]).rows:
            problems.append("filter: %r\nstats count() by eventName\nmeta: %r\nrows differ: %r" % (
                node, grouped.meta, grouped.rows != run_stages(matching, [stage]).rows))
        lines.append("%-70s %d events, %d engine requests, %d ms (full profile: %d requests, %d ms)" % (
            repr(node)[:70], len(got), here.meta["engine_queries"], here.meta["engine_ms"],
            there.meta["engine_queries"], there.meta["engine_ms"]))
    with capsys.disabled():
        print("\n\nValue expansion on the %s profile:\n  %s\n" % (profile, "\n  ".join(lines)))
    report("value expansion on the %s profile" % profile, problems, len(EXPANSION_NODES))


# --------------------------------------------------------------------------- globs narrowed by wildcards


@pytest.fixture(scope="module")
def globs(live):
    """The glob documents of the compiler tests, on an index of each profile."""
    from test_query_enginefilter import GLOB_DOCS
    names = dict((profile, "itest-query-globs-%s" % profile) for profile in PROFILE_NAMES)
    try:
        for profile in PROFILE_NAMES:
            load(live.engine, names[profile], GLOB_DOCS, profile)
            load(live.fake, names[profile], GLOB_DOCS, profile)
        yield names
    finally:
        for name in names.values():
            live.engine.delete_index(name)


@pytest.mark.parametrize("profile", PROFILE_NAMES)
def test_live_globs_narrowed_by_wildcards_lose_no_event(live, globs, profile, capsys):
    """A glob over the whole value is narrowed with whole tokens and wildcard terms
    (`*accesskey*`, `backup*`, `cre*`, `snowflake`): on `_all` where the index keeps no
    tokens per field, on the field where it does. The engine must take every such term (a leading `*`, a `?`, other
    scripts) and its candidates must hold every event the row check accepts; the executor
    then returns exactly those. Where Quickwit's candidates differ from the fake's the
    difference is printed: it is the model that is off, not the answer."""
    from test_query_enginefilter import GLOB_DOCS, GLOBS
    from trailgrep.query.predicate import compile_predicate
    name = globs[profile]
    caps = live.engine.index_caps(name)
    assert _gives(caps, PROFILES[profile]), \
        "the profile read back from the engine is %r" % (caps,)
    kinds = live.engine.field_types([name])
    stored = as_stored(GLOB_DOCS)
    problems, unlike, checked = [], [], 0
    for field, glob in GLOBS:
        node = T(field, "=", V(glob))
        predicate = compile_predicate(node)
        want = sorted(event["_id"] for event in stored if predicate(event))
        for known in (kinds, None):
            checked += 1
            compiled = compile_engine_filter(node, caps, known)
            header = "%s=%s, kinds %s\nes query: %r" % (field, glob, "unknown" if known is None else "from the engine",
                                                         compiled.es_query)
            try:
                problem = check_filter(live.engine, name, GLOB_DOCS, node, caps, known) \
                    or check_filter(live.engine, name, GLOB_DOCS, node, caps, known, True)   # narrow, then cheap
                real = sorted(search_ids(live.engine, name, compiled.es_query, len(GLOB_DOCS)))
                result = execute(Q(node, (), (name,)), live.engine, None, None, limit=1000)
                counted = execute(Q(node, (ast.Stats((ast.Agg("count", None, None, "n"),)),), (name,)),
                                  live.engine, None, None)
            except EngineError as err:
                problems.append("%s\nthe engine refused it, %s" % (header, refusal(err)))
                continue
            if problem:
                problems.append(problem)
            got = sorted(event["_id"] for event in result.events)
            if got != want or result.meta["partial"] or counted.rows != [[len(want)]]:
                problems.append("%s\nthe executor returned %s (count %r, meta %r)\nthe row check accepts %s" % (
                    header, got, counted.rows, result.meta, want))
            try:
                model = sorted(search_ids(live.fake, name, compiled.es_query, len(GLOB_DOCS)))
            except EngineError:
                # The fake answers what the profile promises. An engine that answers more
                # (the chunk engine) is sent forms the fake's index of this profile refuses.
                continue
            if real != model:
                unlike.append("%s=%s: Quickwit %s, the fake %s" % (field, glob, real, model))
    with capsys.disabled():
        print("\n\n%s profile: the candidates of %d of %d narrowed globs differ between Quickwit and the fake:\n  %s\n"
              % (profile, len(unlike), checked, "\n  ".join(unlike[:20])))
    report("globs narrowed by wildcards on the %s profile" % profile, problems, checked)


# --------------------------------------------------------------------------- stats by _index

BY_INDEX_PART = "itest-query-byindex-part"
PER_INDEX_NOTE = "grouped by _index: answered with one aggregation per index (4 indexes)"


@pytest.fixture(scope="module")
def parted(live):
    """A fourth index, of the lean profile, with a part of the corpus and no CloudTrail event."""
    events = [event for event in live.events[:800] if event.get("_type") != "aws:cloudtrail"]
    try:
        load(live.engine, BY_INDEX_PART, events, "lean")
        load(live.fake, BY_INDEX_PART, events, "lean")
        yield events
    finally:
        live.engine.delete_index(BY_INDEX_PART)


def by_index(stage, last=False):
    """The stage grouped by `_index` as well, or None when it has no place for that key."""
    if isinstance(stage, ast.Stats):
        by = tuple(stage.by or ())
        return dataclasses.replace(stage, by=by + ("_index",) if last else ("_index",) + by)
    if isinstance(stage, ast.Timechart) and stage.by is None:
        return dataclasses.replace(stage, by="_index")
    return None


def test_live_a_group_by_the_index_is_one_aggregation_per_index(live, parted, capsys):
    """`stats ... by _index` and `timechart ... by _index` over four indexes of three
    profiles: the table is the one the in-memory stages give for the events of all of them,
    in the same order, without reading an event; the fake engine decides the same way; an
    index without a matching event has no row; a restriction and the list of readable
    indexes hold for every index."""
    from trailgrep.query.predicate import compile_predicate
    indexes = sorted(list(live.names.values()) + [BY_INDEX_PART])
    seen = []
    for name in indexes:
        events = parted if name == BY_INDEX_PART else live.events
        seen.extend(dict(event, _index=name) for event in as_stored(events))
    newest = sorted(seen, key=instant, reverse=True)
    stages = []
    for stage in STATS + TIMECHARTS + ESTIMATES + TIMES + COUNTS + VALUE_LISTS:
        for last in (False, True):
            grouped = by_index(stage, last)
            if grouped is not None and grouped not in stages:
                stages.append(grouped)
    problems, estimates, checked, pushed, absent = [], [], 0, 0, 0
    for node in PUSHDOWN_FILTERS:
        predicate = compile_predicate(node)
        matching = [event for event in newest if predicate(event)]
        for stage in stages:
            checked += 1
            query = Q(node, (stage,), tuple(indexes))
            want = run_stages(matching, [stage])
            model = execute(query, live.fake, None, None, limit=100000)
            try:
                result = execute(query, live.engine, None, None, limit=100000)
            except EngineError as err:
                problems.append("filter: %r\nstage: %r\nthe engine refused it, %s" % (node, stage, refusal(err)))
                continue
            header = "filter: %r\nstage: %r\nmeta: %r" % (node, stage, result.meta)
            said = execute_module.explain(query, live.engine, None, None)
            if said["pushdown"] != result.meta["pushdown"]:
                problems.append("%s\nexplain says pushdown is %r: %r" % (header, said["pushdown"], said))
            if result.meta["pushdown"] != model.meta["pushdown"]:
                problems.append("%s\npushdown is %r on Quickwit and %r on the fake" % (
                    header, result.meta["pushdown"], model.meta["pushdown"]))
                continue
            if result.meta["pushdown"]:
                pushed += 1
                if result.meta["scanned"] != 0 or PER_INDEX_NOTE not in result.meta["notes"]:
                    problems.append("%s\nevents were read, or the note is missing" % header)
                if result.meta["matched"] != len(matching):
                    problems.append("%s\nmatched is %r, %d events match" % (
                        header, result.meta["matched"], len(matching)))
            place = result.columns.index("_index")
            if BY_INDEX_PART not in [row[place] for row in result.rows]:
                absent += 1
            if result.meta["approximate"]:
                if not same_table(result, want):
                    estimates.append("%r over %r\n    engine %r\n    memory %r" % (
                        stage, node, result.rows[:3], want.rows[:3]))
            elif not same_table(result, want):
                differing = [(got, row) for got, row in zip(result.rows, want.rows) if got != row][:3]
                problems.append("%s\ncolumns: engine %r, memory %r\nrows: engine %d, memory %d\n"
                                "first differing rows (engine, memory): %r" % (
                                    header, result.columns, want.columns, len(result.rows),
                                    len(want.rows), differing))
    with capsys.disabled():
        print("\n\ngroup by _index over %d indexes: %d of %d queries were answered with one aggregation "
              "per index, %d had no row for the index without a match; %d of the estimated results "
              "(dc, percentiles) differ from the exact ones, which is allowed:\n  %s\n"
              % (len(indexes), pushed, checked, absent, len(estimates), "\n  ".join(estimates[:8])))
    assert pushed and absent, (pushed, absent)
    report("stats by _index over %d indexes" % len(indexes), problems, checked)

    # A caller that may read two of the indexes, with a restriction: those two, restricted.
    stage = ast.Stats((ast.Agg("count", None, None, "count"),), ("_index",))
    readable = [BY_INDEX_PART, live.names["lean"]]
    only = T("_type", "=", V("okta:system"))

    def okta(events):
        return sum(1 for event in events if event.get("_type") == "okta:system")

    everything = execute(Q(ast.MatchAll(), (stage,)), live.engine, None, None, allowed_indexes=readable)
    scoped = execute(Q(ast.MatchAll(), (stage,)), live.engine, None, None, restrict=only,
                     allowed_indexes=readable)
    assert everything.rows == [[BY_INDEX_PART, len(parted)], [live.names["lean"], len(live.events)]]
    assert scoped.rows == [[BY_INDEX_PART, okta(parted)], [live.names["lean"], okta(live.events)]]
    assert 0 < okta(parted) < len(parted) and 0 < okta(live.events) < len(live.events)
    for result in (everything, scoped):
        assert result.meta["pushdown"] is True and result.meta["exact"] is True, result.meta
        assert result.meta["scanned"] == 0 and result.meta["indexes"] == readable, result.meta
    assert scoped.meta["matched"] == okta(parted) + okta(live.events)
