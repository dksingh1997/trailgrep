"""An engine query written in the engine's own query language: the two forms must
match the same events."""

import pytest
from lifecycle_testlib import make_events

from trailgrep.engine import PROFILES
from trailgrep.engine.fake import FakeEngine, parse_query_text
from trailgrep.lifecycle.querytext import Untranslatable, to_text
from trailgrep.query import compile_engine_filter, parse

FILTERS = [
    "user.name=alice", "user.name=alice or user.name=bob", "not user.name=alice",
    'user.email="alice@example.com"', '"alice@example.com"', "ConsoleLogin",
    "user.name=alice eventName=GetObject", "user.name=alice not eventName=GetObject",
    "status=500", "status>=500", "status<300", "sourceIPAddress=198.51.100.3",
    "user.name=*", "not eventName=*", "missing=*", "*",
    "(user.name=alice or user.name=carol) status=200", "eventName=Console*",
]


@pytest.mark.parametrize("profile", ["full", "lean", "compact"])
@pytest.mark.parametrize("text", FILTERS)
def test_the_text_matches_the_events_the_engine_query_matches(profile, text):
    engine = FakeEngine()
    engine.create_index("main", profile=profile)
    engine.add("main", make_events(60))
    fields = ["user.name", "user.email", "eventName", "status", "sourceIPAddress", "missing"]
    kinds = engine.field_types(["main"], fields)
    compiled = compile_engine_filter(parse(text).filter,
                                     PROFILES[profile]._replace(long_paths=False), kinds)
    if not compiled.exact:
        pytest.skip("not exact on this profile: never used for a deletion")
    written = to_text(compiled.es_query)
    ours = engine.search(["main"], {"size": 0, "query": compiled.es_query})
    ours = ours["hits"]["total"]["value"]
    assert engine.count_delete_query("main", written) == ours
    assert engine.count_delete_query("main", written, within=compiled.es_query) == ours
    assert parse_query_text(written)          # the fake reads everything that is written


def test_the_forms_that_are_written():
    assert to_text({"match_all": {}}) == "*"
    assert to_text({"match_phrase": {"user.name": "alice smith"}}) == 'user.name:"alice smith"'
    assert to_text({"exists": {"field": "user.name"}}) == "user.name:*"
    assert to_text({"term": {"_long": "user.name"}}) == '_long:"user.name"'
    assert to_text({"range": {"n": {"gte": 5, "lt": 10}}}) == "n:[5 TO 10}"
    assert to_text({"range": {"n": {"gt": 2.5}}}) == "n:{2.5 TO *]"
    assert to_text({"range": {"path": {"gte": "a b:c", "lte": "*"}}}) == r"path:[a\ b\:c TO \*]"
    assert to_text({"bool": {"must": [{"match_all": {}}],
                             "must_not": [{"exists": {"field": "a"}}]}}) == "(* AND NOT a:*)"
    assert to_text({"bool": {"filter": [{"exists": {"field": "a"}}, {"exists": {"field": "b"}}],
                             "must_not": [{"bool": {"should": [
                                 {"exists": {"field": "c"}}, {"exists": {"field": "d"}}],
                                 "minimum_should_match": 1}}]}}) \
        == "(a:* AND b:* AND NOT (c:* OR d:*))"


@pytest.mark.parametrize("query", [
    {"wildcard": {"a": {"value": "x*"}}},
    {"terms": {"a": ["x", "y"]}},
    {"term": {"a": "x"}},
    {"match_phrase": {"a b": "x"}},
    {"match_phrase": {"a": ""}},
    {"range": {"a": {}}},
    {"range": {"a": {"gte": True}}},
    {"range": {"a": {"gte": float("inf")}}},
    {"range": {"a": {"gte": 1, "gt": 2}}},
    {"bool": {"must": [{"exists": {"field": "a"}}], "should": [{"exists": {"field": "b"}}]}},
    {"bool": {"boost": 2}},
    {"match_all": {}, "exists": {"field": "a"}},
    "user:alice",
])
def test_what_cannot_be_written_is_refused(query):
    with pytest.raises(Untranslatable):
        to_text(query)


# --------------------------------------------------------------------------- the time range


@pytest.mark.parametrize("text, start, end, expected", [
    ("*", None, 1700000000, "_time:[* TO 1700000000}"),
    ("*", 1600000000, 1700000000, "_time:[1600000000 TO 1700000000}"),
    ('user.name:"alice"', None, 1700000000,
     '(user.name:"alice") AND _time:[* TO 1700000000}'),
    ('(a:"x" AND b:"y")', 5, None, '(a:"x" AND b:"y") AND _time:[5 TO *}'),
    # Two groups, and a parenthesis inside a phrase: wrapped, not taken for one group.
    ('(a:"x") OR (b:"y")', None, 9, '((a:"x") OR (b:"y")) AND _time:[* TO 9}'),
    ('(a:"x)") OR b:"(y"', None, 9, '((a:"x)") OR b:"(y") AND _time:[* TO 9}'),
    ('(a:"x \\" )")', None, 9, '(a:"x \\" )") AND _time:[* TO 9}'),
    ('a:"x"', None, None, 'a:"x"'),
])
def test_the_time_range_is_written_into_the_delete_query(text, start, end, expected):
    from trailgrep.lifecycle.querytext import bounded
    assert bounded(text, start, end) == expected
    if expected != text:
        # The fake engine's parser reads what was written.
        from trailgrep.engine.fake import parse_query_text
        assert parse_query_text(expected)


def test_the_time_range_can_be_written_in_three_ways():
    from trailgrep.lifecycle.querytext import TIME_STYLES, bounded
    assert TIME_STYLES == ("epoch", "rfc3339", "rfc3339-escaped")
    forms = [bounded("*", 1798113600, None, style=style) for style in TIME_STYLES]
    assert forms == ["_time:[1798113600 TO *}", "_time:[2026-12-24T12:00:00Z TO *}",
                     "_time:[2026-12-24T12\\:00\\:00Z TO *}"]
    with pytest.raises(ValueError):
        bounded("*", 1, 2, style="words")
    # The fake engine reads the first and the last as the same instant.
    assert parse_query_text(forms[0]) == parse_query_text(forms[2]) == \
        {"range": {"_time": {"gte": "2026-12-24T12:00:00Z"}}}
