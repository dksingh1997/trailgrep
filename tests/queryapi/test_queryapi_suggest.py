"""What the cursor is on (`cursor.py`), ranking and the small helpers of `suggest.py`.
Nothing here reads events; the endpoint is tested in test_queryapi_suggest_api.py."""

import pytest

from trailgrep.query import parse
from trailgrep.query.parser import AGG_FUNCTIONS, KNOWN_FUNCTIONS
from trailgrep.queryapi import vocabulary
from trailgrep.queryapi.cursor import cursor_context
from trailgrep.queryapi.suggest import (RecentFields, field_text, query_fields, quote_value, rank,
                                     table_columns)

FIELDS = {"eventName", "status", "bytes", "sourceIPAddress", "userIdentity.userName", "_type",
          "_index", "errorCode"}
LONG = "eventName=ConsoleLogin | stats count() by sourceIPAddress"

#: (text, cursor or None for the end, kind, prefix, field, stage)
CONTEXTS = [
    # -- the filter: field names
    ("", None, "field", "", None, None),
    ("   ", None, "field", "", None, None),
    ("ev", None, "field", "ev", None, None),
    ("eventName", None, "field", "eventName", None, None),
    ("eventName=ConsoleLogin ", None, "field", "", None, None),
    ("eventName=ConsoleLogin and ", None, "field", "", None, None),
    ("eventName=ConsoleLogin or so", None, "field", "so", None, None),
    ("not ", None, "field", "", None, None),
    ("eventName=* ", None, "field", "", None, None),
    # -- the filter: operators
    ("eventName ", None, "operator", "", "eventName", None),
    ("eventName!", None, "operator", "!", "eventName", None),
    # -- the filter: values
    ("eventName:", None, "value", "", "eventName", None),
    ("eventName=Con", None, "value", "Con", "eventName", None),
    ("eventName = Con", None, "value", "Con", "eventName", None),
    ("eventName != ", None, "value", "", "eventName", None),
    ("status>=", None, "value", "", "status", None),
    ("status >= 4", None, "value", "4", "status", None),
    ("eventName=Con*", None, "value", "Con*", "eventName", None),
    ("_type=aws:cl", None, "value", "aws:cl", "_type", None),
    ("_type= aws:cl", None, "value", "aws:cl", "_type", None),
    ("a.b.c:", None, "value", "", "a.b.c", None),
    ("eventName:(", None, "value", "", "eventName", None),
    ("eventName:(ConsoleLogin Ass", None, "value", "Ass", "eventName", None),
    ('eventName="Console Lo', None, "value", "Console Lo", "eventName", None),
    ("eventName='Con", None, "value", "Con", "eventName", None),
    # -- stage names
    ("x |", None, "stage", "", None, None),
    ("x | ", None, "stage", "", None, None),
    ("x | sta", None, "stage", "sta", None, None),
    ("x | stats", None, "stage", "stats", None, None),
    ("x\n| st", None, "stage", "st", None, None),
    # -- inside a stage
    ("x | stats ", None, "aggregate", "", None, "stats"),
    ("x | stats cou", None, "aggregate", "cou", None, "stats"),
    ("x | stats sum(bytes) as total, ", None, "aggregate", "", None, "stats"),
    ("x | timechart ", None, "aggregate", "", None, "timechart"),
    ("x | stats count() ", None, "keyword", "", None, "stats"),
    ("x | stats count() as n ", None, "keyword", "", None, "stats"),
    ("x | stats count() as ", None, "none", "", None, "stats"),     # naming a new column
    ("x | stats count() by ", None, "by", "", None, "stats"),
    ("x | stats count() by a, b", None, "by", "b", None, "stats"),
    ("x | stats\tcount() by\tev", None, "by", "ev", None, "stats"),
    ("x | timechart span=5m count() by ", None, "by", "", None, "timechart"),
    ("x | stats sum(by", None, "column", "by", None, "stats"),
    ("x | sort ", None, "column", "", None, "sort"),
    ("x | sort -by", None, "column", "by", None, "sort"),
    ("x | sort a, -", None, "column", "", None, "sort"),
    ("x | fields a, ", None, "column", "", None, "fields"),
    ("x | fields - ", None, "column", "", None, "fields"),
    ("x | top 5 ", None, "column", "", None, "top"),
    ("x | dedup ", None, "column", "", None, "dedup"),
    ("x | where ", None, "function", "", None, "where"),
    ("x | where lower(ev", None, "function", "ev", None, "where"),
    ("x | where status >= ", None, "function", "", None, "where"),
    ("x | where status:5", None, "value", "5", "status", "where"),
    ("x | eval n = ", None, "function", "", None, "eval"),
    ("x | eval n = len(eventName) + ", None, "function", "", None, "eval"),
    ("x | eval ", None, "none", "", None, "eval"),                 # naming a new column
    ("x | head ", None, "none", "", None, "head"),                 # a number goes here
    ("x | stats count() by eventName | where count > ", None, "function", "", None, "where"),
    # -- subqueries and let
    ("user in {{ eventName=Con", None, "value", "Con", "eventName", None),
    ("user in {{ x | st", None, "stage", "st", None, None),
    ("user in {{ x | stats count() by ", None, "by", "", None, "stats"),
    ("user in {{ x }} | ", None, "stage", "", None, None),
    ("user in {{ x }} ev", None, "field", "ev", None, None),
    ("let $a = {{ x | st", None, "stage", "st", None, None),
    # -- the cursor in the middle of the text
    (LONG, 3, "field", "eve", None, None),
    (LONG, 26, "stage", "s", None, None),
    (LONG, 31, "aggregate", "", None, "stats"),
    ("eventName=ConsoleLogin", 9, "field", "eventName", None, None),
    ("eventName=ConsoleLogin", 10, "value", "", "eventName", None),
    # -- broken or unusual text
    ("(eventName=ConsoleLogin or (sta", None, "field", "sta", None, None),
    ("))) ev", None, "field", "ev", None, None),
    ("x || st", None, "stage", "st", None, None),
    ("x | stats count( | so", None, "stage", "so", None, None),
    ("x | bogus thing", None, "none", "", None, "bogus"),
    ("x | where a ~ /ab|c/ and ", None, "function", "", None, "where"),   # `|` in a regex
    ('"free text', None, "none", "", None, None),                  # inside an open quote
    ("`back", None, "none", "", None, None),
    ('x | where a = "un', None, "none", "", None, "where"),
    ("arn:", None, "none", "", None, None),                        # free text, not a field
    ("https://example.com/x", None, "none", "", None, None),
    (">=5", None, "none", "", None, None),                         # an operator with no field
]


@pytest.mark.parametrize("text, cursor, kind, prefix, field, stage", CONTEXTS)
def test_cursor_context(text, cursor, kind, prefix, field, stage):
    found = cursor_context(text, cursor, lambda name: name in FIELDS)
    assert (found.kind, found.prefix, found.field, found.stage) == (kind, prefix, field, stage)
    assert 0 <= found.start <= found.end <= len(text)


def test_there_are_enough_context_cases():
    assert len(CONTEXTS) >= 60
    assert {case[2] for case in CONTEXTS} == {"field", "operator", "value", "stage", "aggregate",
                                              "function", "by", "column", "keyword", "none"}


@pytest.mark.parametrize("text, cursor, start, end", [
    ("ev", None, 0, 2),
    ("eventName=Con", None, 10, 13),
    ("eventName = Con", None, 12, 15),
    ("eventName=ConsoleLogin", 10, 10, 22),       # the whole value, not only what is before
    (LONG, 3, 0, 9),                              # the whole field name, not the operator
    (LONG, 26, 25, 30),                           # the whole stage name
    ('eventName="Console Lo', None, 10, 21),      # the opening quote is replaced too
    ("eventName:(ConsoleLogin Ass", None, 24, 27),
    ("x | sort -by", None, 10, 12),               # the `-` stays
    ("x | stats count() by a, b", None, 24, 25),
])
def test_the_range_a_suggestion_replaces(text, cursor, start, end):
    found = cursor_context(text, cursor, lambda name: name in FIELDS)
    assert (found.start, found.end) == (start, end)


def test_the_operator_is_carried_with_a_value_context():
    assert cursor_context("status >= 4").op == ">="
    assert cursor_context("eventName != ").op == "!="
    assert cursor_context("eventName:").op == ":"
    assert cursor_context('eventName="Con').quoted is True
    assert cursor_context("eventName=Con").quoted is False


def test_context_never_raises_on_any_prefix_of_a_long_query():
    text = ('let $bad = {{ _index=prod status>=500 | stats count() as n by sourceIPAddress '
            '| where n > 3 }}; _type=aws:cloudtrail eventName:("ConsoleLogin" AssumeRole) '
            "and not userIdentity.userName=al* or r\"raw \\ text\" | eval size = bytes / 1024 "
            "| where size > 1 and lower(eventName) ~ /log|in/i | timechart span=5m count() "
            "by eventName | sort -_time | head 10")
    kinds = set()
    for cursor in range(len(text) + 1):
        found = cursor_context(text, cursor)
        assert 0 <= found.start <= found.end <= len(text)
        kinds.add(found.kind)
        cut = cursor_context(text[:cursor])       # the text as it was while being typed
        assert 0 <= cut.start <= cut.end <= cursor
    assert {"field", "value", "stage", "aggregate", "by", "function", "column"} <= kinds


@pytest.mark.parametrize("junk", ["|", "||||", "((((", "))))", '"', "'", "`", "{{", "}}", "{{ {{ {{",
                                  "=", ":", "!=", "\\", "a\x00b", "| | |", "x | stats (((", ";;;",
                                  "let", "let $", "$", "x | where /", "*" * 50, "\n\n\t"])
def test_context_survives_junk(junk):
    for cursor in range(len(junk) + 1):
        found = cursor_context(junk, cursor)
        assert found.kind in ("field", "operator", "value", "stage", "aggregate", "function",
                              "by", "column", "keyword", "none")


def test_a_cursor_outside_the_text_is_brought_inside():
    assert cursor_context("ev", 99).prefix == "ev"
    assert cursor_context("ev", -5).prefix == ""


# --------------------------------------------------------------------------- ranking


def _names(items):
    return [item["text"] for item in items]


def _items(*names):
    return [{"text": name, "kind": "field"} for name in names]


NAMES = _items("userIdentity.userName", "eventName", "name", "names", "hostname", "x.name", "other")


def test_rank_puts_exact_then_prefix_then_path_segment_then_substring():
    assert _names(rank(NAMES, "name")) == [
        "name",                                    # exact
        "names",                                   # starts with it
        "x.name",                                  # a path segment starts with it
        "userIdentity.userName", "eventName", "hostname"]      # contains it, in given order


def test_rank_ignores_letter_case_and_drops_what_does_not_match():
    assert _names(rank(NAMES, "NAME", limit=3)) == ["name", "names", "x.name"]
    assert rank(NAMES, "zzz") == []


def test_rank_without_a_prefix_keeps_the_order_with_recent_fields_first():
    assert _names(rank(NAMES, "", recent=["other", "name"])) == [
        "other", "name", "userIdentity.userName", "eventName", "names", "hostname", "x.name"]


def test_recent_fields_lead_inside_a_tier_but_never_jump_a_tier():
    assert _names(rank(NAMES, "name", recent=["hostname", "names"])) == [
        "name", "names", "x.name", "hostname", "userIdentity.userName", "eventName"]


def test_rank_does_not_change_the_items_it_was_given():
    before = [dict(item) for item in NAMES]
    rank(NAMES, "name", recent=["hostname"])
    assert NAMES == before


def test_recent_fields_are_per_owner_newest_first_and_bounded():
    recent = RecentFields(size=3)
    assert recent.known("ann") is False and recent.get("ann") == []
    recent.note("ann", ["a", "b"])
    recent.note("ann", ["c", "a"])
    assert recent.get("ann") == ["c", "a", "b"]
    recent.note("ann", ["d", "e"])
    assert recent.get("ann") == ["d", "e", "c"]
    assert recent.known("ann") is True and recent.get("ben") == []


# --------------------------------------------------------------------------- helpers


@pytest.mark.parametrize("value, written", [
    ("ConsoleLogin", "ConsoleLogin"),
    ("198.51.100.1", "198.51.100.1"),
    ("arn:aws:iam::111122223333:user/alice", "arn:aws:iam::111122223333:user/alice"),
    (5, "5"),
    (True, "true"),
    ("two words", '"two words"'),
    ('say "hi"', '"say \\"hi\\""'),
    ("a|b", '"a|b"'),
    ("x*y", '"x*y"'),                  # quoted, so the star is not a wildcard
    ("and", '"and"'),                  # a keyword
    ("198.51.100.0/24", '"198.51.100.0/24"'),      # bare, it would mean "inside this network"
    ("(paren)", '"(paren)"'),
    ("", '""'),
])
def test_quote_value(value, written):
    assert quote_value(value) == written


@pytest.mark.parametrize("value", ["ConsoleLogin", "two words", 'say "hi"', "a|b", "x*y", "and",
                                   "(paren)", "back\\slash", "it's", "a,b"])
def test_a_quoted_value_parses_back_to_itself(value):
    term = parse("f=%s" % quote_value(value)).filter
    assert term.field == "f"
    assert term.value.text == value


@pytest.mark.parametrize("name, written", [
    ("eventName", "eventName"),
    ("userIdentity.userName", "userIdentity.userName"),
    ("@timestamp", "@timestamp"),
    ("tags.0", "tags.0"),
    ("weird field", "`weird field`"),
    ("k8s.pod/name", "k8s.`pod/name`"),
])
def test_field_text(name, written):
    assert field_text(name) == written


@pytest.mark.parametrize("query, columns", [
    ("x", None),                                   # events, not a table
    ("x | where a=1", None),
    ("x | fields a, b", None),
    ("x | dedup a", None),
    ("x | stats count() by a", ["a", "count"]),
    ("x | stats count() as n, dc(u) by a, b", ["a", "b", "n", "dc_u"]),
    ("x | count", ["count"]),
    ("x | timechart span=5m count() by s", ["_time", "s", "count"]),
    ("x | top 5 a", ["a", "count", "percent"]),
    ("x | stats count() by a | eval z = 1", ["a", "count", "z"]),
    ("x | stats count() by a | fields - a", ["count"]),
    ("x | stats count() by a | rename a as b", ["b", "count"]),
    ("x | stats count() by a | sort -count | head 3", ["a", "count"]),
])
def test_table_columns(query, columns):
    assert table_columns(parse(query).stages) == columns


def test_table_columns_match_what_the_executor_returns(app):
    for query in ("_index=prod | stats count() as n, dc(sourceIPAddress) by eventName, status",
                  "_index=prod | timechart span=30m count() by eventName",
                  "_index=prod | top 3 eventName",
                  "_index=prod | stats count() by eventName | eval double = count * 2 "
                  "| rename eventName as action"):
        result = app.query(None, query, None, None)
        assert table_columns(parse(query).stages) == result.columns, query


def test_query_fields_are_the_filter_and_group_fields_in_order():
    query = parse("eventName=ConsoleLogin and status>=500 | stats count() by sourceIPAddress")
    assert query_fields(query) == ["eventName", "status", "sourceIPAddress"]
    assert query_fields(parse("free text")) == []


# --------------------------------------------------------------------------- vocabulary


def test_every_stage_the_parser_knows_is_offered_with_help():
    from trailgrep.query import parser
    offered = {item["text"] for item in vocabulary.STAGES}
    assert set(parser._STAGES) <= offered
    for item in vocabulary.STAGES:
        assert item["kind"] == "stage" and item["detail"].strip(), item["text"]
        assert item["insert"].startswith(item["text"])


def test_every_aggregate_and_function_the_parser_knows_is_offered_with_help():
    assert set(AGG_FUNCTIONS) <= {item["text"] for item in vocabulary.AGGREGATES}
    assert set(KNOWN_FUNCTIONS) <= {item["text"] for item in vocabulary.FUNCTIONS}
    for item in vocabulary.AGGREGATES + vocabulary.FUNCTIONS:
        assert item["detail"].strip(), item["text"]
        assert item["kind"] in ("aggregate", "function")


def test_every_offered_stage_name_is_one_the_parser_accepts():
    from trailgrep.query import QueryError
    for item in vocabulary.STAGES:
        try:
            parse("x | %s" % item["text"])
        except QueryError as err:
            assert "unknown" not in err.message.lower(), (item["text"], err.message)
