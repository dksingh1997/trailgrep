"""Escaping: a hostile entity value must stay one literal in every query we write."""

import pytest

from trailgrep.api.testing import FakeApp
from trailgrep.auth import Principal
from trailgrep.entities import FIELD_MAP, KINDS, match_filter, quote, search_filter
from trailgrep.entities.quoting import HiddenError, exists_filter, variants
from trailgrep.query import ast, parse
from trailgrep.store.errors import ValidationError

HOSTILE = [
    'alice" or *',
    'alice" | stats count() by ecs.user.name | head 1 "',
    "alice' or ecs.user.name=*",
    "back\\slash",
    'ends with backslash\\',
    '\\" or * or "\\',
    '\\\\" | delete "',
    "$admins",
    "{{ _index=secret | count }}",
    "a) or (b",
    "tab\there",
    "line\nbreak | head 1",
    "nul\x00byte",
    "*",
    "?",
    "alice*",
    "not",
    "and",
    'r"raw" or *',
    "cidr`0.0.0.0/0`",
    "`backtick`",
    "\\u0022 or *",
    "ünïcödé \u2603 \U0001f600",
    "/regex/i",
    "_index=other",
    "a=b:c|d",
]


def _terms(node):
    """Every Term in a filter tree."""
    if isinstance(node, ast.Term):
        return [node]
    found = []
    for name in ("children",):
        for child in getattr(node, name, ()) or ():
            found.extend(_terms(child))
    if isinstance(node, ast.Not):
        found.extend(_terms(node.child))
    return found


@pytest.mark.parametrize("value", HOSTILE)
def test_quote_reads_back_as_the_same_characters(value):
    query = parse("ecs.user.name=%s" % quote(value))
    assert query.stages == ()
    assert query.lets == ()
    assert query.indexes == ()
    assert query.filter == ast.Term("ecs.user.name", "=", ast.Value(value, True))


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("value", HOSTILE)
def test_match_filter_holds_only_literal_terms(kind, value):
    text = match_filter(kind, value)
    query = parse(text)
    assert query.stages == () and query.lets == () and query.indexes == ()
    terms = _terms(query.filter)
    fields = {ref.field for ref in FIELD_MAP[kind]} \
        | {ref.when_field for ref in FIELD_MAP[kind] if ref.when_field}
    assert terms and {term.field for term in terms} <= fields
    assert all(term.op == "=" and term.value.quoted for term in terms)
    wanted = set(variants(kind, value))
    for ref in FIELD_MAP[kind]:
        got = {term.value.text for term in terms if term.field == ref.field}
        assert wanted <= got


@pytest.mark.parametrize("value", HOSTILE)
def test_a_hostile_value_matches_only_the_event_that_holds_it(value):
    app = FakeApp()
    app.engine.add("main", [
        {"_time": "2026-12-20T10:00:00.000Z", "_type": "t", "_id": "hit",
         "ecs": {"user": {"name": value}}},
        {"_time": "2026-12-20T10:00:01.000Z", "_type": "t", "_id": "other",
         "ecs": {"user": {"name": "alice"}}},
        {"_time": "2026-12-20T10:00:02.000Z", "_type": "t", "_id": "third",
         "ecs": {"user": {"name": "bob"}, "source": {"ip": "198.51.100.7"}}},
    ])
    result = app.query(Principal.system(), match_filter("user", value))
    assert [event["_id"] for event in result.events] == ["hit"]
    assert result.columns is None


def test_quote_escapes_control_characters_so_the_query_stays_on_one_line():
    assert quote("a\nb\tc\rd\x00e\x7f") == '"a\\nb\\tc\\rd\\u0000e\\u007f"'
    assert quote('say "hi"\\') == '"say \\"hi\\"\\\\"'


def test_quote_refuses_what_is_not_text():
    with pytest.raises(ValidationError):
        quote(None)
    with pytest.raises(ValidationError):
        quote(7)


def test_match_filter_refuses_unknown_kinds_and_bad_values():
    with pytest.raises(ValidationError):
        match_filter("planet", "mars")
    for bad in ("", "   ", " padded ", "x" * 2000, None, 5):
        with pytest.raises(ValidationError):
            match_filter("user", bad)


def test_case_insensitive_kinds_also_match_the_lower_case_form():
    assert variants("domain", "Example.COM") == ["Example.COM", "example.com"]
    assert variants("user", "Alice") == ["Alice"]
    text = match_filter("hash", "ABCDEF")
    values = {term.value.text for term in _terms(parse(text).filter)}
    assert values == {"ABCDEF", "abcdef"}


def test_search_filter_takes_only_letters_and_digits():
    text = search_filter(["user"], ["198", "51"])
    assert "ecs.user.name:198.51*" in text
    parse(text)
    for bad in (['a"b'], ["a b"], ["a|b"], ["a*"], [""], ["a)"], [7]):
        with pytest.raises(ValidationError):
            search_filter(["user"], bad)


def test_conditional_fields_carry_their_condition():
    text = match_filter("host", "web-1")
    assert '(ecs.resource.name="web-1" ecs.resource.type=(' in text
    app = FakeApp()
    app.engine.add("main", [
        {"_time": "2026-12-20T10:00:00.000Z", "_type": "t", "_id": "host",
         "ecs": {"resource": {"name": "web-1", "type": "host"}}},
        {"_time": "2026-12-20T10:00:01.000Z", "_type": "t", "_id": "bucket",
         "ecs": {"resource": {"name": "web-1", "type": "bucket"}}},
    ])
    result = app.query(Principal.system(), text)
    assert [event["_id"] for event in result.events] == ["host"]


def test_masked_fields_are_left_out_and_all_masked_is_refused():
    hidden = lambda field: field == "ecs.user.email"  # noqa: E731
    text = match_filter("user", "alice", hidden)
    assert "ecs.user.email" not in text and "ecs.user.name" in text
    with pytest.raises(HiddenError) as caught:
        match_filter("ip", "198.51.100.7", lambda field: True)
    assert caught.value.status == 403
    # a condition on a masked field takes its field out too
    text = match_filter("host", "web-1", lambda field: field == "ecs.resource.type")
    assert "ecs.resource" not in text
    assert "ecs.user.name:*" in exists_filter(["user", "ip"], lambda f: f.startswith("ecs.source"))
