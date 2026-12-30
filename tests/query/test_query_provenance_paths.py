"""`column_sources` follows a value through the paths that reach it, and `sample_changes`
says what the stages of a query changed in the events it returns.

A name is a path. `rename user as u` moves an object with everything in it, so `u.email`
reads what `user.email` held; `eval a.b = x | rename a as c` leaves the value made from
`x` at `c.b`. An answer that looks at the exact name only would call such a value clean.
"""

import pytest

from trailgrep.query import parse
from trailgrep.query.provenance import ANY_FIELD, column_sources, sample_changes

BASE = "eventName=CreateAccessKey"


def sources(stages):
    return column_sources(parse(BASE + " " + stages))


def test_a_path_into_a_moved_object_comes_from_the_object():
    found = sources("| rename userIdentity as actor | eval who = actor.arn")
    assert found.exact and found.events
    assert found.of("actor") == {"userIdentity"}
    assert "userIdentity" in found.of("actor.arn") and "userIdentity" in found.of("who")
    # What was not moved is still the field of the event.
    assert found.of("sourceIPAddress") == {"sourceIPAddress"}


def test_a_column_inside_an_object_moves_with_the_object():
    found = sources("| eval a.b = userIdentity.arn | rename a as c")
    assert "userIdentity.arn" in found.of("c"), "the object holds the column that was made"
    assert "userIdentity.arn" in found.of("c.b")
    # The old names are no longer columns: they are fields of the event again.
    assert found.of("a") == {"a"} and found.of("a.b") == {"a.b"}
    twice = sources("| rename userIdentity.arn as p.q | rename p as r")
    assert "userIdentity.arn" in twice.of("r") and "userIdentity.arn" in twice.of("r.q")


def test_an_object_that_a_stage_wrote_into_carries_what_was_written():
    found = sources("| eval userIdentity.x = sourceIPAddress | rename userIdentity as actor")
    assert found.of("actor") == {"sourceIPAddress", "userIdentity"}
    assert {"sourceIPAddress", "userIdentity"} <= found.of("actor.x")


def test_a_name_above_or_below_a_column_is_answered_with_the_column():
    found = sources("| eval x.y = userIdentity.arn")
    assert "userIdentity.arn" in found.of("x"), "the column lies inside what `x` holds"
    assert "userIdentity.arn" in found.of("x.y.z"), "a path into the column's value"
    assert found.of("xy") == {"xy"}, "another name that only begins alike"


def test_renaming_a_name_to_itself_changes_nothing():
    found = sources("| eval a = userIdentity.arn | rename a as a")
    assert found.of("a") == {"userIdentity.arn"}


def test_a_table_holds_its_columns_and_nothing_of_the_event():
    kept = sources("| eval a = userIdentity.arn | fields a, b")
    assert not kept.events
    assert kept.of("a") == {"userIdentity.arn"} and kept.of("a.x") == {"userIdentity.arn"}
    assert kept.of("b") == {"b"}
    grouped = sources("| stats values(src.ip) as ips by user | eval who = user")
    assert not grouped.events
    assert grouped.of("ips.0") == {"src.ip"} and grouped.of("who") == {"user"}
    assert grouped.of("user.name") == {"user"}, "a path into a key column, not an event field"


@pytest.mark.parametrize("stages", [
    "| join type=left {{ * }} on host prefix got",
    "| join type=left {{ * | head 5 }} on host",
    "| join type=left {{ * | rename user as u | fields - note }} on host prefix got",
    "| stats count() as n by host | join type=left {{ team=b }} on host prefix got",
    "| eval one=toscalar({{ * }})",
])
def test_a_subquery_that_returns_events_hands_on_any_field(stages):
    """`got.user.email` is a column after such a join, and the query names it nowhere.
    The answer holds `ANY_FIELD`: as a field glob it reaches every hidden field."""
    found = sources(stages)
    assert not found.exact
    assert ANY_FIELD in found.of("got.user.email") and ANY_FIELD in found.of("n")


def test_a_let_that_holds_events_hands_on_any_field():
    found = column_sources(parse("let seen = {{ * }}; " + BASE + " | join type=left $seen on host"))
    assert not found.exact and ANY_FIELD in found.of("anything")


@pytest.mark.parametrize("stages", [
    "| join type=left {{ * | stats values(src.ip) as ips by host }} on host",
    "| join type=left {{ * | fields host, owner }} on host prefix got",
    "| join type=left {{ * | top owner }} on owner",
    "| lookup assets ip as src",
    '| join type=left lookuptable("assets") on ip',
])
def test_a_table_of_named_columns_is_answered_with_the_fields_the_query_names(stages):
    found = sources(stages)
    assert not found.exact
    assert ANY_FIELD not in found.of("ips") and "ips" in found.of("ips")


def test_a_subquery_in_the_filter_puts_no_field_into_a_column():
    found = column_sources(parse("host in {{ * }} | eval who = user"))
    assert found.exact and found.of("who") == {"user"}


# --------------------------------------------------------------------------- sample_changes


@pytest.mark.parametrize("stages, expected", [
    ("", None),
    ('| where team="a" | sort _time | head 3 | dedup team | tail 2', None),
    ("| rename userIdentity as actor",
     {"changed": ["actor", "userIdentity"], "made": {"actor": ["userIdentity"]}}),
    ('| eval was=team | eval team="a"',
     {"changed": ["team", "was"], "made": {"team": [], "was": ["team"]}}),
    ("| fields - note, team", {"changed": ["note", "team"], "made": {}}),
    ("| eval a=1 | rename a as b | fields - b", {"changed": ["a", "b"], "made": {"b": []}}),
    ('| rex msg "(?P<who>x)(?<what>y)"',
     {"changed": ["what", "who"], "made": {"what": ["msg"], "who": ["msg"]}}),
    ("| lookup assets ip as src output owner",
     {"changed": ["owner"], "made": {"owner": ["src"]}}),
    ('| where team="a" | eval x.y=userIdentity.arn | head 5',
     {"changed": ["x.y"], "made": {"x.y": ["userIdentity.arn"]}}),
])
def test_what_a_query_changes_in_its_events(stages, expected):
    assert sample_changes(parse(BASE + " " + stages)) == expected


@pytest.mark.parametrize("text", [
    BASE + " | lookup assets ip",
    BASE + " | join type=left {{ * }} on eventName",
    BASE + " | join type=inner lookuptable(\"assets\") on ip",
    "let n = 1; " + BASE + " | eval x=1",
    BASE + " | eval x=toscalar({{ * | stats count() }})",
    BASE + " | stats count() by user",
    BASE + " | eval x=1 | stats count() by x",
    BASE + " | fields a, b",
    BASE + " | top user",
    BASE + " | timechart span=1h count()",
])
def test_a_query_whose_events_cannot_be_followed_says_so(text):
    assert sample_changes(parse(text)) == {}


def test_something_that_is_not_a_query_cannot_be_followed():
    assert sample_changes(None) == {} and sample_changes("eventName=x") == {}


def test_a_subquery_in_the_filter_chooses_rows_and_changes_no_event():
    assert sample_changes(parse("x in {{ * | fields x }}")) is None
    assert sample_changes(parse("x in {{ * | fields x }} | eval y=1")) == {
        "changed": ["y"], "made": {"y": []}}
