"""`column_sources`: which event fields each column of a result is made from."""

from trailgrep.query import parse
from trailgrep.query.provenance import column_sources, referenced_fields


def sources(text):
    return column_sources(parse(text))


def test_a_field_of_the_event_is_made_from_itself():
    found = sources("eventName=CreateUser")
    assert found.exact and found.of("sourceIPAddress") == {"sourceIPAddress"}
    assert found.of("`user.name`") == {"user.name"}


def test_stats_columns_come_from_their_inputs_and_keys_from_themselves():
    found = sources("* | stats count() as n, values(src.ip) as ips, dc(user, host) as pairs, "
                    "sum(bytes) by team, region")
    assert found.of("n") == set(), "a plain count holds no field's value"
    assert found.of("ips") == {"src.ip"} and found.of("pairs") == {"user", "host"}
    assert found.of("team") == {"team"} and found.of("region") == {"region"}
    assert found.of("ips.0") == {"src.ip"}, "a path into a column's value"


def test_an_aggregate_over_an_expression_is_made_from_every_field_in_it():
    found = sources('* | stats count(eventName == "CreateUser" or errorCode == "x") as made '
                    "by actor")
    assert found.of("made") == {"eventName", "errorCode"}


def test_eval_and_rename_carry_their_sources_along():
    found = sources("* | eval who = coalesce(user.name, user.id) | stats count() as n by who "
                    "| rename who as actor | eval label = actor")
    assert found.of("actor") == {"user.name", "user.id"}
    assert found.of("label") == {"user.name", "user.id"}
    assert found.of("who") == {"who"}, "renamed away: no longer a column"


def test_top_and_rex_and_lookup_with_output():
    assert sources("* | top 5 src.ip").of("count") == set()
    assert sources("* | top 5 src.ip").of("src.ip") == {"src.ip"}
    found = sources(r'* | rex url "https?://(?P<host>[^/]+)/(?<path>.*)"')
    assert found.of("host") == {"url"} and found.of("path") == {"url"}
    found = sources("* | lookup employees email as user.email output department, manager")
    assert found.exact and found.of("department") == {"user.email"}


def test_stages_that_add_unnamed_columns_answer_with_everything():
    for text in ("* | lookup employees email as user.email | stats count() by department",
                 "* | timechart span=1h count() by team"):
        found = sources(text)
        assert found.exact is False
        assert set(referenced_fields(parse(text))) <= found.of("anything")
        assert "anything" in found.of("anything")


def test_rows_that_are_filtered_do_not_put_a_field_into_a_column():
    found = sources("sourceIPAddress=203.0.113.9 | stats count() as n by user | where n > 3")
    assert found.of("n") == set() and found.of("user") == {"user"}


def test_something_that_is_not_a_query_gives_an_empty_exact_answer():
    found = column_sources(None)
    assert found.exact and found.of("a.b") == {"a.b"}
