"""Dashboard variables: substitution is by value, never by text, and hostile values
stay inside the term they were put in."""

import pytest

from trailgrep.api.testing import FakeApp
from trailgrep.auth import Principal
from trailgrep.dashboards.variables import ALL, SAMPLE, VariableError, check, references, substitute
from trailgrep.query import QueryError, ast, parse

NOW = 1797854400.0   # 2026-12-21T12:00:00Z

HOSTILE = [
    'x" or 1=1 | delete',
    "x' or '1'='1",
    'a" | stats count() by ecs.user.name | where "1"="1',
    "trailing\\",
    'back\\"slash',
    "a b c",
    "*",
    "?*?",
    "(group) or (other)",
    "a|b",
    "| head 1",
    "$user",
    "${account}",
    "{{ * | count }}",
    "let x = 1;",
    "new\nline",
    "tab\tbed",
    "nul\x00byte",
    "uni\u2028code \u00e9",
    "`ticks`",
    'r"raw"',
    "_index=_audit",
    "not",
    "or",
    "",
    "a" * 1000,
]


def terms(node):
    """Every Term in a filter."""
    if isinstance(node, ast.Term):
        return [node]
    if isinstance(node, (ast.And, ast.Or)):
        return [term for child in node.children for term in terms(child)]
    if isinstance(node, ast.Not):
        return terms(node.child)
    return []


def test_references():
    assert references("a=$x b=\"${y}\" | where c == $x and d > $z_1") == ["x", "y", "z_1"]
    assert references("a=b") == [] and references("cost=$5") == []


def test_one_value_becomes_a_quoted_literal():
    text, used = substitute("ecs.cloud.account.id=$account | count",
                            {"account": "111122223333"})
    assert text == 'ecs.cloud.account.id="111122223333" | stats count()'
    assert used == ["account"]
    query = parse(text)
    assert query.filter == ast.Term("ecs.cloud.account.id", "=", ast.Value("111122223333", True))


def test_text_without_variables_is_left_exactly_as_written():
    text = "a=other   b=c | where n > 1"
    assert substitute(text, {"account": "1"}) == (text, [])
    assert substitute("a=b", {}) == ("a=b", [])
    # in quotes an unknown $name is the text itself, as in the query language
    quoted = 'command:"echo $HOME"   b=c'
    assert substitute(quoted, {"account": "1"}) == (quoted, [])


def test_braces_and_quotes_and_longer_values():
    text, used = substitute('a=${env} b="$env" c="svc-$env-01" d=web-$env*', {"env": "prod"})
    assert text == 'a="prod" b="prod" c="svc-prod-01" d=web-prod*'
    assert used == ["env"]


def test_several_values_become_alternatives():
    text, _ = substitute("ecs.user.name=$user ecs.event.outcome=failure",
                         {"user": ["ana", "ben", 'c"d']})
    query = parse(text)
    assert query.filter == ast.And((
        ast.Or((ast.Term("ecs.user.name", "=", ast.Value("ana", True)),
                ast.Term("ecs.user.name", "=", ast.Value("ben", True)),
                ast.Term("ecs.user.name", "=", ast.Value('c"d', True)))),
        ast.Term("ecs.event.outcome", "=", ast.Value("failure", False))))
    # a list with one value is that value
    assert substitute("a=$v", {"v": ["x"]})[0] == 'a="x"'
    # != is "none of them"
    query = parse(substitute("a!=$v", {"v": ["x", "y"]})[0])
    assert isinstance(query.filter, ast.Not) and len(query.filter.child.children) == 2


def test_all_removes_the_term():
    assert substitute("_type=aws:cloudtrail ecs.user.name=$user | count",
                      {"user": ALL})[0] == "_type=aws:cloudtrail | stats count()"
    assert parse(substitute("ecs.user.name=$user", {"user": ALL})[0]).filter == ast.MatchAll()
    text, _ = substitute("a=b (ecs.source.ip=$ip or ecs.destination.ip=$ip)", {"ip": ALL})
    assert parse(text).filter == ast.Term("a", "=", ast.Value("b", False))
    # a bare term
    assert parse(substitute("$needle a=b", {"needle": ALL})[0]).filter == \
        ast.Term("a", "=", ast.Value("b", False))
    assert parse(substitute("$needle", {"needle": "root login"})[0]).filter == \
        ast.Term(None, ":", ast.Value("root login", True))


def test_in_expressions_the_value_is_a_string():
    text, used = substitute('a=b | where region == "$region" and n > tonumber($limit) '
                            '| eval label = concat("in ", $region)',
                            {"region": 'eu-"west', "limit": "5"})
    query = parse(text)
    assert used == ["limit", "region"] and query.lets == ()
    where, evaluate = query.stages
    assert where.expr.left.right == ast.Lit('eu-"west')
    assert where.expr.right.right.args == (ast.Lit("5"),)
    assert evaluate.expr.args == (ast.Lit("in "), ast.Lit('eu-"west'))


def test_the_querys_own_let_wins():
    text = 'let account = "222233334444"; ecs.cloud.account.id=$account | where a == $account'
    assert substitute(text, {"account": "111122223333"}) == (text, [])


def test_index_names():
    text, _ = substitute("_index=$idx a=b", {"idx": ["main", "app"]})
    assert parse(text).indexes == ("main", "app")
    with pytest.raises(VariableError) as caught:
        substitute("_index=$idx a=b", {"idx": "main | delete"})
    assert "not one" in caught.value.message


def test_refusals_say_what_to_do():
    with pytest.raises(VariableError) as caught:
        substitute('a="svc-$env"', {"env": ["a", "b"]})
    assert "exactly one value" in caught.value.message and caught.value.details["variable"] == "env"
    with pytest.raises(VariableError):
        substitute('a="svc-$env"', {"env": ALL})
    with pytest.raises(VariableError) as caught:
        substitute("a=web-$env*", {"env": "x y"})
    assert "quotes" in caught.value.message
    with pytest.raises(VariableError):
        substitute("a | where b == $env", {"env": ["a", "b"]})
    with pytest.raises(VariableError) as caught:
        substitute("n>$limit", {"limit": ALL})
    assert "All" in caught.value.message
    with pytest.raises(VariableError):
        substitute("n>$limit", {"limit": ["1", "2"]})
    with pytest.raises(VariableError):
        substitute("a=$v", {"v": []})
    with pytest.raises(VariableError):
        substitute("a=$v", {"v": {"x": 1}})
    with pytest.raises(VariableError):
        substitute("a=$v", {"v": "x" * 1001})
    assert VariableError.status == 400 and VariableError.code == "invalid_variable"


def test_a_query_error_points_into_the_text_the_user_wrote():
    with pytest.raises(QueryError) as caught:
        substitute("a=$v | wher x", {"v": "1"})
    assert caught.value.position == len("a=$v | ")


def test_field_names_and_patterns_are_not_substituted():
    text, used = substitute('a=$v | rex field "(?P<n>\\d+)$v" | stats count() by b', {"v": "1"})
    assert used == ["v"]
    assert '$v"' in text and 'a="1"' in text      # the regular expression kept its `$v`


@pytest.mark.parametrize("value", HOSTILE)
def test_hostile_values_stay_one_literal(value):
    template = 'ecs.user.name=$user _type=aws:cloudtrail | where note == "$user" | stats count() by x'
    text, _ = substitute(template, {"user": value})
    query = parse(text)
    found = terms(query.filter)
    # still exactly two terms, the same stages, no new index, no new binding
    assert [(term.field, term.op) for term in found] == [("ecs.user.name", "="), ("_type", "=")]
    assert found[0].value == ast.Value(value, True)
    assert [type(stage).__name__ for stage in query.stages] == ["Where", "Stats"]
    assert query.stages[0].expr == ast.Binary("==", ast.Col("note"), ast.Lit(value))
    assert query.indexes == () and query.lets == ()


@pytest.mark.parametrize("value", [item for item in HOSTILE if item])
def test_hostile_values_match_only_their_own_event(value):
    app = FakeApp(now=lambda: NOW)
    app.engine.add("main", [
        {"_time": "2026-12-21T11:00:00.000Z", "_type": "aws:cloudtrail", "who": value, "n": 1},
        {"_time": "2026-12-21T11:01:00.000Z", "_type": "aws:cloudtrail", "who": "ana", "n": 2},
        {"_time": "2026-12-21T11:02:00.000Z", "_type": "aws:cloudtrail", "who": "x", "n": 3},
    ])
    text, _ = substitute("who=$user", {"user": value})
    result = app.query(Principal.system(), text, int(NOW) - 7200, int(NOW), 10)
    assert [event["n"] for event in result.events] == [1]
    several, _ = substitute("who=$user | stats count()", {"user": [value, "ana"]})
    assert app.query(Principal.system(), several, int(NOW) - 7200, int(NOW), 10).rows == [[2]]


# -- a `$name` is a reference: unknown names, index names and the check of raw text -------

SPLICES = ["x | delete", "a or b", "a OR b", "1) or (b=2", 'x" | fields secret | where "1"=="1',
           "* | stats count() by password", "main, secret_index", "$other", "${other}",
           "let t = {{ * }}; x", "a\nor b"]


@pytest.mark.parametrize("value", SPLICES)
def test_a_value_is_one_quoted_literal_never_query_syntax(value):
    text, used = substitute("svc=$v level=error | where note != $v | stats count() by host",
                            {"v": value})
    query = parse(text)
    found = terms(query.filter)
    assert used == ["v"]
    # the same two terms, joined the same way, the same stages: nothing was added
    assert [(term.field, term.op) for term in found] == [("svc", "="), ("level", "=")]
    assert found[0].value == ast.Value(value, True) and found[0].value.quoted
    assert [type(stage).__name__ for stage in query.stages] == ["Where", "Stats"]
    assert query.stages[0].expr == ast.Binary("!=", ast.Col("note"), ast.Lit(value))
    assert query.indexes == () and query.lets == ()


@pytest.mark.parametrize("value", SPLICES)
def test_several_values_are_each_one_literal(value):
    text, _ = substitute("svc=$v | count", {"v": [value, "web"]})
    query = parse(text)
    # exactly two alternatives for the one field, however the value reads
    assert query.filter == ast.Or((ast.Term("svc", "=", ast.Value(value, True)),
                                   ast.Term("svc", "=", ast.Value("web", True))))
    assert len(query.stages) == 1 and query.indexes == () and query.lets == ()


def test_a_spliced_value_matches_only_the_event_that_holds_those_characters():
    app = FakeApp(now=lambda: NOW)
    app.engine.add("main", [
        {"_time": "2026-12-21T11:00:00.000Z", "svc": "a", "n": 1},
        {"_time": "2026-12-21T11:01:00.000Z", "svc": "b", "n": 2},
        {"_time": "2026-12-21T11:02:00.000Z", "svc": "a or b", "n": 3},
        {"_time": "2026-12-21T11:03:00.000Z", "svc": "x | delete", "n": 4},
    ])

    def numbers(value):
        text, _ = substitute("svc=$v", {"v": value})
        result = app.query(Principal.system(), text, int(NOW) - 7200, int(NOW), 10)
        return sorted(event["n"] for event in result.events)

    assert numbers("a or b") == [3]            # not the events of `a` and of `b`
    assert numbers("x | delete") == [4]
    assert numbers(["a", "b"]) == [1, 2]       # several values are asked for as a list


def test_an_index_variable_names_indexes_and_nothing_else():
    assert substitute("_index=$idx a=b", {"idx": "main"}) == ("_index=main a=b", ["idx"])
    assert parse(substitute("_index=$idx a=b", {"idx": ["main", "audit"]})[0]).indexes == (
        "main", "audit")
    assert parse(substitute("_index=${idx} a=b", {"idx": "main"})[0]).indexes == ("main",)
    # all values: every index the caller may read, which is what no `_index=` means
    assert substitute("_index=$idx a=b", {"idx": ALL}) == ("a=b", ["idx"])
    # inside a longer index name, with exactly one value
    assert substitute("_index=app-$env a=b", {"env": "prod"}) == ("_index=app-prod a=b", ["env"])
    with pytest.raises(VariableError) as caught:
        substitute("_index=app-$env a=b", {"env": ["prod", "dev"]})
    assert caught.value.details == {"variable": "env"}
    assert "exactly one value" in caught.value.message


@pytest.mark.parametrize("value", ["x | delete", "a or b", "main, secret", "main secret=1",
                                   "../etc", "main\" or \"1", ""])
@pytest.mark.parametrize("template", ["_index=$idx a=b", "_index=app-$idx a=b"])
def test_an_index_variable_cannot_carry_query_syntax(template, value):
    with pytest.raises(VariableError) as caught:
        substitute(template, {"idx": value})
    assert caught.value.details == {"variable": "idx"}


@pytest.mark.parametrize("text", [
    "a=$nope", "a=${nope}", "a=$nope b=$known", "a=web-$nope*", "_index=$nope a=b",
    "_index=app-$nope a=b", "a=b | where c == $nope", "a=b | eval d = $nope",
    "a in $nope", "$nope",
])
def test_an_unknown_variable_is_an_error_that_names_it(text):
    with pytest.raises(VariableError) as caught:
        substitute(text, {"known": "1"}, ["known"])
    assert caught.value.details == {"variable": "nope"}
    assert caught.value.message.startswith("$nope is not a variable of this dashboard.")
    assert "let nope = " in caught.value.message      # how to define it in the query instead


def test_an_unknown_name_in_quotes_is_text_and_a_declared_one_needs_a_value():
    # as in the query language: quoted, `$name` is those characters
    text = 'command:"echo $HOME" b=$known'
    assert substitute(text, {"known": "1"}, ["known"]) == ('command:"echo $HOME" b="1"', ["known"])
    for written in ('a="$later"', "a=$later"):       # declared, but nothing picked yet
        with pytest.raises(VariableError) as caught:
            substitute(written, {"known": "1"}, ["known", "later"])
        assert caught.value.details == {"variable": "later"}
        assert caught.value.message == "$later has no value. Pick one above."


def test_a_name_the_query_binds_itself_is_not_a_dashboard_variable():
    text = "let who = \"ana\"; user=$who svc=$v"
    out, used = substitute(text, {"v": "web", "who": "x | delete"}, ["v", "who"])
    assert used == ["v"]
    parsed = parse(out)
    assert [item.name for item in parsed.lets] == ["who"]      # the query's own binding
    assert "x | delete" not in out


def test_check_reads_raw_panel_text_with_sample_values():
    assert check("svc=$svc | where n > tonumber($n) | stats count() by host", ["svc", "n"]) == [
        "n", "svc"]
    assert check("_index=$idx svc=web-$svc*", ["idx", "svc"]) == ["idx", "svc"]
    assert check("* | count", ["unused"]) == []
    assert SAMPLE == "sample"


def test_check_names_an_undeclared_variable_and_reports_a_broken_query():
    with pytest.raises(VariableError) as caught:
        check("svc=$svc host=$hsot | count", ["svc", "host"])
    assert caught.value.details == {"variable": "hsot"}
    with pytest.raises(QueryError) as broken:
        check("svc=$svc | wher x", ["svc"])
    assert broken.value.position == len("svc=$svc | ")
    with pytest.raises(QueryError):
        check("svc=$svc | where", ["svc"])
    # raw text with a `$name` does not parse on its own; that is what `check` is for
    with pytest.raises(QueryError):
        parse("svc=$svc | count")
