"""Forms that once parsed without an error and gave a quietly wrong answer.

1. `-word` and `!word` were text searches for the word. They mean `not word` now.
2. `field=$name` searched for the text `$name`. It refers to the `let` binding now, and a
   `$name` that is not bound is an error.
3. `_time>-1h` compared text and matched every event. It is an error that points to the
   time range of the request.
4. `field in word` is three words, as before (a plain sentence must keep its meaning).

The last part runs the forms through the executor on the in-memory engine.
"""

import dataclasses

import pytest

from trailgrep.query import ast as A
from trailgrep.query.errors import QueryError
from trailgrep.query.parser import MAX_NESTING, format_query, parse, parse_expr


def V(text, quoted=False):
    return A.Value(text, quoted)


def T(field, op, text, quoted=False):
    return A.Term(field, op, V(text, quoted))


def B(text, quoted=False):
    return A.Term(None, ":", V(text, quoted))


def flt(text):
    return parse(text).filter


def err(text):
    with pytest.raises(QueryError) as caught:
        parse(text)
    return caught.value


def round_trip(text):
    query = parse(text)
    again = format_query(query)
    assert parse(again) == query, again
    return again


# --------------------------------------------------------------------------- 1. -word, !word


@pytest.mark.parametrize("text, expected", [
    ("-bob", A.Not(B("bob"))),
    ("!bob", A.Not(B("bob"))),
    ("bob -alice", A.And((B("bob"), A.Not(B("alice"))))),
    ("bob !alice", A.And((B("bob"), A.Not(B("alice"))))),
    ("-bob alice", A.And((A.Not(B("bob")), B("alice")))),
    ("a and -b", A.And((B("a"), A.Not(B("b"))))),
    ("a or -b c", A.Or((B("a"), A.And((A.Not(B("b")), B("c")))))),
    ("(a -b) or !c", A.Or((A.And((B("a"), A.Not(B("b")))), A.Not(B("c"))))),
    # a quoted phrase
    ('-"some phrase"', A.Not(B("some phrase", True))),
    ("!'x y'", A.Not(B("x y", True))),
    ('-r"C:\\temp"', A.Not(B("C:\\temp", True))),
    ("-cidr`10.0.0.0/8`", A.Not(B("10.0.0.0/8"))),
    # a parenthesised group
    ("-(a or b)", A.Not(A.Or((B("a"), B("b"))))),
    ("!(a b)", A.Not(A.And((B("a"), B("b"))))),
    ("x -(a or b) y", A.And((B("x"), A.Not(A.Or((B("a"), B("b")))), B("y")))),
    # a field term, with every operator
    ("-a=1", A.Not(T("a", "=", "1"))),
    ("a=1 !b=2", A.And((T("a", "=", "1"), A.Not(T("b", "=", "2"))))),
    ("-a:x", A.Not(T("a", ":", "x"))),
    ("!a>=5", A.Not(T("a", ">=", "5"))),
    ("-a<5", A.Not(T("a", "<", "5"))),
    ("-a != 1", A.Not(A.Not(T("a", "=", "1")))),
    ("-a:*", A.Not(A.Exists("a"))),
    ("-f:(a b)", A.Not(A.Or((T("f", ":", "a"), T("f", ":", "b"))))),
    ("-f in (a, b)", A.Not(A.Or((T("f", "=", "a"), T("f", "=", "b"))))),
    ('!f in lookuptable("t")', A.Not(A.InSet("f", A.LookupTable("t")))),
    ("-`my field`=1", A.Not(T("my field", "=", "1"))),
    ("-user.name=\"Al Ice\"", A.Not(T("user.name", "=", "Al Ice", True))),
    ("-**.arn:alice", A.Not(T("**.arn", ":", "alice"))),
    ("-_type=aws:cloudtrail", A.Not(T("_type", "=", "aws:cloudtrail"))),
    # words that are always bare, numbers, the star
    ("-arn:aws:iam::111122223333:root", A.Not(B("arn:aws:iam::111122223333:root"))),
    ("-https://example.com/a?b=c", A.Not(B("https://example.com/a?b=c"))),
    ("-5", A.Not(B("5"))),
    ("a -1h", A.And((B("a"), A.Not(B("1h"))))),
    ("-*", A.Not(A.MatchAll())),
    ("-us-east-1", A.Not(B("us-east-1"))),
    # more than one sign, and the keyword
    ("--bob", A.Not(A.Not(B("bob")))),
    ("!!bob", A.Not(A.Not(B("bob")))),
    ("-!bob", A.Not(A.Not(B("bob")))),
    ("not -bob", A.Not(A.Not(B("bob")))),
    ("-not bob", A.Not(A.Not(B("bob")))),
    ("-NOT (a b)", A.Not(A.Not(A.And((B("a"), B("b")))))),
])
def test_a_leading_minus_or_bang_means_not(text, expected):
    assert flt(text) == expected


@pytest.mark.parametrize("signed, spelled", [
    ("-bob", "not bob"),
    ("bob -alice", "bob not alice"),
    ("-a=1", "not a=1"),
    ("a=1 !b=2", "a=1 not b=2"),
    ('!"x y" z', 'not "x y" z'),
    ("-(a or b) c", "not (a or b) c"),
    ("a or !(b c) or -d", "a or not (b c) or not d"),
    ("-f in {{ -x | fields f }}", "not f in {{ not x | fields f }}"),
    ("-a | where b:x", "not a | where b:x"),
])
def test_the_sign_gives_the_same_tree_as_the_word_not(signed, spelled):
    assert parse(signed) == parse(spelled)
    assert format_query(parse(signed)) == format_query(parse(spelled)) == spelled


def test_exclusion_inside_a_subquery_and_a_let():
    inner = A.Query(A.And((T("a", "=", "1"), A.Not(B("bob")))), (A.Fields(("f",)),))
    assert flt("f in {{ a=1 -bob | fields f }}") == A.InSet("f", A.Subquery(inner))
    query = parse("let t = {{ a=1 !bob | fields f }}; -f in $t")
    assert query.lets == (A.Let("t", A.Subquery(inner)),)
    assert query.filter == A.Not(A.InSet("f", A.TableVar("t")))
    # the time bounds of a subquery are not terms
    sub = flt("f in {{ earliest=-7d latest=-1d -x }}").table
    assert (sub.earliest, sub.latest, sub.query.filter) == ("-7d", "-1d", A.Not(B("x")))


@pytest.mark.parametrize("text, expected", [
    # a sign after an operator is part of the value
    ("delta=-1", T("delta", "=", "-1")),
    ("delta>-5", T("delta", ">", "-5")),
    ("delta >= -5", T("delta", ">=", "-5")),
    ("delta = -1", T("delta", "=", "-1")),
    ("delta:-1", T("delta", ":", "-1")),
    ("delta<=-0.5", T("delta", "<=", "-0.5")),
    ("x in (-1, 2)", A.Or((T("x", "=", "-1"), T("x", "=", "2")))),
    ("x:(-1 -2)", A.Or((T("x", ":", "-1"), T("x", ":", "-2")))),
    ("x=(!a, -b)", A.Or((T("x", "=", "!a"), T("x", "=", "-b")))),
    ("flag=-", T("flag", "=", "-")),
    ("flag=!", T("flag", "=", "!")),
    ("arg=--no-sandbox", T("arg", "=", "--no-sandbox")),
    ("a=1 delta=-1", A.And((T("a", "=", "1"), T("delta", "=", "-1")))),
    # != is still "not equal"
    ("a!=1", A.Not(T("a", "=", "1"))),
    ("a != 1", A.Not(T("a", "=", "1"))),
    ("a!=-1", A.Not(T("a", "=", "-1"))),
    ("a!=!b", A.Not(T("a", "=", "!b"))),
    # a sign inside a word or a value
    ("us-east-1", B("us-east-1")),
    ("a-b", B("a-b")),
    ("a!b", B("a!b")),
    ("hello!", B("hello!")),
    ("pre- post", A.And((B("pre-"), B("post")))),
    ("region=us-east-1", T("region", "=", "us-east-1")),
    ("http.user-agent:curl", T("http.user-agent", ":", "curl")),
    ("a-b=1", T("a-b", "=", "1")),
    # quotes keep the characters
    ('"-bob"', B("-bob", True)),
    ("'!bob'", B("!bob", True)),
    ('"-"', None),
    ('f="-1"', T("f", "=", "-1", True)),
    ("cidr`-bob`", B("-bob")),
    ('a "-b" c', A.And((B("a"), B("-b", True), B("c")))),
])
def test_what_a_sign_does_not_change(text, expected):
    if expected is None:
        assert "no letter or digit" in err(text).message
    else:
        assert flt(text) == expected


def test_a_spaced_comparison_wins_over_a_sign():
    """`!=` may have spaces on both sides, so `a !=x` is a comparison, as it always was."""
    assert flt("a !=x") == A.Not(T("a", "=", "x"))
    assert flt("a != x") == A.Not(T("a", "=", "x"))
    assert flt("a !x") == A.And((B("a"), A.Not(B("x"))))
    assert "on its own" in err("a ! =x").message


def test_signs_in_stages_and_expressions_are_untouched():
    assert parse("x | sort -n").stages == (A.Sort((A.SortKey("n", True),)),)
    assert parse("x | where -a > 1").stages == (
        A.Where(A.Binary(">", A.Unary("-", A.Col("a")), A.Lit(1))),)
    assert parse("x | where a != -1").stages == (
        A.Where(A.Binary("!=", A.Col("a"), A.Lit(-1))),)
    assert parse("x | fields - a").stages == (A.Fields(("a",), True),)
    assert parse_expr("a - b") == A.Binary("-", A.Col("a"), A.Col("b"))


@pytest.mark.parametrize("text, position, sign", [
    ("-", 0, "-"), ("!", 0, "!"), ("  -  ", 2, "-"), ("a - b", 2, "-"), ("a ! b", 2, "!"),
    ("- bob", 0, "-"), ("! bob", 0, "!"), ("a -", 2, "-"), ("--", 1, "-"), ("!!", 1, "!"),
    ("-!", 1, "!"), ("(-)", 1, "-"), ("(a !)", 3, "!"), ("-| head", 0, "-"), ("a -\nb", 2, "-"),
    ("-\tb", 0, "-"), ("f in {{ - }}", 8, "-"), ("f in {{ a !}}", 10, "!"), ("not -", 4, "-"),
    ("a or - b", 5, "-"),
])
def test_a_sign_on_its_own_is_an_error_in_plain_words(text, position, sign):
    error = err(text)
    assert error.position == position
    assert error.message.startswith("`%s` on its own is not a search term" % sign)
    assert "`%sword` or `not word`" % sign in error.message
    assert "quotes" in error.message


@pytest.mark.parametrize("text, position, message", [
    ("!=x", 0, "expected a field name before `!=`"),
    ("(!=x)", 1, "expected a field name before `!=`"),
    ("a or !=x", 5, "expected a field name before `!=`"),
    ("-=5", 1, "expected a field name before `=`"),
    ("-:x", 1, "expected a field name before `:`"),
    ("->5", 1, "expected a field name before `>`"),
    ("-and", 1, "expected a term before `and`"),
    ("!or b", 1, "expected a term before `or`"),
    ("-9a=1", 1, "`9a` is not a valid field name"),
    ('-"a"=b', 1, "a quoted string cannot be a field name"),
    ("-`f`", 4, "expected an operator"),
    ("-..", 1, "no letter or digit"),
    ("-()", 2, "expected a term inside the parentheses"),
    ("-(a", 3, "expected `)` to close the `(` at character 1"),
    ("-{{ x }}", 1, "a subquery cannot stand alone"),
    ("-_index=main", 1, "`_index` chooses which indexes to search"),
    ("!_index=main a", 1, "it cannot be used under `or` or `not`"),
    ("-f=", 3, "expected a value after `=`"),
    ("-f in (", 7, "expected `)` to close the group opened at character 6"),
])
def test_errors_after_a_sign_point_at_the_term(text, position, message):
    error = err(text)
    assert (error.position, message in error.message) == (position, True), error.message


def test_signs_count_toward_the_nesting_limit():
    deep = flt("-" * MAX_NESTING + "a")
    for _ in range(MAX_NESTING):
        assert isinstance(deep, A.Not)
        deep = deep.child
    assert deep == B("a")
    for text in ["-" * (MAX_NESTING + 1) + "a", "!" * 5000 + "a", "-(" * 5000 + "a"]:
        assert "nested too deeply" in err(text).message


def test_text_that_starts_with_a_sign_is_written_so_that_it_reads_back_as_text():
    """A tree built by hand may hold unquoted text that starts with `-` or `!`."""
    for text in ["-bob", "!bob", "-1", "--x", "!a=b", "-a b", "!(a)"]:
        for query in (A.Query(B(text)), A.Query(A.And((B("a"), B(text)))),
                      A.Query(A.Not(B(text)))):
            written = format_query(query)
            assert "cidr`" in written
            assert parse(written) == query
    assert format_query(A.Query(B("-bob", True))) == '"-bob"'
    assert format_query(A.Query(T("f", "=", "-bob"))) == "f=-bob"
    assert format_query(A.Query(T("f", ":", "!bob"))) == "f:!bob"


# --------------------------------------------------------------------------- 2. field=$name


def test_dollar_name_as_a_value_is_the_let_binding():
    query = parse('let who = "bob"; userIdentity.userName=$who | count')
    assert query.lets == (A.Let("who", A.Lit("bob")),)
    assert query.filter == A.Term("userIdentity.userName", "=", A.Var("who"))
    assert format_query(query) == 'let who = "bob"; userIdentity.userName=$who | stats count()'


@pytest.mark.parametrize("text, expected", [
    ("f=$v", A.Term("f", "=", A.Var("v"))),
    ("f = $v", A.Term("f", "=", A.Var("v"))),
    ("f==$v", A.Term("f", "=", A.Var("v"))),
    ("f:$v", A.Term("f", ":", A.Var("v"))),
    ("f: $v", A.Term("f", ":", A.Var("v"))),
    ("f!=$v", A.Not(A.Term("f", "=", A.Var("v")))),
    ("f>$n", A.Term("f", ">", A.Var("n"))),
    ("f >= $n", A.Term("f", ">=", A.Var("n"))),
    ("f<$n", A.Term("f", "<", A.Var("n"))),
    ("f<=$n", A.Term("f", "<=", A.Var("n"))),
    ("$v", A.Term(None, ":", A.Var("v"))),
    ("a $v b", A.And((B("a"), A.Term(None, ":", A.Var("v")), B("b")))),
    ("f:($v x)", A.Or((A.Term("f", ":", A.Var("v")), T("f", ":", "x")))),
    ("f=(a, $v, $n)", A.Or((T("f", "=", "a"), A.Term("f", "=", A.Var("v")),
                            A.Term("f", "=", A.Var("n"))))),
    ("f in ($v, 2)", A.Or((A.Term("f", "=", A.Var("v")), T("f", "=", "2")))),
    ("not f=$v", A.Not(A.Term("f", "=", A.Var("v")))),
    ("-f=$v", A.Not(A.Term("f", "=", A.Var("v")))),
    ("!$v", A.Not(A.Term(None, ":", A.Var("v")))),
    ("(f=$v or g=$v) h:$_x1", A.And((A.Or((A.Term("f", "=", A.Var("v")),
                                           A.Term("g", "=", A.Var("v")))),
                                     A.Term("h", ":", A.Var("_x1"))))),
    ("`my field`=$v", A.Term("my field", "=", A.Var("v"))),
    ("**.arn:$v", A.Term("**.arn", ":", A.Var("v"))),
    ("_time>=$v", A.Term("_time", ">=", A.Var("v"))),
])
def test_every_value_position_takes_a_variable(text, expected):
    query = parse('let v = "bob"; let n = 5 * 2; let _x1 = lower("A"); ' + text)
    assert query.filter == expected
    assert parse(format_query(query)) == query


def test_variables_in_subqueries_lets_and_where():
    query = parse('let a = "x"; let t = {{ f=$a | fields g }}; g in $t | where h:$a and i == $a')
    inner = A.Query(A.Term("f", "=", A.Var("a")), (A.Fields(("g",)),))
    assert query.lets == (A.Let("a", A.Lit("x")), A.Let("t", A.Subquery(inner)))
    assert query.filter == A.InSet("g", A.TableVar("t"))
    assert query.stages == (A.Where(A.Binary(
        "and", A.Match(A.Term("h", ":", A.Var("a"))), A.Binary("==", A.Col("i"), A.Var("a")))),)
    assert round_trip('let a = 1; f in {{ g>$a }} | where h:($a b)') == \
        "let a = 1; f in {{ g>$a }} | where h:($a b)"
    # an expression on its own has no `let` to check against
    assert parse_expr("f:$x") == A.Match(A.Term("f", ":", A.Var("x")))
    assert parse_expr("f:($x y)") == A.Match(A.Or((A.Term("f", ":", A.Var("x")),
                                                   T("f", ":", "y"))))


@pytest.mark.parametrize("text, expected", [
    ('f="$who"', T("f", "=", "$who", True)),
    ("f='$who'", T("f", "=", "$who", True)),
    ('"$who"', B("$who", True)),
    ("f=cidr`$who`", T("f", "=", "$who")),
    ("f=$5", T("f", "=", "$5")),
    ("cost>$100", T("cost", ">", "$100")),
    ("f=$Recycle.Bin", T("f", "=", "$Recycle.Bin")),
    ("f=${who}", T("f", "=", "${who}")),
    ("f=svc-$who", T("f", "=", "svc-$who")),
    ("f=$who*", T("f", "=", "$who*")),
    ("f=$who-01", T("f", "=", "$who-01")),
    ("share=ADMIN$", T("share", "=", "ADMIN$")),
    ("f=$", T("f", "=", "$")),
    ("f=$$who", T("f", "=", "$$who")),
    ("host$", B("host$")),
    ("$5", B("$5")),
    ("a$who", B("a$who")),
])
def test_only_a_whole_unquoted_dollar_name_is_a_variable(text, expected):
    # the same with and without a binding of that name
    assert flt(text) == expected
    assert parse('let who = "bob"; ' + text).filter == expected


@pytest.mark.parametrize("text, position", [
    ("userIdentity.userName=$who | count", 22),
    ("f=$who", 2), ("f = $who", 4), ("f:$who", 2), ("f!=$who", 3), ("f>$who", 2), ("$who", 0),
    ("a $who", 2), ("f:(a $who)", 5), ("f in ($who, 2)", 6), ("-$who", 1), ("not f=$who", 6),
    ("f in {{ g=$who }}", 10), ("x | where f:$who", 12), ("let other = 1; f=$who", 17),
    ("let who = {{ f=$who }}; x", 15), ("let a = {{ f=$who }}; let who = 1; x", 13),
    ("let Who = 1; f=$who", 15), ("_index=$who a", 7),
])
def test_a_name_that_is_not_bound_is_an_error_that_names_it(text, position):
    error = err(text)
    assert error.position == position
    assert error.message.startswith("`$who` is not defined")
    assert "let who = ...;" in error.message
    assert '"$who"' in error.message and "quotes" in error.message


def test_a_table_binding_is_not_a_value():
    for text in ["let t = {{ a }}; f=$t", "let t = {{ a }}; $t",
                 'let t = lookuptable("x"); f:(a $t)', "let t = {{ a }}; let u = $t; f>$u"]:
        error = err(text)
        assert error.position == text.rindex("$")
        assert "is a table, not a single value" in error.message
        assert "`field in $" in error.message and "toscalar($" in error.message
    assert flt("let t = {{ a }}; f in $t") == A.InSet("f", A.TableVar("t"))


def test_an_index_name_is_text_so_a_variable_there_is_kept_as_written():
    """`_index` is not part of the filter and the executor resolves variables only there.
    Dashboard variables rely on reading the `$name` back from `indexes`."""
    query = parse('let idx = "main"; _index=$idx a')
    assert query.indexes == ("$idx",) and query.filter == B("a")
    assert round_trip('let idx = "main"; _index=($idx audit) a') == \
        'let idx = "main"; _index="$idx" _index=audit a'
    assert err("_index=$idx a").message.startswith("`$idx` is not defined")
    assert "is a table" in err("let idx = {{ a }}; _index=$idx").message


def test_a_variable_reads_like_the_value_it_stands_for():
    """Code that reads a term's value as written (`.text`, `.quoted`) sees `$name`."""
    value = parse('let who = "bob"; f=$who').filter.value
    assert value == A.Var("who")
    assert (value.text, value.quoted) == ("$who", False)
    assert not isinstance(value, A.Value)


@pytest.mark.parametrize("literal, expected", [
    ("bob", V("bob", True)),
    ("b*", V("b*", True)),
    ("198.51.100.0/24", V("198.51.100.0/24", True)),
    ("", V("", True)),
    ("a b", V("a b", True)),
    (5, V("5")),
    (-5, V("-5")),
    (2.5, V("2.5")),
    (10.0, V("10.0")),
    (True, V("true")),
    (False, V("false")),
])
def test_a_term_turns_a_resolved_literal_into_a_value(literal, expected):
    """What the executor does: it replaces the Var with a Lit and rebuilds the term."""
    term = A.Term("f", "=", A.Var("v"))
    resolved = dataclasses.replace(term, value=A.Lit(literal))
    assert resolved == A.Term("f", "=", expected)
    assert type(resolved.value) is A.Value and type(resolved.value.text) is str
    assert A.Term("f", ">", A.Lit(literal)).value == expected


def test_a_resolved_literal_that_cannot_be_a_filter_value_is_an_error():
    with pytest.raises(QueryError) as caught:
        A.Term("user", "=", A.Lit(None))
    assert "`user=` is null" in caught.value.message and "coalesce()" in caught.value.message
    with pytest.raises(QueryError) as caught:
        A.Term(None, ":", A.Lit(None))
    assert "a search term is null" in caught.value.message
    for bad in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(QueryError) as caught:
            A.Term("n", ">", A.Lit(bad))
        assert "not a finite number" in caught.value.message
    with pytest.raises(QueryError) as caught:
        A.Term("note", ":", A.Lit("--"))
    assert "no letter or digit" in caught.value.message and "`=`" in caught.value.message
    assert A.Term("note", "=", A.Lit("--")).value == V("--", True)
    with pytest.raises(QueryError) as caught:
        A.Term("f", "=", A.Lit(("a", "b")))
    assert "not a single value" in caught.value.message
    # a term built with a Value or a Var is left exactly as it is
    assert A.Term("f", "=", V("x")).value == V("x")
    assert A.Term("f", "=", A.Var("x")).value == A.Var("x")


def test_text_that_looks_like_a_variable_is_written_so_that_it_reads_back_as_text():
    for query in (A.Query(T("f", "=", "$who")), A.Query(B("$who")),
                  A.Query(A.And((B("a"), T("f", ":", "$who")))),
                  A.Query(T("f", "=", "$who"), (), (), (A.Let("who", A.Lit(1)),)),
                  A.Query(A.MatchAll(), (A.Where(A.Match(T("f", ":", "$who"))),)),
                  A.Query(A.MatchAll(), (), ("$idx", "main"))):
        written = format_query(query)
        assert parse(written) == query, written
    assert format_query(A.Query(T("f", "=", "$who"))) == "f=cidr`$who`"
    assert format_query(A.Query(T("f", "=", "$who", True))) == 'f="$who"'
    assert format_query(A.Query(T("f", "=", "$5"))) == "f=$5"
    assert format_query(A.Query(A.Term("f", "=", A.Var("who")))) == "f=$who"
    assert format_query(A.Query(A.Term(None, ":", A.Var("who")))) == "$who"


# --------------------------------------------------------------------------- 3. _time>-1h


@pytest.mark.parametrize("text, value", [
    ("_time>-1h", "-1h"),
    ("_time>=-15m", "-15m"),
    ("_time<now", "now"),
    ("_time<=NOW", "NOW"),
    ("_time > -1h", "-1h"),
    ("_time>\"-1h\"", "-1h"),
    ("_time>'now'", "now"),
    ("_time>+5m", "+5m"),
    ("_time>@start", "@start"),
    ("_time<@end-1h", "@end-1h"),
    ("_time>now-1h", "now-1h"),
    ("_time>-7d", "-7d"),
    ("_time>-30s", "-30s"),
    ("_time>-2w", "-2w"),
    ("_time>-500ms", "-500ms"),
    ("_ingest_time>-1h", "-1h"),
    ("_ingest_time<now", "now"),
    ("`_time`>-1h", "-1h"),
    # not a relative time, and not a time either: it would be compared as text
    ("_time>=2026-12-20", "2026-12-20"),
    ("_time>1797757200", "1797757200"),
    ("_time<2026-12-20T09:00", "2026-12-20T09:00"),
    ("_time>yesterday", "yesterday"),
    ("_time>=2026-12-20*", "2026-12-20*"),
    ("_time>1h", "1h"),
    # a relative time is wrong with the other operators too
    ("_time=now", "now"),
    ("_time=-1h", "-1h"),
    ("_time:-1h", "-1h"),
    ("_time!=-15m", "-15m"),
    ("_time=(2026-12-20T09:00:00.000Z now)", "now"),
    # wherever the term stands
    ("a (b or _time>-1h)", "-1h"),
    ("not _time>-1h", "-1h"),
    ("-_time>-1h", "-1h"),
    ("f in {{ _time>-1h | fields f }}", "-1h"),
    ("let t = {{ _time<now }}; f in $t", "now"),
    ("x | where _time:now", "now"),
])
def test_a_time_field_is_compared_with_a_time_or_refused(text, value):
    error = err(text)
    quote = text[text.index(value) - 1]
    assert error.position == text.index(value) - (1 if quote in "\"'" else 0)
    field = "_ingest_time" if "_ingest_time" in text else "_time"
    assert error.message.startswith(
        "`%s` takes a full RFC 3339 time such as 2026-12-20T09:00:00Z, not `%s`" % (field, value))
    assert "set the time range of the request instead (`start` and `end`)" in error.message


@pytest.mark.parametrize("text, expected", [
    ("_time>=2026-12-20T09:00:00Z", T("_time", ">=", "2026-12-20T09:00:00Z")),
    ("_time<2026-12-21T00:00:00+05:30", T("_time", "<", "2026-12-21T00:00:00+05:30")),
    ("_time>2026-12-20T09:07:45.123Z", T("_time", ">", "2026-12-20T09:07:45.123Z")),
    ("_time<=2026-12-20t09:00:00z", T("_time", "<=", "2026-12-20t09:00:00z")),
    ('_time>="2026-12-20 09:00:00"', T("_time", ">=", "2026-12-20 09:00:00", True)),
    ("_time >= 2026-12-20T09:00:00-08:00", T("_time", ">=", "2026-12-20T09:00:00-08:00")),
    ("_ingest_time<2026-12-20T09:00:00Z", T("_ingest_time", "<", "2026-12-20T09:00:00Z")),
    ("_time>=2026-12-20T09:00:00Z _time<2026-12-20T09:05:00Z", A.And((
        T("_time", ">=", "2026-12-20T09:00:00Z"), T("_time", "<", "2026-12-20T09:05:00Z")))),
    # `=` and `:` still compare text, as the time page says
    ("_time=2026-12-20T09:07:45.000Z", T("_time", "=", "2026-12-20T09:07:45.000Z")),
    ("_time=2026-12-20*", T("_time", "=", "2026-12-20*")),
    ("_time:2026", T("_time", ":", "2026")),
    ("_time:*", A.Exists("_time")),
    ("_time!=2026-12-20T09:07:45.000Z", A.Not(T("_time", "=", "2026-12-20T09:07:45.000Z"))),
    # other fields are not times
    ("time>-1h", T("time", ">", "-1h")),
    ("mtime<now", T("mtime", "<", "now")),
    ("x._time>-1h", T("x._time", ">", "-1h")),
    ("@timestamp>-1h", T("@timestamp", ">", "-1h")),
    ("delta>-1", T("delta", ">", "-1")),
    ("when=now", T("when", "=", "now")),
    # bare words
    ("now", B("now")),
    ("_time", B("_time")),
])
def test_times_and_other_fields_still_parse(text, expected):
    assert flt(text) == expected
    assert parse(format_query(parse(text))) == parse(text)


def test_relative_times_are_still_read_where_they_belong():
    sub = flt("f in {{ earliest=-1h latest=@end x }}").table
    assert (sub.earliest, sub.latest) == ("-1h", "@end")
    assert parse("x | where _time > now() - 60").stages == (A.Where(A.Binary(
        ">", A.Col("_time"), A.Binary("-", A.Call("now", ()), A.Lit(60)))),)
    assert parse("x | timechart span=1h count()").stages[0].span_seconds == 3600


def test_a_variable_on_a_time_field_is_checked_when_it_is_resolved():
    query = parse('let since = "2026-12-20T09:00:00Z"; _time>=$since')
    assert query.filter == A.Term("_time", ">=", A.Var("since"))
    assert dataclasses.replace(query.filter, value=A.Lit("2026-12-20T09:00:00Z")) == \
        T("_time", ">=", "2026-12-20T09:00:00Z", True)
    for bad in (1797757200, "-1h", "now", "2026-12-20", 1797757200.5):
        with pytest.raises(QueryError) as caught:
            dataclasses.replace(query.filter, value=A.Lit(bad))
        assert "RFC 3339" in caught.value.message and "`start` and `end`" in caught.value.message
    # a tree built by hand with a Value is not the parser's business
    assert A.Term("_time", ">", V("-1h")).value == V("-1h")


def test_time_value_problem():
    problem = A.time_value_problem
    assert problem("_time", ">", "2026-12-20T09:00:00Z") is None
    assert problem("_time", "=", "anything") is None
    assert problem("f", ">", "-1h") is None and problem(None, ":", "now") is None
    assert problem("_time", ">", "-1h") == problem("_time", "=", "-1h") == (
        "`_time` takes a full RFC 3339 time such as 2026-12-20T09:00:00Z, not `-1h`; for a "
        "relative time such as -1h or now, set the time range of the request instead "
        "(`start` and `end`)")
    assert "x" * 32 + "..." in problem("_time", "<", "x" * 500)
    assert A.TIME_FIELDS == ("_time", "_ingest_time")


# --------------------------------------------------------------------------- 4. field in word


@pytest.mark.parametrize("text, words", [
    ("sourceIPAddress in threat_ips", ("sourceIPAddress", "in", "threat_ips")),
    ("logged in successfully", ("logged", "in", "successfully")),
    ("user.name in admins", ("user.name", "in", "admins")),
    ("f IN x", ("f", "IN", "x")),
])
def test_in_before_a_bare_word_is_still_three_words(text, words):
    assert flt(text) == A.And(tuple(B(word) for word in words))


def test_the_two_real_forms_of_in():
    assert flt("sourceIPAddress in (198.51.100.7, 203.0.113.9)") == A.Or((
        T("sourceIPAddress", "=", "198.51.100.7"), T("sourceIPAddress", "=", "203.0.113.9")))
    assert flt('sourceIPAddress in lookuptable("threat_ips")') == \
        A.InSet("sourceIPAddress", A.LookupTable("threat_ips"))


# --------------------------------------------------------------------------- through the executor

NAMES = ["bob", "alice", "bob", "carol", "bob-smith", "Bob"]
NOW = 1797757800  # 2026-12-20T09:10:00Z


@pytest.fixture(scope="module")
def run():
    """Run a query text on six events and return its rows, or the ids of its events."""
    fake = pytest.importorskip("trailgrep.engine.fake")
    execute = pytest.importorskip("trailgrep.query.execute").execute
    engine = fake.FakeEngine()
    engine.add("main", [{
        "_time": "2026-12-20T09:%02d:00.000Z" % number, "_type": "aws:cloudtrail",
        "_id": "e%d" % number, "userIdentity": {"userName": name}, "n": number,
        "note": "login by %s ok" % name, "sourceIPAddress": "198.51.100.%d" % (number + 1),
    } for number, name in enumerate(NAMES)])
    lookups = {"threat_ips": [{"ip": "198.51.100.2"}, {"ip": "198.51.100.4"}]}

    def run_text(text):
        result = execute(parse(text), engine, None, None, limit=100, lookups=lookups, now=NOW)
        if result.rows is not None:
            return result.rows
        return sorted(event["_id"] for event in result.events)

    return run_text


def test_exclusion_through_the_executor(run):
    assert run("* | count") == [[6]]
    assert run("bob | count") == [[4]]
    assert run("-bob | count") == run("!bob | count") == run("not bob | count") == [[2]]
    assert run("-bob") == ["e1", "e3"]
    assert run("bob -smith") == ["e0", "e2", "e5"]
    assert run("bob !smith -n=5") == ["e0", "e2"]
    assert run("-userIdentity.userName=bob | count") == [[4]]
    assert run("-(alice or carol) | count") == [[4]]
    assert run('-"login by bob" | count') == [[2]]
    assert run("userIdentity.userName=alice or -n>1") == ["e0", "e1"]
    # in quotes the sign is text, and the tokenizer drops it as it always did
    assert run('"-bob" | count') == [[4]]
    # after an operator the sign is part of the value
    assert run("n>-1 | count") == [[6]] and run("n=-1 | count") == [[0]]


def test_a_variable_through_the_executor(run):
    assert run('let who = "bob"; userIdentity.userName=$who | count') == [[2]]
    assert run('let who = "bob"; userIdentity.userName=$who') == ["e0", "e2"]
    assert run('let who = "bob"; * | where userIdentity.userName = $who | count') == [[2]]
    assert run('let who = "bob"; userIdentity.userName:$who | count') == [[4]]
    assert run('let who = "bob"; $who | count') == [[4]]
    assert run('let who = "bob"; -$who | count') == [[2]]
    assert run('let who = "bob"; userIdentity.userName!=$who | count') == [[4]]
    assert run('let who = "bob"; let other = "carol"; '
               'userIdentity.userName in ($who, $other) | count') == [[3]]
    assert run('let who = "bob"; * | where userIdentity.userName:$who | count') == [[4]]
    assert run('let who = "bob"; n in {{ userIdentity.userName=$who | fields n }} | count') \
        == [[2]]
    # a number, and a value the executor has to compute
    assert run("let lim = 1 + 1; n>$lim") == ["e3", "e4", "e5"]
    assert run("let lim = 2.5; n>=$lim | count") == [[3]]
    assert run("let lim = 3; n=$lim") == ["e3"]
    assert run('let who = lower("BOB"); userIdentity.userName=$who | count') == [[2]]
    assert run("let top = toscalar({{ * | stats count() as c by userIdentity.userName "
               "| sort -c | head 1 | fields userIdentity.userName }}); "
               "userIdentity.userName=$top | count") == [[2]]
    # a string is taken literally: no wildcard, no network
    assert run('let who = "b*"; userIdentity.userName=$who | count') == [[0]]
    assert run("userIdentity.userName=b* | count") == [[3]]
    assert run('let net = "198.51.100.0/30"; sourceIPAddress=$net | count') == [[0]]
    assert run("sourceIPAddress=198.51.100.0/30 | count") == [[3]]


def test_a_variable_with_no_usable_value_is_an_error_when_the_query_runs(run):
    with pytest.raises(QueryError) as caught:
        run("let none = toscalar({{ nosuchword | fields n }}); userIdentity.userName=$none")
    assert "`userIdentity.userName=` is null" in caught.value.message
    with pytest.raises(QueryError) as caught:
        run('let dashes = "--"; note:$dashes')
    assert "no letter or digit" in caught.value.message
    with pytest.raises(QueryError) as caught:
        run("userIdentity.userName=$who | count")
    assert caught.value.message.startswith("`$who` is not defined")


def test_an_unresolved_variable_never_reaches_the_matcher_or_the_engine_as_text():
    predicate = pytest.importorskip("trailgrep.query.predicate")
    enginefilter = pytest.importorskip("trailgrep.query.enginefilter")
    node = parse('let who = "bob"; userIdentity.userName=$who').filter
    with pytest.raises(QueryError):
        predicate.compile_predicate(node)
    with pytest.raises(QueryError):
        enginefilter.compile_engine_filter(node)


def test_time_comparisons_through_the_executor(run):
    assert run("_time>=2026-12-20T09:03:00Z | count") == [[3]]
    assert run('let since = "2026-12-20T09:03:00Z"; _time>=$since | count') == [[3]]
    assert run('let since = "2026-12-20T10:03:00+01:00"; _time<$since') == ["e0", "e1", "e2"]
    with pytest.raises(QueryError) as caught:
        run("let since = now() - 60; _time>=$since | count")
    assert "`start` and `end`" in caught.value.message
    assert "not `%d`" % (NOW - 60) in caught.value.message
    for text in ("_time>-1h | count", "_time>=-15m | count", "_time<now | count"):
        with pytest.raises(QueryError) as caught:
            run(text)
        assert "`start` and `end`" in caught.value.message


def test_in_before_a_bare_word_through_the_executor(run):
    assert run("sourceIPAddress in threat_ips | count") == [[0]]
    assert run('sourceIPAddress in lookuptable("threat_ips") | count') == [[2]]
    assert run("sourceIPAddress in (198.51.100.2, 198.51.100.4) | count") == [[2]]
    assert run("login in ok | count") == [[0]]
    assert run("login by ok | count") == [[6]]
