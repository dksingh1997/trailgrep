"""Expressions: literals, precedence, functions and their aliases, filter terms in `where`."""

import pytest

from trailgrep.query import ast as A
from trailgrep.query.errors import QueryError
from trailgrep.query.parser import FUNCTION_ALIASES, KNOWN_FUNCTIONS, parse, parse_expr


def C(name):
    return A.Col(name)


def L(value):
    return A.Lit(value)


def Bin(op, left, right):
    return A.Binary(op, left, right)


def err(text):
    with pytest.raises(QueryError) as caught:
        parse_expr(text)
    return caught.value


def where(text):
    stages = parse("| where " + text).stages
    assert len(stages) == 1
    return stages[0].expr


a, b, c, d = C("a"), C("b"), C("c"), C("d")

# --------------------------------------------------------------------------- literals and names


@pytest.mark.parametrize("text, expected", [
    ("5", L(5)), ("0", L(0)), ("3.5", L(3.5)), (".5", L(0.5)), ("1e3", L(1000.0)),
    ("-5", L(-5)), ("- 5", L(-5)), ("-2.5", L(-2.5)), ("--5", A.Unary("-", L(-5))),
    ("-(5)", A.Unary("-", L(5))), ("-a", A.Unary("-", a)), ("--a", A.Unary("-", A.Unary("-", a))),
    ('"text"', L("text")), ("'text'", L("text")), ('""', L("")),
    ('"say \\"hi\\""', L('say "hi"')), ("'it\\'s'", L("it's")), ('"a\\\\b"', L("a\\b")),
    ('"tab\\tnew\\nline"', L("tab\tnew\nline")), ('"\\u0041"', L("A")),
    # a string is often a regex, so unknown escapes keep their backslash
    ('"\\d+\\.\\d+"', L("\\d+\\.\\d+")), ('"a\\*b"', L("a\\*b")), ('"a\\/b"', L("a\\/b")),
    ('r"\\d+"', L("\\d+")), ('r#"a"b"#', L('a"b')),
    ("true", L(True)), ("false", L(False)), ("null", L(None)),
    ("TRUE", L(True)), ("False", L(False)), ("NULL", L(None)),
    # columns
    ("status", C("status")), ("userIdentity.arn", C("userIdentity.arn")), ("a.b.c.d", C("a.b.c.d")),
    ("_time", C("_time")), ("@timestamp", C("@timestamp")), ("%custom.tag", C("%custom.tag")),
    ("a.0.b", C("a.0.b")), ("`odd name`", C("odd name")), ("`a-b`.c", C("a-b.c")),
    ("`true`", C("true")), ("`and`", C("and")), ("`5`", C("5")), ("`tick\\`s`", C("tick`s")),
    ("%ingest.source_type", C("_type")), ("len", C("len")), ("truex", C("truex")),
    ("nullable", C("nullable")), ("android", C("android")),
    # variables
    ("$limit", A.Var("limit")), ("$a + 1", Bin("+", A.Var("a"), L(1))),
    ("$_x9", A.Var("_x9")),
])
def test_literals_and_names(text, expected):
    result = parse_expr(text)
    assert result == expected
    assert repr(result) == repr(expected)


def test_number_types_are_kept():
    assert type(parse_expr("5").value) is int
    assert type(parse_expr("5.0").value) is float
    assert type(parse_expr("-5").value) is int
    assert type(parse_expr("true").value) is bool
    assert parse_expr("12345678901234567890123").value == 12345678901234567890123


def test_a_whole_number_has_the_limit_of_a_float():
    """A number written with digits only stays whole, and is too large where one
    written with an exponent is: above the largest float. It is the same on every
    Python: 3.11 and later raise a ValueError of their own past 4,300 digits."""
    largest = "1" + "0" * 308
    assert parse_expr(largest).value == 10 ** 308
    assert type(parse_expr(largest).value) is int
    assert parse_expr("0" * 6000 + "7").value == 7          # zeros in front do not count
    assert parse_expr("0" * 6000).value == 0
    for text in ("2" + "0" * 308, "1" + "0" * 309, "1" + "0" * 5000, "9" * 100000):
        error = err(text)
        assert error.position == 0 and "is too large" in error.message
        assert len(error.message) < 100                    # not the whole number again
        assert err("a > " + text).position == 4
    assert err("1" + "0" * 5000 + ".5").message == (
        "the number `100000000000000000000000...`, 5003 characters long, is too large")


@pytest.mark.parametrize("text", [
    "| stats percentile(f, %s)", "| stats percentile(%s, f)", "| percentile %s, f",
    "| percentile f, %s", "| where n > %s", "| eval m = n + %s", "| head %s",
    "| limit %s", "f=%s", "f>%s", "| timechart span=%ss count()",
])
def test_a_very_long_number_is_a_query_error_wherever_it_is_written(text):
    """Nothing but a QueryError leaves the parser for a number of 400 or 5,000 digits:
    not the OverflowError of a float, nor the ValueError newer Pythons raise."""
    for digits in (400, 5000):
        try:
            parse(text % ("1" + "0" * digits))
        except QueryError as error:
            assert len(error.message) < 400


def test_a_span_longer_than_any_time_is_a_query_error():
    for number in ("1000000000", "9" * 30, "1" + "0" * 5000):
        with pytest.raises(QueryError) as caught:
            parse("| timechart span=%sd count()" % number)
        assert caught.value.message.startswith("`span`: the duration ")
        assert caught.value.message.endswith("is too long: the longest is 999999999 days")
        assert caught.value.position == len("| timechart span=")
    assert parse("| timechart span=999999999d count()").stages[0].span_seconds == (
        999999999 * 86400)


# --------------------------------------------------------------------------- operators


@pytest.mark.parametrize("op", ["+", "-", "*", "/", "%", "!=", "<", "<=", ">", ">="])
def test_binary_operator(op):
    assert parse_expr("a %s b" % op) == Bin(op, a, b)
    assert parse_expr("a%sb" % op) == Bin(op, a, b)


def test_both_equals_signs_mean_equality():
    assert parse_expr("a == b") == Bin("==", a, b)
    assert parse_expr("a = b") == Bin("==", a, b)
    assert parse_expr("a=b") == Bin("==", a, b)
    assert parse_expr("a==1 and b=2") == Bin("and", Bin("==", a, L(1)), Bin("==", b, L(2)))


@pytest.mark.parametrize("text, expected", [
    # * / % bind tighter than + -
    ("a + b * c", Bin("+", a, Bin("*", b, c))),
    ("a * b + c", Bin("+", Bin("*", a, b), c)),
    ("a - b / c", Bin("-", a, Bin("/", b, c))),
    ("a % b + c", Bin("+", Bin("%", a, b), c)),
    # + - bind tighter than comparisons
    ("a + b > c - d", Bin(">", Bin("+", a, b), Bin("-", c, d))),
    ("a * 2 == b", Bin("==", Bin("*", a, L(2)), b)),
    ("a <= b + 1", Bin("<=", a, Bin("+", b, L(1)))),
    # comparisons bind tighter than and, and tighter than or
    ("a > 1 and b < 2", Bin("and", Bin(">", a, L(1)), Bin("<", b, L(2)))),
    ("a or b and c", Bin("or", a, Bin("and", b, c))),
    ("a and b or c", Bin("or", Bin("and", a, b), c)),
    ("a or b and c or d", Bin("or", Bin("or", a, Bin("and", b, c)), d)),
    ("a == 1 or b == 2 and c == 3", Bin("or", Bin("==", a, L(1)),
                                        Bin("and", Bin("==", b, L(2)), Bin("==", c, L(3))))),
    # left-associative
    ("a - b - c", Bin("-", Bin("-", a, b), c)),
    ("a / b / c", Bin("/", Bin("/", a, b), c)),
    ("a / b * c % d", Bin("%", Bin("*", Bin("/", a, b), c), d)),
    ("a + b - c + d", Bin("+", Bin("-", Bin("+", a, b), c), d)),
    ("a and b and c", Bin("and", Bin("and", a, b), c)),
    ("a or b or c", Bin("or", Bin("or", a, b), c)),
    ("a < b < c", Bin("<", Bin("<", a, b), c)),
    ("a == b != c", Bin("!=", Bin("==", a, b), c)),
    # parentheses
    ("(a + b) * c", Bin("*", Bin("+", a, b), c)),
    ("a * (b + c)", Bin("*", a, Bin("+", b, c))),
    ("a - (b - c)", Bin("-", a, Bin("-", b, c))),
    ("(a or b) and c", Bin("and", Bin("or", a, b), c)),
    ("((a))", a),
    ("(a) + (b)", Bin("+", a, b)),
    # unary minus binds tightest
    ("-a * b", Bin("*", A.Unary("-", a), b)),
    ("a * -b", Bin("*", a, A.Unary("-", b))),
    ("-a + b", Bin("+", A.Unary("-", a), b)),
    ("a - -b", Bin("-", a, A.Unary("-", b))),
    ("a - -5", Bin("-", a, L(-5))),
    ("a -5", Bin("-", a, L(5))),
    ("a-5", Bin("-", a, L(5))),
    ("-5 * 2", Bin("*", L(-5), L(2))),
    ("-(a + b)", A.Unary("-", Bin("+", a, b))),
    ("-len(a)", A.Unary("-", A.Call("len", (a,)))),
    # not sits between comparisons and `and`
    ("not a", A.Unary("not", a)),
    ("NOT a", A.Unary("not", a)),
    ("not not a", A.Unary("not", A.Unary("not", a))),
    ("not a > 5", A.Unary("not", Bin(">", a, L(5)))),
    ("not a and b", Bin("and", A.Unary("not", a), b)),
    ("a and not b", Bin("and", a, A.Unary("not", b))),
    ("not a or not b", Bin("or", A.Unary("not", a), A.Unary("not", b))),
    ("not (a or b)", A.Unary("not", Bin("or", a, b))),
    ("not a == b and c", Bin("and", A.Unary("not", Bin("==", a, b)), c)),
    ("(not a) == b", Bin("==", A.Unary("not", a), b)),
    ("a AND b OR NOT c", Bin("or", Bin("and", a, b), A.Unary("not", c))),
    # a slash is a regex only where a value is expected
    ("a / b", Bin("/", a, b)),
    ("a / b / c", Bin("/", Bin("/", a, b), c)),
    ("(a) / 2 / b", Bin("/", Bin("/", a, L(2)), b)),
    ("len(a) / 2", Bin("/", A.Call("len", (a,)), L(2))),
    ("a / /x/", Bin("/", a, A.Regex("x"))),
    # % is a column prefix only where a value is expected
    ("a % b", Bin("%", a, b)),
    ("a %b", Bin("%", a, b)),
    ("a % %b", Bin("%", a, C("%b"))),
    ("%a % 2", Bin("%", C("%a"), L(2))),
    ("100 * n / $total", Bin("/", Bin("*", L(100), C("n")), A.Var("total"))),
])
def test_precedence_and_associativity(text, expected):
    assert parse_expr(text) == expected


# --------------------------------------------------------------------------- functions


def test_known_functions_are_exactly_the_spec_list():
    assert KNOWN_FUNCTIONS == frozenset("""
        if coalesce isnull lower upper len concat contains startswith endswith match extract
        replace replace_first tonumber tostring round abs floor ceil cidrmatch now in case
        split substr trim urlencode urldecode base64_decode sha256 md5 entropy json_extract
        mvcount mvjoin mvindex is_private_ip strftime time_bucket to_epoch""".split())
    assert len(KNOWN_FUNCTIONS) == 41
    assert "toscalar" not in KNOWN_FUNCTIONS


@pytest.mark.parametrize("text, expected", [
    ("if(a > 1, 'x', 'y')", A.Call("if", (Bin(">", a, L(1)), L("x"), L("y")))),
    ("coalesce(a, b, 'none')", A.Call("coalesce", (a, b, L("none")))),
    ("coalesce(a)", A.Call("coalesce", (a,))),
    ("isnull(a)", A.Call("isnull", (a,))),
    ("lower(a)", A.Call("lower", (a,))),
    ("upper(a)", A.Call("upper", (a,))),
    ("len(a)", A.Call("len", (a,))),
    ("concat(a, '-', b)", A.Call("concat", (a, L("-"), b))),
    ("contains(a, 'x')", A.Call("contains", (a, L("x")))),
    ("startswith(a, 'x')", A.Call("startswith", (a, L("x")))),
    ("endswith(a, 'x')", A.Call("endswith", (a, L("x")))),
    ("match(a, '^x')", A.Call("match", (a, L("^x")))),
    ("match(a, /^x/i)", A.Call("match", (a, A.Regex("^x", "i")))),
    ("extract(a, 'id=(\\d+)')", A.Call("extract", (a, L("id=(\\d+)")))),
    ("extract(a, /id=(\\d+)/, 1)", A.Call("extract", (a, A.Regex("id=(\\d+)"), L(1)))),
    ("replace(a, /\\s+/, ' ')", A.Call("replace", (a, A.Regex("\\s+"), L(" ")))),
    ("replace_first(a, 'x', 'y')", A.Call("replace_first", (a, L("x"), L("y")))),
    ("tonumber(a)", A.Call("tonumber", (a,))),
    ("tostring(a)", A.Call("tostring", (a,))),
    ("round(a)", A.Call("round", (a,))),
    ("round(a, 2)", A.Call("round", (a, L(2)))),
    ("abs(a)", A.Call("abs", (a,))),
    ("floor(a)", A.Call("floor", (a,))),
    ("ceil(a)", A.Call("ceil", (a,))),
    ("cidrmatch('10.0.0.0/8', ip)", A.Call("cidrmatch", (L("10.0.0.0/8"), C("ip")))),
    ("now()", A.Call("now", ())),
    ("now( )", A.Call("now", ())),
    ("in(a, 1, 2, 3)", A.Call("in", (a, L(1), L(2), L(3)))),
    ("case(a > 1, 'x', a > 0, 'y', 'z')", A.Call("case", (
        Bin(">", a, L(1)), L("x"), Bin(">", a, L(0)), L("y"), L("z")))),
    ("split(a, ',')", A.Call("split", (a, L(",")))),
    ("substr(a, 0)", A.Call("substr", (a, L(0)))),
    ("substr(a, 0, 5)", A.Call("substr", (a, L(0), L(5)))),
    ("trim(a)", A.Call("trim", (a,))),
    ("urlencode(a)", A.Call("urlencode", (a,))),
    ("urldecode(a)", A.Call("urldecode", (a,))),
    ("base64_decode(a)", A.Call("base64_decode", (a,))),
    ("sha256(a)", A.Call("sha256", (a,))),
    ("md5(a)", A.Call("md5", (a,))),
    ("entropy(a)", A.Call("entropy", (a,))),
    ("json_extract(a, 'x.y')", A.Call("json_extract", (a, L("x.y")))),
    ("mvcount(a)", A.Call("mvcount", (a,))),
    ("mvjoin(a, ',')", A.Call("mvjoin", (a, L(",")))),
    ("mvindex(a, 0)", A.Call("mvindex", (a, L(0)))),
    ("is_private_ip(a)", A.Call("is_private_ip", (a,))),
    ("strftime(_time, '%Y-%m-%d')", A.Call("strftime", (C("_time"), L("%Y-%m-%d")))),
    ("time_bucket(_time, '5m')", A.Call("time_bucket", (C("_time"), L("5m")))),
    ("to_epoch(_time)", A.Call("to_epoch", (C("_time"),))),
    # names are case-insensitive and may be followed by a space
    ("LEN(a)", A.Call("len", (a,))),
    ("If(a, b, c)", A.Call("if", (a, b, c))),
    ("len (a)", A.Call("len", (a,))),
    # nesting
    ("lower(trim(concat(a, b)))", A.Call("lower", (A.Call("trim", (A.Call("concat", (a, b)),)),))),
    ("len(a) + len(b) > 10", Bin(">", Bin("+", A.Call("len", (a,)), A.Call("len", (b,))), L(10))),
    ("if(not isnull(a) and b > 1, a, null)", A.Call("if", (
        Bin("and", A.Unary("not", A.Call("isnull", (a,))), Bin(">", b, L(1))), a, L(None)))),
])
def test_function_calls(text, expected):
    assert parse_expr(text) == expected


@pytest.mark.parametrize("written, canonical, args", [
    ("math.abs", "abs", "a"),
    ("math.ceil", "ceil", "a"),
    ("math.floor", "floor", "a"),
    ("math.round", "round", "a, 2"),
    ("num.parse", "tonumber", "a"),
    ("num.to_str", "tostring", "a"),
    ("regex.is_match", "match", "a, /x/"),
    ("regex.extract", "extract", "a, /(x)/, 1"),
    ("regex.replace", "replace_first", "a, /x/, 'y'"),
    ("regex.replace_all", "replace", "a, /x/, 'y'"),
    ("str.concat", "concat", "a, b"),
    ("str.uriencode", "urlencode", "a"),
    ("arr.join", "mvjoin", "a, ','"),
])
def test_dotted_function_aliases(written, canonical, args):
    expected = parse_expr("%s(%s)" % (canonical, args))
    assert expected.name == canonical
    assert parse_expr("%s(%s)" % (written, args)) == expected
    assert parse_expr("%s(%s)" % (written.upper(), args)) == expected
    assert FUNCTION_ALIASES[written] == canonical


def test_alias_table_is_exactly_the_spec_list():
    assert sorted(FUNCTION_ALIASES) == sorted([
        "math.abs", "math.ceil", "math.floor", "math.round", "num.parse", "num.to_str",
        "regex.is_match", "regex.extract", "regex.replace", "regex.replace_all", "str.concat",
        "str.uriencode", "arr.join"])
    assert set(FUNCTION_ALIASES.values()) <= KNOWN_FUNCTIONS


@pytest.mark.parametrize("text, expected", [
    ("/abc/", A.Regex("abc")),
    ("/a\\/b/", A.Regex("a/b")),
    ("/^\\d+\\.\\d+$/", A.Regex("^\\d+\\.\\d+$")),
    ("/x/i", A.Regex("x", "i")),
    ("/x/smix", A.Regex("x", "imsx")),
    ("//", A.Regex("")),
    ("/a b/", A.Regex("a b")),
    ("/(?<user>\\w+)@/", A.Regex("(?<user>\\w+)@")),
    ("match(a, /x/) or match(b, /y\\/z/m)", Bin(
        "or", A.Call("match", (a, A.Regex("x"))), A.Call("match", (b, A.Regex("y/z", "m"))))),
])
def test_regex_literals(text, expected):
    assert parse_expr(text) == expected


def test_toscalar_is_its_own_node():
    assert parse_expr("toscalar($t)") == A.ToScalar(A.TableVar("t"))
    assert parse_expr("toscalar($t, 'col')") == A.ToScalar(A.TableVar("t"), "col")
    assert parse_expr("toscalar($t, col.name)") == A.ToScalar(A.TableVar("t"), "col.name")
    assert parse_expr('toscalar(lookuptable("limits", "max"))') == A.ToScalar(
        A.LookupTable("limits", "max"))
    assert parse_expr("TOSCALAR({{ a=b | count }}) * 2") == Bin(
        "*", A.ToScalar(A.Subquery(parse("a=b | count"))), L(2))
    nested = parse_expr("toscalar({{ x | where n > toscalar({{ y | count }}) }})")
    assert nested.table.query.stages[0].expr.right == A.ToScalar(A.Subquery(parse("y | count")))


# --------------------------------------------------------------------------- filter terms in where


def Tm(field, text, quoted=False):
    return A.Term(field, ":", A.Value(text, quoted))


@pytest.mark.parametrize("text, expected", [
    ("emp.email:*", A.Match(A.Exists("emp.email"))),
    ("not b.eventName:*", A.Unary("not", A.Match(A.Exists("b.eventName")))),
    ("status>=500 and method:(POST PUT)", Bin(
        "and", Bin(">=", C("status"), L(500)),
        A.Match(A.Or((Tm("method", "POST"), Tm("method", "PUT")))))),
    ("n > 5", Bin(">", C("n"), L(5))),
    ("userAgent:aws-cli", A.Match(Tm("userAgent", "aws-cli"))),
    ("userAgent:\"aws cli\"", A.Match(Tm("userAgent", "aws cli", True))),
    ("userAgent: curl", A.Match(Tm("userAgent", "curl"))),
    ("path:a/b*c and n > 1", Bin("and", A.Match(Tm("path", "a/b*c")), Bin(">", C("n"), L(1)))),
    ("a:x or b:y", Bin("or", A.Match(Tm("a", "x")), A.Match(Tm("b", "y")))),
    ("(a:x) and (b:(y, z))", Bin("and", A.Match(Tm("a", "x")),
                                A.Match(A.Or((Tm("b", "y"), Tm("b", "z")))))),
    ("`odd name`:x", A.Match(Tm("odd name", "x"))),
    ("`**.arn`:alice", A.Match(Tm("**.arn", "alice"))),
    ("ip:cidr`10.0.0.0/8`", A.Match(Tm("ip", "10.0.0.0/8"))),
    ("if(a:x, 1, 2)", A.Call("if", (A.Match(Tm("a", "x")), L(1), L(2)))),
    ("if(a:(x y), b:z, c:*)", A.Call("if", (
        A.Match(A.Or((Tm("a", "x"), Tm("a", "y")))), A.Match(Tm("b", "z")), A.Match(A.Exists("c"))))),
    ("a:b:c", A.Match(Tm("a", "b:c"))),
    ("a:x=1", A.Match(Tm("a", "x=1"))),
    # without a colon the usual expression rules apply
    ("a = x", Bin("==", a, C("x"))),
    ("a != 'x'", Bin("!=", a, L("x"))),
    ("a - b", Bin("-", a, b)),
])
def test_filter_terms_inside_where(text, expected):
    assert where(text) == expected
    assert parse_expr(text) == expected


def test_where_term_values_end_at_commas_and_semicolons():
    query = parse("let ok = status:200; * | where $ok")
    assert query.lets == (A.Let("ok", A.Match(Tm("status", "200"))),)
    assert where("in(a:x, b:y)") == A.Call("in", (A.Match(Tm("a", "x")), A.Match(Tm("b", "y"))))
    # in the filter itself a comma is part of the word
    assert parse("a:x,y").filter == Tm("a", "x,y")


# --------------------------------------------------------------------------- errors


@pytest.mark.parametrize("text, position, fragment", [
    ("", 0, "expected a value (a column, number, string or function call), found the end"),
    ("a +", 3, "expected a value"),
    ("a + * b", 4, "expected a value (a column, number, string or function call), found `*`"),
    ("a ==", 4, "expected a value"),
    ("(a + b", 6, "expected `)` to close the `(` at character 0, found the end of the query"),
    ("a + (b * (c)", 12, "expected `)` to close the `(` at character 4"),
    ("a b", 2, "expected an operator or the end of the expression, found `b`"),
    ("a)", 1, "expected an operator or the end of the expression, found `)`"),
    ("a, b", 1, "expected an operator or the end of the expression, found `,`"),
    ("1 2", 2, "expected an operator or the end of the expression, found `2`"),
    ("a | b", 2, "expected an operator or the end of the expression, found `|`"),
    ("and a", 0, "expected a value, found `and`"),
    ("a and or b", 6, "expected a value, found `or`"),
    ("a > not b", 4, "expected a value, found `not`; put a `not ...` condition in parentheses"),
    ("nope(a)", 0, "unknown function `nope`"),
    ("lenn(a)", 0, "unknown function `lenn`; did you mean `len`?"),
    ("a + sbstr(b, 1)", 4, "unknown function `sbstr`; did you mean `substr`?"),
    ("math.sqrt(a)", 0, "unknown function `math.sqrt`"),
    ("count(a)", 0, "unknown function `count`"),
    ("len()", 0, "`len` takes 1 argument, found 0"),
    ("len(a, b)", 0, "`len` takes 1 argument, found 2"),
    ("if(a, b)", 0, "`if` takes 3 arguments, found 2"),
    ("round(a, 1, 2)", 0, "`round` takes 1 to 2 arguments, found 3"),
    ("coalesce()", 0, "`coalesce` takes at least 1 arguments, found 0"),
    ("now(1)", 0, "`now` takes 0 arguments, found 1"),
    ("1 + in()", 4, "`in` takes at least 1 arguments, found 0"),
    ("mvjoin(a)", 0, "`mvjoin` takes 2 arguments, found 1"),
    ("len(a", 5, "expected `)` to close `len(`, found the end of the query"),
    ("len(a,)", 6, "expected a value"),
    ("len(,a)", 4, "expected a value"),
    ("'abc", 0, "this string is never closed"),
    ("a + \"abc", 4, "this string is never closed"),
    ("`abc", 0, "this name is never closed"),
    ("/abc", 0, "this regex is never closed"),
    ("/abc/q", 5, "unknown regex flag `q`"),
    ("match(a, /(/)", 9, "this regex is not valid"),
    ("/[a-/", 0, "this regex is not valid"),
    ("a # b", 2, "unexpected character `#`"),
    ("a ! b", 2, "unexpected character `!`"),
    ("a && b", 2, "unexpected character `&`"),
    ("$", 0, "expected a name after `$`"),
    ("1e999", 0, "the number `1e999` is too large"),
    ("5m", 1, "expected an operator or the end of the expression, found `m`"),
    ("a:", 2, "expected a value after `:`"),
    ("a:--", 2, "no letter or digit"),
    ("a:(x", 4, "expected `)` to close the group opened at character 2"),
    ("toscalar(5)", 9, "expected a table inside toscalar()"),
    ("toscalar($t", 11, "expected `)` to close `toscalar(`"),
    ("toscalar()", 9, "expected a table inside toscalar()"),
    ("lookuptable('x')", 0, "lookuptable(...) is a table, not a value"),
    ("a + {{ b }}", 4, "expected a value"),
    ("`` + 1", 0, "a name in backticks cannot be empty"),
])
def test_expression_errors_have_exact_positions(text, position, fragment):
    error = err(text)
    assert error.position == position
    assert fragment in error.message


def test_parse_expr_does_not_check_variables_but_parse_does():
    assert parse_expr("$anything > 1") == Bin(">", A.Var("anything"), L(1))
    with pytest.raises(QueryError) as caught:
        parse("| where $anything > 1")
    assert caught.value.position == 8
    with pytest.raises(QueryError) as caught:
        parse_expr(5)
    assert caught.value.position is None
    assert parse_expr("  a  ") == a
    assert parse_expr("\n a\n+\n1 ") == Bin("+", a, L(1))
