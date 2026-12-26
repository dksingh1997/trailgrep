"""Filter grammar, indexes, sets, `let` and subqueries (spec sections 1, 2, 7.1-7.3)."""

import pytest

from trailgrep.query import ast as A
from trailgrep.query.errors import QueryError
from trailgrep.query.parser import MAX_SUBQUERIES, MAX_SUBQUERY_DEPTH, parse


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


ALL = A.MatchAll()

# --------------------------------------------------------------------------- boolean structure


@pytest.mark.parametrize("text", ["", "   ", "\n\t", "*", "  *  "])
def test_empty_filter_and_star_match_everything(text):
    assert parse(text) == A.Query(ALL, (), (), ())


@pytest.mark.parametrize("text, expected", [
    ("error", B("error")),
    ("a b", A.And((B("a"), B("b")))),
    ("a and b", A.And((B("a"), B("b")))),
    ("a AND b", A.And((B("a"), B("b")))),
    ("a And b c", A.And((B("a"), B("b"), B("c")))),
    ("a or b", A.Or((B("a"), B("b")))),
    ("a OR b Or c", A.Or((B("a"), B("b"), B("c")))),
    ("not a", A.Not(B("a"))),
    ("NOT a", A.Not(B("a"))),
    ("not not a", A.Not(A.Not(B("a")))),
    # precedence: not, then and, then or
    ("a b or c d", A.Or((A.And((B("a"), B("b"))), A.And((B("c"), B("d")))))),
    ("a or b c", A.Or((B("a"), A.And((B("b"), B("c")))))),
    ("a or b and c", A.Or((B("a"), A.And((B("b"), B("c")))))),
    ("not a b", A.And((A.Not(B("a")), B("b")))),
    ("not a or b", A.Or((A.Not(B("a")), B("b")))),
    ("a not b", A.And((B("a"), A.Not(B("b"))))),
    ("a and not b or c", A.Or((A.And((B("a"), A.Not(B("b")))), B("c")))),
    # parentheses
    ("not (a or b)", A.Not(A.Or((B("a"), B("b"))))),
    ("(a or b) c", A.And((A.Or((B("a"), B("b"))), B("c")))),
    ("a (b or c) d", A.And((B("a"), A.Or((B("b"), B("c"))), B("d")))),
    ("not(a b)", A.Not(A.And((B("a"), B("b"))))),
    # nested And/Or are flattened; one child collapses
    ("a (b c)", A.And((B("a"), B("b"), B("c")))),
    ("(a b) (c d)", A.And((B("a"), B("b"), B("c"), B("d")))),
    ("(a or b) or c", A.Or((B("a"), B("b"), B("c")))),
    ("a or (b or (c or d))", A.Or((B("a"), B("b"), B("c"), B("d")))),
    ("((a))", B("a")),
    ("(a)", B("a")),
    ("* a", A.And((ALL, B("a")))),
    ("not *", A.Not(ALL)),
])
def test_boolean_structure(text, expected):
    assert flt(text) == expected


@pytest.mark.parametrize("text, expected", [
    ('"and"', B("and", True)),
    ("'or'", B("or", True)),
    ('"not" a', A.And((B("not", True), B("a")))),
    ('a "and" b', A.And((B("a"), B("and", True), B("b")))),
    ('a or "or"', A.Or((B("a"), B("or", True)))),
    ("android", B("android")),
    ("orange nothing", A.And((B("orange"), B("nothing")))),
    ("and:x", T("and", ":", "x")),
    ("not=1", T("not", "=", "1")),
])
def test_quoted_keywords_and_keyword_prefixes_are_values(text, expected):
    assert flt(text) == expected


# --------------------------------------------------------------------------- terms


@pytest.mark.parametrize("text, expected", [
    ("f:v", T("f", ":", "v")),
    ("f=v", T("f", "=", "v")),
    ("f!=v", A.Not(T("f", "=", "v"))),
    ("f>5", T("f", ">", "5")),
    ("f>=5", T("f", ">=", "5")),
    ("f<5", T("f", "<", "5")),
    ("f<=5", T("f", "<=", "5")),
    ("f==v", T("f", "=", "v")),
    # `:` touches the field; a space may follow it
    ("f: v", T("f", ":", "v")),
    # comparison operators may have spaces on both sides
    ("status >= 400", T("status", ">=", "400")),
    ("status>= 400", T("status", ">=", "400")),
    ("status >=400", T("status", ">=", "400")),
    ("f = v", T("f", "=", "v")),
    ("f != v", A.Not(T("f", "=", "v"))),
    ("f < 5 g > 6", A.And((T("f", "<", "5"), T("g", ">", "6")))),
    ("f\n=\nv", T("f", "=", "v")),
    # after the operator the rest of the word is the value
    ("_type=aws:cloudtrail", T("_type", "=", "aws:cloudtrail")),
    ("a:b:c", T("a", ":", "b:c")),
    ("f=a=b", T("f", "=", "a=b")),
    ("f:a>b", T("f", ":", "a>b")),
    ("url=https://example.com/x?y=1&z=2", T("url", "=", "https://example.com/x?y=1&z=2")),
    ("f=a,b;c", T("f", "=", "a,b;c")),
    ("f>-5", T("f", ">", "-5")),
    ("f=1.5e3", T("f", "=", "1.5e3")),
    # quoted values
    ('f:"a b"', T("f", ":", "a b", True)),
    ("f='a b'", T("f", "=", "a b", True)),
    ('f = "x"', T("f", "=", "x", True)),
    ('f:"a*b?"', T("f", ":", "a*b?", True)),
    ('f=""', T("f", "=", "", True)),
    ('f="*"', T("f", "=", "*", True)),
    # dotted paths, hyphens, backticks
    ("userIdentity.arn:alice", T("userIdentity.arn", ":", "alice")),
    ("http.user-agent:curl", T("http.user-agent", ":", "curl")),
    ("a.b.c.d=1", T("a.b.c.d", "=", "1")),
    ("_private=1", T("_private", "=", "1")),
    ("`weird field`.x:1", T("weird field.x", ":", "1")),
    ("`a b`=1", T("a b", "=", "1")),
    ("`a b` >= 1", T("a b", ">=", "1")),
    ("`9lives`:cat", T("9lives", ":", "cat")),
    ("`arn`:alice", T("arn", ":", "alice")),
    # a word ends at a parenthesis, a pipe or a quote
    ("a(b)", A.And((B("a"), B("b")))),
    ('a"b c"', A.And((B("a"), B("b c", True)))),
    ("f:a(b)", A.And((T("f", ":", "a"), B("b")))),
])
def test_field_terms(text, expected):
    assert flt(text) == expected


@pytest.mark.parametrize("text", [
    "arn:aws:iam::111122223333:user/alice",
    "ARN:aws:s3:::example-bucket",
    "urn:ietf:params:oauth:grant-type:jwt-bearer",
    "http://example.com/a?b=c",
    "https://example.com/login?next=/admin",
    "s3://example-bucket/logs/2026/12/24/a.json.gz",
])
def test_words_with_a_bare_prefix_are_bare_terms(text):
    assert flt(text) == B(text)


def test_bare_prefix_applies_only_to_the_start_of_a_word():
    assert flt("userIdentity.arn:arn:aws:iam::111122223333:root") == T(
        "userIdentity.arn", ":", "arn:aws:iam::111122223333:root")
    assert flt("arn=x") == T("arn", "=", "x")
    assert flt("http:x") == T("http", ":", "x")
    assert flt("resource=s3://bucket/key") == T("resource", "=", "s3://bucket/key")


@pytest.mark.parametrize("text, expected", [
    ("f:*", A.Exists("f")),
    ("f=*", A.Exists("f")),
    ("f: *", A.Exists("f")),
    ("f = *", A.Exists("f")),
    ("f!=*", A.Not(A.Exists("f"))),
    ("not errorCode:*", A.Not(A.Exists("errorCode"))),
    ("a.b:* c", A.And((A.Exists("a.b"), B("c")))),
    # a star that is not alone is a glob, not an existence test
    ("f:a*", T("f", ":", "a*")),
    ("f=*a", T("f", "=", "*a")),
    ("f:**", T("f", ":", "**")),
    ("f>*", T("f", ">", "*")),
    ('f:"x*"', T("f", ":", "x*", True)),
])
def test_exists_and_globs(text, expected):
    assert flt(text) == expected


@pytest.mark.parametrize("text, expected", [
    ("f:(a b c)", A.Or((T("f", ":", "a"), T("f", ":", "b"), T("f", ":", "c")))),
    ("f=(a, b)", A.Or((T("f", "=", "a"), T("f", "=", "b")))),
    ("f=(a,b)", A.Or((T("f", "=", "a"), T("f", "=", "b")))),
    ("f:( a , b , )", A.Or((T("f", ":", "a"), T("f", ":", "b")))),
    ("f:(a)", T("f", ":", "a")),
    ("f=(a)", T("f", "=", "a")),
    ('f:("a b" c)', A.Or((T("f", ":", "a b", True), T("f", ":", "c")))),
    ("f:(a or b)", A.Or((T("f", ":", "a"), T("f", ":", "b")))),
    ("f:(a OR b)", A.Or((T("f", ":", "a"), T("f", ":", "b")))),
    ('f:(a "or" b)', A.Or((T("f", ":", "a"), T("f", ":", "or", True), T("f", ":", "b")))),
    ("f:(a *)", A.Or((T("f", ":", "a"), A.Exists("f")))),
    ("f:(a:b c=d)", A.Or((T("f", ":", "a:b"), T("f", ":", "c=d")))),
    ("f = (a b)", A.Or((T("f", "=", "a"), T("f", "=", "b")))),
    ("f: (a b)", A.Or((T("f", ":", "a"), T("f", ":", "b")))),
    ("eventName:(CreateAccessKey CreateLoginProfile) x", A.And((
        A.Or((T("eventName", ":", "CreateAccessKey"), T("eventName", ":", "CreateLoginProfile"))),
        B("x")))),
    # `in` with literal values is the same as `=` with a group
    ("f in (a, b)", A.Or((T("f", "=", "a"), T("f", "=", "b")))),
    ("f IN (a b)", A.Or((T("f", "=", "a"), T("f", "=", "b")))),
    ("f in(a)", T("f", "=", "a")),
    ('f in ("x y", z)', A.Or((T("f", "=", "x y", True), T("f", "=", "z")))),
    ("not f in (a, b)", A.Not(A.Or((T("f", "=", "a"), T("f", "=", "b"))))),
])
def test_groups(text, expected):
    assert flt(text) == expected


def test_in_is_an_ordinary_word_unless_a_set_follows():
    assert flt("logged in") == A.And((B("logged"), B("in")))
    assert flt("sign in page") == A.And((B("sign"), B("in"), B("page")))
    assert flt("in:x") == T("in", ":", "x")
    assert flt("inside") == B("inside")


# --------------------------------------------------------------------------- spec 2 and 7.1, 7.2


@pytest.mark.parametrize("text, expected", [
    # every form in the semantics table of spec section 2
    ("aws-cli", B("aws-cli")),
    ("userAgent:aws-cli", T("userAgent", ":", "aws-cli")),
    ('userAgent:"cli/2.0"', T("userAgent", ":", "cli/2.0", True)),
    ("userAgent:AWS", T("userAgent", ":", "AWS")),
    ("userAgent:aws-cl", T("userAgent", ":", "aws-cl")),
    ("userAgent:aws-cl*", T("userAgent", ":", "aws-cl*")),
    ("userAgent:a?s", T("userAgent", ":", "a?s")),
    ("userAgent=aws-cli/2.0.1", T("userAgent", "=", "aws-cli/2.0.1")),
    ('userAgent="aws-cli/2.0.1 Python/3.11"', T("userAgent", "=", "aws-cli/2.0.1 Python/3.11", True)),
    ("userAgent=aws-cli*", T("userAgent", "=", "aws-cli*")),
    ("bytes>1024", T("bytes", ">", "1024")),
    ("bytes>=1024", T("bytes", ">=", "1024")),
    ("bytes<1024", T("bytes", "<", "1024")),
    ("bytes<=1024", T("bytes", "<=", "1024")),
    ("sourceIPAddress:198.51.100.0/24", T("sourceIPAddress", ":", "198.51.100.0/24")),
    ("sourceIPAddress=2001:db8::/32", T("sourceIPAddress", "=", "2001:db8::/32")),
    ("_time>=2026-12-20T10:00:00Z", T("_time", ">=", "2026-12-20T10:00:00Z")),
    ("_time<2026-12-21T00:00:00+05:30", T("_time", "<", "2026-12-21T00:00:00+05:30")),
])
def test_semantics_table_forms(text, expected):
    assert flt(text) == expected


@pytest.mark.parametrize("text, expected", [
    # spec 7.1: alternative spellings
    ("%ingest.source_type=aws:cloudtrail", T("_type", "=", "aws:cloudtrail")),
    ("%ingest.source_type:okta", T("_type", ":", "okta")),
    ("@timestamp>5", T("@timestamp", ">", "5")),
    ("%custom.tag=x", T("%custom.tag", "=", "x")),
    ("@scope.name:* x", A.And((A.Exists("@scope.name"), B("x")))),
    ("ip=cidr`10.0.0.0/8`", T("ip", "=", "10.0.0.0/8")),
    ("ip:cidr`2001:db8::/32`", T("ip", ":", "2001:db8::/32")),
    ("cidr`198.51.100.0/24`", B("198.51.100.0/24")),
    ("ip:(cidr`10.0.0.0/8` cidr`203.0.113.0/24`)", A.Or((
        T("ip", ":", "10.0.0.0/8"), T("ip", ":", "203.0.113.0/24")))),
    ('path=r"C:\\temp\\new"', T("path", "=", "C:\\temp\\new", True)),
    ('msg:r#"say "hi" now"#', T("msg", ":", 'say "hi" now', True)),
    ('msg=r##"a"#b"##', T("msg", "=", 'a"#b', True)),
    ('r"raw term"', B("raw term", True)),
    ('r"a" r', A.And((B("a", True), B("r")))),
    # spec 7.1: further escapes inside quoted values
    ('f="a\\*b"', T("f", "=", "a*b", True)),
    ('f="a\\/b"', T("f", "=", "a/b", True)),
    ('f="a\\`b"', T("f", "=", "a`b", True)),
    ('f="a\\nb\\rc\\td"', T("f", "=", "a\nb\rc\td", True)),
    ('f="\\u0041lice"', T("f", "=", "Alice", True)),
    ('f="say \\"hi\\""', T("f", "=", 'say "hi"', True)),
    ("f='it\\'s'", T("f", "=", "it's", True)),
    ('f="back\\\\slash"', T("f", "=", "back\\slash", True)),
    ('f="C:\\Windows"', T("f", "=", "C:\\Windows", True)),
    # spec 7.2: field globs
    ("request.*.status=500", T("request.*.status", "=", "500")),
    ("**.arn:alice", T("**.arn", ":", "alice")),
    ("*name=root", T("*name", "=", "root")),
    ("user*:*", A.Exists("user*")),
    ("*:needle", T("*", ":", "needle")),
    ("*admin*", B("*admin*")),
])
def test_alternative_spellings_and_field_globs(text, expected):
    assert flt(text) == expected


def test_value_without_a_token_is_an_error_for_colon_and_bare_terms():
    for text, position in [("f:--", 2), ("f: --", 3), ('f:"..."', 2), ("..", 0), ('"!!"', 0),
                           ("a f:(b --)", 7), ('f:"*"', 2), ("x _", 2), ("f:cidr`::`", 2),
                           ('"--"', 0), ("cidr`--`", 0), ("-..", 1), ("!_", 1)]:
        error = err(text)
        assert error.position == position, text
        assert "no letter or digit" in error.message
        assert "`=`" in error.message
    # `=` and the comparison operators take any value
    assert flt("f=--") == T("f", "=", "--")
    assert flt('f="..."') == T("f", "=", "...", True)
    assert flt("f>--") == T("f", ">", "--")
    assert flt("f=(-- ++)") == A.Or((T("f", "=", "--"), T("f", "=", "++")))
    # wildcards count as something to search for
    assert flt("f:?") == T("f", ":", "?")


# --------------------------------------------------------------------------- _index


@pytest.mark.parametrize("text, indexes, expected", [
    ("_index=main", ("main",), ALL),
    ("_index:main", ("main",), ALL),
    ("@index=main", ("main",), ALL),
    ("@index:main", ("main",), ALL),
    ("_index = main", ("main",), ALL),
    ("_index==main", ("main",), ALL),
    ("_index=main foo", ("main",), B("foo")),
    ("foo _index=main", ("main",), B("foo")),
    ("foo and _index=main and bar", ("main",), A.And((B("foo"), B("bar")))),
    ("_index=(a b)", ("a", "b"), ALL),
    ("_index=(a, b) x", ("a", "b"), B("x")),
    ("_index:(a b) _index=c", ("a", "b", "c"), ALL),
    ("_index=prod-* x y", ("prod-*",), A.And((B("x"), B("y")))),
    ("_index=* x", ("*",), B("x")),
    ('_index="my index" x', ("my index",), B("x")),
    ("_index=a (x or y)", ("a",), A.Or((B("x"), B("y")))),
    ("_index=a not x", ("a",), A.Not(B("x"))),
    ("(_index=a) x", ("a",), B("x")),
    ("(_index=a x) y", ("a",), A.And((B("x"), B("y")))),
    ("x _index=a y _index=b", ("a", "b"), A.And((B("x"), B("y")))),
    ("_index=a | head 1", ("a",), ALL),
    ("`_index`=a x", ("a",), B("x")),
])
def test_index_terms_move_to_query_indexes(text, indexes, expected):
    query = parse(text)
    assert query.indexes == indexes
    assert query.filter == expected


@pytest.mark.parametrize("text, position, fragment", [
    ("_index=a or b", 0, "top-level `and` term"),
    ("b or _index=a", 5, "top-level `and` term"),
    ("not _index=a", 4, "top-level `and` term"),
    ("x not @index=a", 6, "top-level `and` term"),
    ("(_index=a or x) y", 1, "top-level `and` term"),
    ("x (y or (z _index=a))", 11, "top-level `and` term"),
    ("_index>a", 6, "`=` or `:` only"),
    ("_index>=a", 6, "`=` or `:` only"),
    ("_index != a", 7, "`=` or `:` only"),
    ("_index in (a, b)", 0, "`=` or `:` only"),
    ("| where _index:a", 8, "cannot be used in an expression"),
])
def test_index_misuse_is_an_error(text, position, fragment):
    error = err(text)
    assert error.position == position
    assert fragment in error.message


# --------------------------------------------------------------------------- sets and subqueries


def sub(text, earliest=None, latest=None):
    return A.Subquery(parse(text), earliest, latest)


def test_in_with_each_kind_of_table():
    assert flt('f in lookuptable("tor_exit_nodes")') == A.InSet("f", A.LookupTable("tor_exit_nodes"))
    assert flt('f in lookuptable("tor", "ip")') == A.InSet("f", A.LookupTable("tor", "ip"))
    assert flt('f in lookuptable.read("tor")') == A.InSet("f", A.LookupTable("tor"))
    assert flt("f in LookupTable ( 'tor' , 'ip' )") == A.InSet("f", A.LookupTable("tor", "ip"))
    assert flt("f in {{ a=b }}") == A.InSet("f", sub("a=b"))
    assert flt("f in{{a=b}}") == A.InSet("f", sub("a=b"))
    assert flt("user.name IN {{ _type=okta | fields user }} x") == A.And((
        A.InSet("user.name", sub("_type=okta | fields user")), B("x")))
    assert flt("not f in {{ a }}") == A.Not(A.InSet("f", sub("a")))
    assert flt("`odd name` in {{ a }}") == A.InSet("odd name", sub("a"))
    query = parse('let s = lookuptable("x"); f in $s not g in $s')
    assert query.filter == A.And((A.InSet("f", A.TableVar("s")),
                                  A.Not(A.InSet("g", A.TableVar("s")))))


def test_subquery_owns_its_pipes_semicolons_and_indexes():
    query = parse('f in {{ _index=audit msg="a;b|c" | stats count() by f | head 5 }} | head 1')
    inner = query.filter.table.query
    assert inner.indexes == ("audit",)
    assert inner.filter == T("msg", "=", "a;b|c", True)
    assert inner.stages == (
        A.Stats((A.Agg("count", None, None, "count"),), ("f",)), A.Head(5))
    assert query.stages == (A.Head(1),)
    assert query.indexes == ()
    # an unquoted `;` is an ordinary word character inside a subquery
    assert flt("f in {{ a;b }}") == A.InSet("f", sub("a;b"))
    # an empty subquery matches everything
    assert flt("f in {{ }}") == A.InSet("f", A.Subquery(A.Query(ALL)))
    assert flt("f in {{}}") == A.InSet("f", A.Subquery(A.Query(ALL)))
    assert flt("f in {{ | count }}") == A.InSet("f", sub("| count"))
    # the word before `}}` ends there
    assert flt("f in {{ g=v}} x") == A.And((A.InSet("f", sub("g=v")), B("x")))


@pytest.mark.parametrize("bounds, earliest, latest", [
    ("earliest=@start-30d latest=@start", "@start-30d", "@start"),
    ("latest=@end earliest=@start", "@start", "@end"),
    ("earliest=-7d", "-7d", None),
    ("latest=-1h", None, "-1h"),
    ("earliest=@end-1h", "@end-1h", None),
    ("earliest=@start+15m", "@start+15m", None),
    ("earliest=+90s", "+90s", None),
    ("earliest=2026-12-01T00:00:00Z latest=2026-12-24T00:00:00+05:30",
     "2026-12-01T00:00:00Z", "2026-12-24T00:00:00+05:30"),
    ('earliest="2026-12-01 00:00:00"', "2026-12-01 00:00:00", None),
    ("EARLIEST=-1w", "-1w", None),
    ("", None, None),
])
def test_subquery_time_bounds(bounds, earliest, latest):
    node = flt("f in {{ %s g=v | fields g }}" % bounds)
    assert node == A.InSet("f", A.Subquery(parse("g=v | fields g"), earliest, latest))


def test_time_bounds_only_at_the_very_start_of_a_subquery():
    node = flt("f in {{ g=v earliest=-7d }}")
    assert node.table.earliest is None
    assert node.table.query.filter == A.And((T("g", "=", "v"), T("earliest", "=", "-7d")))
    # outside a subquery `earliest` is an ordinary field
    assert flt("earliest=-7d") == T("earliest", "=", "-7d")
    # backticks make it a field even at the start
    assert flt("f in {{ `earliest`=5 }}").table == A.Subquery(A.Query(T("earliest", "=", "5")))


@pytest.mark.parametrize("text, position, fragment", [
    ("f in {{ a=b", 11, "expected `}}` to close the subquery opened at character 5"),
    ("f in {{ a=b | head 1", 20, "expected `}}`"),
    ("f in {{ earliest=yesterday a=b }}", 17, "`yesterday` is not a time"),
    ("f in {{ earliest=@middle a }}", 17, "is not a time"),
    ("f in {{ earliest=7d a }}", 17, "is not a time"),
    ("f in {{ latest= a }}", 15, "is not a time"),
    ("f in {{ earliest=-1d earliest=-2d a }}", 21, "`earliest=` is given twice"),
    ("a b }}", 4, "no matching `{{`"),
    ("{{ a }}", 0, "a subquery cannot stand alone in the filter"),
    ("x not {{ a }}", 6, "a subquery cannot stand alone in the filter"),
    ("f in {{ a }} }}", 13, "no matching `{{`"),
    ("f in {{ a ) }}", 10, "no matching `(`"),
    ("f in $", 5, "expected a name after `$`"),
    ("f in lookuptable(tor)", 17, "expected the lookup table name in quotes"),
    ('f in lookuptable("tor", ip)', 24, "expected a column name in quotes"),
    ('f in lookuptable("tor"', 22, "expected `)` to close `lookuptable(`"),
])
def test_subquery_and_table_errors(text, position, fragment):
    error = err(text)
    assert error.position == position
    assert fragment in error.message


def test_subquery_limits():
    sixteen = " ".join("f%d in {{ a }}" % number for number in range(MAX_SUBQUERIES))
    assert len(parse(sixteen).filter.children) == 16
    error = err(sixteen + " g in {{ b }}")
    assert error.position == len(sixteen) + 6
    assert "at most 16" in error.message

    assert MAX_SUBQUERY_DEPTH == 3
    three = "a in {{ b in {{ c in {{ d }} }} }}"
    assert parse(three).filter.table.query.filter.table.query.filter.table.query.filter == B("d")
    four = "a in {{ b in {{ c in {{ d in {{ e }} }} }} }}"
    error = err(four)
    assert error.position == four.index("{{ e")
    assert "at most 3 levels" in error.message

    # the count covers `let` statements, stages and nested subqueries alike
    lets = " ".join("let t%d = {{ a }};" % number for number in range(10))
    assert len(parse(lets + " x").lets) == 10
    spread = lets + " x in {{ a in {{ b }} }} | join {{ c }} on k | where n > toscalar({{ d }})"
    assert len(parse(spread + " | join {{ e }} on k | join {{ f }} on k").stages) == 4
    error = err(spread + " | join {{ e }} on k | join {{ f }} on k | join {{ g }} on k")
    assert "at most 16" in error.message
    assert error.position == len(spread) + len(" | join {{ e }} on k | join {{ f }} on k | join ")


# --------------------------------------------------------------------------- let


def test_let_statements_from_the_spec():
    text = """
    let admins = {{ earliest=@start-30d latest=@start _type=okta eventType=user.account.privilege.grant
                    | stats count() by actor.alternateId | fields actor.alternateId }};
    let tor    = lookuptable("tor_exit_nodes", "ip");
    let total  = toscalar({{ _type=aws:cloudtrail | count }});
    let limit  = 5 * 2;

    _type=aws:cloudtrail userIdentity.userName in $admins not sourceIPAddress in $tor
    | stats count() as n by userIdentity.userName
    | eval pct = 100 * n / $total
    | where n > $limit
    """
    query = parse(text)
    count = A.Agg("count", None, None, "count")
    assert query.lets == (
        A.Let("admins", A.Subquery(
            A.Query(
                A.And((T("_type", "=", "okta"),
                       T("eventType", "=", "user.account.privilege.grant"))),
                (A.Stats((count,), ("actor.alternateId",)), A.Fields(("actor.alternateId",)))),
            "@start-30d", "@start")),
        A.Let("tor", A.LookupTable("tor_exit_nodes", "ip")),
        A.Let("total", A.ToScalar(A.Subquery(A.Query(
            T("_type", "=", "aws:cloudtrail"), (A.Stats((count,)),))))),
        A.Let("limit", A.Binary("*", A.Lit(5), A.Lit(2))),
    )
    assert query.filter == A.And((
        T("_type", "=", "aws:cloudtrail"),
        A.InSet("userIdentity.userName", A.TableVar("admins")),
        A.Not(A.InSet("sourceIPAddress", A.TableVar("tor"))),
    ))
    assert query.stages == (
        A.Stats((A.Agg("count", None, None, "n"),), ("userIdentity.userName",)),
        A.Eval("pct", A.Binary("/", A.Binary("*", A.Lit(100), A.Col("n")), A.Var("total"))),
        A.Where(A.Binary(">", A.Col("n"), A.Var("limit"))),
    )


def test_let_kinds_and_later_lets_use_earlier_ones():
    query = parse('let a = 2; let b = $a + 1; let t = {{ x }}; let u = $t; let v = toscalar($u, "c"); '
                  "LET w = lookuptable.read('z'); y in $u | where n > $b + $v")
    assert query.lets == (
        A.Let("a", A.Lit(2)),
        A.Let("b", A.Binary("+", A.Var("a"), A.Lit(1))),
        A.Let("t", A.Subquery(A.Query(B("x")))),
        A.Let("u", A.TableVar("t")),
        A.Let("v", A.ToScalar(A.TableVar("u"), "c")),
        A.Let("w", A.LookupTable("z")),
    )
    assert query.filter == A.InSet("y", A.TableVar("u"))
    assert query.stages == (A.Where(
        A.Binary(">", A.Col("n"), A.Binary("+", A.Var("b"), A.Var("v")))),)
    # a subquery sees the bindings made before it
    query = parse("let a = {{ x }}; let b = {{ f in $a | where n > 0 }}; g in $b")
    assert query.lets[1].value.query.filter == A.InSet("f", A.TableVar("a"))
    # with only `let` statements the filter matches everything
    assert parse("let a = 1;") == A.Query(ALL, (), (), (A.Let("a", A.Lit(1)),))
    assert parse("let a = 'x;y' ;  *").lets == (A.Let("a", A.Lit("x;y")),)


def test_let_is_only_a_keyword_in_statement_form():
    assert flt("let me in") == A.And((B("let"), B("me"), B("in")))
    assert flt("let") == B("let")
    assert flt("letter=1") == T("letter", "=", "1")


@pytest.mark.parametrize("text, position, fragment", [
    ("let a = 1; let a = 2; x", 15, "`a` is already defined"),
    ("let a = {{ x }}; let a = 2; x", 21, "already defined"),
    ("let a = $b; let b = 1; x", 8, "`$b` is not defined"),
    ("let a = $a; x", 8, "`$a` is not defined"),
    ("let a = {{ f in $a }}; x", 16, "`$a` is not defined"),
    ("f in $s", 5, "`$s` is not defined"),
    ("| where n > $limit", 12, "`$limit` is not defined"),
    ("let s = 5; f in $s", 16, "`$s` is a single value, not a table"),
    ("let s = 5; | join $s on k", 18, "not a table"),
    ('let s = lookuptable("x"); | where $s > 1', 34, "`$s` is a table, not a single value"),
    ("let s = {{ a }}; let t = $s + 1; x", 25, "is a table, not a single value"),
    ("let a = 1 x", 10, "expected `;` to end `let a`, found `x`"),
    ("let a = 1", 9, "expected `;` to end `let a`, found the end of the query"),
    ("let a = {{ x }} | head 1", 16, "expected `;` to end `let a`"),
    ("let a = ; x", 8, "expected a value"),
    ("x | where a > 1; let b = 2;", 15, "expected `|` or the end of the query"),
    ("f in {{ let a = 1; x }}", 8, "`let` statements go before the main query"),
    ("f in {{ earliest=-1d let a = 1; x }}", 21, "not inside a subquery"),
])
def test_let_errors(text, position, fragment):
    error = err(text)
    assert error.position == position
    assert fragment in error.message


# --------------------------------------------------------------------------- errors


@pytest.mark.parametrize("text, position, fragment", [
    ("a or", 4, "expected a term after `or`, found the end of the query"),
    ("a or | head 1", 5, "expected a term after `or`, found `|`"),
    ("a or or b", 5, "expected a term after `or`, found `or`"),
    ("or a", 0, "expected a term before `or`"),
    ("and a", 0, "expected a term before `and`"),
    ("a and", 5, "expected a term after `and`"),
    ("a and and b", 6, "expected a term after `and`, found `and`"),
    ("not", 3, "expected a term after `not`"),
    ("a not or b", 6, "expected a term after `not`, found `or`"),
    ("(a", 2, "expected `)` to close the `(` at character 0"),
    ("a (b or c", 9, "expected `)` to close the `(` at character 2"),
    ("a)", 1, "this `)` has no matching `(`"),
    (")", 0, "this `)` has no matching `(`"),
    ("a (b)) c", 5, "no matching `(`"),
    ("()", 1, "expected a term inside the parentheses, found `)`"),
    ("a ( )", 4, "expected a term inside the parentheses"),
    ("f:", 2, "expected a value after `:`, found the end of the query"),
    ("f: | head", 3, "expected a value after `:`, found `|`"),
    ("(f=)", 3, "expected a value after `=`, found `)`"),
    ("f >= ", 5, "expected a value after `>=`"),
    ("f != ", 5, "expected a value after `!=`"),
    ("f>(a b)", 2, "a group of values works only with `:` and `=`"),
    ("f!=(a b)", 3, "a group of values works only with `:` and `=`"),
    ("f <= (a)", 5, "a group of values works only with `:` and `=`"),
    ("f:()", 2, "expected at least one value inside the parentheses"),
    ("f:(,)", 2, "expected at least one value"),
    ("f:(a", 4, "expected `)` to close the group opened at character 2"),
    ("f in (a, b", 10, "expected `)` to close the group opened at character 5"),
    ("f:(a (b))", 5, "expected a value, found `(`"),
    ("f:(a | b)", 5, "expected a value, found `|`"),
    ("f:(a and b)", 5, "a group lists alternatives, so `and` cannot be used inside it"),
    ("f:(not a)", 3, "`not` cannot be used inside it"),
    ('"abc', 0, "this string is never closed"),
    ("f='abc", 2, "this string is never closed"),
    ('a "b', 2, "never closed"),
    ("`abc", 0, "this name is never closed"),
    ('f=r"abc', 2, "this raw string is never closed"),
    ("f=cidr`10.0.0.0/8", 6, "never closed"),
    ("foo :bar", 4, "expected a field name before `:`"),
    ("=5", 0, "expected a field name before `=`"),
    ("a >= 5 <3", 7, "expected a field name before `<`"),
    ("!=x", 0, "expected a field name before `!=`"),
    ("12:30:45", 0, "`12` is not a valid field name"),
    ("a+b:c", 0, "`a+b` is not a valid field name"),
    ("a b/c=d", 2, "`b/c` is not a valid field name"),
    ("9a=1", 0, "`9a` is not a valid field name"),
    ("user@example.com=x", 0, "`user@example.com` is not a valid field name"),
    ("a.:b", 0, "`a.` is not a valid field name"),
    ("`f`", 3, "expected an operator (: = != > >= < <=) after the field name"),
    ("`f` x", 4, "expected an operator"),
    ("``:x", 0, "a name in backticks cannot be empty"),
    ('"a":b', 0, "a quoted string cannot be a field name"),
    ('"a"=b', 0, "a quoted string cannot be a field name"),
    ("'a'>=1", 0, "write odd field names in backticks"),
    ("a | ", 4, "expected a stage name after `|`, found the end of the query"),
    ("a || head", 3, "expected a stage name after `|`, found `|`"),
    ("a | 5", 4, "expected a stage name"),
    ("a | nope", 4, "unknown stage `nope`"),
    ("a | stat count()", 4, "unknown stage `stat`; did you mean `stats`?"),
    ("a | wher x", 4, "did you mean `where`?"),
])
def test_filter_errors_have_exact_positions(text, position, fragment):
    error = err(text)
    assert error.position == position
    assert fragment in error.message


def test_error_object():
    error = err("a or")
    assert isinstance(error, ValueError)
    assert str(error) == "expected a term after `or`, found the end of the query (at character 4)"
    assert error.to_dict() == {
        "message": "expected a term after `or`, found the end of the query", "position": 4}
    with pytest.raises(QueryError) as caught:
        parse(None)
    assert caught.value.position is None


def test_deep_nesting_is_an_error_not_a_crash():
    for text in ["(" * 500 + "a" + ")" * 500, "not " * 500 + "a", "(" * 5000,
                 "x | where " + "(" * 500 + "a" + ")" * 500, "x | where " + "not " * 500 + "a",
                 "x | where " + "-" * 500 + "a", "x | where " + "len(" * 500 + "a" + ")" * 500]:
        error = err(text)
        assert "nested too deeply" in error.message
    assert flt("(" * 50 + "a" + ")" * 50) == B("a")
    # long chains are not nesting
    assert len(flt(" ".join("t%d" % number for number in range(3000))).children) == 3000
    assert len(flt(" or ".join("t%d" % number for number in range(3000))).children) == 3000


def test_spec_opening_example():
    query = parse(
        "_type=aws:cloudtrail eventName:(CreateAccessKey CreateLoginProfile) not errorCode:*\n"
        "| stats count() as n, dc(sourceIPAddress) as ips by userIdentity.arn\n"
        "| where n > 5\n"
        "| sort -n\n"
        "| head 20")
    assert query.filter == A.And((
        T("_type", "=", "aws:cloudtrail"),
        A.Or((T("eventName", ":", "CreateAccessKey"), T("eventName", ":", "CreateLoginProfile"))),
        A.Not(A.Exists("errorCode")),
    ))
    assert query.stages == (
        A.Stats((A.Agg("count", None, None, "n"), A.Agg("dc", "sourceIPAddress", None, "ips")),
                ("userIdentity.arn",)),
        A.Where(A.Binary(">", A.Col("n"), A.Lit(5))),
        A.Sort((A.SortKey("n", True),)),
        A.Head(20),
    )
    assert query.indexes == ()
    assert query.lets == ()
