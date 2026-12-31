"""format_query: canonical text, and the round trip parse(format_query(q)) == q.

The round trip is checked three ways: on written queries, on a few thousand random ASTs
(seeded, so a failure repeats), and on whatever the parser accepts out of random garbage.
The garbage test also checks that nothing but QueryError ever escapes the parser.
"""

import random
import signal
import time

import pytest

from trailgrep.query import ast as A
from trailgrep.query.errors import QueryError
from trailgrep.query.parser import (
    AGG_FUNCTIONS,
    KNOWN_FUNCTIONS,
    format_expr,
    format_query,
    parse,
    parse_expr,
)


def canon(text):
    return format_query(parse(text))


def check_round_trip(query):
    text = format_query(query)
    try:
        again = parse(text)
    except QueryError as error:
        raise AssertionError("formatted text does not parse: %s\n  text: %r\n  ast: %r"
                             % (error, text, query))
    assert again == query, "round trip changed the query\n  text: %r" % text
    # == treats 1, 1.0 and True alike; repr does not.
    assert repr(again) == repr(query), "round trip changed a type\n  text: %r" % text
    assert format_query(again) == text
    return text


# --------------------------------------------------------------------------- canonical text


@pytest.mark.parametrize("text, expected", [
    ("", "*"),
    ("  *  ", "*"),
    ("error", "error"),
    ("a   AND   b", "a b"),
    ("a OR b", "a or b"),
    ("NOT a", "not a"),
    ("a b or c d", "a b or c d"),
    ("(a or b) c", "(a or b) c"),
    ("a (b c)", "a b c"),
    ("not (a b)", "not (a b)"),
    ("not (a or b) c", "not (a or b) c"),
    ("status >= 400", "status>=400"),
    ("f != v", "not f=v"),
    ("f: v", "f:v"),
    ("f==v", "f=v"),
    ("f:(a b c)", "f:a or f:b or f:c"),
    ("x f=(a, b)", "x (f=a or f=b)"),
    ("f in (a, b)", "f=a or f=b"),
    ("f:*", "f:*"),
    ("f=*", "f:*"),
    ("f!=*", "not f:*"),
    ("f:'a b'", 'f:"a b"'),
    ("f=\"say \\\"hi\\\"\"", 'f="say \\"hi\\""'),
    ("f='it\\'s'", 'f="it\'s"'),
    ("f=\"a\\*b\"", 'f="a*b"'),
    ("f=\"tab\\there\"", 'f="tab\\there"'),
    ("f=r\"C:\\temp\"", 'f="C:\\\\temp"'),
    ("ip=cidr`10.0.0.0/8`", "ip=10.0.0.0/8"),
    ("cidr`and`", "cidr`and`"),
    ("\"and\"", '"and"'),
    ("`weird field`.x:1", "`weird field.x`:1"),
    ("`plain`:1", "plain:1"),
    ("`arn`:x", "`arn`:x"),
    ("arn:aws:iam::111122223333:user/alice", "arn:aws:iam::111122223333:user/alice"),
    ("%ingest.source_type=okta", "_type=okta"),
    ("**.arn:alice", "**.arn:alice"),
    ("@index=main x", "_index=main x"),
    ("x _index=(a b) y", "_index=a _index=b x y"),
    ("_index=a (x or y)", "_index=a (x or y)"),
    ("_index=a", "_index=a"),
    ("_index=* _index=\"my index\"", '_index=* _index="my index"'),
    ("f in lookuptable.read('t')", 'f in lookuptable("t")'),
    ("f in lookuptable('t', 'c')", 'f in lookuptable("t", "c")'),
    ("f in {{earliest=-7d a=b|count}}", "f in {{ earliest=-7d a=b | stats count() }}"),
    ("f in {{ }}", "f in {{ * }}"),
    ("f in {{ `earliest`=5 }}", "f in {{ `earliest`=5 }}"),
    ("f in {{ earliest='2026-12-01 00:00:00' x }}", 'f in {{ earliest="2026-12-01 00:00:00" x }}'),
    ("let a = 1 ;let t={{x}}; f in $t", "let a = 1; let t = {{ x }}; f in $t"),
    ("let a = 1;", "let a = 1; *"),
    # stages
    ("| count", "* | stats count()"),
    ("a | COUNT by f", "a | stats count() by f"),
    ("a | stats count() as count, sum(b) as sum_b", "a | stats count(), sum(b)"),
    ("a | stats count() as n, dc(ip) by u", "a | stats count() as n, dc(ip) by u"),
    ("a | stats median(f), percentile(99.9, g), percentile(h, 95), countdistinct(i, j)",
     "a | stats p50(f) as median_f, percentile(g, 99.9), p95(h), dc(i, j)"),
    ("a | stats sum(x/2), sum(y/2) as sum_expr2, sum(z/2)",
     "a | stats sum(x / 2), sum(y / 2), sum(z / 2)"),
    ("a | stats avg(`odd name`) as `my avg` by `by`", "a | stats avg(`odd name`) as `my avg` by `by`"),
    ("a | stats sum(a) as sum_expr, sum(b / 2) as other, sum(c / 2) as sum_expr3",
     "a | stats sum(a) as sum_expr, sum(b / 2) as other, sum(c / 2) as sum_expr3"),
    ("a | stats sum(a) as sum_expr, sum(b / 2) as other, sum(c / 2) as sum_expr2, sum(d / 2)",
     "a | stats sum(a) as sum_expr, sum(b / 2) as other, sum(c / 2), sum(d / 2)"),
    ("a | timechart span=120s count() by host", "a | timechart span=2m count() by host"),
    ("a | timechart span=1w count()", "a | timechart span=7d count()"),
    ("a | timechart span=90s count()", "a | timechart span=90s count()"),
    ("a | top f", "a | top 10 f"),
    ("a | rare(3, f, g)", "a | rare 3 f, g"),
    ("a | sort - x, y desc, +z", "a | sort -x, -y, z"),
    ("a | limit 5", "a | head 5"),
    ("a | head", "a | head 10"),
    ("a | tail(2)", "a | tail 2"),
    ("a | table x, y", "a | fields x, y"),
    ("a | fields -x", "a | fields - x"),
    ("a | rename x AS y , z as w", "a | rename x as y, z as w"),
    ("a | eval x=1 , y = x+1", "a | eval x = 1 | eval y = x + 1"),
    ("a | dedup(x,y)", "a | dedup x, y"),
    ("a | lookup tor ip AS src OUTPUT a,b", "a | lookup tor ip as src output a, b"),
    ("a | lookup 'my table' ip", 'a | lookup "my table" ip'),
    ("a | groupbycount f, g", "a | stats count() by f, g | sort -count"),
    ("a | sum f by g", "a | stats sum(f) by g"),
    ("a | join {{ b }} on k", "a | join type=left {{ b }} on k"),
    ("a | join type=INNER {{ b }} on k == j prefix 'p q'",
     'a | join type=inner {{ b }} on k = j prefix "p q"'),
    ("a | lookup(lookuptable('t'), l, r, 'p' as r)",
     'a | join type=left lookuptable("t") on l = r prefix p'),
    ("a | rex msg \"(?P<u>\\w+)\"", 'a | rex msg r"(?P<u>\\w+)"'),
    ("a | rex msg '(?P<u>x)'", 'a | rex msg "(?P<u>x)"'),
    ("a | rex msg /(?<u>x)/i", 'a | rex msg "(?i)(?<u>x)"'),
    # expressions
    ("a | where (n > 5)", "a | where n > 5"),
    ("a | where a+b*c", "a | where a + b * c"),
    ("a | where (a+b)*c", "a | where (a + b) * c"),
    ("a | where a-(b-c)", "a | where a - (b - c)"),
    ("a | where (a-b)-c", "a | where a - b - c"),
    ("a | where a=1 and (b=2 or c=3)", "a | where a == 1 and (b == 2 or c == 3)"),
    ("a | where not (x and y)", "a | where not (x and y)"),
    ("a | where not x == y", "a | where not x == y"),
    ("a | where (not x) == y", "a | where (not x) == y"),
    ("a | where -(5) + -5 - -x", "a | where -(5) + -5 - -x"),
    ("a | where -(x+y)", "a | where -(x + y)"),
    ("a | where LEN(x)>3 and MATH.ABS(y)<1", "a | where len(x) > 3 and abs(y) < 1"),
    ("a | where regex.replace(x, /a\\/b/i, 'c') == \"d\"",
     'a | where replace_first(x, /a\\/b/i, "c") == "d"'),
    ("a | where x == TRUE or y != NULL", "a | where x == true or y != null"),
    ("a | where `odd col` > 1.50", "a | where `odd col` > 1.5"),
    ("a | where `true` and `x`", "a | where `true` and x"),
    ("a | where method:(POST PUT) and not b.c:*", "a | where method:(POST PUT) and not b.c:*"),
    ("a | where ua:\"aws cli\"", 'a | where ua:"aws cli"'),
    ("a | where n > toscalar({{ b | count }}, 'count')",
     'a | where n > toscalar({{ b | stats count() }}, "count")'),
    ("let lim = 5; a | where n > $lim", "let lim = 5; a | where n > $lim"),
])
def test_canonical_text(text, expected):
    assert canon(text) == expected
    assert canon(expected) == expected
    assert parse(expected) == parse(text)


WRITTEN = [
    "_type=aws:cloudtrail eventName:(CreateAccessKey CreateLoginProfile) not errorCode:*\n"
    "| stats count() as n, dc(sourceIPAddress) as ips by userIdentity.arn\n"
    "| where n > 5\n| sort -n\n| head 20",
    """let admins = {{ earliest=@start-30d latest=@start _type=okta eventType=user.account.privilege.grant
                    | stats count() by actor.alternateId | fields actor.alternateId }};
       let tor    = lookuptable("tor_exit_nodes", "ip");
       let total  = toscalar({{ _type=aws:cloudtrail | count }});
       let limit  = 5 * 2;
       _type=aws:cloudtrail userIdentity.userName in $admins not sourceIPAddress in $tor
       | stats count() as n by userIdentity.userName
       | eval pct = 100 * n / $total
       | where n > $limit""",
    "userAgent:aws-cl* userAgent=\"aws-cli/2.0.1 Python/3.11\" sourceIPAddress:198.51.100.0/24",
    "_index=(prod-* audit) _time>=2026-12-20T10:00:00Z request.*.status=500 **.arn:alice",
    "f=\"\" g='' h=r\"\" i=cidr`` j:r#\"a\"b\"#",
    "a:b:c f=a=b x!=y `not`:1 `in` in {{ `let`=1 }} `earliest`>5",
    "\"quoted (paren) | pipe\" 'single \"double\"' cidr`a b` http://example.com/a?b=c",
    "x | where if(a:x, 1, 2) > 0 and in(b, 'u', 'v') or case(c > 1, 'p', 'q') == 'p'",
    "x | stats sum(a / 2), sum(b / 2) as second, sum(c / 2), count(d >= 500), dc(e, f) by g",
    "x | join type=anti {{ y | join {{ z | where n > toscalar({{ w | count }}) }} on k }} on k = j",
    "x | where a - -5 * -(3) / (b % c) >= -d and not (e or not f) != true",
    "x | eval s = \"line\\nbreak \\\"q\\\" back\\\\slash\", r = /^\\/api\\/v\\d+\\/users$/i",
    "x | lookup assets host.name as h output owner, team | rex msg \"id=(?P<id>\\d+)\" | dedup h",
    "x | timechart span=1h p95(elapsed_ms), percentile(elapsed_ms, 99.9), median(size) by host",
    "f in (a, \"b c\", d) or not g in lookuptable(\"t\", \"c\") | top 3 f, g | rare h",
]


@pytest.mark.parametrize("text", WRITTEN)
def test_written_queries_round_trip(text):
    check_round_trip(parse(text))


def test_format_expr_round_trips():
    for text in ["a + b * c", "(a + b) * c", "not a == b", "-(5)", "-x", "len(a) > 3",
                 "match(a, /x\\/y/im)", "$v + 1", "toscalar($t, 'c')", "a:(x y) and b:*",
                 "'q\"uote' == \"it's\"", "`odd name` % 2 == 0", "null", "true and not false"]:
        expr = parse_expr(text)
        assert parse_expr(format_expr(expr)) == expr
    assert format_expr(parse_expr("(a+b)*c")) == "(a + b) * c"


def test_hand_built_asts_format_to_text_that_parses():
    def bare(text):
        return A.Term(None, ":", A.Value(text))

    # nested And/Or can be built by hand; the text keeps the grouping
    nested = A.Query(A.And((A.And((bare("a"), bare("b"))),
                            A.Or((bare("c"), A.Or((bare("d"), bare("e"))))))))
    assert format_query(nested) == "(a b) (c or (d or e))"
    assert parse(format_query(nested)).filter == A.And((
        bare("a"), bare("b"), A.Or((bare("c"), bare("d"), bare("e")))))
    # unquoted values that cannot stand as bare words still read back unquoted
    odd = A.Query(A.And((bare("and"), A.Term("f", "=", A.Value("a b")),
                         A.Term("g", ":", A.Value("*x y")), A.Term("h", ">", A.Value("*")))))
    assert format_query(odd) == "cidr`and` f=cidr`a b` g:cidr`*x y` h>cidr`*`"
    assert parse(format_query(odd)) == odd
    # an escaped slash in a regex stays one slash; a line break becomes its escape
    assert format_expr(A.Regex("a\\/b")) == "/a\\/b/"
    assert parse_expr(format_expr(A.Regex("a\\/b"))) == A.Regex("a/b")
    assert format_expr(A.Regex("a\nb")) == "/a\\nb/"
    assert format_expr(A.Regex("a\\\\/b")) == "/a\\\\\\/b/"
    assert parse_expr(format_expr(A.Regex("a\\\\/b"))) == A.Regex("a\\\\/b")


def test_executor_only_nodes_format_for_people():
    assert format_query(A.Query(A.InValues("f", ("a", "b c")))) == 'f in ("a", "b c")'
    with pytest.raises(TypeError):
        format_query(A.Query(A.MatchAll(), (object(),)))


# --------------------------------------------------------------------------- random ASTs

ALPHABET = "abcXYZ019 _-.:=<>!()|\"'`*?,;{}\\/@%$#&+~^[]\n\t\u00e9\u65e5"
PLAIN_NAMES = ["status", "userIdentity.arn", "a.b.c", "_time", "@timestamp", "%tag", "x1",
               "http.user-agent", "f", "g", "count", "n"]
ODD_NAMES = ["odd name", "a-b", "9lives", "and", "or", "not", "in", "let", "true", "null", "by",
             "as", "on", "output", "prefix", "desc", "asc", "type", "field", "earliest", "latest",
             "arn", "http", "tick`s", "back\\slash", "quo\"te", "a..b", "a.", ".a", "*", "x*y",
             "**.z", "e\u00e9", "new\nline", "$v", "a:b", "a=b", "(p)", "{{", "}}", "r", "cidr",
             "lookuptable", "span", "-x", "+x", "1"]
REGEXES = ["abc", "a/b", "^\\d+$", "(?P<x>a|b)", "a\\\\b", "[a-z]+/", "\\.", "", "a b", "\\\\/",
           "(?<n>x)", "\"q\"", "it's"]
REX_PATTERNS = ["(?P<user>\\w+)", "user=(?<u>[^ ]+)", "(?P<a>\"q\")", "(?P<n>\\d+)\\s",
                "(?P<a>x)\n", "(?P<a>')", "(?P<a>\"q\"\\d)", "(?P<a>/)"]
TIME_BOUNDS = [None, None, "@start", "@end-1h", "-7d", "@start-30d", "+90s",
               "2026-12-01T00:00:00Z", "2026-12-01 00:00:00"]
ARITY = {
    "if": 3, "coalesce": 2, "isnull": 1, "lower": 1, "upper": 1, "len": 1, "concat": 3,
    "contains": 2, "startswith": 2, "endswith": 2, "match": 2, "extract": 2, "replace": 3,
    "replace_first": 3, "tonumber": 1, "tostring": 1, "round": 2, "abs": 1, "floor": 1,
    "ceil": 1, "cidrmatch": 2, "now": 0, "in": 3, "case": 3, "split": 2, "substr": 3,
    "trim": 1, "urlencode": 1, "urldecode": 1, "base64_decode": 1, "sha256": 1, "md5": 1,
    "entropy": 1, "json_extract": 2, "mvcount": 1, "mvjoin": 2, "mvindex": 2,
    "is_private_ip": 1, "strftime": 2, "time_bucket": 2, "to_epoch": 1,
}
BINARY_OPS = ["+", "-", "*", "/", "%", "==", "!=", "<", "<=", ">", ">=", "and", "or"]
FILTER_OPS = [":", "=", ">", ">=", "<", "<="]
# A time field is compared with RFC 3339 times only; the parser refuses anything else.
TIME_VALUES = ["2026-12-20T10:00:00Z", "2026-12-20 10:00:00", "2026-12-20T10:00:00.123+05:30",
               "2026-12-20t10:00:00z", "1999-01-01T00:00:00.000000001-08:00"]


class Maker(object):
    """Builds random queries that the parser could have produced."""

    def __init__(self, seed):
        self.rng = random.Random(seed)
        self.subqueries = 0
        self.scalars = []
        self.tables = []

    def pick(self, items):
        return self.rng.choice(items)

    def chance(self, probability):
        return self.rng.random() < probability

    def text(self, low=0, high=8):
        return "".join(self.pick(ALPHABET) for _ in range(self.rng.randint(low, high)))

    def name(self):
        roll = self.rng.random()
        if roll < 0.6:
            return self.pick(PLAIN_NAMES)
        if roll < 0.9:
            return self.pick(ODD_NAMES)
        return self.text(1, 6)

    def names(self, low=1, high=3):
        return tuple(self.name() for _ in range(self.rng.randint(low, high)))

    def identifier(self):
        return self.pick("abcxyz_") + "".join(self.pick("abc019_") for _ in range(self.rng.randint(0, 4)))

    def value(self, need_token):
        text = self.text(0, 8) if self.chance(0.5) else self.pick([
            "alice", "aws:cloudtrail", "198.51.100.0/24", "aws-cli/2.0.1", "a*", "*", "?", "and",
            "or", "not", "in", "let", "=x", "a,b", "a;b", "x}}", "arn:aws:iam::111122223333:root",
            "https://example.com/a?b=c", "2026-12-20T10:00:00Z", "-5", "1.5", "", "a b"])
        quoted = self.chance(0.4)
        if need_token:
            has = any(ch.isalnum() for ch in text) if quoted else any(
                ch.isalnum() or ch in "*?" for ch in text)
            if not has:
                text += "k"
        return A.Value(text, quoted)

    def term_value(self, need_token):
        """The value of a filter term: now and then `$name`, a bound single value."""
        if self.scalars and self.chance(0.15):
            return A.Var(self.pick(self.scalars))
        return self.value(need_token)

    # ----- tables

    def table(self, depth):
        choices = ["lookup"]
        if self.tables:
            choices.append("var")
        if depth < 3 and self.subqueries < 16:
            choices += ["sub", "sub"]
        kind = self.pick(choices)
        if kind == "lookup":
            return A.LookupTable(self.text(0, 6), self.text(0, 5) if self.chance(0.4) else None)
        if kind == "var":
            return A.TableVar(self.pick(self.tables))
        self.subqueries += 1
        return A.Subquery(self.body(depth + 1), self.pick(TIME_BOUNDS), self.pick(TIME_BOUNDS))

    # ----- filter

    def leaf(self, depth):
        roll = self.rng.random()
        if roll < 0.25:
            return A.Term(None, ":", self.term_value(True))
        if roll < 0.75:
            op = self.pick(FILTER_OPS)
            name = self.name()
            if name == "_time" and op not in (":", "=") and not self.chance(0.1):
                return A.Term(name, op, A.Value(self.pick(TIME_VALUES), self.chance(0.4)))
            if name == "_time" and op not in (":", "="):
                name = "time"
            return A.Term(name, op, self.term_value(op == ":"))
        if roll < 0.87:
            return A.Exists(self.name())
        if roll < 0.92:
            return A.MatchAll()
        return A.InSet(self.name(), self.table(depth))

    def node(self, depth, level=0, parent=None):
        roll = self.rng.random()
        if level >= 3 or roll < 0.45:
            return self.leaf(depth)
        if roll < 0.6:
            return A.Not(self.node(depth, level + 1))
        cls = A.And if roll < 0.8 else A.Or
        if cls is parent:
            cls = A.Or if cls is A.And else A.And
        children = tuple(self.node(depth, level + 1, cls) for _ in range(self.rng.randint(2, 4)))
        return cls(children)

    # ----- expressions

    def literal(self):
        roll = self.rng.random()
        if roll < 0.3:
            return A.Lit(self.rng.randint(-1000, 1000))
        if roll < 0.5:
            return A.Lit(self.pick([0.5, -2.25, 1e300, 1.5e-7, 3.0, -0.0, 1e16, 123456.789]))
        if roll < 0.8:
            return A.Lit(self.text(0, 8))
        return A.Lit(self.pick([None, True, False]))

    def match(self):
        field = self.name()
        if self.chance(0.3):
            return A.Match(A.Exists(field))
        if self.chance(0.6):
            return A.Match(A.Term(field, ":", self.term_value(True)))
        children = tuple(
            A.Exists(field) if self.chance(0.15) else A.Term(field, ":", self.term_value(True))
            for _ in range(self.rng.randint(2, 4)))
        return A.Match(A.Or(children))

    def expr(self, depth, level=0, any_var=False):
        roll = self.rng.random()
        if level >= 4 or roll < 0.3:
            pick = self.rng.random()
            if pick < 0.4:
                return self.literal()
            if pick < 0.75:
                return A.Col(self.name())
            if pick < 0.85:
                return A.Regex(self.pick(REGEXES), self.pick(["", "i", "im", "sx", "imsx", "m"]))
            if pick < 0.93 and (self.scalars or any_var):
                return A.Var(self.pick(self.scalars) if self.scalars else self.identifier())
            return self.match()
        if roll < 0.62:
            return A.Binary(self.pick(BINARY_OPS), self.expr(depth, level + 1, any_var),
                            self.expr(depth, level + 1, any_var))
        if roll < 0.74:
            return A.Unary(self.pick(["-", "not"]), self.expr(depth, level + 1, any_var))
        if roll < 0.95 or depth >= 3 or self.subqueries >= 16:
            name = self.pick(sorted(KNOWN_FUNCTIONS))
            return A.Call(name, tuple(
                self.expr(depth, level + 1, any_var) for _ in range(ARITY[name])))
        return A.ToScalar(self.table(depth), self.text(0, 5) if self.chance(0.4) else None)

    # ----- stages

    def aggs(self, depth):
        out = []
        taken = set()
        func = None
        for _ in range(self.rng.randint(1, 6)):
            # repeat a function now and then, so that default names collide
            if func is None or self.chance(0.6):
                func = self.pick(sorted(AGG_FUNCTIONS))
            field, arg, extra, expr = None, None, (), None
            if func == "percentile":
                arg = self.pick([50.0, 90.0, 95.0, 99.0, 75.0, 99.9, 0.0, 100.0, 12.5])
            if func in ("earliest", "latest") or (func == "count" and self.chance(0.4)):
                pass
            elif self.chance(0.4):
                expr = self.expr(depth, 2)
                if isinstance(expr, A.Col) or (
                        isinstance(expr, A.Lit) and isinstance(expr.value, (int, float))
                        and not isinstance(expr.value, bool)):
                    expr = A.Binary("+", expr, A.Lit(1))
            else:
                field = self.name()
                if func == "dc" and self.chance(0.4):
                    extra = self.names(1, 2)
            # The default name, worked out here independently of the parser.
            label = func
            if func == "percentile":
                label = "p" + (str(int(arg)) if arg == int(arg) else repr(arg))
            if expr is not None:
                default = label + "_expr"
                number = 2
                while default in taken:
                    default = "%s_expr%d" % (label, number)
                    number += 1
            elif field is None:
                default = label
            else:
                default = "_".join((label, field) + extra)
            roll = self.rng.random()
            if roll < 0.5:
                alias = default
            elif roll < 0.7:
                # a name written out that looks like somebody else's default name
                alias = "%s_expr%s" % (label, self.pick(["", "2", "3", "4"]))
            else:
                alias = self.name()
            if alias in taken:
                continue
            taken.add(alias)
            out.append(A.Agg(func, field, arg, alias, extra, expr))
        return tuple(out) or (A.Agg("count", None, None, "count"),)

    def stage(self, depth):
        kind = self.rng.randint(0, 13)
        # A stage is not a query when an aggregate is named like a field it is grouped by
        # (the parser refuses it: the group's values would be written over), so the names
        # are kept apart here: `top` and `rare` name their own `count` and `percent`,
        # `timechart` its own `_time`.
        if kind == 0:
            aggs = self.aggs(depth)
            made = set(agg.alias for agg in aggs)
            return A.Stats(aggs, tuple(name for name in self.names(0, 3) if name not in made))
        if kind == 1:
            span = self.pick([1, 30, 45, 60, 90, 300, 3600, 7200, 86400, 604800])
            aggs = (tuple(agg for agg in self.aggs(depth) if agg.alias != "_time")
                    or (A.Agg("count", None, None, "count"),))
            by = self.name() if self.chance(0.5) else None
            if by == "_time" or by in set(agg.alias for agg in aggs):
                by = None
            return A.Timechart(span, aggs, by)
        if kind == 2:
            n = self.rng.randint(1, 50)
            fields = tuple(name for name in self.names() if name not in ("count", "percent"))
            return A.Top(n, fields or ("host",), self.chance(0.5))
        if kind == 3:
            return A.Sort(tuple(A.SortKey(name, self.chance(0.5)) for name in self.names()))
        if kind == 4:
            return A.Head(self.rng.randint(0, 1000))
        if kind == 5:
            return A.Tail(self.rng.randint(0, 1000))
        if kind == 6:
            return A.Fields(self.names(), self.chance(0.3))
        if kind == 7:
            return A.Rename(tuple((self.name(), self.name()) for _ in range(self.rng.randint(1, 3))))
        if kind == 8:
            return A.Where(self.expr(depth))
        if kind == 9:
            return A.Eval(self.name(), self.expr(depth))
        if kind == 10:
            return A.Dedup(self.names())
        if kind == 11:
            return A.Lookup(self.pick(["tor", "asset-inventory", "my table", "", "as", "$t", "a.b"]),
                            self.name(), self.name() if self.chance(0.4) else None,
                            self.names(0, 2))
        if kind == 12:
            return A.Join(self.pick(["left", "inner", "anti"]), self.table(depth), self.name(),
                          self.name(), self.pick([None, None, "p", "my prefix", "", "a.b", "on"]))
        return A.Rex(self.name(), self.pick(REX_PATTERNS))

    # ----- queries

    def body(self, depth):
        roll = self.rng.random()
        if roll < 0.15:
            node = A.MatchAll()
        else:
            node = self.node(depth)
        indexes = ()
        if self.chance(0.2):
            indexes = tuple(self.pick(["main", "prod-*", "*", "my index", "a:b", "", "x)"])
                            for _ in range(self.rng.randint(1, 3)))
        stages = tuple(self.stage(depth) for _ in range(self.rng.randint(0, 3 if depth else 4)))
        return A.Query(node, stages, indexes)

    def query(self):
        lets = []
        for _ in range(self.rng.randint(0, 3) if self.chance(0.4) else 0):
            name = self.identifier()
            if name in self.scalars or name in self.tables:
                continue
            if self.chance(0.5):
                lets.append(A.Let(name, self.table(0)))
                self.tables.append(name)
            else:
                lets.append(A.Let(name, self.expr(0)))
                self.scalars.append(name)
        body = self.body(0)
        return A.Query(body.filter, body.stages, body.indexes, tuple(lets))


def test_random_asts_round_trip():
    kinds = set()
    for seed in range(3000):
        query = Maker(seed).query()
        try:
            check_round_trip(query)
        except AssertionError as error:
            raise AssertionError("seed %d: %s" % (seed, error))
        kinds.update(type(stage).__name__ for stage in query.stages)
    # the generator reaches every stage type
    assert kinds == {"Stats", "Timechart", "Top", "Sort", "Head", "Tail", "Fields", "Rename",
                     "Where", "Eval", "Dedup", "Lookup", "Join", "Rex"}


def test_the_generator_reaches_the_forms_the_parser_reads_specially():
    """`$name` as a term's value, a time comparison, and unquoted text that starts with
    `-`, `!` or `$` and so needs the cidr`...` spelling to read back as text."""
    seen = {"var": 0, "time": 0, "sign": 0, "dollar": 0}

    def visit(node):
        if isinstance(node, tuple):
            for item in node:
                visit(item)
        elif hasattr(node, "__dataclass_fields__"):
            if isinstance(node, A.Term):
                value = node.value
                if isinstance(value, A.Var):
                    seen["var"] += 1
                elif node.field == "_time" and node.op in (">", ">=", "<", "<="):
                    seen["time"] += 1
                elif node.field is None and not value.quoted and value.text[:1] in ("-", "!"):
                    seen["sign"] += 1
                elif not value.quoted and value.text[:1] == "$":
                    seen["dollar"] += 1
            for name in node.__dataclass_fields__:
                visit(getattr(node, name))

    for seed in range(3000):
        visit(Maker(seed).query())
    assert all(count >= 20 for count in seen.values()), seen


def test_random_expressions_round_trip():
    for seed in range(3000):
        maker = Maker(seed + 100000)
        expr = maker.expr(0, any_var=True)
        text = format_expr(expr)
        try:
            again = parse_expr(text)
        except QueryError as error:
            raise AssertionError("seed %d: %s\n  text: %r" % (seed, error, text))
        assert again == expr, "seed %d\n  text: %r" % (seed, text)
        assert repr(again) == repr(expr), "seed %d\n  text: %r" % (seed, text)
        assert format_expr(again) == text


# --------------------------------------------------------------------------- garbage

SOUP = ["|", " ", " ", "(", ")", "{{", "}}", ",", ";", ":", "=", "!=", ">=", "<", "*", "-", "+",
        "/", "%", "\"", "'", "`", "\\", "$", "and", "or", "not", "in", "let", "as", "by", "on",
        "where", "stats", "count()", "count", "sum(", "eval", "head", "sort", "fields", "top",
        "timechart", "span=5m", "join", "type=inner", "lookup", "lookuptable(", "toscalar(",
        "rex", "dedup", "rename", "groupbycount", "percentile", "earliest=", "latest=-7d",
        "_index", "@index=", "f", "g.h", "x", "5", "2.5", "1e999", "true", "null", "\"s\"",
        "'t'", "`n`", "r\"", "r#\"", "cidr`", "/re/i", "$v", "a:b", "f:(a b)", "f=*", "arn:x",
        "len(", "if(", "match(", "/", "\n", "\t", "\u00e9", "\x00", "\u2028", "9", "_"]
SEEDS = WRITTEN + [
    "a | eval(x = 1) | head(10) | table(a, b)",
    "f:(a b c) g=(d, e) h in (i, j) k!=l m>=5 `n o`:p",
    "x | stats count() as n, p95(t), percentile(99.9, u), dc(v, w) by y | where n > 5 and z:*",
    "let a = {{ b in {{ c in {{ d }} }} }}; e in $a | join type=anti $a on k prefix p",
    "x | where -a * (b + 1) / len(c) >= 2 or not match(d, /e\\/f/i) and g != \"h\\\"i\"",
]


def garbage(rng):
    roll = rng.random()
    if roll < 0.3:
        return "".join(rng.choice(ALPHABET) for _ in range(rng.randint(0, 60)))
    if roll < 0.6:
        return "".join(rng.choice(SOUP) + rng.choice(["", " "]) for _ in range(rng.randint(1, 25)))
    text = rng.choice(SEEDS)
    for _ in range(rng.randint(1, 5)):
        at = rng.randint(0, len(text))
        action = rng.random()
        if action < 0.35:
            text = text[:at] + text[at + rng.randint(1, 4):]
        elif action < 0.7:
            text = text[:at] + rng.choice(SOUP) + text[at:]
        elif action < 0.85:
            text = text[:at]
        else:
            text = text[:at] + rng.choice(ALPHABET) + text[at + 1:]
    return text


def run_with_limit(seconds, work):
    """Run `work()`; fail instead of hanging when the platform has alarms."""
    if not hasattr(signal, "SIGALRM"):
        return work()

    def expired(signum, frame):
        raise AssertionError("the parser did not finish in %d seconds" % seconds)

    previous = signal.signal(signal.SIGALRM, expired)
    signal.alarm(seconds)
    try:
        return work()
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


def test_garbage_only_raises_query_error():
    rng = random.Random(20261224)
    texts = [garbage(rng) for _ in range(6000)]
    outcome = {"parsed": 0, "refused": 0, "slowest": 0.0}

    def work():
        for text in texts:
            started = time.time()
            for function in (parse, parse_expr):
                try:
                    result = function(text)
                except QueryError as error:
                    outcome["refused"] += 1
                    assert error.message
                    assert error.position is None or 0 <= error.position <= len(text), text
                    continue
                except Exception as error:  # pragma: no cover - the failure this test is for
                    raise AssertionError("%s(%r) raised %s: %s" % (
                        function.__name__, text, type(error).__name__, error))
                outcome["parsed"] += 1
                # whatever the parser accepts must also survive the round trip
                if function is parse:
                    try:
                        check_round_trip(result)
                    except AssertionError as error:
                        raise AssertionError("from garbage %r: %s" % (text, error))
                else:
                    assert parse_expr(format_expr(result)) == result, text
            outcome["slowest"] = max(outcome["slowest"], time.time() - started)

    run_with_limit(120, work)
    # the mix must exercise both outcomes, or the test proves little
    assert outcome["parsed"] > 500
    assert outcome["refused"] > 2000
    assert outcome["slowest"] < 2.0


def test_hostile_inputs_finish_quickly():
    hostile = [
        "(" * 20000, ")" * 20000, "not " * 20000, "a " * 20000, "a or " * 20000 + "b",
        "x | where " + "(" * 20000, "x | where " + "-" * 20000 + "1", "x | where " + "a + " * 20000 + "b",
        "x | where " + "len(" * 20000, "{{" * 20000, "f in " + "{{ g in " * 50, "f:(" + "a " * 20000 + ")",
        "\"" + "a" * 100000, "x | where /" + "a" * 100000, "`" * 9999, "| " * 20000,
        "x | eval " + "a = 1, " * 5000 + "b = 2", "x | " + "where(" * 2000,
        "x | stats " + "count(), " * 2000, "f=" + "=" * 50000, "let " * 20000,
        "let a = 1; " * 3 + "x", "x | where 1" + "0" * 5000 + " > 0", "a" * 200000,
        "-" * 20000 + "a", "!" * 20000 + "a", "-(" * 20000, "a " + "-b " * 20000, "-" * 20000,
        "!-" * 10000 + "(a)", "f=" + "-" * 50000, "a " + "$v " * 20000, "_time>" + "-" * 50000,
    ]

    def work():
        for text in hostile:
            started = time.time()
            for function in (parse, parse_expr):
                try:
                    function(text)
                except QueryError:
                    pass
            assert time.time() - started < 5.0, text[:40]

    run_with_limit(120, work)
