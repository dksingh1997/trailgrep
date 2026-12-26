"""Expression evaluator: operators, null rules and every function, built from AST nodes."""

import hashlib
import math

import pytest

from trailgrep.query import QueryError, ast
from trailgrep.query.expr import FUNCTIONS, compile_expr, evaluate

B, U, L, C, F = ast.Binary, ast.Unary, ast.Lit, ast.Col, ast.Call

ROW = {
    "n": 7,
    "f": 2.5,
    "s": "12",
    "z": 0,
    "name": "Alice Smith",
    "empty": "",
    "flag": True,
    "off": False,
    "nothing": None,
    "userIdentity.arn": "arn:aws:iam::111122223333:user/alice",
    "userIdentity": {"type": "IAMUser", "userName": "alice"},
    "ip": "198.51.100.7",
    "ips": ["10.1.2.3", "203.0.113.9", "10.1.2.3"],
    "resources": [{"type": "bucket", "size": 3}, {"type": "role", "size": 5}],
    "ua": "aws-cli/2.0.1 Python/3.11",
    "_time": "2026-12-20T10:03:01.123Z",
    "payload": '{"a": {"b": [10, {"c": "deep"}], "t": true, "n": null}, "x.y": 1}',
    "url": "https://example.com/a b?q=1&r=%2F",
}


def ev(expr, row=None, now=None):
    return evaluate(expr, ROW if row is None else row, now)


def call(name, *args):
    return F(name, tuple(a if hasattr(a, "__dataclass_fields__") else L(a) for a in args))


# --------------------------------------------------------------------------- columns


def test_columns():
    assert ev(C("n")) == 7 and ev(C("name")) == "Alice Smith"
    assert ev(C("missing")) is None and ev(C("nothing")) is None
    assert ev(C("userIdentity.arn")) == "arn:aws:iam::111122223333:user/alice"  # the key as written
    assert ev(C("userIdentity.type")) == "IAMUser"  # then the nested path
    assert ev(C("userIdentity")) is None  # an object has no leaf of its own
    assert ev(C("ips")) == "10.1.2.3"  # multi-valued: first leaf
    assert ev(C("resources.type")) == "bucket" and ev(C("resources.size")) == 3
    assert ev(C("flag")) is True and ev(C("off")) is False and ev(C("empty")) == ""
    assert ev(C("a.b"), {"a.b": 1, "a": {"b": 2}}) == 1
    assert ev(C("a.b"), {"a": {"b": 2}, "a.b": 1}) == 1
    assert ev(C("a.b"), {"a.b": None, "a": {"b": 2}}) == 2
    assert ev(C("a"), {"a": [None, [], ["x", "y"]]}) == "x"
    assert ev(C("a"), {"a": []}) is None
    assert ev(L(None)) is None and ev(L(True)) is True and ev(L("x")) == "x" and ev(L(1.5)) == 1.5


# --------------------------------------------------------------------------- arithmetic

ARITHMETIC = [
    ("+", 2, 3, 5), ("-", 2, 3, -1), ("*", 4, 2.5, 10.0), ("/", 7, 2, 3.5), ("/", 6, 2, 3),
    ("/", 6.0, 2, 3.0), ("/", 1, 3, 1 / 3.0), ("%", 7, 3, 1), ("%", 7.5, 2, 1.5), ("%", -7, 3, 2),
    ("+", "12", 1, 13), ("+", "1.5", "2.5", 4.0), ("*", "3", "4", 12), ("-", " 5 ", 1, 4),
    ("+", 10 ** 30, 1, 10 ** 30 + 1),
    # null, non-numbers, division by zero
    ("+", None, 1, None), ("+", 1, None, None), ("-", None, None, None), ("*", "abc", 2, None),
    ("+", "a", "b", None), ("+", True, 1, None), ("/", 1, 0, None), ("/", 1.5, 0.0, None),
    ("%", 5, 0, None), ("/", None, 0, None), ("*", 1e308, 10, None), ("+", "", 1, None),
]


@pytest.mark.parametrize("op,left,right,expected", ARITHMETIC)
def test_arithmetic(op, left, right, expected):
    got = ev(B(op, L(left), L(right)))
    assert got == expected and type(got) is type(expected)


def test_arithmetic_on_columns_and_unary():
    assert ev(B("/", B("*", L(100), C("n")), L(2))) == 350
    assert ev(B("+", C("s"), C("n"))) == 19
    assert ev(B("+", C("missing"), C("n"))) is None
    assert ev(B("*", C("resources.size"), L(2))) == 6
    assert ev(U("-", C("n"))) == -7 and ev(U("-", C("s"))) == -12 and ev(U("-", L(2.5))) == -2.5
    assert ev(U("-", C("missing"))) is None and ev(U("-", L("x"))) is None and ev(U("-", L(True))) is None
    assert ev(U("+", C("s"))) == 12
    with pytest.raises(QueryError):
        ev(U("~", L(1)))
    with pytest.raises(QueryError):
        ev(B("**", L(1), L(2)))


# --------------------------------------------------------------------------- comparisons

COMPARISONS = [
    ("==", 1, 1, True), ("=", 1, 1, True), ("==", 1, 1.0, True), ("==", 1, 2, False), ("!=", 1, 2, True),
    ("<", 1, 2, True), ("<=", 2, 2, True), (">", 2, 1, True), (">=", 1, 2, False), ("<", 2.5, 2, False),
    # numeric strings against a number are numbers
    ("==", "12", 12, True), ("==", 12, "12.0", True), ("<", "9", 10, True), (">", 10, "9", True),
    ("==", " 12 ", 12, True), ("!=", "12", 12, False),
    # two strings compare as strings
    ("<", "10", "9", True), ("==", "12", "12.0", False), ("<", "abc", "abd", True), ("==", "a", "a", True),
    ("==", "a", "A", False), (">", "b", "a", True), ("<=", "a", "a", True), ("!=", "a", "b", True),
    # a number against text that is not numeric: by string form
    ("==", 200, "abc", False), ("!=", 200, "abc", True), ("<", 200, "abc", True), (">", 200, "abc", False),
    # booleans
    ("==", True, True, True), ("==", True, False, False), ("==", True, "true", True), ("!=", False, "false", False),
    ("==", True, 1, False), ("<", False, True, True),
    # null is never equal, never different, never ordered
    ("==", None, None, False), ("!=", None, None, False), ("==", None, 1, False), ("!=", None, 1, False),
    ("<", None, 1, False), ("<=", 1, None, False), (">", None, "a", False), (">=", None, None, False),
    ("=", None, "", False), ("!=", "", None, False),
]


@pytest.mark.parametrize("op,left,right,expected", COMPARISONS)
def test_comparisons(op, left, right, expected):
    assert ev(B(op, L(left), L(right))) is expected


def test_comparisons_on_columns():
    assert ev(B(">", C("n"), L(5))) is True and ev(B(">", C("s"), L(5))) is True
    assert ev(B("==", C("name"), L("Alice Smith"))) is True
    assert ev(B("==", C("missing"), L(1))) is False and ev(B("!=", C("missing"), L(1))) is False
    assert ev(B("==", C("ips"), L("10.1.2.3"))) is True  # first leaf
    assert ev(B("==", C("flag"), L(True))) is True and ev(B("==", C("off"), L("false"))) is True
    assert ev(B("==", C("userIdentity.type"), L("IAMUser"))) is True


# --------------------------------------------------------------------------- logic

T_, F_, N_ = L(True), L(False), L(None)
LOGIC = [
    (B("and", T_, T_), True), (B("and", T_, F_), False), (B("and", F_, T_), False), (B("and", F_, F_), False),
    (B("or", T_, F_), True), (B("or", F_, T_), True), (B("or", F_, F_), False), (B("or", T_, T_), True),
    # null is false for and / or
    (B("and", N_, T_), False), (B("and", T_, N_), False), (B("and", N_, N_), False),
    (B("or", N_, T_), True), (B("or", T_, N_), True), (B("or", N_, F_), False), (B("or", N_, N_), False),
    # not
    (U("not", T_), False), (U("not", F_), True), (U("not", N_), True), (U("not", U("not", N_)), False),
    (U("not", C("missing")), True), (U("not", B("==", C("missing"), L(1))), True),
    # truthiness of other values
    (U("not", L(0)), True), (U("not", L(1)), False), (U("not", L("")), True), (U("not", L("x")), False),
    (U("not", L(0.0)), True), (B("and", L(1), L("x")), True), (B("or", L(0), L("")), False),
    (B("and", C("flag"), C("n")), True), (B("or", C("off"), C("z")), False), (B("or", C("empty"), C("name")), True),
]


@pytest.mark.parametrize("expr,expected", LOGIC, ids=lambda x: None)
def test_logic(expr, expected):
    assert ev(expr) is expected


def test_logic_short_circuits():
    bad = call("match", "x", "(")  # would raise if evaluated
    assert ev(B("and", F_, bad)) is False and ev(B("or", T_, bad)) is True
    assert ev(call("if", True, 1, bad)) == 1 and ev(call("if", False, bad, 2)) == 2
    assert ev(call("coalesce", 1, bad)) == 1 and ev(call("case", True, "a", bad, "b")) == "a"
    with pytest.raises(QueryError):
        ev(B("and", T_, bad))


# --------------------------------------------------------------------------- unresolved nodes


def test_unresolved_nodes_and_bad_calls_are_query_errors():
    for expr in (
        ast.Var("limit"),
        ast.ToScalar(ast.TableVar("t")),
        B("+", L(1), ast.Var("x")),
        call("if", ast.ToScalar(ast.LookupTable("t"), "c"), 1, 2),
        call("no_such_function", 1),
        call("lower"),
        call("lower", "a", "b"),
        call("if", True, 1),
        call("now", 1),
        call("substr", "abc"),
        call("round", 1, 2, 3),
        ast.Match(ast.InSet("f", ast.TableVar("t"))),
        ast.Match(ast.Term("f", ":", ast.Value("--"))),
        "not an expression",
    ):
        with pytest.raises(QueryError):
            ev(expr)


def test_bad_regex_is_a_query_error_at_first_use():
    for name, args in (("match", ("abc", "(")), ("extract", ("abc", "[a")), ("replace", ("abc", "a{2,1}", "x")),
                       ("replace_first", ("abc", "(?P<n", "x"))):
        expr = call(name, *args)
        compiled = compile_expr(expr)  # compiling is fine
        with pytest.raises(QueryError):
            compiled(ROW, None)
        with pytest.raises(QueryError):
            FUNCTIONS[name](*args)
    with pytest.raises(QueryError):
        ev(call("match", "abc", ast.Regex("(", "")))
    with pytest.raises(QueryError):
        ev(call("match", "abc", ast.Regex("a", "q")))
    with pytest.raises(QueryError):
        ev(call("replace", "abc", "b", "\\9"))
    with pytest.raises(QueryError):
        ev(call("match", C("missing"), "("))  # even when the input is null: errors do not depend on data


# --------------------------------------------------------------------------- match nodes


def test_match_node_evaluates_a_filter_against_the_row():
    T, V = ast.Term, ast.Value
    assert ev(ast.Match(ast.Exists("userIdentity.arn"))) is True
    assert ev(ast.Match(ast.Exists("emp.email"))) is False
    assert ev(ast.Match(ast.Not(ast.Exists("b.eventName")))) is True
    assert ev(ast.Match(T("ua", ":", V("aws-cli")))) is True
    assert ev(ast.Match(T("n", ">=", V("7")))) is True
    assert ev(ast.Match(ast.And((T("n", ">=", V("5")), ast.Or((T("name", ":", V("bob")), T("name", ":", V("alice"))))))))
    assert ev(B("and", ast.Match(T("ip", ":", V("198.51.100.0/24"))), B(">", C("n"), L(1)))) is True
    assert ev(U("not", ast.Match(T(None, ":", V("smith"))))) is False
    node = ast.Match(ast.Exists("n"))
    assert compile_expr(node) is compile_expr(node)  # compiled once, cached
    assert evaluate(node, {"n": 1}) is True and evaluate(node, {}) is False


# --------------------------------------------------------------------------- functions

CANONICAL = (
    "if coalesce isnull lower upper len concat contains startswith endswith match extract replace "
    "replace_first tonumber tostring round abs floor ceil cidrmatch now in case split substr trim urlencode "
    "urldecode base64_decode sha256 md5 entropy json_extract mvcount mvjoin mvindex is_private_ip strftime "
    "time_bucket to_epoch"
).split()


def test_function_table_has_exactly_the_canonical_names():
    assert sorted(FUNCTIONS) == sorted(CANONICAL) and len(CANONICAL) == 41
    assert all(callable(function) for function in FUNCTIONS.values())


JSON = '{"a": {"b": [10, {"c": "deep"}], "t": true, "n": null}, "x.y": 1, "f": 1.5}'
T0 = "2026-12-20T10:03:01.123Z"

# name, arguments, expected: normal inputs first, then bad ones (null, wrong type).
CASES = [
    ("if", (True, "a", "b"), "a"), ("if", (False, "a", "b"), "b"), ("if", (None, "a", "b"), "b"),
    ("if", (1, "a", "b"), "a"), ("if", ("", "a", "b"), "b"), ("if", (0, "a", None), None),
    ("coalesce", (None, None, 3), 3), ("coalesce", (None,), None), ("coalesce", ("", 1), ""),
    ("coalesce", (0, 1), 0), ("coalesce", (False, 1), False),
    ("isnull", (None,), True), ("isnull", ("",), False), ("isnull", (0,), False), ("isnull", (False,), False),
    ("lower", ("AbC",), "abc"), ("lower", (None,), None), ("lower", (12,), "12"), ("lower", (True,), "true"),
    ("upper", ("AbC",), "ABC"), ("upper", (None,), None), ("upper", (2.5,), "2.5"),
    ("len", ("hello",), 5), ("len", ("",), 0), ("len", (None,), None), ("len", (12345,), 5), ("len", ("ünï",), 3),
    ("concat", ("a", "b", "c"), "abc"), ("concat", ("a", None, "c"), "ac"), ("concat", ("n=", 3), "n=3"),
    ("concat", (None,), ""), ("concat", (True, 1.5), "true1.5"),
    ("contains", ("hello", "ell"), True), ("contains", ("hello", "ELL"), False), ("contains", ("hello", ""), True),
    ("contains", (None, "a"), None), ("contains", ("a", None), None), ("contains", (1234, 23), True),
    ("startswith", ("hello", "he"), True), ("startswith", ("hello", "lo"), False), ("startswith", (None, "a"), None),
    ("startswith", ("a", None), None), ("startswith", (200, "2"), True),
    ("endswith", ("hello", "lo"), True), ("endswith", ("hello", "he"), False), ("endswith", (None, "a"), None),
    ("endswith", ("a", None), None),
    ("match", ("aws-cli/2.0.1", r"cli/\d+"), True), ("match", ("aws-cli", r"^cli"), False),
    ("match", ("ABC", "abc"), False), ("match", (None, "a"), None), ("match", ("a", None), None),
    ("match", (404, r"^4\d\d$"), True),
    ("extract", ("user=alice id=7", r"user=(\w+)"), "alice"), ("extract", ("user=alice", r"\w+"), "user"),
    ("extract", ("user=alice", r"id=(\d+)"), None), ("extract", ("a=1 b=2", r"(\w)=(\d) (\w)=(\d)", 4), "2"),
    ("extract", ("a=1", r"(?P<k>\w)=(?P<v>\d)", "v"), "1"), ("extract", ("a=1", r"(?<k>\w)=(?<v>\d)", "k"), "a"),
    ("extract", ("a=1", r"(\w)=(\d)", 9), None), ("extract", ("a=1", r"(\w)=(\d)", "nope"), None),
    ("extract", (None, r"(a)"), None), ("extract", ("a", None), None), ("extract", ("ab", r"(x)?b"), None),
    ("replace", ("a-b-c", "-", "+"), "a+b+c"), ("replace", ("aaa", "a", ""), ""), ("replace", ("abc", "x", "y"), "abc"),
    ("replace", ("john smith", r"(\w+) (\w+)", r"\2 \1"), "smith john"), ("replace", (None, "a", "b"), None),
    ("replace", ("a", None, "b"), None), ("replace", ("a", "a", None), None), ("replace", (1001, "0", "9"), "1991"),
    ("replace_first", ("a-b-c", "-", "+"), "a+b-c"), ("replace_first", ("abc", "x", "y"), "abc"),
    ("replace_first", (None, "a", "b"), None), ("replace_first", ("aa", "a", None), None),
    ("tonumber", ("42",), 42), ("tonumber", ("4.5",), 4.5), ("tonumber", (" 7 ",), 7), ("tonumber", (3,), 3),
    ("tonumber", ("1e3",), 1000.0), ("tonumber", ("-0.5",), -0.5), ("tonumber", ("abc",), None),
    ("tonumber", (None,), None), ("tonumber", (True,), None), ("tonumber", ("",), None), ("tonumber", ("0x1f",), None),
    ("tostring", (42,), "42"), ("tostring", (2.5,), "2.5"), ("tostring", (True,), "true"), ("tostring", ("a",), "a"),
    ("tostring", (None,), None), ("tostring", (2.0,), "2.0"),
    ("round", (2.5,), 3), ("round", (3.5,), 4), ("round", (-2.5,), -3), ("round", (2.4,), 2), ("round", (2.675, 2), 2.68),
    ("round", (1.005, 2), 1.01), ("round", (7,), 7), ("round", (1234, -2), 1200), ("round", (1250, -2), 1300),
    ("round", ("2.5",), 3), ("round", (3.14159, 3), 3.142), ("round", (None,), None), ("round", ("x",), None),
    ("round", (1.5, None), None), ("round", (1.5, 0.5), None),
    ("abs", (-3,), 3), ("abs", (3.5,), 3.5), ("abs", ("-2",), 2), ("abs", (None,), None), ("abs", ("x",), None),
    ("floor", (2.7,), 2), ("floor", (-2.1,), -3), ("floor", (5,), 5), ("floor", ("2.9",), 2), ("floor", (None,), None),
    ("floor", ("x",), None),
    ("ceil", (2.1,), 3), ("ceil", (-2.9,), -2), ("ceil", (5,), 5), ("ceil", ("2.1",), 3), ("ceil", (None,), None),
    ("ceil", (True,), None),
    ("cidrmatch", ("198.51.100.0/24", "198.51.100.7"), True), ("cidrmatch", ("198.51.100.0/24", "203.0.113.7"), False),
    ("cidrmatch", ("2001:db8::/32", "2001:db8::1"), True), ("cidrmatch", ("2001:db8::/32", "198.51.100.7"), False),
    ("cidrmatch", ("10.0.0.0/8", "not an ip"), False), ("cidrmatch", ("10.0.0.0/8", None), None),
    ("cidrmatch", (None, "10.1.1.1"), None), ("cidrmatch", ("garbage", "10.1.1.1"), None),
    ("cidrmatch", ("10.0.0.0/8", " 10.9.9.9 "), True), ("cidrmatch", ("0.0.0.0/0", "8.8.8.8"), True),
    ("in", (2, 1, 2, 3), True), ("in", (5, 1, 2, 3), False), ("in", ("b", "a", "b"), True), ("in", ("2", 1, 2), True),
    ("in", (None, None, 1), False), ("in", (1,), False), ("in", ("B", "a", "b"), False), ("in", (1, None, 1), True),
    ("case", (False, "a", True, "b", "c"), "b"), ("case", (False, "a", False, "b", "c"), "c"),
    ("case", (False, "a", False, "b"), None), ("case", (True, "a"), "a"), ("case", (None, "a", "z"), "z"),
    ("case", ("only",), "only"),
    ("split", ("a,b,c", ","), ["a", "b", "c"]), ("split", ("abc", ","), ["abc"]), ("split", ("abc", ""), ["a", "b", "c"]),
    ("split", ("a::b", "::"), ["a", "b"]), ("split", (None, ","), None), ("split", ("a", None), None),
    ("split", ("", ","), [""]),
    ("substr", ("abcdef", 2), "cdef"), ("substr", ("abcdef", 2, 3), "cde"), ("substr", ("abcdef", 0, 1), "a"),
    ("substr", ("abcdef", -2), "ef"), ("substr", ("abcdef", 10), ""), ("substr", ("abcdef", 4, 100), "ef"),
    ("substr", ("abcdef", -100, 2), "ab"), ("substr", ("abcdef", "1", "2"), "bc"), ("substr", (None, 1), None),
    ("substr", ("abc", None), None), ("substr", ("abc", 1.5), None), ("substr", ("abc", 1, -1), None),
    ("substr", ("abc", "x"), None), ("substr", (12345, 1, 2), "23"),
    ("trim", ("  a b \t\n",), "a b"), ("trim", ("",), ""), ("trim", (None,), None), ("trim", (5,), "5"),
    ("urlencode", ("a b/c?d=e&f",), "a%20b%2Fc%3Fd%3De%26f"), ("urlencode", ("ü",), "%C3%BC"),
    ("urlencode", (None,), None), ("urlencode", ("safe-_.~",), "safe-_.~"),
    ("urldecode", ("a%20b%2Fc",), "a b/c"), ("urldecode", ("%C3%BC",), "ü"), ("urldecode", ("a+b",), "a+b"),
    ("urldecode", ("100%",), "100%"), ("urldecode", (None,), None),
    ("base64_decode", ("aGVsbG8=",), "hello"), ("base64_decode", ("aGVsbG8",), "hello"),
    ("base64_decode", ("_-8",), "\ufffd\ufffd"), ("base64_decode", ("",), ""), ("base64_decode", ("a",), None),
    ("base64_decode", ("not base64!",), None), ("base64_decode", (None,), None),
    ("base64_decode", ("cG93ZXJzaGVsbCAtZW5j",), "powershell -enc"),
    ("sha256", ("abc",), hashlib.sha256(b"abc").hexdigest()), ("sha256", ("",), hashlib.sha256(b"").hexdigest()),
    ("sha256", (None,), None), ("sha256", (12,), hashlib.sha256(b"12").hexdigest()),
    ("md5", ("abc",), "900150983cd24fb0d6963f7d28e17f72"), ("md5", (None,), None),
    ("entropy", ("aaaa",), 0.0), ("entropy", ("ab",), 1.0), ("entropy", ("abcd",), 2.0), ("entropy", ("",), 0.0),
    ("entropy", ("aab",), -(2 / 3.0 * math.log2(2 / 3.0) + 1 / 3.0 * math.log2(1 / 3.0))), ("entropy", (None,), None),
    ("json_extract", (JSON, "a.b.0"), 10), ("json_extract", (JSON, "a.b.1.c"), "deep"), ("json_extract", (JSON, "a.t"), True),
    ("json_extract", (JSON, "a.n"), None), ("json_extract", (JSON, "x.y"), 1), ("json_extract", (JSON, "f"), 1.5),
    ("json_extract", (JSON, "a.b"), '[10,{"c":"deep"}]'), ("json_extract", (JSON, "a.b.-1.c"), "deep"),
    ("json_extract", (JSON, "missing"), None), ("json_extract", (JSON, "a.b.9"), None), ("json_extract", (JSON, "a.b.x"), None),
    ("json_extract", (JSON, "f.deeper"), None), ("json_extract", ("not json", "a"), None), ("json_extract", (None, "a"), None),
    ("json_extract", (JSON, None), None), ("json_extract", ("[1, 2]", "1"), 2), ("json_extract", ("5", ""), 5),
    ("mvcount", (["a", "b", "a"],), 3), ("mvcount", ("a",), 1), ("mvcount", (None,), 0), ("mvcount", ([],), 0),
    ("mvcount", ([["a"], [None, "b"]],), 2),
    ("mvjoin", (["a", "b"], ","), "a,b"), ("mvjoin", ([1, True, 2.5], "|"), "1|true|2.5"), ("mvjoin", ("a", ","), "a"),
    ("mvjoin", (None, ","), None), ("mvjoin", ([], ","), None), ("mvjoin", (["a"], None), None), ("mvjoin", (["a", "b"], ""), "ab"),
    ("mvindex", (["a", "b", "c"], 0), "a"), ("mvindex", (["a", "b", "c"], 2), "c"), ("mvindex", (["a", "b", "c"], -1), "c"),
    ("mvindex", (["a", "b", "c"], 3), None), ("mvindex", (["a", "b", "c"], -4), None), ("mvindex", ("a", 0), "a"),
    ("mvindex", (None, 0), None), ("mvindex", (["a"], None), None), ("mvindex", (["a"], "x"), None), ("mvindex", (["a", "b"], "1"), "b"),
    ("is_private_ip", ("10.1.2.3",), True), ("is_private_ip", ("172.16.0.1",), True), ("is_private_ip", ("172.32.0.1",), False),
    ("is_private_ip", ("192.168.1.1",), True), ("is_private_ip", ("127.0.0.1",), True), ("is_private_ip", ("169.254.1.1",), True),
    ("is_private_ip", ("100.64.0.1",), True), ("is_private_ip", ("198.51.100.7",), False), ("is_private_ip", ("203.0.113.9",), False),
    ("is_private_ip", ("8.8.8.8",), False), ("is_private_ip", ("::1",), True), ("is_private_ip", ("fd00::1",), True),
    ("is_private_ip", ("fe80::1",), True), ("is_private_ip", ("2001:db8::1",), False), ("is_private_ip", ("::ffff:10.0.0.1",), True),
    ("is_private_ip", ("::ffff:8.8.8.8",), False), ("is_private_ip", ("not an ip",), False), ("is_private_ip", (None,), None),
    ("is_private_ip", (5,), False),
    ("strftime", (T0, "%Y-%m-%d"), "2026-12-20"), ("strftime", (T0, "%H:%M:%S"), "10:03:01"), ("strftime", (0, "%Y"), "1970"),
    ("strftime", (1797760981, "%Y-%m-%dT%H:%M"), "2026-12-20T10:03"), ("strftime", ("2026-12-20T12:03:01+02:00", "%H"), "10"),
    ("strftime", (None, "%Y"), None), ("strftime", (T0, None), None), ("strftime", ("yesterday", "%Y"), None),
    ("time_bucket", (T0, "5m"), "2026-12-20T10:00:00Z"), ("time_bucket", (T0, "1h"), "2026-12-20T10:00:00Z"),
    ("time_bucket", (T0, "1d"), "2026-12-20T00:00:00Z"), ("time_bucket", (T0, "1s"), "2026-12-20T10:03:01Z"),
    ("time_bucket", (T0, 60), "2026-12-20T10:03:00Z"), ("time_bucket", (T0, "100ms"), "2026-12-20T10:03:01.1Z"),
    ("time_bucket", (1797760981, "5m"), "2026-12-20T10:00:00Z"), ("time_bucket", (None, "5m"), None),
    ("time_bucket", (T0, None), None), ("time_bucket", (T0, "soon"), None), ("time_bucket", (T0, 0), None),
    ("time_bucket", ("nope", "5m"), None),
    ("to_epoch", (T0,), 1797760981.123), ("to_epoch", ("2026-12-20T10:03:01Z",), 1797760981), ("to_epoch", (1797760981,), 1797760981),
    ("to_epoch", ("1970-01-01T00:00:00Z",), 0), ("to_epoch", (1797760981123,), 1797760981.123), ("to_epoch", (None,), None),
    ("to_epoch", ("nope",), None), ("to_epoch", (True,), None), ("to_epoch", ("1797760981",), 1797760981),
]


@pytest.mark.parametrize("name,args,expected", CASES, ids=lambda x: None)
def test_functions_direct_and_through_evaluate(name, args, expected):
    direct = FUNCTIONS[name](*args)
    assert direct == expected and type(direct) is type(expected), (name, args, direct)
    if not any(isinstance(arg, list) for arg in args):
        through = ev(call(name, *args))
        assert through == expected and type(through) is type(expected), (name, args, through)


@pytest.mark.parametrize("name", CANONICAL)
def test_functions_never_raise_on_bad_input_types(name):
    function = FUNCTIONS[name]
    junk = [None, True, -1, 2.5, "", "x", [], ["a", None], {"k": 1}, object(), float("nan"), float("inf"), 10 ** 400]
    checked = 0
    for first in junk:
        for second in (None, "x", 3, [], {"k": 1}):
            for args in ((first,), (first, second), (second, first), (first, second, second), ()):
                try:
                    function(*args)
                except QueryError:
                    pass  # only a bad regex or replacement template
                checked += 1
    assert checked == len(junk) * 5 * 5


def test_now():
    assert ev(call("now"), now=1797760981) == 1797760981
    assert ev(B("-", call("now"), call("to_epoch", C("_time"))), now=1797760991) == pytest.approx(9.877)
    wall = ev(call("now"))
    assert isinstance(wall, int) and wall > 1700000000 and FUNCTIONS["now"]() >= wall


def test_multi_value_functions_see_every_leaf():
    assert ev(call("mvcount", C("ips"))) == 3 and ev(call("mvcount", C("n"))) == 1
    assert ev(call("mvcount", C("missing"))) == 0 and ev(call("mvcount", C("resources.type"))) == 2
    assert ev(call("mvjoin", C("ips"), ",")) == "10.1.2.3,203.0.113.9,10.1.2.3"
    assert ev(call("mvjoin", C("resources.size"), "+")) == "3+5" and ev(call("mvjoin", C("missing"), ",")) is None
    assert ev(call("mvindex", C("ips"), 1)) == "203.0.113.9" and ev(call("mvindex", C("ips"), -1)) == "10.1.2.3"
    assert ev(call("mvindex", C("ips"), 5)) is None
    assert ev(call("mvcount", call("split", "a,b,c", ","))) == 3
    assert ev(call("mvindex", call("split", C("ip"), "."), 3)) == "7"
    assert ev(call("mvjoin", call("split", "a,b", ","), "-")) == "a-b"
    # every other function sees the first leaf only
    assert ev(call("len", C("ips"))) == 8 and ev(call("upper", C("resources.type"))) == "BUCKET"
    assert ev(call("len", call("split", "abc,de", ","))) == 3
    assert ev(call("is_private_ip", C("ips"))) is True and ev(call("isnull", C("ips"))) is False
    assert ev(call("split", C("ip"), ".")) == ["198", "51", "100", "7"]


def test_functions_on_columns_regex_literals_and_aliases():
    assert ev(call("lower", C("name"))) == "alice smith" and ev(call("len", C("missing"))) is None
    assert ev(call("concat", C("userIdentity.userName"), "@", "example.com")) == "alice@example.com"
    assert ev(call("if", B(">", C("n"), L(5)), "big", "small")) == "big"
    assert ev(call("coalesce", C("missing"), C("nothing"), C("name"))) == "Alice Smith"
    assert ev(call("isnull", C("missing"))) is True and ev(call("isnull", C("empty"))) is False
    assert ev(call("match", C("ua"), ast.Regex(r"AWS-CLI/\d", "i"))) is True
    assert ev(call("match", C("ua"), ast.Regex(r"AWS-CLI/\d", ""))) is False
    assert ev(call("extract", C("ua"), ast.Regex(r"python/([\d.]+)", "i"))) == "3.11"
    assert ev(call("replace", C("ua"), ast.Regex(r"\d", ""), "#")) == "aws-cli/#.#.# Python/#.##"
    assert ev(call("replace_first", C("ua"), ast.Regex(r"\d", ""), "#")) == "aws-cli/#.0.1 Python/3.11"
    assert ev(call("match", L("a\nb"), ast.Regex(r"a.b", "s"))) is True and ev(call("match", L("a\nb"), ast.Regex(r"a.b"))) is False
    assert ev(call("match", L("x\nab"), ast.Regex(r"^ab$", "m"))) is True
    assert ev(call("match", L("ab"), ast.Regex(r"a  b  # spaces ignored", "x"))) is True
    assert ev(ast.Regex("a+", "i")) == "a+"  # outside a call a regex literal is its text
    assert ev(call("json_extract", C("payload"), "a.b.1.c")) == "deep"
    assert ev(call("urldecode", C("url"))) == "https://example.com/a b?q=1&r=/"
    assert ev(call("cidrmatch", "198.51.100.0/24", C("ip"))) is True
    assert ev(call("time_bucket", C("_time"), "5m")) == "2026-12-20T10:00:00Z"
    assert ev(call("in", C("userIdentity.type"), "Root", "IAMUser")) is True
    assert ev(call("case", B(">", C("n"), L(10)), "high", B(">", C("n"), L(5)), "mid", "low")) == "mid"
    assert ev(call("round", B("/", C("n"), L(3)), 2)) == 2.33
    for alias, args, expected in (
        ("math.abs", (-2,), 2), ("math.ceil", (1.2,), 2), ("math.floor", (1.8,), 1), ("math.round", (2.5,), 3),
        ("num.parse", ("42",), 42), ("num.to_str", (42,), "42"), ("regex.is_match", ("abc", "b"), True),
        ("regex.extract", ("k=v", r"(\w)=(\w)", 2), "v"), ("regex.replace", ("aaa", "a", "b"), "baa"),
        ("regex.replace_all", ("aaa", "a", "b"), "bbb"), ("str.concat", ("a", "b"), "ab"),
        ("str.uriencode", ("a b",), "a%20b"), ("ABS", (-1,), 1),
    ):
        assert ev(call(alias, *args)) == expected, alias
    assert ev(call("arr.join", C("ips"), "/")) == "10.1.2.3/203.0.113.9/10.1.2.3"


# --------------------------------------------------------------------------- times: one spelling, compared by instant

import operator  # noqa: E402
import random  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402

from trailgrep.core.flatten import stored_date  # noqa: E402
from trailgrep.core.timeutil import to_rfc3339  # noqa: E402
from trailgrep.query.expr import compare, format_micros, time_micros  # noqa: E402

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def test_format_micros_prints_the_trimmed_form():
    base = time_micros("2026-12-24T10:00:00Z")
    for micros, expected in ((0, "2026-12-24T10:00:00Z"), (5510000, "2026-12-24T10:00:05.51Z"),
                             (5000000, "2026-12-24T10:00:05Z"), (500000, "2026-12-24T10:00:00.5Z"),
                             (123000, "2026-12-24T10:00:00.123Z"), (120000, "2026-12-24T10:00:00.12Z"),
                             (1000, "2026-12-24T10:00:00.001Z"), (1, "2026-12-24T10:00:00.000001Z"),
                             (100, "2026-12-24T10:00:00.0001Z"), (-1, "2026-12-24T09:59:59.999999Z"),
                             (10 * 60 * 1000000, "2026-12-24T10:10:00Z")):
        assert format_micros(base + micros) == expected
        assert time_micros(format_micros(base + micros)) == base + micros
    assert format_micros(0) == "1970-01-01T00:00:00Z" and format_micros(-1500000) == "1969-12-31T23:59:58.5Z"
    assert format_micros(time_micros("0099-01-02T03:04:05Z")) == "0099-01-02T03:04:05Z"   # a year is four digits
    assert ev(call("time_bucket", "2026-12-24T10:03:05.51Z", "10ms")) == "2026-12-24T10:03:05.51Z"
    assert ev(call("time_bucket", "2026-12-24T15:33:05.51+05:30", "1h")) == "2026-12-24T10:00:00Z"
    # a year is 365 days, counted from 1970: 57 of them end fourteen leap days before 2027
    assert ev(call("time_bucket", "2026-12-24T10:03:05.51Z", "1y")) == "2026-12-18T00:00:00Z"


def test_format_micros_is_the_spelling_of_the_engine_side():
    """`format_micros`, `core.flatten.stored_date` (what the engine hands back) and the last
    pass of `execute` are held to each other: one spelling for a time, wherever it was made."""
    rng = random.Random(20261224)
    low, high = time_micros("1677-09-22T00:00:00Z"), time_micros("2262-04-11T00:00:00Z")
    samples = [0, 1, -1, 999999, 1000000, low, high, time_micros("2026-12-24T10:00:05.51Z")]
    samples += [rng.randrange(low, high) for _ in range(1500)]
    samples += [rng.randrange(low, high) // 1000 * 1000 for _ in range(1500)]          # whole milliseconds
    samples += [rng.randrange(low, high) // 1000000 * 1000000 for _ in range(500)]    # whole seconds
    samples += [rng.randrange(low, high) // 100000 * 100000 for _ in range(500)]      # one fraction digit
    execute = pytest.importorskip("trailgrep.query.execute")
    last_pass = getattr(execute, "_as_engine_time", None)      # gone once nothing is left for it to do
    pushdown = pytest.importorskip("trailgrep.query.pushdown")
    event_time = getattr(pushdown, "_event_time", None)
    for micros in samples:
        printed = format_micros(micros)
        moment = EPOCH + timedelta(microseconds=micros)
        padded = moment.strftime("%Y-%m-%dT%H:%M:%S") + ".%06dZ" % moment.microsecond
        assert printed == stored_date(padded), micros                  # the engine's trimming of the padded form
        assert stored_date(printed) == printed, micros                 # and already in the engine's spelling
        assert not printed.endswith("0Z") or printed[-4] == ":" or "." not in printed, printed
        if micros % 1000 == 0:
            three = to_rfc3339(moment)                                 # `...:SS.mmmZ`, what this used to print
            assert stored_date(three) == printed
            if last_pass is not None:
                assert last_pass(three) == printed, micros
            if event_time is not None:
                assert event_time(micros // 1000) == printed, micros
        if last_pass is not None:
            assert last_pass(printed) == printed, micros               # the last pass has nothing to change
            assert last_pass([printed, {"t": printed}]) == [printed, {"t": printed}]


TIMES = {"_time": "2026-12-24T10:00:05.51Z", "whole": "2026-12-24T10:00:05Z", "padded": "2026-12-24T10:00:05.510Z",
         "zoned": "2026-12-24T15:30:05.51+05:30", "local": "2026-12-24T10:00:05", "day": "2026-12-24", "n": 5}


def test_where_compares_timestamps_as_instants():
    def holds(left, op, right):
        return ev(B(op, left, right), TIMES)

    t = C("_time")
    for spelling in ("2026-12-24T10:00:05.51Z", "2026-12-24T10:00:05.510Z", "2026-12-24T10:00:05.510000000Z",
                     "2026-12-24T15:30:05.51+05:30", "2026-12-24T05:00:05.51-05:00", "2026-12-24t10:00:05.51z"):
        assert holds(t, "==", L(spelling)) is True and holds(t, "=", L(spelling)) is True, spelling
        assert holds(t, "!=", L(spelling)) is False and holds(L(spelling), "==", t) is True, spelling
        assert holds(t, "<=", L(spelling)) is True and holds(t, ">=", L(spelling)) is True, spelling
        assert holds(t, "<", L(spelling)) is False and holds(t, ">", L(spelling)) is False, spelling
        assert ev(call("in", t, "x", spelling), TIMES) is True
    for column in ("padded", "zoned"):
        assert holds(t, "==", C(column)) is True and holds(t, "!=", C(column)) is False
    # mixed precisions: as text `05.51Z` < `05Z`, as instants it is later
    assert "2026-12-24T10:00:05.51Z" < "2026-12-24T10:00:05Z"
    assert holds(t, ">", C("whole")) is True and holds(t, ">=", C("whole")) is True
    assert holds(t, "<", C("whole")) is False and holds(C("whole"), "<", t) is True
    assert holds(t, "!=", C("whole")) is True and holds(t, "==", C("whole")) is False
    assert holds(t, ">", L("2026-12-24T10:00:05.5Z")) is True and holds(t, "<", L("2026-12-24T10:00:05.6Z")) is True
    assert holds(t, "<", L("2026-12-24T10:00:06Z")) is True and holds(t, ">", L("2026-12-24T15:30:05+05:30")) is True
    assert holds(t, "<", L("2026-12-24T10:00:05.51+00:01")) is False        # 09:59:05.51Z
    assert ev(call("in", t, "2026-12-24T10:00:05Z", "2026-12-24T10:00:06Z"), TIMES) is False
    assert ev(call("in", C("whole"), "x", "2026-12-24T10:00:05.000Z"), TIMES) is True
    # a year the engine cannot hold compares as the instant it becomes there
    assert compare(operator.lt, "9999-12-31T23:59:59Z", "2026-12-24T10:00:00Z") is True
    assert compare(operator.eq, "0001-01-01T00:00:00Z", "1754-08-30T22:43:41.128654848Z") is True


def test_where_keeps_text_and_number_comparison_for_everything_else():
    def holds(left, op, right):
        return ev(B(op, left, right), TIMES)

    t = C("_time")
    # one side is not a timestamp: text, as before (a date alone is a prefix of the day's times)
    assert holds(t, ">=", L("2026-12-24")) is True and holds(t, "<", L("2026-12-25")) is True
    assert holds(t, "==", L("2026-12-24T10:00:05.51")) is False and holds(t, ">", C("local")) is True
    assert holds(C("local"), "==", L("2026-12-24T10:00:05")) is True
    assert holds(C("local"), "==", L("2026-12-24T10:00:05Z")) is False
    assert holds(C("day"), "==", L("2026-12-24")) is True and holds(C("day"), "<", L("2026-12-24T00:00:00Z")) is True
    assert holds(t, "==", L(5)) is False and holds(C("n"), "==", L("5")) is True and holds(C("n"), "<", L("10")) is True
    assert holds(t, "==", L(None)) is False and holds(t, "!=", L(None)) is False
    assert holds(L("b"), ">", L("a")) is True and holds(L("10"), "<", L("9")) is True      # two strings: text
    long_a, long_b = "a" * 30, "b" * 30
    assert holds(L(long_a), "<", L(long_b)) is True and holds(L(long_a), "==", L(long_a)) is True
    assert holds(L("2026-13-24T10:00:05.000Z"), "==", L("2026-13-24T10:00:05Z")) is False   # month 13: text
