"""Row matcher: every rule of query-language.md sections 2 and 7.2, built from AST nodes."""

import fnmatch
import ipaddress
import random
import time

import pytest

from trailgrep.core.flatten import flatten, leaf_to_str, searchable_leaves
from trailgrep.core.tokenize import token_patterns, tokenize
from trailgrep.query import QueryError, ast
from trailgrep.query.predicate import (
    NetworkSet, compile_predicate, field_leaves, parse_network, parse_number, path_leaves,
    rfc3339_micros,
)

T, V = ast.Term, ast.Value


def term(field, op, text, quoted=False):
    return T(field, op, V(text, quoted))


def matches(node, event):
    return compile_predicate(node)(event)


UA = {"userAgent": "aws-cli/2.0.1 Python/3.11"}

EVENT = {
    "_time": "2026-12-20T10:00:01.123Z",
    "_type": "aws:cloudtrail",
    "_id": "0123456789abcdef",
    "_file": "logs/2026/12/20/trail-0001.json.gz",
    "_ingest_time": "2026-12-20T10:05:00Z",
    "eventName": "ConsoleLogin",
    "eventSource": "signin.amazonaws.com",
    "sourceIPAddress": "198.51.100.7",
    "userAgent": "aws-cli/2.0.1 Python/3.11",
    "status": 200,
    "ratio": 2.5,
    "bytes": "512",
    "mfa": True,
    "readOnly": False,
    "errorCode": None,
    "empty": "",
    "tags": [],
    "meta": {},
    "userIdentity": {
        "type": "IAMUser",
        "arn": "arn:aws:iam::111122223333:user/alice",
        "userName": "alice",
        "sessionContext": {"attributes": {"mfaAuthenticated": "false"}},
    },
    "resources": [
        {"type": "AWS::S3::Bucket", "ARN": "arn:aws:s3:::example-bucket", "size": 10},
        {"type": "AWS::IAM::Role", "ARN": "arn:aws:iam::111122223333:role/Deploy_Bot", "size": 2000},
    ],
    "request": {"a": {"status": 500}, "b": {"status": 200}},
    "dotted.key": {"inner": "dotted value"},
    "v6": "2001:db8::1234",
    "ports": [22, 443, 8080],
}

# --------------------------------------------------------------------------- spec tables

# The example table of section 2, verbatim: query, quoted, expected.
USER_AGENT_TABLE = [
    (":", "aws-cli", False, True),
    (":", "cli/2.0", True, True),
    (":", "AWS", False, True),
    (":", "aws-cl", False, False),
    (":", "aws-cl*", False, True),
    ("=", "aws-cli/2.0.1", False, False),
    ("=", "aws-cli/2.0.1 Python/3.11", True, True),
    ("=", "aws-cli*", False, True),
]


@pytest.mark.parametrize("op,text,quoted,expected", USER_AGENT_TABLE)
def test_user_agent_example_table(op, text, quoted, expected):
    assert matches(term("userAgent", op, text, quoted), UA) is expected


# One or more cases for every row of the "Form / True when" table.
SEMANTICS = [
    # bare: consecutive tokens inside one leaf of any field
    (term(None, ":", "ConsoleLogin"), True),
    (term(None, ":", "consolelogin"), True),
    (term(None, ":", "signin amazonaws", True), True),
    (term(None, ":", "amazonaws signin", True), False),
    (term(None, ":", "Console"), False),
    (term(None, ":", "alice"), True),
    (term(None, ":", "ConsoleLogin signin", True), False),  # tokens of two different leaves
    (term(None, ":", "arn:aws:iam::111122223333:user/alice"), True),
    (term(None, ":", "200"), True),  # a number leaf by its string form
    (term(None, ":", "true"), True),  # a boolean leaf
    (term(None, ":", "deploy_bot"), True),
    (term(None, ":", "Deploy"), True),
    (term(None, ":", "depl*"), True),
    (term(None, ":", "depl?y b?t"), True),
    (term(None, ":", "*"), True),
    # f:v tokens, case-insensitive
    (term("eventName", ":", "consolelogin"), True),
    (term("eventName", ":", "CONSOLELOGIN"), True),
    (term("eventName", ":", "Console"), False),
    (term("eventSource", ":", "amazonaws.com"), True),
    (term("eventSource", ":", "signin.amazonaws"), True),
    (term("eventSource", ":", "signin com", True), False),
    (term("eventSource", ":", "com amazonaws", True), False),
    (term("userIdentity.arn", ":", "user/alice"), True),
    (term("userIdentity.arn", ":", "111122223333"), True),
    (term("userIdentity.arn", ":", "1111"), False),
    (term("eventName", ":", "alice"), False),
    # f:v with wildcards in an unquoted value
    (term("eventName", ":", "console*"), True),
    (term("eventName", ":", "*login"), True),
    (term("eventName", ":", "c*n"), True),
    (term("eventName", ":", "c?nsolelogin"), True),
    (term("eventName", ":", "c?onsolelogin"), False),
    (term("eventName", ":", "consolelogin?"), False),
    (term("eventSource", ":", "sign*.amazon*"), True),
    (term("eventSource", ":", "sign*.com"), False),
    (term("eventSource", ":", "signin.*.com"), True),  # a lone * is any one token
    (term("eventSource", ":", "signin.*"), True),
    (term("eventSource", ":", "*.*.*.*"), False),  # only three tokens
    (term("eventSource", ":", "*.*.*"), True),
    (term("userAgent", ":", "python/?.1?"), True),
    (term("userAgent", ":", "python/??.11"), False),
    (term("eventName", ":", "console*", True), False),  # quoted: * is not a wildcard
    (term("eventName", ":", "consolelogin*", True), True),  # ... and is not a token either
    # f:* exists
    (ast.Exists("eventName"), True),
    (ast.Exists("userIdentity.arn"), True),
    (ast.Exists("userIdentity"), True),  # an object exists when a field below it does
    (ast.Exists("errorCode"), False),  # null
    (ast.Exists("tags"), False),  # empty array
    (ast.Exists("meta"), False),  # empty object
    (ast.Exists("missing"), False),
    (ast.Exists("empty"), True),  # an empty string is still a leaf
    (ast.Exists("mfa"), True),
    (ast.Exists("readOnly"), True),
    (ast.Exists("resources.type"), True),
    (ast.Exists("_all"), False),
    (term("eventName", ":", "*"), True),
    (term("missing", ":", "*"), False),
    (term("eventName", "=", "*"), True),
    (term("missing", "=", "*"), False),
    # f=v exact, case-sensitive
    (term("eventName", "=", "ConsoleLogin"), True),
    (term("eventName", "=", "consolelogin"), False),
    (term("eventName", "=", "Console"), False),
    (term("_type", "=", "aws:cloudtrail"), True),
    (term("empty", "=", "", True), True),
    (term("eventName", "=", "", True), False),
    (term("userIdentity.sessionContext.attributes.mfaAuthenticated", "=", "false"), True),
    (term("mfa", "=", "true"), True),
    (term("mfa", "=", "True"), False),
    (term("mfa", "=", "1"), False),  # a boolean is not a number
    (term("readOnly", "=", "false"), True),
    (term("readOnly", "=", "0"), False),
    # f=v with numbers
    (term("status", "=", "200"), True),
    (term("status", "=", "200.0"), True),
    (term("status", "=", "2e2"), True),
    (term("status", "=", "+200"), True),
    (term("status", "=", "0200"), True),  # numeric comparison: 0200 is 200
    (term("status", "=", "201"), False),
    (term("status", "=", "200", True), True),
    (term("ratio", "=", "2.5"), True),
    (term("ratio", "=", "2.50"), True),
    (term("ratio", "=", "2.4"), False),
    (term("bytes", "=", "512"), True),  # a string leaf compares as a string
    (term("bytes", "=", "512.0"), False),
    (term("ports", "=", "443"), True),
    (term("ports", "=", "444"), False),
    # f=v glob over the whole leaf, case-sensitive
    (term("eventName", "=", "Console*"), True),
    (term("eventName", "=", "console*"), False),
    (term("eventName", "=", "*Login"), True),
    (term("eventName", "=", "*sole*"), True),
    (term("eventName", "=", "C*L*n"), True),
    (term("eventName", "=", "Console?ogin"), True),
    (term("eventName", "=", "Console??ogin"), False),
    (term("eventName", "=", "?onsoleLogin"), True),
    (term("eventName", "=", "Console*", True), False),
    (term("userAgent", "=", "aws-cli/* Python/*"), True),
    (term("userAgent", "=", "*Python"), False),
    (term("status", "=", "2*"), True),
    (term("status", "=", "2?0"), True),
    (term("status", "=", "3*"), False),
    # comparisons
    (term("status", ">", "199"), True),
    (term("status", ">", "200"), False),
    (term("status", ">=", "200"), True),
    (term("status", "<", "200"), False),
    (term("status", "<=", "200"), True),
    (term("status", "<", "1000"), True),  # numeric: 200 < 1000
    (term("status", ">", "1000"), False),
    (term("status", ">", "99.5"), True),
    (term("ratio", ">", "2"), True),
    (term("ratio", "<", "2.5"), False),
    (term("ratio", "<=", "2.5"), True),
    (term("bytes", "<", "1000"), False),  # string leaf: "512" > "1000" as text
    (term("bytes", ">", "1000"), True),
    (term("bytes", ">=", "512"), True),
    (term("eventName", ">", "Console"), True),
    (term("eventName", "<", "D"), True),
    (term("eventName", ">=", "ConsoleLogin"), True),
    (term("eventName", "<", "ConsoleLogin"), False),
    (term("eventName", ">", "a"), False),  # "C" sorts before "a"
    (term("status", ">", "abc"), False),  # number leaf against text: "200" > "abc" is false
    (term("status", "<", "abc"), True),
    (term("mfa", ">", "false"), True),  # "true" > "false"
    (term("missing", ">", "0"), False),
    (term("missing", "<", "0"), False),
    (term("ports", ">", "8000"), True),  # any leaf
    (term("ports", "<", "10"), False),
    # CIDR with : and =
    (term("sourceIPAddress", ":", "198.51.100.0/24"), True),
    (term("sourceIPAddress", "=", "198.51.100.0/24"), True),
    (term("sourceIPAddress", "=", "198.51.100.0/24", True), False),  # quoted: the literal text
    (term("sourceIPAddress", ":", "198.51.100.7/32"), True),
    (term("sourceIPAddress", ":", "198.51.100.8/32"), False),
    (term("sourceIPAddress", ":", "203.0.113.0/24"), False),
    (term("sourceIPAddress", ":", "198.51.100.99/24"), True),  # host bits are ignored
    (term("sourceIPAddress", ":", "0.0.0.0/0"), True),
    (term("sourceIPAddress", ":", "198.51.100.0/29"), True),
    (term("sourceIPAddress", ":", "198.51.100.8/29"), False),
    (term("sourceIPAddress", ":", "2001:db8::/32"), False),  # other family
    (term("v6", ":", "2001:db8::/32"), True),
    (term("v6", "=", "2001:db8::/32"), True),
    (term("v6", ":", "2001:db9::/32"), False),
    (term("v6", ":", "::/0"), True),
    (term("v6", ":", "2001:db8::1234/128"), True),
    (term("v6", ":", "198.51.100.0/24"), False),
    (term("eventName", ":", "198.51.100.0/24"), False),  # not an address
    (term("status", ":", "0.0.0.0/0"), False),  # a number is not an address
    (term("missing", ":", "0.0.0.0/0"), False),
    # numbers as strings
    (term("status", ":", "200"), True),
    (term("status", ":", "20"), False),
    (term("status", ":", "2*"), True),
    (term("ratio", ":", "2.5"), True),
    (term("ratio", ":", "5"), True),  # tokens of "2.5" are 2 and 5
    (term("ratio", "=", "2.5", True), True),
    (term("mfa", ":", "true"), True),
    (term("mfa", ":", "TRUE"), True),
    (term("readOnly", ":", "false"), True),
    (term("readOnly", ":", "true"), False),
    # arrays of objects: every element feeds the same path
    (term("resources.type", "=", "AWS::S3::Bucket"), True),
    (term("resources.type", "=", "AWS::IAM::Role"), True),
    (term("resources.type", ":", "iam"), True),
    (term("resources.type", ":", "s3 role", True), False),  # tokens of two leaves
    (term("resources.ARN", ":", "example-bucket"), True),
    (term("resources.ARN", ":", "deploy_bot"), True),
    (term("resources.ARN", ":", "deploy bot", True), True),
    (term("resources.ARN", ":", "bot deploy", True), False),
    (term("resources.size", ">", "1000"), True),
    (term("resources.size", "<", "5"), False),
    (term("resources", ":", "bucket"), False),  # the array itself has no leaf
    # a key that contains dots is a nested path
    (term("dotted.key.inner", ":", "dotted"), True),
    (term("dotted.key.inner", "=", "dotted value", True), True),
    (term("dotted.key", ":", "dotted"), False),
    # field globs (7.2)
    (term("request.*.status", "=", "500"), True),
    (term("request.*.status", "=", "404"), False),
    (term("request.*", "=", "500"), False),  # * stays inside one segment
    (term("request.**", "=", "500"), True),
    (term("**.arn", ":", "alice"), True),
    (term("**.ARN", ":", "example"), True),
    (term("**.arn", ":", "example"), False),  # field names are case-sensitive
    (term("*Name", "=", "ConsoleLogin"), True),
    (term("*name", "=", "alice"), False),  # userIdentity.userName is two segments
    (term("**Name", "=", "alice"), True),
    (term("user*.user*", "=", "alice"), True),
    (term("*", "=", "ConsoleLogin"), True),
    (term("*", "=", "alice"), False),
    (term("**", "=", "alice"), True),
    (term("**", ":", "0123456789abcdef"), True),  # a glob sees reserved fields too
    (term(None, ":", "0123456789abcdef"), False),  # a bare term does not
    (term("res*.size", ">", "1500"), True),
    (term("*.status", ":", "*"), False),
    (ast.Exists("request.*.status"), True),
    (ast.Exists("nothing.*"), False),
    (term("event*", ":", "amazonaws"), True),
    (term("**.mfaAuthenticated", "=", "false"), True),
    (term("**.eventName", "=", "ConsoleLogin"), True),  # `**.` is zero or more segments
    (term("**.Name", "=", "ConsoleLogin"), False),
    (term("userIdentity.**.arn", ":", "alice"), True),
    (term("**", ":", "198.51.100.0/24"), True),
]


@pytest.mark.parametrize("node,expected", SEMANTICS, ids=lambda x: None)
def test_filter_semantics(node, expected):
    assert matches(node, EVENT) is expected


def test_bare_terms_skip_bookkeeping_fields():
    for field in ("_time", "_id", "_file", "_ingest_time"):
        text = str(EVENT[field])
        assert matches(term(field, "=", text, True), EVENT)
        assert not matches(term(None, ":", text, True), EVENT), field
    assert matches(term(None, ":", "aws:cloudtrail"), EVENT)  # _type is searchable
    assert matches(term(None, ":", "x"), {"_time": {"note": "x"}})  # only direct leaves are skipped
    assert not matches(term(None, ":", "x"), {"_all": ["x"], "_id": "x"})
    assert not matches(term("_all", ":", "x"), {"_all": ["x"]})


def test_time_comparisons_are_by_instant():
    ev = {"_time": "2026-12-20T10:00:01.123Z", "_ingest_time": "2026-12-20T10:05:00Z"}
    cases = [
        (">", "2026-12-20T10:00:01Z", True),  # as text this would be false ('.' < 'Z')
        (">=", "2026-12-20T10:00:01.123Z", True),
        (">", "2026-12-20T10:00:01.123Z", False),
        ("<", "2026-12-20T10:00:01.124Z", True),
        ("<", "2026-12-20T10:00:01.1235Z", True),
        ("<=", "2026-12-20T10:00:01Z", False),
        (">", "2026-12-20T12:00:00+02:00", True),  # 10:00:00Z
        ("<", "2026-12-20T05:00:02-05:00", True),  # 10:00:02Z
        (">", "2026-12-21T00:00:00Z", False),
        (">=", "2026-12-20", True),  # not RFC 3339: plain text comparison
        ("<", "2026-12-21", True),
    ]
    for op, text, expected in cases:
        assert matches(term("_time", op, text), ev) is expected, (op, text)
    assert matches(term("_ingest_time", "<", "2026-12-20T10:05:00.001Z"), ev)
    assert not matches(term("_ingest_time", ">", "2026-12-20T10:05:00.000Z"), ev)
    assert matches(term("_time", "=", "2026-12-20T10:00:01.123Z"), ev)
    assert matches(term("_time", "=", "2026-12-20T10:00:01.123000Z"), ev)  # = is by instant too
    assert matches(term("_time", "=", "2026-12-20T*"), ev)
    # other fields compare as text even when they look like times
    assert not matches(term("eventTime", ">", "2026-12-20T10:00:01Z"), {"eventTime": "2026-12-20T10:00:01.5Z"})


def test_rfc3339_micros_fast_and_slow_paths_agree():
    assert rfc3339_micros("1970-01-01T00:00:00Z") == 0
    assert rfc3339_micros("1970-01-01T00:00:01.500Z") == 1500000
    assert rfc3339_micros("2026-12-20T10:00:01.123Z") == rfc3339_micros("2026-12-20T11:00:01.123+01:00")
    assert rfc3339_micros("2026-12-20T10:00:01Z") == rfc3339_micros("2026-12-20 10:00:01")
    assert rfc3339_micros("2026-12-20T10:00:60Z") == rfc3339_micros("2026-12-20T10:00:59Z")
    for bad in ("", "yesterday", "2026-13-01T00:00:00Z", "2026-12-20T10:61:00Z", "2026-12-20T1x:00:00Z",
                "2026-12-20T10:00:0xZ", "2026-12-20T10:00:00.12xZ", 5, None):
        assert rfc3339_micros(bad) is None, bad


def test_boolean_structure():
    yes, no = term("eventName", "=", "ConsoleLogin"), term("eventName", "=", "Nope")
    assert matches(ast.MatchAll(), EVENT) and matches(ast.MatchAll(), {})
    assert matches(None, EVENT)
    assert matches(ast.And((yes, yes)), EVENT) and not matches(ast.And((yes, no)), EVENT)
    assert matches(ast.And((yes, yes, yes)), EVENT) and not matches(ast.And((yes, yes, no)), EVENT)
    assert matches(ast.Or((no, yes)), EVENT) and not matches(ast.Or((no, no)), EVENT)
    assert matches(ast.Or((no, no, yes)), EVENT) and not matches(ast.Or((no, no, no)), EVENT)
    assert matches(ast.And(()), EVENT) and not matches(ast.Or(()), EVENT)
    assert matches(ast.And((yes,)), EVENT) and not matches(ast.Or((no,)), EVENT)
    assert matches(ast.Not(no), EVENT) and not matches(ast.Not(yes), EVENT)
    assert matches(ast.Not(ast.Not(yes)), EVENT)
    # `f != v` is Not(f = v): true when the field is missing
    assert matches(ast.Not(term("missing", "=", "x")), EVENT)
    assert matches(term("missing", "!=", "x"), EVENT)
    assert not matches(term("eventName", "!=", "ConsoleLogin"), EVENT)
    assert matches(ast.Not(ast.Exists("errorCode")), EVENT)
    mixed = ast.And((term(None, ":", "alice"), term("**.arn", ":", "alice"), yes, term(None, ":", "signin")))
    assert matches(mixed, EVENT)
    assert not matches(ast.And((term(None, ":", "alice"), term(None, ":", "bob"))), EVENT)
    assert matches(ast.Or((term(None, ":", "bob"), term(None, ":", "alice"))), EVENT)


def test_in_values():
    node = ast.InValues("userIdentity.userName", ("bob", "alice"))
    assert matches(node, EVENT)
    assert not matches(ast.InValues("userIdentity.userName", ("bob", "Alice")), EVENT)  # exact
    assert not matches(ast.InValues("userIdentity.userName", ()), EVENT)
    assert not matches(ast.InValues("missing", ("alice",)), EVENT)
    assert matches(ast.InValues("status", ("200",)), EVENT)  # string form of a number leaf
    assert not matches(ast.InValues("status", ("200.0",)), EVENT)
    assert matches(ast.InValues("mfa", ("true",)), EVENT)
    assert matches(ast.InValues("ports", ("1", "443")), EVENT)
    assert matches(ast.InValues("resources.type", ("AWS::IAM::Role",)), EVENT)
    assert matches(ast.InValues("sourceIPAddress", ("203.0.113.0/24", "198.51.100.0/24")), EVENT)
    assert matches(ast.InValues("sourceIPAddress", ("10.0.0.0/8", "198.51.100.7")), EVENT)
    assert not matches(ast.InValues("sourceIPAddress", ("203.0.113.0/24", "10.0.0.0/8")), EVENT)
    assert matches(ast.InValues("v6", ("10.0.0.0/8", "2001:db8::/48")), EVENT)
    assert not matches(ast.InValues("v6", ("2001:db8:1::/48",)), EVENT)
    assert matches(ast.InValues("cidr", ("10.0.0.0/8",)), {"cidr": "10.0.0.0/8"})  # also a plain string
    assert matches(ast.InValues("**.userName", ("alice",)), EVENT)
    assert matches(ast.Not(ast.InValues("sourceIPAddress", ("10.0.0.0/8",))), EVENT)


def test_errors():
    for node in (
        term("eventName", ":", "---"),
        term("eventName", ":", "", True),
        term(None, ":", "::"),
        term(None, ":", "*", True),
        term(None, "=", "x"),
        term("f", "~", "x"),
        ast.InSet("f", ast.TableVar("t")),
        ast.And((ast.MatchAll(), ast.InSet("f", ast.LookupTable("t")))),
        ast.Lit(1),
        ast.Term("f", ":", "not a Value"),
    ):
        with pytest.raises(QueryError):
            compile_predicate(node)
    assert matches(term("eventName", "=", "---"), {"eventName": "---"})  # = takes punctuation
    assert matches(term("eventName", "=", "*", True), {"eventName": "*"})


# --------------------------------------------------------------------------- helpers


def test_path_leaves_agree_with_flatten_on_odd_shapes():
    events = [
        EVENT,
        {"a": {"b": 1}, "a.b": 2},
        {"a.b": 2, "a": {"b": 1}},
        {"a": [{"b": [1, [2, 3]]}, {"b": None}, 4, {"b": {"c": 5}}]},
        {"a.b.c": "x", "a": {"b.c": "y", "b": {"c": "z"}}, "a.b": {"c": "w"}},
        {"": {"a": 1, "_all": 2, "": {"a": 3}}, "a": 4},
        {"": [{"a": 1}, 7]},
        {"a": {"": 1, "b": 2}, "a.": 3},
        {"_all": ["x"], "_all.x": 1, "x": {"_all": 2}},
        {"a": (1, 2), "b": {"c": ()}},
        {"n": 1.5, "t": True, "z": None, "o": {}},
    ]
    paths = ["a", "a.b", "a.b.c", "b.c", "", "a.", "_all", "_all.x", "x._all", "n", "t", "z", "o",
             "eventName", "resources.type", "userIdentity.arn", "dotted.key.inner", "ports", "missing.x"]
    checked = 0
    for event in events:
        flat = flatten(event)
        for path in paths + list(flat):
            assert path_leaves(path)(event) == flat.get(path, []), (event, path)
            exists = compile_predicate(ast.Exists(path))(event)
            below = bool(path) and not path.endswith(".") and \
                any(other.startswith(path + ".") for other in flat)
            assert exists is (path in flat or below), (event, path)
            checked += 1
    assert checked > 200


def test_field_leaves_with_globs():
    assert field_leaves("request.*.status")(EVENT) == [500, 200]
    assert field_leaves("resources.*")(EVENT)[:2] == ["AWS::S3::Bucket", "arn:aws:s3:::example-bucket"]
    assert field_leaves("**.userName")(EVENT) == ["alice"]
    assert field_leaves("nothing*")(EVENT) == []
    assert field_leaves("ports")(EVENT) == [22, 443, 8080]


def test_number_and_network_parsing():
    assert parse_number("42") == 42 and isinstance(parse_number("42"), int)
    assert parse_number("-7") == -7 and parse_number("+7") == 7
    assert parse_number("1.5") == 1.5 and parse_number(".5") == 0.5 and parse_number("5.") == 5.0
    assert parse_number("1e3") == 1000.0 and parse_number("2E-1") == 0.2
    assert parse_number("123456789012345678901234567890") == 123456789012345678901234567890
    for bad in ("", "abc", "1,5", "0x10", "1_000", " 1", "1 ", "nan", "inf", "1e999", "--1", "1.2.3", None, 5):
        assert parse_number(bad) is None, bad
    assert parse_network("10.0.0.0/8") == (4, 10 << 24, 0xFF000000)
    assert parse_network("10.9.9.9/8") == (4, 10 << 24, 0xFF000000)
    assert parse_network("2001:db8::/32")[0] == 6
    for bad in ("10.0.0.0", "10.0.0.0/33", "10/8", "a/b", "1/2", "/", "", None, 8):
        assert parse_network(bad) is None, bad
    nets = NetworkSet()
    assert not nets
    nets.add(parse_network("10.0.0.0/8"), "wide")
    nets.add(parse_network("10.1.0.0/16"), "narrow")
    nets.add(parse_network("10.1.0.0/16"), "second")
    nets.add(parse_network("2001:db8::/32"), "six")
    assert nets and nets.find("10.1.2.3") == "narrow" and nets.find("10.2.2.3") == "wide"
    assert nets.find("11.0.0.1") is None and nets.find("2001:db8::9") == "six"
    assert nets.find("not an ip") is None and nets.find("010.1.2.3") is None


def test_unicode_and_long_tokens():
    ev = {"name": "Ünïcode Straße ΑΣ.Α", "long": "x" * 300 + " tail", "mixed": "aa " + "y" * 256 + " bb"}
    assert matches(term("name", ":", "ünïcode"), ev)
    assert matches(term("name", ":", "STRASSE"), ev) is ("strasse" in tokenize("Straße"))
    assert matches(term("name", ":", "straße"), ev)
    assert matches(term("name", ":", "ünï*"), ev)
    assert matches(term("name", ":", "ας"), ev)  # the tokenizer lowercases a final sigma per token
    assert matches(term("name", "=", "Ünïcode*"), ev) and not matches(term("name", "=", "ünïcode*"), ev)
    with pytest.raises(QueryError):
        compile_predicate(term("long", ":", "x" * 300))  # the query's only token is too long to be indexed
    assert matches(term("long", ":", "tail"), ev)
    assert not matches(term("long", ":", "x*"), ev)  # the 300-byte token is dropped by the tokenizer
    assert matches(term("mixed", ":", "aa bb", True), ev)  # ... so its neighbours become adjacent
    assert matches(term("mixed", ":", "aa b*"), ev)
    assert matches(term(None, ":", "straße"), ev)


# --------------------------------------------------------------------------- property test
# A deliberately naive reference: flatten everything, tokenise everything, then check.


def ref_field_glob(pattern, path, whole=True):
    """`whole`: the pattern starts at the start of a path segment."""
    if not pattern:
        return not path
    if pattern.startswith("**"):
        rest = pattern.lstrip("*")
        if whole and rest.startswith(".") and ref_field_glob(rest[1:], path, True):
            return True  # `**.` at the start of a segment: zero segments
        return any(ref_field_glob(rest, path[i:], False) for i in range(len(path) + 1))
    if pattern[0] == "*":
        for i in range(len(path) + 1):
            if "." in path[:i]:
                break
            if ref_field_glob(pattern[1:], path[i:], False):
                return True
        return False
    return bool(path) and path[0] == pattern[0] and \
        ref_field_glob(pattern[1:], path[1:], pattern[0] == ".")


def ref_is_number(text):
    try:
        float(text)
    except ValueError:
        return False
    return text.strip() == text and "_" not in text and text.lower().lstrip("+-") not in ("inf", "infinity", "nan")


def ref_phrase(leaf, value):
    tokens = tokenize(leaf_to_str(leaf))
    if not value.quoted and ("*" in value.text or "?" in value.text):
        wanted = token_patterns(value.text)
        same = fnmatch.fnmatchcase
    else:
        wanted = tokenize(value.text)
        same = lambda token, pattern: token == pattern
    for i in range(len(tokens) - len(wanted) + 1):
        if all(same(tokens[i + j], wanted[j]) for j in range(len(wanted))):
            return True
    return False


def ref_in_network(leaf, text):
    try:
        return ipaddress.ip_address(leaf_to_str(leaf)) in ipaddress.ip_network(text, strict=False)
    except (ValueError, TypeError):
        return False


def ref_is_network(text):
    try:
        ipaddress.ip_network(text, strict=False)
    except ValueError:
        return False
    return "/" in text


def ref_leaf(leaf, op, value):
    text = value.text
    numeric = ref_is_number(text) and isinstance(leaf, (int, float)) and not isinstance(leaf, bool)
    if op in (">", ">=", "<", "<="):
        left, right = (leaf, float(text)) if numeric else (leaf_to_str(leaf), text)
        return {">": left > right, ">=": left >= right, "<": left < right, "<=": left <= right}[op]
    if ref_is_network(text) and not value.quoted:
        return ref_in_network(leaf, text)
    wild = not value.quoted and ("*" in text or "?" in text)
    if op == ":":
        return True if wild and text == "*" else ref_phrase(leaf, value)
    if wild:
        return fnmatch.fnmatchcase(leaf_to_str(leaf), text)
    return leaf_to_str(leaf) == text or (numeric and leaf == float(text))


def ref_field_leaves(event, field):
    flat = flatten(event)
    if "*" in field:
        return [leaf for path, leaves in flat.items() if ref_field_glob(field, path) for leaf in leaves]
    return flat.get(field, [])


def ref_exists(event, field):
    if "*" not in field and field and not field.endswith("."):
        if any(path.startswith(field + ".") for path in flatten(event)):
            return True  # an object exists when a field below it does
    return len(ref_field_leaves(event, field)) > 0


def ref_match(node, event):
    if isinstance(node, ast.MatchAll):
        return True
    if isinstance(node, ast.And):
        return all(ref_match(child, event) for child in node.children)
    if isinstance(node, ast.Or):
        return any(ref_match(child, event) for child in node.children)
    if isinstance(node, ast.Not):
        return not ref_match(node.child, event)
    if isinstance(node, ast.Exists):
        return ref_exists(event, node.field)
    if isinstance(node, ast.InValues):
        for leaf in ref_field_leaves(event, node.field):
            if leaf_to_str(leaf) in node.values:
                return True
            if any(ref_is_network(v) and ref_in_network(leaf, v) for v in node.values):
                return True
        return False
    if node.field is None:
        if not node.value.quoted and node.value.text == "*":
            return True
        return any(ref_phrase(text, node.value) for text in searchable_leaves(event))
    text = node.value.text
    if not node.value.quoted and text and text.strip("*") == "" and \
            (node.op == "=" or (node.op == ":" and text == "*")):
        return ref_exists(event, node.field)  # `f:*` and `f=*` ask whether the field exists
    return any(ref_leaf(leaf, node.op, node.value) for leaf in ref_field_leaves(event, node.field))


WORDS = ["ConsoleLogin", "CreateAccessKey", "alice", "bob", "Root", "aws-cli/2.0.1 Python/3.11", "deploy_bot",
         "signin.amazonaws.com", "198.51.100.7", "203.0.113.200", "10.1.2.3", "2001:db8::1", "::ffff:10.1.2.3",
         "01.2.3.4", "arn:aws:iam::111122223333:user/alice", "Ünïcode Straße", "ΑΣ.Α ΑΣ", "", "true", "200", "404",
         "2.5", "a b c a b d", "x" * 260 + " y", "Mozilla/5.0 (X11; Linux x86_64)", "ünï", "A", "a-b", "9"]
SCALARS = [200, 404, 0, -3, 2.5, 1e3, True, False, None, 12345678901234567890]
KEYS = ["eventName", "user", "name", "arn", "ip", "status", "a", "b", "a.b", "items", "type", "_time", "_id"]
FIELDS = ["eventName", "user", "user.name", "name", "arn", "ip", "status", "a", "b", "a.b", "a.b.a", "items",
          "items.type", "items.ip", "type", "_time", "_id", "user.arn", "user.status", "a.a", "b.b", "missing"]
GLOBS = ["*", "**", "*.name", "**.name", "user.*", "a*", "**.ip", "items.**", "*.*", "*a*", "**.a.**", "_*"]
TIMES = ["2026-12-20T10:00:01.123Z", "2026-12-20T10:00:01Z", "2026-12-20T09:59:59.999Z", "2026-12-21T00:00:00+02:00"]
NETWORKS = ["10.0.0.0/8", "198.51.100.0/24", "203.0.113.128/25", "0.0.0.0/0", "2001:db8::/32", "::/0", "10.1.2.3/32"]


def random_value(rng, depth):
    roll = rng.random()
    if depth < 3 and roll < 0.22:
        return {rng.choice(KEYS): random_value(rng, depth + 1) for _ in range(rng.randint(0, 4))}
    if depth < 3 and roll < 0.37:
        return [random_value(rng, depth + 1) for _ in range(rng.randint(0, 3))]
    if roll < 0.55:
        return rng.choice(SCALARS)
    return rng.choice(WORDS)


def random_event(rng):
    event = {rng.choice(KEYS): random_value(rng, 0) for _ in range(rng.randint(1, 7))}
    if rng.random() < 0.7:
        event["_time"] = rng.choice(TIMES)
    if rng.random() < 0.3:
        event["_id"] = rng.choice(WORDS)
    return event


def random_text(rng):
    word = rng.choice(WORDS + [str(s) for s in SCALARS if s is not None] + ["2e2", "200.0", "0", "abc"])
    roll = rng.random()
    if roll < 0.35 or not word:
        return word
    tokens = tokenize(word)
    if roll < 0.55 and tokens:
        return rng.choice(tokens)
    if roll < 0.7 and len(tokens) > 1:
        i = rng.randrange(len(tokens) - 1)
        return tokens[i] + rng.choice([" ", "-", "/"]) + tokens[i + 1]
    if roll < 0.8:
        return word[: rng.randint(1, len(word))] + "*"
    if roll < 0.87:
        return "*" + word[rng.randrange(len(word)):]
    if roll < 0.94:
        i = rng.randrange(len(word))
        return word[:i] + "?" + word[i + 1:]
    return rng.choice(["*", "?", "*-*", "a*b", "*/*.*", "??"])


def random_node(rng, depth=0):
    roll = rng.random()
    if depth < 3 and roll < 0.3:
        children = tuple(random_node(rng, depth + 1) for _ in range(rng.randint(0, 3)))
        return rng.choice([ast.And, ast.Or])(children)
    if depth < 3 and roll < 0.4:
        return ast.Not(random_node(rng, depth + 1))
    field = rng.choice(GLOBS) if rng.random() < 0.2 else rng.choice(FIELDS)
    if roll < 0.47:
        return ast.Exists(field)
    if roll < 0.55:
        pool = WORDS + NETWORKS + ["200", "true", "2.5"]
        return ast.InValues(field, tuple(rng.choice(pool) for _ in range(rng.randint(0, 4))))
    if roll < 0.6:
        return ast.MatchAll()
    if roll < 0.7:
        return T(None, ":", V(random_text(rng), rng.random() < 0.3))
    if roll < 0.78:
        return T(field, rng.choice([":", "="]), V(rng.choice(NETWORKS), rng.random() < 0.2))
    if roll < 0.84:
        return T(rng.choice(["_time", "_time", field]), rng.choice([">", ">=", "<", "<="]), V(rng.choice(TIMES)))
    op = rng.choice([":", ":", "=", "=", ">", ">=", "<", "<="])
    return T(field, op, V(random_text(rng), rng.random() < 0.3))


def test_property_predicate_agrees_with_naive_reference():
    rng = random.Random(20261224)
    events = [random_event(rng) for _ in range(400)]
    compiled = errors = true_count = 0
    for _ in range(1500):
        node = random_node(rng)
        try:
            predicate = compile_predicate(node)
        except QueryError:
            errors += 1
            continue
        compiled += 1
        for event in rng.sample(events, 25):
            # `_time` comparisons are by instant in the matcher; the naive reference is
            # textual, so those terms are checked separately in test_time_comparisons.
            expected = ref_match_with_time(node, event)
            got = predicate(event)
            assert got is expected, (node, event)
            true_count += got
    assert compiled > 1200 and errors > 0
    assert 0.05 < true_count / (compiled * 25.0) < 0.95  # the cases are not all trivially false


def ref_match_with_time(node, event):
    """ref_match, with the one rule the textual reference lacks: `_time` against an RFC
    3339 value compares instants."""
    from trailgrep.core.timeutil import TimeError, parse_rfc3339

    def instant(text):
        try:
            return parse_rfc3339(text)
        except (TimeError, AttributeError):
            return None

    def go(n):
        if isinstance(n, ast.And):
            return all(go(c) for c in n.children)
        if isinstance(n, ast.Or):
            return any(go(c) for c in n.children)
        if isinstance(n, ast.Not):
            return not go(n.child)
        if isinstance(n, ast.Term) and n.field in ("_time", "_ingest_time") and n.op in (">", ">=", "<", "<="):
            bound = instant(n.value.text)
            if bound is not None:
                for leaf in flatten(event).get(n.field, []):
                    moment = instant(leaf) if isinstance(leaf, str) else None
                    if moment is None:
                        if ref_leaf(leaf, n.op, n.value):
                            return True
                    elif {">": moment > bound, ">=": moment >= bound, "<": moment < bound, "<=": moment <= bound}[n.op]:
                        return True
                return False
        return ref_match(n, event)

    return go(node)


# --------------------------------------------------------------------------- benchmark


def synthetic_cloudtrail(count, seed=7):
    rng = random.Random(seed)
    names = ["ConsoleLogin", "AssumeRole", "GetObject", "PutObject", "DescribeInstances", "CreateAccessKey",
             "CreateLoginProfile", "ListBuckets", "GetCallerIdentity", "Decrypt"]
    agents = ["aws-cli/2.0.1 Python/3.11", "Boto3/1.34.0 Python/3.12", "console.amazonaws.com", "aws-sdk-go/1.44"]
    events = []
    for i in range(count):
        name = rng.choice(names)
        user = "user%d" % rng.randrange(200)
        event = {
            "_time": "2026-12-20T%02d:%02d:%02d.%03dZ" % (rng.randrange(24), rng.randrange(60), rng.randrange(60), i % 1000),
            "_type": "aws:cloudtrail",
            "_id": "%016x" % i,
            "eventVersion": "1.08",
            "eventName": name,
            "eventSource": rng.choice(["iam", "s3", "sts", "ec2", "signin", "kms"]) + ".amazonaws.com",
            "awsRegion": rng.choice(["us-east-1", "eu-west-1", "ap-south-1"]),
            "sourceIPAddress": "198.51.100.%d" % rng.randrange(256),
            "userAgent": rng.choice(agents),
            "userIdentity": {
                "type": rng.choice(["IAMUser", "AssumedRole", "Root"]),
                "arn": "arn:aws:iam::111122223333:user/" + user,
                "accountId": "111122223333",
                "userName": user,
            },
            "requestParameters": {"bucketName": "example-bucket-%d" % rng.randrange(50), "key": "path/to/object"},
            "resources": [{"type": "AWS::S3::Object", "ARN": "arn:aws:s3:::example-bucket/path"}],
            "responseElements": None,
            "bytes": rng.randrange(100000),
        }
        if rng.random() < 0.1:
            event["errorCode"] = "AccessDenied"
        events.append(event)
    return events


def test_benchmark_typical_predicate(capsys):
    events = synthetic_cloudtrail(50000)
    node = ast.And((
        term("_type", "=", "aws:cloudtrail"),
        ast.Or((term("eventName", ":", "CreateAccessKey"), term("eventName", ":", "CreateLoginProfile"))),
        ast.Not(ast.Exists("errorCode")),
        term("userIdentity.type", "=", "IAMUser"),
    ))
    predicate = compile_predicate(node)
    started = time.perf_counter()
    hits = sum(1 for event in events if predicate(event))
    elapsed = time.perf_counter() - started
    rate = len(events) / elapsed
    bare = compile_predicate(term(None, ":", "CreateAccessKey"))
    started = time.perf_counter()
    bare_hits = sum(1 for event in events[:10000] if bare(event))
    bare_rate = 10000 / (time.perf_counter() - started)
    with capsys.disabled():
        print("\n[bench] field predicate: %.0f events/s (%d of %d matched); bare term: %.0f events/s (%d matched)"
              % (rate, hits, len(events), bare_rate, bare_hits))
    expected = sum(
        1 for e in events
        if e["eventName"] in ("CreateAccessKey", "CreateLoginProfile") and "errorCode" not in e
        and e["userIdentity"]["type"] == "IAMUser"
    )
    assert hits == expected and hits > 0
    assert bare_hits == sum(1 for e in events[:10000] if e["eventName"] == "CreateAccessKey")
    assert rate > 20000  # loose sanity floor, not a performance target


def test_property_path_leaves_agree_with_flatten_on_random_events():
    rng = random.Random(4242)
    checked = 0
    for _ in range(300):
        event = random_event(rng)
        flat = flatten(event)
        for path in FIELDS + list(flat):
            assert path_leaves(path)(event) == flat.get(path, []), (event, path)
            checked += 1
        for pattern in GLOBS:
            expected = [leaf for path, leaves in flat.items() if ref_field_glob(pattern, path) for leaf in leaves]
            assert sorted(map(repr, field_leaves(pattern)(event))) == sorted(map(repr, expected)), (event, pattern)
            checked += 1
    assert checked > 9000


def test_property_time_fast_path_agrees_with_the_parser():
    from trailgrep.core.timeutil import parse_rfc3339, TimeError

    rng = random.Random(99)
    epoch = parse_rfc3339("1970-01-01T00:00:00Z")
    parsed = 0
    for _ in range(3000):
        fields = (rng.choice([1970, 1999, 2026, 2027, 9999]), rng.randint(0, 13), rng.randint(0, 32), rng.randint(0, 24),
                  rng.randint(0, 61), rng.randint(0, 61))
        text = "%04d-%02d-%02dT%02d:%02d:%02d" % fields
        text += rng.choice(["Z", ".%03dZ" % rng.randrange(1000), ".5Z", "+01:00", "z", "", ".123456Z", "ZZ"])
        try:
            delta = parse_rfc3339(text) - epoch
            expected = (delta.days * 86400 + delta.seconds) * 1000000 + delta.microseconds
            parsed += 1
        except (TimeError, OverflowError):
            expected = None
        assert rfc3339_micros(text) == expected, text
    assert 500 < parsed < 2900


def test_a_quoted_network_is_the_literal_text():
    rule = {"cidrIp": "0.0.0.0/0", "peer": "10.1.2.3"}
    assert matches(term("cidrIp", "=", "0.0.0.0/0", True), rule)
    assert matches(term("cidrIp", ":", "0.0.0.0/0", True), rule)
    assert not matches(term("cidrIp", "=", "0.0.0.0/0"), rule)  # a network; the leaf is no address
    assert matches(term("peer", "=", "0.0.0.0/0"), rule)
    assert not matches(term("peer", "=", "0.0.0.0/0", True), rule)
    assert matches(term("peer", "=", "10.0.0.0/8"), rule)


def test_exists_is_true_for_an_object_with_a_leaf_below():
    event = {"o": {"a": {"b": 1}}, "empty": {"x": {}, "y": [], "z": None}, "list": [{"k": "v"}]}
    for path, expected in (("o", True), ("o.a", True), ("o.a.b", True), ("o.a.c", False),
                           ("empty", False), ("empty.x", False), ("list", True), ("list.k", True),
                           ("missing", False)):
        assert compile_predicate(ast.Exists(path))(event) is expected, path
        assert matches(term(path, ":", "*"), event) is expected, path


def test_the_virtual_index_field_is_not_searched():
    event = {"_index": "main", "message": "hello"}
    assert not matches(term(None, ":", "main"), event)
    assert not matches(term("*", ":", "main"), event)
    assert not matches(term("**", "=", "main"), event)
    assert matches(term(None, ":", "hello"), event)
    assert matches(term(None, ":", "main"), {"note": "main"})


# --------------------------------------------------------------------------- timestamps: equality by instant

from trailgrep.core.flatten import ALL_FIELD, stored_date  # noqa: E402
from trailgrep.query.predicate import AS_WRITTEN_FIELDS, compares_instants, instant_key  # noqa: E402

#: One instant, 2026-12-24T10:00:00Z, in six spellings.
SAME_INSTANT = ["2026-12-24T10:00:00Z", "2026-12-24T10:00:00.000Z", "2026-12-24T10:00:00.000000000Z",
                "2026-12-24T15:30:00+05:30", "2026-12-24T05:00:00.0-05:00", "2026-12-24t10:00:00z"]


def test_equality_on_a_timestamp_compares_instants():
    for written in SAME_INSTANT:
        for field, event in (("_time", {"_time": written}), ("_ingest_time", {"_ingest_time": written}),
                             ("eventTime", {"eventTime": written}), ("detail.at", {"detail": {"at": ["x", written]}})):
            for asked in SAME_INSTANT:
                for quoted in (True, False):
                    assert matches(term(field, "=", asked, quoted), event), (field, written, asked)
                    assert not matches(term(field, "!=", asked, quoted), event), (field, written, asked)
                assert matches(ast.InValues(field, ("nope", asked)), event), (field, written, asked)
            for other in ("2026-12-24T10:00:00.001Z", "2026-12-24T10:00:01Z", "2026-12-24T10:00:00+05:30",
                          "2026-12-24T10:00:00.000000001Z"):
                assert not matches(term(field, "=", other, True), event), (field, written, other)
                assert matches(term(field, "!=", other, True), event), (field, written, other)
                assert not matches(ast.InValues(field, ("nope", other)), event), (field, written, other)
    # an event printed without a fraction equals the question asked with one, and the reverse
    assert matches(term("_time", "=", "2026-12-24T10:00:00.000Z", True), {"_time": "2026-12-24T10:00:00Z"})
    assert matches(term("_time", "=", "2026-12-24T10:00:05.51Z", True), {"_time": "2026-12-24T10:00:05.510Z"})
    # nine fraction digits count, the tenth does not (the engine keeps nanoseconds)
    assert not matches(term("at", "=", "2026-12-24T10:00:00.000000001Z"), {"at": "2026-12-24T10:00:00.000000002Z"})
    assert matches(term("at", "=", "2026-12-24T10:00:00.0000000011Z"), {"at": "2026-12-24T10:00:00.0000000019Z"})
    # one event with several leaves; `!=` is "no leaf equals"
    several = {"at": ["2026-12-24T09:00:00Z", "2026-12-24T15:30:00.000+05:30"]}
    assert matches(term("at", "=", "2026-12-24T10:00:00Z"), several)
    assert not matches(term("at", "!=", "2026-12-24T10:00:00Z"), several)
    assert matches(term("at", "!=", "2026-12-24T11:00:00Z"), several)


def test_equality_stays_text_for_what_is_not_a_timestamp():
    event = {"at": "2026-12-24T10:00:00.000Z", "day": "2026-12-24", "local": "2026-12-24T10:00:00",
             "short": "2026-12-24T10:00Z", "packed": "2026-12-24T10:00:00+0000", "n": 20261224}
    # no zone, no seconds, an offset without a colon, a date alone: text, as the engine keeps them
    for field in ("day", "local", "short", "packed"):
        assert instant_key(event[field]) is None
        assert matches(term(field, "=", event[field], True), event)
        assert not matches(term(field, "=", event[field] + "Z", True), event)
    assert not matches(term("at", "=", "2026-12-24T10:00:00", True), event)       # the question has no zone
    assert not matches(term("at", "=", "2026-12-24 10:00:00Z", True), {"at": "2026-12-24T10:00:01Z"})
    assert matches(term("at", "=", "2026-12-24 10:00:00Z", True), event)          # any one character between
    assert not matches(term("at", "=", "2026-13-24T10:00:00Z", True), {"at": "2026-13-24T10:00:00.000Z"})  # month 13
    assert matches(term("at", "=", "2026-13-24T10:00:00Z", True), {"at": "2026-13-24T10:00:00Z"})
    assert matches(term("n", "=", "20261224"), event) and not matches(term("n", "=", "2026-12-24T10:00:00Z"), event)
    # wildcards and tokens are about the text as it is written
    assert matches(term("at", "=", "2026-12-24T10:00:00.0*"), event)
    assert not matches(term("at", "=", "2026-12-24T10:00:00Z*"), event)
    assert matches(term("at", ":", "000z"), event) and not matches(term("at", ":", "000z"), {"at": "2026-12-24T10:00:00Z"})


def test_fields_kept_as_written_and_field_globs_compare_text():
    assert AS_WRITTEN_FIELDS == frozenset(("_type", "_id", "_file", ALL_FIELD, "_index"))
    for field in ("_type", "_id", "_file"):
        event = {field: "2026-12-24T10:00:00.000Z"}
        assert not compares_instants(field)
        assert matches(term(field, "=", "2026-12-24T10:00:00.000Z", True), event)
        assert not matches(term(field, "=", "2026-12-24T10:00:00Z", True), event)
        assert matches(term(field, "!=", "2026-12-24T10:00:00Z", True), event)
        assert not matches(ast.InValues(field, ("2026-12-24T10:00:00Z",)), event)
    nested = {"detail": {"at": "2026-12-24T10:00:00.000Z"}}
    assert compares_instants("detail.at") and not compares_instants("detail.*") and not compares_instants(None)
    assert matches(term("detail.at", "=", "2026-12-24T10:00:00Z", True), nested)
    assert not matches(term("detail.*", "=", "2026-12-24T10:00:00Z", True), nested)
    assert matches(term("detail.*", "=", "2026-12-24T10:00:00.000Z", True), nested)
    assert not matches(ast.InValues("**.at", ("2026-12-24T10:00:00Z",)), nested)


def test_in_values_mixes_timestamps_text_numbers_and_networks():
    node = ast.InValues("v", ("2026-12-24T15:30:00+05:30", "alice", 200, "198.51.100.0/24", True))
    for value, expected in (("2026-12-24T10:00:00.000Z", True), ("2026-12-24T10:00:00Z", True),
                            ("2026-12-24T15:30:00+05:30", True), ("2026-12-24T10:00:01Z", False), ("alice", True),
                            ("Alice", False), (200, True), ("200", True), (201, False), ("198.51.100.77", True),
                            ("203.0.113.1", False), (True, True), (False, False), (None, False)):
        assert matches(node, {"v": value}) is expected, value
        assert matches(node, {"v": ["zzz", value]}) is expected, value
    assert not matches(ast.InValues("v", ()), {"v": "2026-12-24T10:00:00Z"})


def test_instant_key_orders_and_equals_like_the_instant():
    assert [instant_key(text) for text in SAME_INSTANT] == ["2026-12-24T10:00:00"] * len(SAME_INSTANT)
    for value in (None, 5, 1.5, True, "", "2026", "2026-12-24", "2026-12-24T10:00:00", "not a date at all, but long", b"x"):
        assert instant_key(value) is None, value
    ordered = ["1677-09-22T00:00:00Z", "1999-12-31T23:59:59.999999999Z", "2000-01-01T00:00:00Z",
               "2026-12-24T10:00:04.999Z", "2026-12-24T10:00:05Z", "2026-12-24T10:00:05.000000001Z",
               "2026-12-24T10:00:05.5Z", "2026-12-24T10:00:05.51Z", "2026-12-24T10:00:05.6Z",
               "2026-12-24T10:00:06Z", "2026-12-24T10:00:10Z", "2026-12-24T10:01:00Z", "2262-04-11T00:00:00Z"]
    keys = [instant_key(text) for text in ordered]
    assert keys == sorted(keys) and len(set(keys)) == len(keys)
    assert sorted(ordered) != ordered                      # as text, `05.51Z` sorts before `05Z`
    shuffled = list(ordered)
    random.Random(7).shuffle(shuffled)
    assert sorted(shuffled, key=instant_key) == ordered
    # it is the engine's spelling without the Z, wrapped years and all
    for text in ordered + SAME_INSTANT + ["0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z", "2026-12-31T23:59:60Z"]:
        assert instant_key(text) + "Z" == stored_date(text), text
    assert instant_key("9999-12-31T23:59:59Z") == "1816-03-30T05:56:07.066277376"
    assert instant_key("9999-12-31T23:59:59Z") < instant_key("2026-12-24T10:00:00Z")
    assert matches(term("at", "=", "1816-03-30T05:56:07.066277376Z"), {"at": "9999-12-31T23:59:59Z"})


def test_matching_raw_events_agrees_with_the_engine_side_rewrite():
    """A stream rule matches events as they were written; a search matches them as the engine
    hands them back, after `same_instant` has respelled the question. Both must give one answer."""
    enginefilter = pytest.importorskip("trailgrep.query.enginefilter")
    assert AS_WRITTEN_FIELDS == enginefilter.RAW_FIELDS | frozenset((ALL_FIELD, "_index"))
    written = SAME_INSTANT + ["2026-12-24T10:00:00.5Z", "2026-12-24T10:00:01Z", "2026-12-24T10:00:00", "2026-12-24",
                              "0001-01-01T00:00:00Z", "1754-08-30T22:43:41.128654848Z", "alice", "200"]
    checked = 0
    for asked in written:
        nodes = [term("at", "=", asked, True), term("at", "!=", asked, True), ast.InValues("at", (asked, "bob")),
                 ast.Not(ast.Or((term("at", "=", asked), term("_time", "=", asked)))),
                 term("_time", "=", asked, True), ast.InValues("_time", (asked,))]
        for node in nodes:
            raw_check = compile_predicate(node)
            respelled = enginefilter.same_instant(node)
            engine_check = compile_predicate(respelled)
            for value in written:
                raw = {"_time": value, "at": value}
                stored = dict((key, stored_date(text) or text) for key, text in raw.items())
                answer = raw_check(raw)
                assert answer == engine_check(stored) == raw_check(stored), (node, value)
                assert compile_predicate(node)(stored) == answer
                checked += 1
    assert checked == len(written) * len(written) * 6


def test_instant_key_agrees_with_stored_date_on_every_spelling():
    """`instant_key` reads the two spellings ingest and the engine write without calling
    `stored_date`; whatever it is given, the answer is `stored_date`'s."""
    rng = random.Random(11)
    years = ["0001", "1677", "1678", "1970", "2000", "2024", "2026", "2261", "2262", "2263", "9999", "20a6", "٢٠٢٦"]
    months = ["01", "02", "04", "09", "12", "13", "00", "1a"]
    days = ["01", "11", "21", "28", "29", "30", "31", "32", "00"]
    hours = ["00", "09", "10", "23", "24", "1x"]
    minutes = ["00", "12", "47", "59", "60", "5x", "٥٩"]
    seconds = ["00", "16", "43", "59", "60", "61", "x1", "٥٩"]
    fractions = ["", ".0", ".000", ".5", ".51", ".510", ".123456789", ".1234567891", ".000000000", ".145224192",
                 ".145224191", ".854775807", ".854775808", ".", ".x", ".٥"]
    zones = ["Z", "z", "+00:00", "-00:00", "+05:30", "-05:00", "+23:59", "+24:00", "+0530", "", " Z", "ZZ"]
    dates = 0
    for _ in range(60000):
        text = "%s-%s-%s%s%s:%s:%s%s%s" % (
            rng.choice(years), rng.choice(months), rng.choice(days), rng.choice("Tt _é") if rng.random() < 0.3 else "T",
            rng.choice(hours), rng.choice(minutes), rng.choice(seconds), rng.choice(fractions),
            rng.choice(zones) if rng.random() < 0.5 else "Z")
        spelled = stored_date(text)
        assert instant_key(text) == (None if spelled is None else spelled[:-1]), text
        dates += spelled is not None
    assert dates > 1500
    # the first and the last instant the engine holds, and a leap second
    for text, expected in (("1677-09-21T00:12:43.145224192Z", "1677-09-21T00:12:43.145224192"),
                           ("1677-09-21T00:12:43.145224191Z", "2262-04-11T23:47:16.854775807"),
                           ("2262-04-11T23:47:16.854775807Z", "2262-04-11T23:47:16.854775807"),
                           ("2262-04-11T23:47:16.854775808Z", "1677-09-21T00:12:43.145224192"),
                           ("2261-12-31T23:59:59.999999999Z", "2261-12-31T23:59:59.999999999"),
                           ("2026-12-31T23:59:60Z", "2026-12-31T23:59:59.999999999"),
                           ("2026-06-30T10:59:60Z", None)):
        assert instant_key(text) == expected and instant_key(text) == instant_key(text), text
        assert (stored_date(text) or "Z")[:-1] == (expected or ""), text
