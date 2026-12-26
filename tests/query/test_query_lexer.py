"""Scanning helpers: strings, names, words, regex literals and expression tokens."""

import pytest

from trailgrep.query import lexer as lx
from trailgrep.query.errors import QueryError


def kinds(text):
    """Token (kind, value) pairs of an expression, tracking where a value may start."""
    out = []
    pos = 0
    operand = True
    while True:
        tok = lx.next_token(text, pos, operand)
        if tok.kind == lx.EOF:
            return out
        out.append((tok.kind, tok.value))
        pos = tok.end
        operand = tok.kind == lx.OP and tok.value not in (")",)


# --------------------------------------------------------------------------- strings


@pytest.mark.parametrize("source, expected", [
    ('"plain"', "plain"),
    ("'single'", "single"),
    ('"say \\"hi\\""', 'say "hi"'),
    ("'it\\'s'", "it's"),
    ('"back\\\\slash"', "back\\slash"),
    ('"tab\\there"', "tab\there"),
    ('"line\\nbreak"', "line\nbreak"),
    ('"cr\\rhere"', "cr\rhere"),
    ('"tick\\`"', "tick`"),
    ('"\\u0041bc"', "Abc"),
    ('"\\ud83d\\ude00"', "\U0001F600"),
    ('"C:\\Windows\\System32"', "C:\\Windows\\System32"),
    ('"\\d+\\.\\d+"', "\\d+\\.\\d+"),
    ('"\\users"', "\\users"),
    ('""', ""),
    ('"it\'s"', "it's"),
])
def test_quoted_string_escapes(source, expected):
    value, end = lx.read_delimited(source, 0)
    assert value == expected
    assert end == len(source)


def test_star_and_slash_escapes_only_in_filter_values():
    assert lx.read_delimited('"a\\*b\\/c"', 0, value_escapes=True)[0] == "a*b/c"
    assert lx.read_delimited('"a\\*b\\/c"', 0, value_escapes=False)[0] == "a\\*b\\/c"


def test_string_stops_at_its_own_quote():
    assert lx.read_delimited('"a" "b"', 0) == ("a", 3)
    assert lx.read_delimited('x "a" y', 2) == ("a", 5)


@pytest.mark.parametrize("source, position", [('"abc', 0), ("  'abc", 2), ('"abc\\"', 0), ("`abc", 0)])
def test_unclosed_string_reports_where_it_started(source, position):
    with pytest.raises(QueryError) as caught:
        lx.read_delimited(source, position)
    assert caught.value.position == position
    assert "never closed" in caught.value.message


@pytest.mark.parametrize("source", ['"\\ud83d"', '"\\ude00x"', '"\\ud83d\\u0041"'])
def test_half_a_surrogate_pair_is_refused(source):
    with pytest.raises(QueryError) as caught:
        lx.read_delimited(source, 0)
    assert caught.value.position == 1
    assert "surrogate" in caught.value.message


@pytest.mark.parametrize("source, expected", [
    ('r"a\\b"', "a\\b"),
    ('r"no \\n escape"', "no \\n escape"),
    ('r#"say "hi""#', 'say "hi"'),
    ('r##"a"#b"##', 'a"#b'),
    ('r###"x"###', "x"),
    ('r####"x"##"####', 'x"##'),
    ('r""', ""),
])
def test_raw_strings(source, expected):
    assert lx.read_raw(source, 0) == (expected, len(source))


def test_raw_string_needs_the_prefix_and_a_close():
    assert lx.read_raw('"abc"', 0) is None
    assert lx.read_raw("rabbit", 0) is None
    assert lx.read_raw('r#####"x"#####', 0) is None
    with pytest.raises(QueryError) as caught:
        lx.read_raw('r#"abc"', 0)
    assert caught.value.position == 0


def test_cidr_literal():
    assert lx.read_cidr("cidr`10.0.0.0/8`", 0) == ("10.0.0.0/8", 16)
    assert lx.read_cidr("x cidr`2001:db8::/32` y", 2) == ("2001:db8::/32", 21)
    assert lx.read_cidr("cidr", 0) is None
    assert lx.read_cidr("cidrs`x`", 0) is None


def test_read_string_picks_the_right_reader():
    assert lx.read_string('"a"', 0) == ("a", 3)
    assert lx.read_string("'a'", 0) == ("a", 3)
    assert lx.read_string('r"a"', 0) == ("a", 4)
    assert lx.read_string("abc", 0) is None
    assert lx.read_string("", 0) is None


# --------------------------------------------------------------------------- words


@pytest.mark.parametrize("source, expected", [
    ("abc def", "abc"),
    ("aws:cloudtrail rest", "aws:cloudtrail"),
    ("a=b=c|x", "a=b=c"),
    ("a(b", "a"),
    ("a)b", "a"),
    ('a"b"', "a"),
    ("a'b'", "a"),
    ("a`b`", "a"),
    ("a,b;c", "a,b;c"),
    ("a}}b", "a}}b"),
    ("x\ty", "x"),
    ("x\ny", "x"),
])
def test_filter_word_ends(source, expected):
    assert lx.read_word(source, 0) == (expected, len(expected))


def test_word_ends_depend_on_context():
    assert lx.read_word("a,b c", 0, in_group=True) == ("a", 1)
    assert lx.read_word("a;b", 0, in_group=True) == ("a;b", 3)
    assert lx.read_word("a;b,c", 0, in_expr=True) == ("a", 1)
    assert lx.read_word("a,b", 0, in_expr=True) == ("a", 1)
    assert lx.read_word("a}}b", 0, in_subquery=True) == ("a", 1)
    assert lx.read_word("}}", 0, in_subquery=True) is None
    assert lx.read_word("}}", 0) == ("}}", 2)
    assert lx.read_word("(a", 0) is None
    assert lx.read_word("", 0) is None
    assert lx.read_word("  a", 0) is None


@pytest.mark.parametrize("word, expected", [
    ("arn:aws:iam::111122223333:user/alice", True),
    ("ARN:aws:s3:::bucket", True),
    ("urn:ietf:params", True),
    ("http://example.com/a?b=c", True),
    ("https://example.com", True),
    ("HTTPS://EXAMPLE.COM", True),
    ("s3://bucket/key", True),
    ("arn", False),
    ("arn=x", False),
    ("http:x", False),
    ("ftp://example.com", False),
    ("userIdentity.arn:alice", False),
])
def test_bare_prefixes(word, expected):
    assert lx.has_bare_prefix(word) is expected


# --------------------------------------------------------------------------- names


@pytest.mark.parametrize("source, mode, expected", [
    ("status>=500", lx.FILTER, ("status", 6, False)),
    ("userIdentity.arn:alice", lx.FILTER, ("userIdentity.arn", 16, False)),
    ("http.user-agent:curl", lx.FILTER, ("http.user-agent", 15, False)),
    ("request.*.status=500", lx.FILTER, ("request.*.status", 16, False)),
    ("**.arn:alice", lx.FILTER, ("**.arn", 6, False)),
    ("*name=root", lx.FILTER, ("*name", 5, False)),
    ("@timestamp>5", lx.FILTER, ("@timestamp", 10, False)),
    ("%custom.field=1", lx.FILTER, ("%custom.field", 13, False)),
    ("a.0.b:x", lx.FILTER, ("a.0.b", 5, False)),
    ("`weird field`.x:1", lx.FILTER, ("weird field.x", 15, True)),
    ("a.`b c`.d=1", lx.FILTER, ("a.b c.d", 9, True)),
    ("`tick\\`name`=1", lx.FILTER, ("tick`name", 12, True)),
    ("a.:b", lx.FILTER, ("a", 1, False)),
    ("user-agent, x", lx.STAGE, ("user-agent", 10, False)),
    ("a*b", lx.STAGE, ("a", 1, False)),
    ("a-b", lx.EXPR, ("a", 1, False)),
    ("a.b.c + 1", lx.EXPR, ("a.b.c", 5, False)),
    ("@ts-1", lx.EXPR, ("@ts", 3, False)),
])
def test_read_name(source, mode, expected):
    assert lx.read_name(source, 0, mode) == expected


@pytest.mark.parametrize("source, mode", [
    ("9lives:x", lx.FILTER), ("-a", lx.FILTER), (":x", lx.FILTER), ("", lx.FILTER),
    ("*x", lx.STAGE), ("*x", lx.EXPR), ("1a", lx.EXPR), (".a", lx.EXPR),
])
def test_read_name_returns_none_when_no_name_starts(source, mode):
    assert lx.read_name(source, 0, mode) is None


def test_field_aliases_are_mapped_to_the_real_field():
    assert lx.read_name("@index=main", 0, lx.FILTER) == ("_index", 6, False)
    assert lx.read_name("%ingest.source_type=x", 0, lx.FILTER) == ("_type", 19, False)
    assert lx.read_name("%ingest.source_type", 0, lx.EXPR)[0] == "_type"
    assert lx.normalize_field("status") == "status"


def test_empty_backtick_name_is_an_error():
    with pytest.raises(QueryError) as caught:
        lx.read_name("``:x", 0, lx.FILTER)
    assert caught.value.position == 0
    assert "empty" in caught.value.message


@pytest.mark.parametrize("name, mode, plain", [
    ("status", lx.FILTER, True), ("a.b-c", lx.FILTER, True), ("**.arn", lx.FILTER, True),
    ("@timestamp", lx.FILTER, True), ("weird field", lx.FILTER, False), ("a..b", lx.FILTER, False),
    ("9a", lx.FILTER, False), ("", lx.FILTER, False), ("a.9", lx.FILTER, True),
    ("a-b", lx.STAGE, True), ("a*", lx.STAGE, False), ("a-b", lx.EXPR, False),
    ("a.b", lx.EXPR, True), ("%x", lx.EXPR, True), ("a b", lx.EXPR, False),
    ("@index", lx.FILTER, False), ("a\n", lx.EXPR, False),
])
def test_is_plain_name(name, mode, plain):
    assert lx.is_plain_name(name, mode) is plain


# --------------------------------------------------------------------------- expression tokens


def test_token_kinds():
    assert kinds('a.b >= 10 and len("x") != 2.5') == [
        (lx.IDENT, "a.b"), (lx.OP, ">="), (lx.NUM, 10), (lx.IDENT, "and"), (lx.IDENT, "len"),
        (lx.OP, "("), (lx.STR, "x"), (lx.OP, ")"), (lx.OP, "!="), (lx.NUM, 2.5),
    ]


@pytest.mark.parametrize("source, expected", [
    ("0", 0), ("42", 42), ("007", 7), ("3.25", 3.25), (".5", 0.5), ("1e3", 1000.0),
    ("2.5E-1", 0.25), ("1e+2", 100.0), ("12345678901234567890", 12345678901234567890),
])
def test_numbers(source, expected):
    tok = lx.next_token(source, 0)
    assert tok.kind == lx.NUM
    assert tok.value == expected
    assert type(tok.value) is type(expected)
    assert tok.end == len(source)


def test_number_too_large_is_an_error():
    with pytest.raises(QueryError) as caught:
        lx.next_token("  1e999", 0)
    assert caught.value.position == 2


@pytest.mark.parametrize("symbol", ["{{", "}}", "==", "!=", "<=", ">=", "(", ")", ",", "+", "-",
                                    "*", "%", "=", "<", ">", "|", ";", ":"])
def test_operator_tokens(symbol):
    tok = lx.next_token(symbol + " x", 0, operand=False)
    assert (tok.kind, tok.value, tok.start, tok.end) == (lx.OP, symbol, 0, len(symbol))


def test_slash_and_percent_depend_on_position():
    assert lx.next_token("/ab/i", 0, operand=True).kind == lx.REGEX
    assert lx.next_token("/ab/i", 0, operand=False).value == "/"
    assert lx.next_token("%name", 0, operand=True).value == "%name"
    assert lx.next_token("%name", 0, operand=False).value == "%"
    assert kinds("a / b / c") == [(lx.IDENT, "a"), (lx.OP, "/"), (lx.IDENT, "b"), (lx.OP, "/"),
                                  (lx.IDENT, "c")]
    assert kinds("a % %b") == [(lx.IDENT, "a"), (lx.OP, "%"), (lx.IDENT, "%b")]


@pytest.mark.parametrize("source, pattern, flags", [
    ("/abc/", "abc", ""),
    ("/a\\/b/", "a/b", ""),
    ("/\\d+\\.\\d+/", "\\d+\\.\\d+", ""),
    ("/x/i", "x", "i"),
    ("/x/xsmi", "x", "imsx"),
    ("/x/ii", "x", "i"),
    ("//", "", ""),
    ("/a\\\\/", "a\\\\", ""),
    ("/[/]/", "[", ""),
])
def test_regex_literals(source, pattern, flags):
    tok = lx.read_regex(source, 0)
    assert tok.kind == lx.REGEX
    assert tok.value == (pattern, flags)


@pytest.mark.parametrize("source, position, fragment", [
    ("/abc", 0, "never closed"),
    ("/ab\nc/", 0, "never closed"),
    ("/abc/q", 5, "unknown regex flag `q`"),
    ("/abc/ig", 6, "unknown regex flag `g`"),
])
def test_regex_errors(source, position, fragment):
    with pytest.raises(QueryError) as caught:
        lx.read_regex(source, 0)
    assert caught.value.position == position
    assert fragment in caught.value.message


def test_variables_and_backtick_names():
    tok = lx.next_token(" $limit ", 0)
    assert (tok.kind, tok.value, tok.start, tok.end) == (lx.VAR, "limit", 1, 7)
    tok = lx.next_token("`true`", 0)
    assert (tok.kind, tok.value, tok.quoted) == (lx.IDENT, "true", True)
    assert lx.next_token("true", 0).quoted is False
    assert lx.next_token('r"a\\d"', 0).value == "a\\d"
    assert lx.next_token("raw", 0).value == "raw"


@pytest.mark.parametrize("source, position, fragment", [
    ("$", 0, "expected a name after `$`"),
    ("$1", 0, "expected a name after `$`"),
    ("a # b", 2, "unexpected character `#`"),
    ("  !x", 2, "unexpected character `!`"),
    ("&", 0, "unexpected character `&`"),
    ("\u00e9", 0, "unexpected character"),
    ("\u00b2", 0, "unexpected character"),
])
def test_token_errors(source, position, fragment):
    with pytest.raises(QueryError) as caught:
        pos = 0
        while True:
            tok = lx.next_token(source, pos, operand=False)
            if tok.kind == lx.EOF:
                break
            pos = tok.end
    assert caught.value.position == position
    assert fragment in caught.value.message


def test_end_token_and_describe():
    tok = lx.next_token("   ", 0)
    assert (tok.kind, tok.start, tok.end) == (lx.EOF, 3, 3)
    assert lx.describe("abc def", 0) == "`abc`"
    assert lx.describe("   ", 0) == "the end of the query"
    assert lx.describe("x" * 40, 0) == "`" + "x" * 24 + "...`"
    assert lx.describe(")", 0) == "`)`"
    assert lx.skip_space(" \t\n x", 0) == 4
