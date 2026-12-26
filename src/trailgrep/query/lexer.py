"""Scanning helpers for the query language.

The language cannot be split into tokens in one pass: the same characters mean different
things in filter text (`a:b=c` is one term), in stage arguments (`sort -n`) and in
expressions (`a - n`). So the parser owns the position and asks this module to read one
thing at a time in the mode it is in. Every function takes the text and an offset and
returns what it read with the offset just after it. Nothing here keeps state.

Three name modes exist:

- `FILTER`: field paths in filter text. Hyphens and the globs `*` and `**` are allowed.
- `STAGE`: field lists in stage arguments (`by`, `fields`, `sort`). Hyphens are allowed.
- `EXPR`: column names in expressions. Neither, because `-` and `*` are operators there.

In every mode a segment in backticks may hold any characters.
"""

from __future__ import annotations

import re
import sys
from typing import List, Optional, Tuple

from .errors import QueryError

FILTER = "filter"
STAGE = "stage"
EXPR = "expr"

# Token kinds returned by next_token().
NUM = "number"
STR = "string"
IDENT = "name"
VAR = "variable"
REGEX = "regex"
OP = "symbol"
EOF = "end"

REGEX_FLAGS = "imsx"

#: Words that start with one of these are always bare terms, never `field:value`.
BARE_PREFIXES = ("arn:", "urn:", "http://", "https://", "s3://")

_SPACE = re.compile(r"\s*")
#: An unquoted filter word ends at whitespace, a parenthesis, a pipe or any quote.
_WORD = re.compile(r"[^\s()|\"'`]+")
_GROUP_WORD = re.compile(r"[^\s()|\"'`,]+")
_EXPR_WORD = re.compile(r"[^\s()|\"'`,;]+")
_RAW_START = re.compile(r'r(#{0,4})"')
_CIDR_START = re.compile(r"cidr`")
_HEX4 = re.compile(r"[0-9A-Fa-f]{4}")
_NUMBER = re.compile(r"(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?")
_VAR = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)")
_LETTERS = re.compile(r"[A-Za-z]*")
_DIGITS = "0123456789"
#: The largest number the language reads, written with or without a point: the largest a
#: float holds. A whole number of more digits than `_MOST_DIGITS` is larger than that
#: whatever its digits are.
_LARGEST = sys.float_info.max
_MOST_DIGITS = len(str(int(_LARGEST)))
#: How much of a number that is too large an error message shows.
_SHOWN = 24
_NAME_START = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_@"

_FIRST_SEGMENT = {
    FILTER: re.compile(r"[A-Za-z_@%*][A-Za-z0-9_\-*]*"),
    STAGE: re.compile(r"[A-Za-z_@%][A-Za-z0-9_\-]*"),
    EXPR: re.compile(r"[A-Za-z_@%][A-Za-z0-9_]*"),
}
_NEXT_SEGMENT = {
    FILTER: re.compile(r"[A-Za-z0-9_*][A-Za-z0-9_\-*]*"),
    STAGE: re.compile(r"[A-Za-z0-9_][A-Za-z0-9_\-]*"),
    EXPR: re.compile(r"[A-Za-z0-9_]+"),
}
_PLAIN_NAME = {
    FILTER: re.compile(
        r"[A-Za-z_@%*][A-Za-z0-9_\-*]*(?:\.[A-Za-z0-9_*][A-Za-z0-9_\-*]*)*\Z"
    ),
    STAGE: re.compile(r"[A-Za-z_@%][A-Za-z0-9_\-]*(?:\.[A-Za-z0-9_][A-Za-z0-9_\-]*)*\Z"),
    EXPR: re.compile(r"[A-Za-z_@%][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*\Z"),
}

_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"', "'": "'", "`": "`"}
#: Filter values also unescape `\*` and `\/`. Expression strings keep them, because a
#: string there is often a regex and `\*` must stay an escaped star.
_VALUE_ESCAPES = dict(_ESCAPES, **{"*": "*", "/": "/"})

_OPERATORS = ("{{", "}}", "==", "!=", "<=", ">=", "(", ")", ",", "+", "-", "*", "/", "%",
              "=", "<", ">", "|", ";", ":")

#: Spellings that mean another field (spec 7.1).
FIELD_ALIASES = {"@index": "_index", "%ingest.source_type": "_type"}


class Token(object):
    """One expression token. `value` is the parsed value (number, string, name, operator
    text or a (pattern, flags) pair); `quoted` is True for a name written in backticks."""

    __slots__ = ("kind", "value", "start", "end", "quoted")

    def __init__(self, kind: str, value: object, start: int, end: int, quoted: bool = False):
        self.kind = kind
        self.value = value
        self.start = start
        self.end = end
        self.quoted = quoted

    def __repr__(self) -> str:
        return "Token(%s, %r, %d, %d)" % (self.kind, self.value, self.start, self.end)


def skip_space(text: str, pos: int) -> int:
    return _SPACE.match(text, pos).end()


def describe(text: str, pos: int) -> str:
    """A short description of what is at `pos`, for "found ..." in error messages."""
    pos = skip_space(text, pos)
    if pos >= len(text):
        return "the end of the query"
    match = _WORD.match(text, pos)
    piece = match.group(0) if match else text[pos]
    if len(piece) > 24:
        piece = piece[:24] + "..."
    return "`%s`" % piece


# --------------------------------------------------------------------------- strings


def _unicode_escape(text: str, pos: int) -> Optional[Tuple[str, int]]:
    """Read `\\uXXXX` at `pos` (the backslash). Returns None when it is not that form."""
    if not _HEX4.match(text, pos + 2):
        return None
    code = int(text[pos + 2:pos + 6], 16)
    end = pos + 6
    if 0xD800 <= code <= 0xDBFF:
        if text.startswith("\\u", end) and _HEX4.match(text, end + 2):
            low = int(text[end + 2:end + 6], 16)
            if 0xDC00 <= low <= 0xDFFF:
                return chr(0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)), end + 6
        raise QueryError("`%s` is half of a surrogate pair, not a character" % text[pos:end], pos)
    if 0xDC00 <= code <= 0xDFFF:
        raise QueryError("`%s` is half of a surrogate pair, not a character" % text[pos:end], pos)
    return chr(code), end


def read_delimited(text: str, pos: int, value_escapes: bool = False) -> Tuple[str, int]:
    """Read a `"..."`, `'...'` or `` `...` `` string that starts at `pos`.

    Known escapes are replaced. An unknown escape such as `\\d` keeps its backslash, so
    regexes and Windows paths survive.
    """
    quote = text[pos]
    table = _VALUE_ESCAPES if value_escapes else _ESCAPES
    out: List[str] = []
    i = pos + 1
    size = len(text)
    while i < size:
        ch = text[i]
        if ch == quote:
            return "".join(out), i + 1
        if ch == "\\" and i + 1 < size:
            follower = text[i + 1]
            if follower in table:
                out.append(table[follower])
                i += 2
                continue
            if follower == "u":
                decoded = _unicode_escape(text, i)
                if decoded is not None:
                    out.append(decoded[0])
                    i = decoded[1]
                    continue
        out.append(ch)
        i += 1
    what = "name" if quote == "`" else "string"
    raise QueryError("this %s is never closed; add a closing %s" % (what, quote), pos)


def read_raw(text: str, pos: int) -> Optional[Tuple[str, int]]:
    """Read `r"..."` or `r#"..."#` (up to four `#`) at `pos`. None when not a raw string."""
    match = _RAW_START.match(text, pos)
    if not match:
        return None
    closer = '"' + match.group(1)
    end = text.find(closer, match.end())
    if end < 0:
        raise QueryError("this raw string is never closed; add a closing %s" % closer, pos)
    return text[match.end():end], end + len(closer)


def read_cidr(text: str, pos: int) -> Optional[Tuple[str, int]]:
    """Read ``cidr`10.0.0.0/8` `` at `pos`. None when the text is not that form."""
    if not _CIDR_START.match(text, pos):
        return None
    return read_delimited(text, pos + 4)


def read_string(text: str, pos: int, value_escapes: bool = False) -> Optional[Tuple[str, int]]:
    """Read any string literal at `pos`: quoted or raw. None when there is none."""
    if pos < len(text) and text[pos] in "\"'":
        return read_delimited(text, pos, value_escapes)
    return read_raw(text, pos)


def read_word(text: str, pos: int, in_group: bool = False, in_subquery: bool = False,
              in_expr: bool = False) -> Optional[Tuple[str, int]]:
    """Read an unquoted filter word at `pos`. None when no word starts there.

    Inside a group a comma also ends the word. Inside an expression (`where f:value`) a
    comma or a semicolon ends it. Inside a subquery `}}` ends it.
    """
    pattern = _EXPR_WORD if in_expr else _GROUP_WORD if in_group else _WORD
    match = pattern.match(text, pos)
    if not match:
        return None
    word = match.group(0)
    if in_subquery:
        cut = word.find("}}")
        if cut == 0:
            return None
        if cut > 0:
            word = word[:cut]
    return word, pos + len(word)


def has_bare_prefix(word: str) -> bool:
    return word.lower().startswith(BARE_PREFIXES)


# --------------------------------------------------------------------------- names


def normalize_field(name: str) -> str:
    return FIELD_ALIASES.get(name, name)


def read_name(text: str, pos: int, mode: str) -> Optional[Tuple[str, int, bool]]:
    """Read a dotted field or column path at `pos`.

    Returns (name, end, quoted) or None when no name starts there. Segments are joined
    with `.`; a segment in backticks is taken as written. `quoted` is True when any
    segment was in backticks.
    """
    parts: List[str] = []
    quoted = False
    first = True
    i = pos
    size = len(text)
    while True:
        if i < size and text[i] == "`":
            part, i = read_delimited(text, i)
            if part == "":
                raise QueryError("a name in backticks cannot be empty", i - 2)
            quoted = True
        else:
            match = (_FIRST_SEGMENT if first else _NEXT_SEGMENT)[mode].match(text, i)
            if not match:
                if first:
                    return None
                # The dot was not followed by a segment: it is not part of the name.
                i -= 1
                break
            part = match.group(0)
            i = match.end()
        parts.append(part)
        first = False
        if i < size and text[i] == ".":
            i += 1
            continue
        break
    return normalize_field(".".join(parts)), i, quoted


def is_plain_name(name: str, mode: str) -> bool:
    """True when `name` can be written without backticks in `mode`."""
    return bool(_PLAIN_NAME[mode].match(name)) and name not in FIELD_ALIASES


# --------------------------------------------------------------------------- expression tokens


def read_regex(text: str, pos: int) -> Token:
    """Read `/pattern/flags` at `pos`. `\\/` stands for a slash; other escapes are kept."""
    out: List[str] = []
    i = pos + 1
    size = len(text)
    while True:
        if i >= size or text[i] == "\n":
            raise QueryError("this regex is never closed; add a closing /", pos)
        ch = text[i]
        if ch == "\\" and i + 1 < size and text[i + 1] != "\n":
            out.append("/" if text[i + 1] == "/" else ch + text[i + 1])
            i += 2
            continue
        if ch == "/":
            break
        out.append(ch)
        i += 1
    flag_match = _LETTERS.match(text, i + 1)
    written = flag_match.group(0)
    for offset, flag in enumerate(written):
        if flag not in REGEX_FLAGS:
            raise QueryError(
                "unknown regex flag `%s`; the flags are i, m, s and x" % flag, i + 1 + offset
            )
    flags = "".join(flag for flag in REGEX_FLAGS if flag in written)
    return Token(REGEX, ("".join(out), flags), pos, flag_match.end())


def _too_large(raw: str, pos: int) -> QueryError:
    """The error for a number larger than the language reads. Of a long one it shows
    the start."""
    if len(raw) <= _SHOWN:
        return QueryError("the number `%s` is too large" % raw, pos)
    return QueryError("the number `%s...`, %d characters long, is too large"
                      % (raw[:_SHOWN], len(raw)), pos)


def _whole_number(raw: str, pos: int) -> int:
    """The value of a number written with digits only. It stays a whole number, so an
    ID of twenty digits keeps every digit, and it has the limit of a number written
    with a point or an exponent: the largest a float holds.

    The digits are counted before they are read: Python 3.11 and later refuse to read
    a whole number of more than 4,300 digits from text, with a ValueError, which is
    not a query error and which older ones do not raise."""
    digits = raw.lstrip("0")
    if len(digits) > _MOST_DIGITS:
        raise _too_large(raw, pos)
    value = int(digits or "0")
    if value > _LARGEST:
        raise _too_large(raw, pos)
    return value


def next_token(text: str, pos: int, operand: bool = True) -> Token:
    """Read one expression token at or after `pos`.

    `operand` says whether a value may start here. It decides two things: `/` starts a
    regex literal only where a value is expected (elsewhere it divides), and `%` starts a
    column name only there (elsewhere it is the remainder operator).
    """
    pos = skip_space(text, pos)
    size = len(text)
    if pos >= size:
        return Token(EOF, None, size, size)
    ch = text[pos]
    if ch in _DIGITS or (ch == "." and pos + 1 < size and text[pos + 1] in _DIGITS):
        match = _NUMBER.match(text, pos)
        raw = match.group(0)
        if raw.isdigit():
            return Token(NUM, _whole_number(raw, pos), pos, match.end())
        number = float(raw)
        if number != number or number in (float("inf"), float("-inf")):
            raise _too_large(raw, pos)
        return Token(NUM, number, pos, match.end())
    if ch in "\"'":
        value, end = read_delimited(text, pos)
        return Token(STR, value, pos, end)
    if ch == "r":
        raw_string = read_raw(text, pos)
        if raw_string is not None:
            return Token(STR, raw_string[0], pos, raw_string[1])
    if ch == "$":
        match = _VAR.match(text, pos)
        if not match:
            raise QueryError("expected a name after `$`, for example `$limit`", pos)
        return Token(VAR, match.group(1), pos, match.end())
    if ch == "/" and operand:
        return read_regex(text, pos)
    if ch == "`" or ch in _NAME_START or (ch == "%" and operand):
        name = read_name(text, pos, EXPR)
        if name is not None:
            return Token(IDENT, name[0], pos, name[1], name[2])
    for symbol in _OPERATORS:
        if text.startswith(symbol, pos):
            return Token(OP, symbol, pos, pos + len(symbol))
    raise QueryError("unexpected character `%s`" % ch, pos)
