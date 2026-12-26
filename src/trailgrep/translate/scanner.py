"""The query syntax of Scanner (scanner.dev) to a Trailgrep query.

The two languages look alike, and the Trailgrep parser already reads most of the other
spelling (`@index=`, `stage(args)`, `countdistinct`, `groupbycount`). What differs is
meaning, and that is what this module converts:

- Quotes choose the case rule there. An unquoted or single-quoted value ignores case; a
  double-quoted or raw value does not. In Trailgrep the operator chooses: `:` ignores case
  and `=` does not. So `name = al` (whole value, any case) becomes `name:"al"` plus a
  `where` stage that compares the whole value in lower case, and `name = "Al"` becomes
  `name="Al"`.
- `head` after a filter returns the oldest events there; Trailgrep lists the newest first.
- `stats` always adds a count column there, and a lone aggregate names its column
  `@q.count`, `@q.max` and so on. Here the columns are `count`, `max_<field>`.
- `where` takes a filter there and an expression here.
- `lookup` adds the key column of the joined table under its prefix there, and the usual
  test of that column becomes `join type=inner` or `join type=anti` here.

Only the grammar was read from their public documentation; no text or example of theirs
is in this file.
"""

from __future__ import annotations

import dataclasses
import re
from typing import Any, Dict, List, Optional, Tuple

from ..query import ast
from ..query.errors import QueryError
from ..query.parser import parse
from . import build
from .build import MANY, Cond
from .result import Notes, TranslateError, Translation, Unsupported

__all__ = ["translate_scanner_query"]

_RESERVED = ":()\"'<>=|,~{}!#`"
_VALUE_KINDS = ("bare", "sq", "dq", "raw", "cidr")
_PLAIN_WORD = re.compile(r"[A-Za-z0-9_.\-/@]+\Z")
_ALNUM = re.compile(r"[^\W_]")
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z")
_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "0": "\0"}
_SINGLE = {"count": "@q.count", "countdistinct": "@q.uniq", "max": "@q.max", "min": "@q.min",
           "avg": "@q.avg", "sum": "@q.sum", "stdev": "@q.stdev", "var": "@q.var",
           "percentile": "@q.value"}
_STAGES = ("stats, count, countdistinct, min, max, avg, sum, stdev, var, percentile, "
           "groupbycount, head, tail, rename, table, where, eval and lookup")

TOKEN_NOTE = ("`:` and bare words match whole words, ignoring case, in both languages, but "
              "the words differ: Trailgrep also splits at `_`, so `user` matches inside "
              "`user_name`, and a `*` stands for part of one word.")
CASE_NOTE = ("`column = value` ignores case there unless the value is in double quotes, so "
             "the filter keeps the words of the value and a `where` stage compares the whole "
             "value in lower case. Translate with `case_sensitive` for plain `=` filters, "
             "which run faster and match only the spelling written.")
CASED_NOTE = ("Translated with case-sensitive matching: `column = value` matches only the "
              "spelling written. The other language ignores case for unquoted values.")
QUOTED_NOTE = ("Double-quoted text is case-sensitive there. A word search in Trailgrep ignores "
               "case, so this term may match more.")
CIDR_NOTE = ("A `cidr` value matches a field whose whole value is an address in the "
             "network. There, `:` also matches an address inside longer text.")
ARRAY_NOTE = "List indexes such as `[*]` were dropped: Trailgrep reads through lists without them."
HEAD_NOTE = ("`head` after a filter returns the oldest events there. Trailgrep lists the newest "
             "first, so the events are sorted by `_time` first.")
TAIL_NOTE = ("`tail` after a filter returns the newest events there, which is `head` here. "
             "The rows come newest first, not oldest first.")
COUNT_NOTE = ("`stats` always adds a count column there. It was left out here because "
              "nothing reads it; add `count()` if you want it.")
RENAMED_NOTE = "Columns named `@q.*` there have plain names here: %s."
KEY_NOTE = ("`lookup` adds the key column of the joined table there (`%s`); `join` here does "
            "not. On a matched row it equals `%s`.")


class _Tok(object):
    __slots__ = ("kind", "text", "parts", "pos")

    def __init__(self, kind: str, text: str, pos: int, parts: Optional[List[Any]] = None):
        self.kind = kind
        self.text = text
        self.pos = pos
        self.parts = parts if parts is not None else ([text] if text else [])

    def is_word(self, word: str) -> bool:
        return self.kind == "bare" and self.text.lower() == word

    def plain(self) -> str:
        return build.plain_text(self.parts)

    def __repr__(self) -> str:
        return "<%s %r>" % (self.kind, self.text)


def _quoted(text: str, start: int, offset: int, wildcards: bool) -> Tuple[List[Any], int]:
    """The parts of the quoted string that opens at `start`, and where it ends."""
    quote = text[start]
    parts: List[Any] = []
    run: List[str] = []
    i = start + 1
    while i < len(text):
        ch = text[i]
        if ch == "\\" and i + 1 < len(text):
            following = text[i + 1]
            if following == "u" and re.match(r"[0-9a-fA-F]{4}", text[i + 2:i + 6]):
                run.append(chr(int(text[i + 2:i + 6], 16)))
                i += 6
                continue
            run.append(_ESCAPES.get(following, following))
            i += 2
            continue
        if ch == quote:
            if run:
                parts.append("".join(run))
            return parts, i + 1
        if ch == "*" and wildcards:
            if run:
                parts.append("".join(run))
                run = []
            if not parts or parts[-1] is not MANY:
                parts.append(MANY)
        else:
            run.append(ch)
        i += 1
    raise TranslateError("a %s quote is never closed" % ("double" if quote == '"' else
                                                         "single" if quote == "'" else "back"),
                         offset + start)


def _lex(text: str, offset: int) -> List[_Tok]:
    """The tokens of a filter in the other syntax."""
    out: List[_Tok] = []
    i = 0
    size = len(text)
    while i < size:
        ch = text[i]
        if ch.isspace():
            i += 1
            continue
        at = offset + i
        if ch in "(),":
            out.append(_Tok(ch, ch, at))
            i += 1
            continue
        two = text[i:i + 2]
        if two in ("!=", ">=", "<="):
            out.append(_Tok("op", two, at))
            i += 2
            continue
        if ch in ":=<>":
            out.append(_Tok("op", ch, at))
            i += 1
            continue
        if ch in "\"'":
            parts, end = _quoted(text, i, offset, True)
            out.append(_Tok("dq" if ch == '"' else "sq", text[i:end], at, parts))
            i = end
            continue
        raw = re.compile(r"r(#{0,4})\"").match(text, i)
        if raw is not None:
            closing = '"' + raw.group(1)
            end = text.find(closing, raw.end())
            if end < 0:
                raise TranslateError("a raw string is never closed", at)
            body = text[raw.end():end]
            out.append(_Tok("raw", body, at, [body] if body else []))
            i = end + len(closing)
            continue
        if text.startswith("cidr`", i):
            end = text.find("`", i + 5)
            if end < 0:
                raise TranslateError("a `cidr` value is never closed", at)
            out.append(_Tok("cidr", text[i + 5:end].strip(), at))
            i = end + 1
            continue
        if ch == "`":
            parts, end = _quoted(text, i, offset, False)
            out.append(_Tok("col", "".join(parts), at))
            i = end
            continue
        if ch == "{" and not text.startswith("{{", i):
            end = text.find("}", i)
            if end < 0:
                raise TranslateError("a `{` is never closed", at)
            out.append(_Tok("spec", text[i + 1:end].strip(), at))
            i = end + 1
            continue
        if ch in _RESERVED:
            raise TranslateError("unexpected `%s`" % ch, at)
        j = i
        parts = []
        run: List[str] = []
        while j < size and not text[j].isspace() and text[j] not in _RESERVED:
            if text[j] == "\\" and text[j + 1:j + 2] == "*":
                run.append("*")
                j += 2
                continue
            if text[j] == "*":
                if run:
                    parts.append("".join(run))
                    run = []
                if not parts or parts[-1] is not MANY:
                    parts.append(MANY)
            else:
                run.append(text[j])
            j += 1
        if run:
            parts.append("".join(run))
        out.append(_Tok("bare", text[i:j], at, parts))
        i = j
    return out


def _cased(tok: _Tok) -> bool:
    """True when the value has a letter that case could change."""
    return any(isinstance(part, str) and not build.caseless(part) for part in tok.parts)


class _Filter(object):
    """A filter in the other syntax, read into one condition.

    rows=True is the argument of `where`: every name is a column of the table so far.
    """

    def __init__(self, owner: "_Scanner", tokens: List[_Tok], end: int, rows: bool = False):
        self.owner = owner
        self.tokens = tokens
        self.end = end
        self.rows = rows
        self.i = 0
        self.depth = 0

    def _peek(self, ahead: int = 0) -> _Tok:
        index = self.i + ahead
        return self.tokens[index] if index < len(self.tokens) else _Tok("end", "", self.end)

    def _next(self) -> _Tok:
        tok = self._peek()
        self.i += 1
        return tok

    def _deeper(self, tok: _Tok) -> None:
        self.depth += 1
        if self.depth > 50:
            raise TranslateError("the filter is nested too deeply", tok.pos)

    def parse(self) -> Cond:
        if not self.tokens:
            return build.TRUE
        cond = self._or()
        tok = self._peek()
        if tok.kind != "end":
            raise TranslateError("unexpected `%s`" % tok.text, tok.pos)
        return cond

    def _or(self) -> Cond:
        conds = [self._and()]
        while self._peek().is_word("or"):
            self.i += 1
            conds.append(self._and())
        return build.any_with_indexes(conds, "@index=")

    def _and(self) -> Cond:
        conds = [self._not()]
        while True:
            tok = self._peek()
            if tok.kind in ("end", ")") or tok.is_word("or"):
                return build.all_of(conds)
            if tok.is_word("and"):
                self.i += 1
            conds.append(self._not())

    def _not(self) -> Cond:
        tok = self._peek()
        if tok.is_word("not"):
            self.i += 1
            self._deeper(tok)
            cond = build.negate_checked(self._not(), "@index=...")
            self.depth -= 1
            return cond
        return self._primary()

    def _primary(self) -> Cond:
        tok = self._next()
        if tok.kind == "end":
            raise TranslateError("the filter ends too soon", tok.pos)
        if tok.kind == "(":
            self._deeper(tok)
            cond = self._or()
            self.depth -= 1
            self._close(tok)
            return cond
        if tok.kind in ("bare", "col") and self._peek().kind == "op":
            return self._column(tok.text, self._next().text)
        if tok.kind in _VALUE_KINDS:
            return self._text(tok)
        if tok.kind == "col":
            raise TranslateError("expected `:` or `=` after the column `%s`" % tok.text, tok.pos)
        raise TranslateError("unexpected `%s`" % tok.text, tok.pos)

    def _close(self, opened: _Tok) -> None:
        tok = self._next()
        if tok.kind != ")":
            raise TranslateError("a `(` is never closed", opened.pos)

    # ------------------------------------------------------------------ column terms

    def _column(self, name: str, op: str) -> Cond:
        tok = self._peek()
        if tok.kind == "(":
            if op not in (":", "=", "!="):
                raise TranslateError("a group of values takes `:` or `=`", tok.pos)
            self.i += 1
            self._deeper(tok)
            cond = self._values_or(name, op)
            self.depth -= 1
            self._close(tok)
            return cond
        if tok.kind == "spec" and name.lower() == "@index" and not self.rows:
            self.i += 1
            return self.owner.index_spec(tok.text)
        if tok.kind not in _VALUE_KINDS:
            raise TranslateError("expected a value after `%s%s`" % (name, op), tok.pos)
        self.i += 1
        if tok.kind == "bare" and name.lower() in ("%ingest.source_type", "@scnr.source_type"):
            tok = self._joined(tok)
        return self._term(name, op, tok)

    def _joined(self, tok: _Tok) -> _Tok:
        """A source type written without quotes (`aws:cloudtrail`) as one value."""
        text, end = tok.text, tok.pos + len(tok.text)
        while True:
            colon, word = self._peek(), self._peek(1)
            if not (colon.kind == "op" and colon.text == ":" and colon.pos == end
                    and word.kind == "bare" and word.pos == end + 1):
                break
            text += ":" + word.text
            end = word.pos + len(word.text)
            self.i += 2
        return tok if text == tok.text else _Tok("bare", text, tok.pos)

    def _values_or(self, name: str, op: str) -> Cond:
        conds = [self._values_and(name, op)]
        while True:
            tok = self._peek()
            if tok.kind in ("end", ")"):
                return build.any_with_indexes(conds, "@index=")
            if tok.is_word("or") or tok.kind == ",":
                self.i += 1
            conds.append(self._values_and(name, op))

    def _values_and(self, name: str, op: str) -> Cond:
        conds = [self._values_not(name, op)]
        while self._peek().is_word("and"):
            self.i += 1
            conds.append(self._values_not(name, op))
        return build.all_of(conds)

    def _values_not(self, name: str, op: str) -> Cond:
        tok = self._next()
        if tok.is_word("not"):
            self._deeper(tok)
            cond = build.negate_checked(self._values_not(name, op), "@index=...")
            self.depth -= 1
            return cond
        if tok.kind == "(":
            self._deeper(tok)
            cond = self._values_or(name, op)
            self.depth -= 1
            self._close(tok)
            return cond
        if tok.kind not in _VALUE_KINDS:
            raise TranslateError("expected a value inside the group", tok.pos)
        return self._term(name, op, tok)

    def _term(self, name: str, op: str, tok: _Tok) -> Cond:
        owner = self.owner
        if name.lower() == "@index" and not self.rows:
            if op not in (":", "="):
                raise Unsupported("`@index%s...`" % op,
                                  "Name the indexes to search: `_index=(a b)`.")
            return owner.index(tok.plain())
        field = owner.column(name)
        if op == "!=":
            return build.negate(self._term(name, "=", tok))
        star = tok.kind == "bare" and tok.text == "*"
        if field == "_type" and op in (":", "=") and tok.kind != "cidr" and not star:
            return build.source_type(owner.source_type(tok.plain()))
        if op in ("<", "<=", ">", ">="):
            if tok.kind == "bare" and (tok.text in owner.scalars or tok.text in owner.subs):
                # A filter compares a column with a literal, so the name would be read as
                # text and the comparison would quietly mean something else.
                raise Unsupported(
                    "a comparison with the `let` value `%s` in a filter" % tok.text,
                    "Compute a column with `eval` first, for example `eval ratio = x / %s`, "
                    "and compare that column with a number." % tok.text)
            number = build.parse_number(tok.text) if tok.kind == "bare" else None
            column = None if "*" in field else ast.Col(field)
            if number is None:
                text = tok.plain()
                expr = None if column is None else ast.Binary(op, column, ast.Lit(text))
                return Cond(ast.Term(field, op, ast.Value(text, True)), True, expr)
            expr = None if column is None else ast.Binary(op, column, ast.Lit(number))
            return Cond(ast.Term(field, op, ast.Value(build.leaf_to_str(number))), True, expr)
        if tok.kind == "cidr":
            if op == ":":
                owner.notes.note(CIDR_NOTE)
            return build.cidr_match(field, tok.text)
        if star:
            return build.exists(field)
        if op == "=":
            if tok.kind == "bare" and build._canonical_number(tok.text):
                return build.equals_number(field, build.parse_number(tok.text))
            cased = tok.kind in ("dq", "raw") or owner.case_sensitive
            if _cased(tok) and tok.kind not in ("dq", "raw"):
                owner.notes.note(CASED_NOTE if cased else CASE_NOTE)
            return build.string_match(field, tok.parts, cased)
        owner.notes.note(TOKEN_NOTE)
        term = ast.Term(field, ":", self._value(tok))
        expr = None if "*" in field else ast.Match(term)
        if tok.kind in ("dq", "raw") and _cased(tok):
            if expr is not None and not build.has_wildcard(tok.parts):
                # The filter finds the words in any case; `where` then checks the case.
                return Cond(term, False, ast.Call(
                    "contains", (ast.Col(field), ast.Lit(tok.plain()))))
            owner.notes.note(QUOTED_NOTE)
        return Cond(term, True, expr)

    def _value(self, tok: _Tok) -> ast.Value:
        """The value of a word search: literal text, or a pattern when it has wildcards."""
        if not build.has_wildcard(tok.parts):
            text = tok.plain()
            if not _ALNUM.search(text):
                raise Unsupported("the value `%s` has no letter or digit to search for" % text,
                                  "Compare the whole value with `=`.")
            plain = (tok.kind == "bare" and _PLAIN_WORD.match(text) is not None
                     and text.lower() not in ("and", "or", "not", "in", "let")
                     and not ("/" in text and build.parse_network(text) is not None))
            return ast.Value(text, not plain)
        text = "".join("*" if part is MANY else part.replace("*", " ").replace("?", " ")
                       for part in tok.parts)
        if not _ALNUM.search(text):
            raise Unsupported("the pattern `%s` has no letter or digit to search for" % text)
        return ast.Value(" ".join(text.split()), False)

    def _text(self, tok: _Tok) -> Cond:
        owner = self.owner
        if tok.kind == "cidr":
            cond = build.cidr_match("**", tok.text)
            owner.notes.note(CIDR_NOTE)
            return Cond(cond.flt, True, None)
        if tok.kind == "bare" and tok.text == "*":
            return build.TRUE
        value = self._value(tok)
        owner.notes.note(TOKEN_NOTE)
        if tok.kind in ("dq", "raw") and _cased(tok):
            owner.notes.note(QUOTED_NOTE)
        return Cond(ast.Term(None, ":", value), True, ast.Match(ast.Term("**", ":", value)))


# --------------------------------------------------------------------------- text helpers

_RAW = re.compile(r"r(#{0,4})\"")


def _split_top(text: str, sep: str) -> List[Tuple[str, int]]:
    """Pieces of `text` between `sep` characters that are outside quotes, brackets and
    `{{ }}`, each with its offset."""
    out: List[Tuple[str, int]] = []
    start = 0
    depth = 0
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "r" and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            raw = _RAW.match(text, i)
            if raw is not None:
                end = text.find('"' + raw.group(1), raw.end())
                if end < 0:
                    raise TranslateError("a raw string is never closed", i)
                i = end + 1 + len(raw.group(1))
                continue
        if ch in "\"'`":
            j = i + 1
            while j < len(text) and text[j] != ch:
                j += 2 if text[j] == "\\" else 1
            if j >= len(text):
                raise TranslateError("a quote is never closed", i)
            i = j + 1
            continue
        if text.startswith("{{", i):
            depth += 1
            i += 2
            continue
        if text.startswith("}}", i):
            depth -= 1
            i += 2
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == sep and depth <= 0:
            out.append((text[start:i], start))
            start = i + 1
        i += 1
    out.append((text[start:], start))
    return out


def _keyword_at(text: str, word: str) -> int:
    """Where `word` stands as a word of its own outside quotes and brackets, or -1."""
    lowered = text.lower()
    for piece, start in _split_top(text.replace("\n", " "), " "):
        if piece.lower() == word and lowered[start:start + len(word)] == word:
            return start
    return -1


def _closing(text: str, start: int) -> int:
    """The index of the bracket that closes the one at `start`, or -1."""
    pairs = {"(": ")", "[": "]"}
    close = pairs[text[start]]
    depth = 0
    i = start
    while i < len(text):
        ch = text[i]
        if ch in "\"'`":
            j = i + 1
            while j < len(text) and text[j] != ch:
                j += 2 if text[j] == "\\" else 1
            i = j + 1
            continue
        if ch == text[start]:
            depth += 1
        elif ch == close:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _name(text: str) -> str:
    text = text.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "`\"'":
        return "".join(_quoted(text, 0, 0, False)[0])
    return text


def _constant(expr: Any, scalars: Dict[str, Any]) -> Any:
    """The number an arithmetic expression over constants comes to, or None."""
    if isinstance(expr, ast.Lit):
        value = expr.value
        return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None
    if isinstance(expr, (ast.Var, ast.Col)):
        return scalars.get(expr.name)
    if isinstance(expr, ast.Unary) and expr.op == "-":
        value = _constant(expr.operand, scalars)
        return None if value is None else -value
    if isinstance(expr, ast.Binary) and expr.op in ("+", "-", "*", "/"):
        left, right = _constant(expr.left, scalars), _constant(expr.right, scalars)
        if left is None or right is None or (expr.op == "/" and right == 0):
            return None
        return {"+": left + right, "-": left - right, "*": left * right,
                "/": left / right}[expr.op]
    return None


def _rewrite(expr: Any, change: Any) -> Any:
    """`expr` rebuilt from the leaves up, each node passed through `change`."""
    if isinstance(expr, ast.Binary):
        expr = ast.Binary(expr.op, _rewrite(expr.left, change), _rewrite(expr.right, change))
    elif isinstance(expr, ast.Unary):
        expr = ast.Unary(expr.op, _rewrite(expr.operand, change))
    elif isinstance(expr, ast.Call):
        expr = ast.Call(expr.name, tuple(_rewrite(arg, change) for arg in expr.args))
    return change(expr)


def _offset_text(seconds: int) -> str:
    size = abs(int(seconds))
    for unit, width in (("d", 86400), ("h", 3600), ("m", 60)):
        if size % width == 0:
            return "%s%d%s" % ("-" if seconds < 0 else "+", size // width, unit)
    return "%s%ds" % ("-" if seconds < 0 else "+", size)


def _bound(moment: Tuple[str, Any]) -> str:
    kind, value = moment
    if kind == "at":
        return str(value)
    return "@" + kind + (_offset_text(value) if value else "")


# --------------------------------------------------------------------------- the translator


class _Scanner(object):
    """One query in the other syntax on its way to a Trailgrep query."""

    def __init__(self, text: str, case_sensitive: bool = False,
                 parent: Optional["_Scanner"] = None, offset: int = 0):
        self.text = text
        self.case_sensitive = case_sensitive
        self.offset = offset
        self.level = parent.level + 1 if parent is not None else 0
        self.notes = Notes()
        self.columns: Dict[str, str] = {}
        self.stages: List[Any] = []
        self.lets: List[ast.Let] = []
        self.tables = set(parent.tables) if parent is not None else set()
        self.scalars: Dict[str, Any] = dict(parent.scalars) if parent is not None else {}
        self.times: Dict[str, Tuple[str, Any]] = dict(parent.times) if parent is not None else {}
        self.deltas: Dict[str, Any] = dict(parent.deltas) if parent is not None else {}
        self.subs: Dict[str, ast.Subquery] = parent.subs if parent is not None else {}
        self.earliest: Optional[str] = None
        self.latest: Optional[str] = None
        self.table = False
        self.oldest_first = False
        self.force_count = False
        self.keep_count = parent.keep_count if parent is not None else False
        self.segment = ""
        #: (stage index, prefix, right key, left key) of a `lookup` that may turn into an
        #: inner or anti join when the next stage tests its key column.
        self.join: Optional[Tuple[int, str, str, str]] = None

    # ------------------------------------------------------------------ names

    def column(self, name: str) -> str:
        if name in self.columns:
            mapped = self.columns[name]
            if mapped != name:
                self.notes.note(RENAMED_NOTE % ("`%s` is `%s`" % (name, mapped)))
            return mapped
        lowered = name.lower()
        if lowered in ("%ingest.source_type", "@scnr.source_type"):
            return "_type"
        if lowered == "@scnr.datetime":
            return "_time"
        if lowered == "@index":
            return "_index"
        if lowered.startswith(("@scnr.", "%ingest.")):
            self.notes.warn("`%s` is a bookkeeping column of the other product and has no "
                            "equivalent here." % name)
        elif lowered.startswith("@q."):
            self.notes.warn("`%s` is not a column of the stage before it, so nothing here "
                            "has that name. It was kept as written; name the column you "
                            "mean." % name)
        if self.join is not None and name == "%s.%s" % (self.join[1], self.join[2]):
            self.notes.warn(KEY_NOTE % (name, self.join[3]))
        if "[" in name:
            name = re.sub(r"\[[^\]]*\]", "", name)
            self.notes.note(ARRAY_NOTE)
        return name

    def source_type(self, text: str) -> str:
        if "*" not in text and not build.known_source(text):
            self.notes.warn("The source type `%s` was kept as written; check that it is the "
                            "`_type` your data has." % text)
        return text

    def index_spec(self, text: str) -> Cond:
        """`{ id | "alias" }`, the form rule files use: the alias is the index name."""
        pieces = [piece.strip() for piece in text.split("|") if piece.strip()]
        names = [_name(piece) for piece in pieces if piece[:1] in "\"'"]
        if not names:
            return self.index(pieces[0] if pieces else "*")
        self.notes.note("`@index={ id | \"%s\" }` became `_index=%s`: the alias is taken as "
                        "the name of the Trailgrep index and the id is dropped."
                        % (names[0], names[0]))
        return build.IndexCond([names[0]])

    def index(self, text: str) -> Cond:
        if text == "*":
            return build.IndexCond(())
        if _UUID.match(text):
            self.notes.warn("`@index=` names an index by its id there. Replace `%s` with the "
                            "name of the Trailgrep index." % text)
        return build.IndexCond([text])

    # ------------------------------------------------------------------ driving

    def run(self) -> ast.Query:
        body, at = self._read_lets() if self.level == 0 else (self.text, 0)
        segments = _split_top(body, "|")
        head, head_at = self._time_range(segments[0][0], at + segments[0][1])
        start = self.offset + head_at
        cond = _Filter(self, _lex(head, start), start + len(head)).parse()
        rest = segments[1:]
        for number, (segment, pos) in enumerate(rest):
            later = "|".join(text for text, _pos in rest[number + 1:])
            try:
                self._stage(segment, self.offset + at + pos, later)
            except Unsupported as err:
                self.notes.missing(str(err))
                left = len(rest) - number - 1
                self.notes.warn("The query stops before `| %s`: %s left out." % (
                    " ".join(segment.split())[:40],
                    "that stage was" if not left else
                    "that stage and the %d after it were" % left))
                break
        cond, patterns = build.split_indexes(cond)
        query = build.finish(cond, (), self.stages, patterns, self.notes.notes)
        if self.lets:
            query = dataclasses.replace(query, lets=tuple(self.lets))
        return query

    def _stage(self, segment: str, at: int, later: str) -> None:
        stripped = segment.strip()
        match = re.match(r"[A-Za-z_][A-Za-z0-9_.]*", stripped)
        if match is None:
            raise TranslateError("expected a stage name after `|`", at)
        name = match.group(0).lower()
        rest = stripped[match.end():].strip()
        if rest.startswith("(") and _closing(rest, 0) == len(rest) - 1:
            rest = rest[1:-1]
        handler = getattr(self, "_stage_" + name, None) if "." not in name else None
        if name in _SINGLE:
            handler = self._single
        if handler is None:
            raise Unsupported("the stage `%s`" % name, "The stages there are %s." % _STAGES)
        self.segment = stripped
        handler(name, rest, at, later)

    def _parsed(self, text: str) -> List[Any]:
        """`text` read as Trailgrep stages. The Trailgrep parser accepts the other spelling of
        every stage, so it does the reading and this module corrects the meaning."""
        prefix = "".join("let %s = {{ * }}; " % name
                         for name in sorted(self.tables | set(self.subs)))
        try:
            return list(parse(prefix + "* | " + text).stages)
        except QueryError as err:
            raise Unsupported("`%s`" % " ".join(text.split()),
                              "It does not read as a Trailgrep stage: %s." % str(err).rstrip("."))

    def _tabled(self, renames: Dict[str, str]) -> None:
        self.table = True
        self.columns = dict(renames)
        self.join = None

    # ------------------------------------------------------------------ fixing parsed nodes

    def _fix_expr(self, expr: Any) -> Any:
        def change(node: Any) -> Any:
            if isinstance(node, ast.Col):
                if node.name in self.scalars:
                    return ast.Var(node.name)
                return ast.Col(self.column(node.name))
            if isinstance(node, ast.ToScalar) and isinstance(node.table, ast.TableVar) \
                    and node.table.name in self.subs:
                return ast.ToScalar(self.subs[node.table.name], node.column)
            return node
        return _rewrite(expr, change)

    def _fix_agg(self, agg: ast.Agg) -> ast.Agg:
        default = build.aggregate(agg.func, agg.field, agg.arg, None, agg.extra_fields, agg.expr)
        field = self.column(agg.field) if agg.field is not None else None
        extra = tuple(self.column(name) for name in agg.extra_fields)
        expr = self._fix_expr(agg.expr) if agg.expr is not None else None
        alias = None if agg.alias == default.alias else agg.alias
        return build.aggregate(agg.func, field, agg.arg, alias, extra, expr)

    # ------------------------------------------------------------------ aggregating stages

    def _stage_stats(self, name: str, rest: str, at: int, later: str) -> None:
        rest = self.segment[len(name):].strip()
        by_text: Optional[str] = None
        if rest.startswith("("):
            end = _closing(rest, 0)
            if end < 0:
                raise TranslateError("a `(` is never closed", at)
            functions, tail = rest[1:end], rest[end + 1:].strip()
            if tail:
                if not re.match(r"(?i)by\b", tail):
                    raise TranslateError("expected `by` after `stats(...)`", at)
                by_text = tail[2:]
        else:
            where = _keyword_at(rest, "by")
            functions = rest if where < 0 else rest[:where]
            by_text = None if where < 0 else rest[where + 2:]
        by: List[str] = []
        if by_text is not None:
            by = [self.column(column) for column in
                  self._parsed("stats count() by " + by_text)[0].by]
        aggs: List[ast.Agg] = []
        for item, _pos in _split_top(functions, ","):
            item = item.strip()
            if not item:
                continue
            if re.match(r"[A-Za-z_][A-Za-z0-9_.]*\s*\(", item):
                agg = self._fix_agg(self._parsed("stats " + item)[0].aggs[0])
            else:
                pieces = re.split(r"\s+[aA][sS]\s+", item, 1)
                column = self.column(_name(pieces[0]))
                alias = _name(pieces[1]) if len(pieces) > 1 else column
                if alias == column and column in by:
                    continue
                self.notes.warn("A bare column in `stats` (`%s`) keeps one value of the group "
                                "there; `first()` here keeps the oldest." % column)
                agg = build.aggregate("first", column, alias=alias)
            if any(agg.alias == other.alias for other in aggs):
                raise Unsupported("two columns named `%s` in `stats`" % agg.alias,
                                  "Name one of them with `as`.")
            aggs.append(agg)
        if not any(agg.alias == "count" for agg in aggs):
            if not aggs or "@q.count" in later or self.keep_count \
                    or (self.force_count and not later.strip()):
                aggs.insert(0, build.aggregate("count"))
            else:
                self.notes.note(COUNT_NOTE)
        self.stages.append(ast.Stats(tuple(aggs), tuple(by)))
        self._tabled({"@q.count": "count"})

    def _single(self, name: str, rest: str, at: int, later: str) -> None:
        stage = self._parsed(self.segment)[0]
        agg = self._fix_agg(stage.aggs[0])
        self.stages.append(ast.Stats((agg,), tuple(self.column(column) for column in stage.by)))
        self._tabled({_SINGLE[name]: agg.alias})

    def _stage_groupbycount(self, name: str, rest: str, at: int, later: str) -> None:
        stats, order = self._parsed(self.segment)
        self.stages.append(ast.Stats(stats.aggs, tuple(self.column(c) for c in stats.by)))
        self.stages.append(order)
        self._tabled({"@q.count": "count"})

    # ------------------------------------------------------------------ row stages

    def _stage_head(self, name: str, rest: str, at: int, later: str) -> None:
        count: Optional[int] = None
        if rest.strip():
            if not rest.strip().isdigit() or not 1 <= int(rest) <= 1000000:
                raise TranslateError("`%s` takes a whole number from 1 to 1,000,000" % name, at)
            count = int(rest)
        newest_wanted = name == "tail"
        if self.table:
            if count is not None:
                self.stages.append(ast.Tail(count) if newest_wanted else ast.Head(count))
            return
        self.notes.note(TAIL_NOTE if newest_wanted else HEAD_NOTE)
        if newest_wanted:
            if count is not None:
                self.stages.append(ast.Tail(count) if self.oldest_first else ast.Head(count))
            return
        if not self.oldest_first:
            self.stages.append(ast.Sort((ast.SortKey("_time", False),)))
            self.oldest_first = True
        if count is not None:
            self.stages.append(ast.Head(count))

    _stage_tail = _stage_head

    def _stage_rename(self, name: str, rest: str, at: int, later: str) -> None:
        text = re.sub(r"(?i)(\bas\s+)\"((?:[^\"\\]|\\.)*)\"", r"\1`\2`", rest)
        stage = self._parsed("rename " + text)[0]
        pairs = tuple((self.column(old), new) for old, new in stage.pairs)
        for _old, new in pairs:
            self.columns[new] = new
        self.stages.append(ast.Rename(pairs))

    def _stage_table(self, name: str, rest: str, at: int, later: str) -> None:
        stage = self._parsed("table " + rest)[0]
        self.stages.append(ast.Fields(tuple(self.column(column) for column in stage.names)))

    def _stage_where(self, name: str, rest: str, at: int, later: str) -> None:
        if not rest.strip():
            raise TranslateError("`where` needs a filter, for example `where @q.count > 10`",
                                 at)
        if self.join is not None and self.join[0] == len(self.stages) - 1:
            index, prefix, right, _left = self.join
            key = re.escape("%s.%s" % (prefix, right))
            test = re.match(r"(?i)\s*(not\s+)?`?%s`?\s*[:=]\s*\*\s*\Z" % key, rest)
            if test is not None:
                kind = "anti" if test.group(1) else "inner"
                self.stages[index] = dataclasses.replace(self.stages[index], kind=kind)
                self.notes.note(
                    "`lookup` followed by a test of the table's key column became `join "
                    "type=%s`, which keeps the rows %s a match." % (
                        kind, "without" if kind == "anti" else "with"))
                self.join = None
                return
        cond = _Filter(self, _lex(rest, at), at + len(rest), rows=True).parse()
        if cond.expr is None:
            raise Unsupported("a column wildcard, or `cidr` without a column, in `where`",
                              "Name the column.")
        self.stages.append(ast.Where(cond.expr))

    def _stage_eval(self, name: str, rest: str, at: int, later: str) -> None:
        for stage in self._parsed("eval " + self._prepare(rest, at)):
            self.stages.append(ast.Eval(stage.name, self._fix_expr(stage.expr)))
            self.columns[stage.name] = stage.name

    def _stage_lookup(self, name: str, rest: str, at: int, later: str) -> None:
        if re.search(r"(?i)\bas\s+left\b", rest):
            raise Unsupported("`lookup` with a prefix for the left side",
                              "Rename the columns you want to keep apart before the join.")
        text = self._prepare(rest, at)
        first = re.match(r"\s*([A-Za-z_][A-Za-z0-9_]*)\s*,", text)
        if first is not None and first.group(1) in self.tables:
            text = "$" + text.lstrip()
        stage = self._parsed("lookup(%s)" % text)[0]
        if isinstance(stage, ast.Lookup):
            self.stages.append(stage)
            return
        table = stage.table
        if isinstance(table, ast.TableVar) and table.name in self.subs:
            table = self.subs[table.name]
        left = self.column(stage.left)
        self.stages.append(ast.Join("left", table, left, stage.right, stage.prefix))
        if stage.prefix is None:
            self.join = None
            self.notes.warn(
                "Without a prefix, `lookup` there keeps the value a row already has when both "
                "sides have a column of the same name; `join` here takes the value from the "
                "table. Give a prefix to keep them apart.")
        else:
            self.join = (len(self.stages) - 1, stage.prefix, stage.right, left)

    # ------------------------------------------------------------------ lets and subqueries

    def _prepare(self, text: str, at: int) -> str:
        """Expression text with each `{{ ... }}` translated and replaced by a `$` name, and
        table names written the Trailgrep way."""
        out: List[str] = []
        i = 0
        while True:
            start = text.find("{{", i)
            if start < 0:
                out.append(text[i:])
                break
            depth = 0
            end = start
            while end < len(text):
                if text.startswith("{{", end):
                    depth += 1
                    end += 2
                elif text.startswith("}}", end):
                    depth -= 1
                    end += 2
                    if depth == 0:
                        break
                else:
                    end += 1
            if depth:
                raise TranslateError("a `{{` is never closed", at + start)
            scalar = re.search(r"toscalar\s*\(\s*\Z", text[:start]) is not None
            name = "__sub%d" % (len(self.subs) + 1)
            self.subs[name] = self._subquery(text[start + 2:end - 2], at + start + 2, scalar)
            out.append(text[i:start] + "$" + name)
            i = end
        text = "".join(out)
        for name in self.tables:
            text = re.sub(r"(\btoscalar\s*\(\s*)%s\b" % re.escape(name), r"\1$%s" % name, text)
        return text

    def _subquery(self, inner: str, at: int, scalar: bool = False) -> ast.Subquery:
        if self.level >= 3:
            raise Unsupported("subqueries nested more than three deep")
        sub = _Scanner(inner, self.case_sensitive, self, at)
        sub.force_count = scalar
        query = sub.run()
        if sub.notes.unsupported:
            raise Unsupported("a subquery that uses %s" % "; ".join(sub.notes.unsupported))
        for note in sub.notes.notes:
            self.notes.note(note)
        for warning in sub.notes.warnings:
            self.notes.warn(warning)
        return ast.Subquery(query, sub.earliest, sub.latest)

    def _expression(self, text: str, at: int) -> Any:
        return self._fix_expr(self._parsed("eval __value = " + self._prepare(text, at))[0].expr)

    def _read_lets(self) -> Tuple[str, int]:
        text = self.text
        pos = 0
        opener = re.compile(r"\s*[lL][eE][tT]\s+([A-Za-z_][A-Za-z0-9_]*)\s*=(?!=)")
        while True:
            match = opener.match(text, pos)
            if match is None:
                return text[pos:], pos
            pieces = _split_top(text[match.end():], ";")
            if len(pieces) < 2:
                raise TranslateError("a `let` must end with `;`", pos)
            value = pieces[0][0]
            self._let(match.group(1), value.strip(), match.end())
            pos = match.end() + len(value) + 1

    def _let(self, name: str, value: str, at: int) -> None:
        if name in self.tables or name in self.scalars or name in self.times \
                or name in self.deltas:
            raise TranslateError("the name `%s` is bound twice" % name, at)
        if value.startswith("{{") and value.endswith("}}"):
            self.lets.append(ast.Let(name, self._subquery(value[2:-2], at + 2)))
            self.tables.add(name)
            return
        if re.match(r"lookuptable\.read\s*\(", value):
            try:
                self.lets.append(parse("let %s = %s; *" % (name, value)).lets[0])
            except QueryError as err:
                raise TranslateError(str(err), at)
            self.tables.add(name)
            return
        moment = self._moment(value)
        if moment is not None:
            self.times[name] = moment
            return
        seconds = self._timedelta(value)
        if seconds is not None:
            self.deltas[name] = seconds
            return
        if re.search(r"\b(timerange|datetime|timedelta)\.", value):
            raise Unsupported("the time expression `%s`" % value, "A subquery takes its range "
                              "as `earliest=@start-30d latest=@start`.")
        expr = self._expression(value, at)
        self.scalars[name] = _constant(expr, self.scalars)
        self.lets.append(ast.Let(name, expr))

    def _moment(self, text: str) -> Optional[Tuple[str, Any]]:
        text = text.strip()
        if text in self.times:
            return self.times[text]
        match = re.match(r"timerange\.(start|end)\s*\(\s*@@timerange\s*\)\Z", text)
        if match is not None:
            return match.group(1), 0
        match = re.match(r"datetime\.from_rfc3339\s*\(\s*\"([^\"]+)\"\s*\)\Z", text)
        if match is not None:
            return "at", match.group(1)
        match = re.match(r"datetime\.add\s*\((.*)\)\Z", text, re.S)
        if match is not None:
            args = _split_top(match.group(1), ",")
            if len(args) == 2:
                base = self._moment(args[0][0])
                delta = self._timedelta(args[1][0])
                if base is not None and delta is not None and base[0] != "at":
                    return base[0], base[1] + delta
        return None

    def _timedelta(self, text: str) -> Optional[int]:
        text = text.strip()
        if text in self.deltas:
            return self.deltas[text]
        match = re.match(r"timedelta\.seconds\s*\((.*)\)\Z", text, re.S)
        if match is None:
            return None
        try:
            value = _constant(parse("* | eval x = " + match.group(1)).stages[0].expr,
                              self.scalars)
        except QueryError:
            return None
        return None if value is None else int(round(value))

    def _time_range(self, head: str, at: int) -> Tuple[str, int]:
        match = re.match(r"\s*from\s*\(\s*timerange\s*=\s*\[", head)
        if match is None:
            return head, at
        close = _closing(head, match.end() - 1)
        after = re.match(r"\s*\)", head[close + 1:]) if close > 0 else None
        if after is None:
            raise TranslateError("`from(timerange=[start, end])` is never closed", at)
        bounds = _split_top(head[match.end():close], ",")
        moments = [self._moment(text) for text, _pos in bounds]
        if len(moments) != 2 or None in moments:
            raise Unsupported("the time range `%s`" % " ".join(head[:close + 1].split()),
                              "A subquery takes `earliest=` and `latest=` relative to the "
                              "main range, such as `@start-30d`.")
        if self.level == 0:
            raise Unsupported("`from(timerange=...)` on the main query",
                              "Pass `start` and `end` beside the query.")
        self.earliest, self.latest = _bound(moments[0]), _bound(moments[1])
        end = close + 1 + after.end()
        return head[end:], at + end


def _prune(query: ast.Query, text: str) -> Optional[ast.Query]:
    """The query without scalar `let`s that nothing reads, or None when all are read."""
    keep = []
    for let in query.lets:
        used = len(re.findall(r"\$%s\b" % re.escape(let.name), text))
        if ast.is_table_ref(let.value) or used:
            keep.append(let)
    if len(keep) == len(query.lets):
        return None
    return dataclasses.replace(query, lets=tuple(keep))


def translate_scanner_query(text: str, case_sensitive: bool = False,
                            keep_count: bool = False) -> Translation:
    """Translate one query. Raises TranslateError when the text cannot be read.

    `query` is None when the filter itself has no equivalent; otherwise it holds
    everything up to the first stage that could not be translated.

    keep_count: write the count column that `stats` always adds there, even when no
    later stage reads it (a rule's alert template may).
    """
    if not isinstance(text, str) or not text.strip():
        raise TranslateError("there is no query to translate")
    scanner = _Scanner(text, case_sensitive)
    scanner.keep_count = keep_count
    rendered: Optional[str] = None
    try:
        query = scanner.run()
        rendered = build.render(query)
        pruned = _prune(query, rendered)
        if pruned is not None:
            rendered = build.render(pruned)
        parse(rendered)
    except Unsupported as err:
        scanner.notes.missing(str(err))
        rendered = None
    except QueryError as err:
        raise TranslateError("the translation does not parse as a query: %s" % err)
    return Translation("scanner", rendered, notes=scanner.notes.notes,
                       warnings=scanner.notes.warnings, unsupported=scanner.notes.unsupported)
