"""Parser and formatter for the query language (docs/spec/query-language.md).

    parse(text) -> ast.Query
    parse_expr(text) -> ast.Expr
    format_query(query) -> str        parse(format_query(q)) == q

A hand-written recursive descent parser. It owns the position in the text and reads by
mode: filter text, stage arguments and expressions each have their own rules, so the text
is never split into tokens up front (see lexer.py). Errors are QueryError with the
character offset of the thing that is wrong.

Three readings in the filter are worth knowing, because each replaced one that gave a
wrong answer without an error:

- `-term` and `!term` mean `not term`. The sign must touch the term. After an operator a
  sign is part of the value (`delta=-1`), and in quotes it is text (`"-bob"`).
- An unquoted value that is exactly `$name` is the `let` binding of that name, kept as
  ast.Var for the executor to resolve. A name that is not bound is an error.
- `_time` and `_ingest_time` are compared with RFC 3339 times only. A relative time such
  as `-1h` is an error that points to the time range of the request.
"""

from __future__ import annotations

import difflib
import re
from typing import Dict, List, Optional, Sequence, Tuple, Union

from ..core.timeutil import TimeError, parse_duration, parse_rfc3339
from ..core.tokenize import token_patterns
from . import ast
from . import lexer as lx
from .errors import QueryError

#: Canonical scalar function names. `toscalar` is not here: it is its own node.
KNOWN_FUNCTIONS = frozenset([
    "if", "coalesce", "isnull", "lower", "upper", "len", "concat", "contains", "startswith",
    "endswith", "match", "extract", "replace", "replace_first", "tonumber", "tostring",
    "round", "abs", "floor", "ceil", "cidrmatch", "now", "in", "case", "split", "substr",
    "trim", "urlencode", "urldecode", "base64_decode", "sha256", "md5", "entropy",
    "json_extract", "mvcount", "mvjoin", "mvindex", "is_private_ip", "strftime",
    "time_bucket", "to_epoch",
])

#: Dotted spellings of the functions above (spec 7.6).
FUNCTION_ALIASES = {
    "math.abs": "abs", "math.ceil": "ceil", "math.floor": "floor", "math.round": "round",
    "num.parse": "tonumber", "num.to_str": "tostring", "regex.is_match": "match",
    "regex.extract": "extract", "regex.replace": "replace_first",
    "regex.replace_all": "replace", "str.concat": "concat", "str.uriencode": "urlencode",
    "arr.join": "mvjoin",
}

#: Canonical aggregate names. p50, p90, p95, p99 and median are written forms of percentile.
AGG_FUNCTIONS = frozenset([
    "count", "dc", "sum", "avg", "min", "max", "percentile", "stdev", "var", "mode",
    "values", "first", "last", "earliest", "latest",
])

AGG_ALIASES = {"countdistinct": "dc", "distinct_count": "dc"}

MAX_SUBQUERIES = 16
MAX_SUBQUERY_DEPTH = 3
#: Parentheses, `not` chains and nested calls deeper than this are refused, so no input
#: can exhaust the Python stack.
MAX_NESTING = 60

# (minimum, maximum) argument counts; None means no upper limit.
_ARITY = {
    "if": (3, 3), "coalesce": (1, None), "isnull": (1, 1), "lower": (1, 1), "upper": (1, 1),
    "len": (1, 1), "concat": (1, None), "contains": (2, 2), "startswith": (2, 2),
    "endswith": (2, 2), "match": (2, 2), "extract": (2, 3), "replace": (3, 3),
    "replace_first": (3, 3), "tonumber": (1, 1), "tostring": (1, 1), "round": (1, 2),
    "abs": (1, 1), "floor": (1, 1), "ceil": (1, 1), "cidrmatch": (2, 2), "now": (0, 0),
    "in": (1, None), "case": (1, None), "split": (2, 2), "substr": (2, 3), "trim": (1, 1),
    "urlencode": (1, 1), "urldecode": (1, 1), "base64_decode": (1, 1), "sha256": (1, 1),
    "md5": (1, 1), "entropy": (1, 1), "json_extract": (2, 2), "mvcount": (1, 1),
    "mvjoin": (2, 2), "mvindex": (2, 2), "is_private_ip": (1, 1), "strftime": (2, 2),
    "time_bucket": (2, 2), "to_epoch": (1, 1),
}

_FILTER_KEYWORDS = ("and", "or", "not")
_EXPR_KEYWORDS = ("and", "or", "not", "true", "false", "null")
_COMPARISONS = ("==", "=", "!=", "<", "<=", ">", ">=")

_COMPARE = re.compile(r"\s*(!=|>=|<=|==|=|>|<)")
# ` in ` is the set operator only when a table or a group follows; otherwise `in` is a word.
# `(?ai:...)` ignores case for ASCII letters only, so look-alike letters are not keywords.
_IN = re.compile(r"\s+(?ai:in)(?:\s*(?=\$|\{\{|\()|\s+(?=(?ai:lookuptable)\s*[.(]))")
_FIRST_OP = re.compile(r"!=|>=|<=|[:=<>]")
_LET = re.compile(r"(?ai:let)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=(?!=)")
_LOOKUPTABLE = re.compile(r"(?ai:lookuptable(?:\.read)?)\s*\(")
_STAGE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_TIME_KEY = re.compile(r"(?ai:(earliest|latest))=")
_TIME_WORD = re.compile(r"[^\s|]+")
_UNITS = r"(?:ms|s|m|h|d|w)"
_TIME_RELATIVE = re.compile(
    r"(?:@(?:start|end)(?:[+-][0-9]+%s)?|[+-][0-9]+%s)\Z" % (_UNITS, _UNITS))
_SPAN = re.compile(r"(?ai:span)\s*=\s*")
_DURATION = re.compile(r"[0-9]+\s*%s(?![A-Za-z0-9_])" % _UNITS)
_PERCENTILE_NAME = re.compile(r"p([0-9]{1,2})\Z")
_NAMED_GROUP = re.compile(r"\(\?<(?![=!])")
_HAS_LETTER_OR_DIGIT = re.compile(r"[^\W_]")
#: An unquoted word that is exactly `$name` refers to a `let` binding.
_VAR_WORD = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)\Z")
#: `-word` and `!word` at the start of a filter term mean `not word`.
_EXCLUDE = "-!"


class _IndexTerm(object):
    """An `_index` term while the filter is being parsed. Never leaves this module."""

    __slots__ = ("patterns", "pos")

    def __init__(self, patterns: List[str], pos: int):
        self.patterns = patterns
        self.pos = pos


def _combine(cls, items: list):
    """And/Or of `items`, with nested nodes of the same class flattened."""
    flat: list = []
    for item in items:
        if isinstance(item, cls):
            flat.extend(item.children)
        else:
            flat.append(item)
    return flat[0] if len(flat) == 1 else cls(tuple(flat))


def _find_index_term(node) -> Optional[_IndexTerm]:
    if isinstance(node, _IndexTerm):
        return node
    if isinstance(node, (ast.And, ast.Or)):
        for child in node.children:
            found = _find_index_term(child)
            if found is not None:
                return found
    if isinstance(node, ast.Not):
        return _find_index_term(node.child)
    return None


def _split_indexes(node) -> Tuple[ast.Node, Tuple[str, ...]]:
    """Move top-level `_index` terms out of the filter. Any other `_index` is an error."""
    indexes: List[str] = []
    if isinstance(node, _IndexTerm):
        return ast.MatchAll(), tuple(node.patterns)
    if isinstance(node, ast.And):
        rest = []
        for child in node.children:
            if isinstance(child, _IndexTerm):
                indexes.extend(child.patterns)
            else:
                rest.append(child)
        if indexes:
            node = ast.MatchAll() if not rest else _combine(ast.And, rest)
    stray = _find_index_term(node)
    if stray is not None:
        raise QueryError(
            "`_index` chooses which indexes to search, so it can only be a top-level `and` "
            "term; it cannot be used under `or` or `not`", stray.pos)
    return node, tuple(indexes)


def _suggest(name: str, choices) -> str:
    close = difflib.get_close_matches(name, sorted(choices), n=1, cutoff=0.7)
    return "; did you mean `%s`?" % close[0] if close else ""


def _percent_text(value: float) -> str:
    return str(int(value)) if value == int(value) else repr(float(value))


def _check_regex(pattern: str, flags: str, pos: int):
    """Compile a regex the way the evaluator will, to report a bad one where it is written.
    `(?<name>...)` is accepted as a spelling of `(?P<name>...)`."""
    prefix = "(?%s)" % flags if flags else ""
    try:
        return re.compile(prefix + _NAMED_GROUP.sub("(?P<", pattern))
    except Exception as err:  # re raises several types; all of them mean "not valid"
        raise QueryError("this regex is not valid: %s" % err, pos)


class _Parser(object):
    """One parse of one text. `bindings` maps a `let` name to "table" or "scalar"; None
    turns the checks on `$name` off (parse_expr has no `let` statements to check against).
    """

    def __init__(self, text: str, bindings: Optional[Dict[str, str]]):
        self.text = text
        self.pos = 0
        self.bindings = bindings
        self.nesting = 0
        self.sub_count = 0
        self.sub_depth = 0
        self.comma_ends_word = False

    # ----------------------------------------------------------------- small helpers

    def _skip(self) -> int:
        self.pos = lx.skip_space(self.text, self.pos)
        return self.pos

    def _found(self, pos: Optional[int] = None) -> str:
        return lx.describe(self.text, self.pos if pos is None else pos)

    def _enter(self, pos: int) -> None:
        self.nesting += 1
        if self.nesting > MAX_NESTING:
            raise QueryError(
                "the query is nested too deeply (more than %d levels)" % MAX_NESTING, pos)

    def _leave(self) -> None:
        self.nesting -= 1

    def _at_term_end(self) -> bool:
        """True at the end of the text, at `|`, at `)` or at the `}}` that closes a subquery."""
        text, pos = self.text, self.pos
        if pos >= len(text) or text[pos] in "|)":
            return True
        return self.sub_depth > 0 and text.startswith("}}", pos)

    def _keyword(self) -> Optional[str]:
        """The filter keyword (`and`, `or`, `not`) that is the whole word at the position."""
        word = lx.read_word(self.text, self.pos, in_subquery=self.sub_depth > 0)
        if word is not None and word[0].lower() in _FILTER_KEYWORDS:
            return word[0].lower()
        return None

    # ----------------------------------------------------------------- filter

    def _filter(self):
        self._skip()
        if self.text.startswith(")", self.pos):
            raise QueryError("this `)` has no matching `(`", self.pos)
        if self._at_term_end():
            return ast.MatchAll()
        node = self._or()
        self._skip()
        if self.text.startswith(")", self.pos):
            raise QueryError("this `)` has no matching `(`", self.pos)
        return node

    def _or(self):
        items = [self._and()]
        while True:
            self._skip()
            if self._keyword() != "or":
                return _combine(ast.Or, items)
            self.pos += 2
            self._skip()
            if self._at_term_end() or self._keyword() in ("and", "or"):
                raise QueryError("expected a term after `or`, found %s" % self._found(), self.pos)
            items.append(self._and())

    def _and(self):
        items = [self._not()]
        while True:
            self._skip()
            if self._at_term_end():
                break
            keyword = self._keyword()
            if keyword == "or":
                break
            if keyword == "and":
                self.pos += 3
                self._skip()
                if self._at_term_end() or self._keyword() in ("and", "or"):
                    raise QueryError(
                        "expected a term after `and`, found %s" % self._found(), self.pos)
            items.append(self._not())
        return _combine(ast.And, items)

    def _not(self):
        text = self.text
        start = self._skip()
        if self._keyword() != "not":
            if start < len(text) and text[start] in _EXCLUDE and not text.startswith("!=", start):
                return self._excluded(start)
            return self._primary()
        self.pos += 3
        self._skip()
        if self._at_term_end() or self._keyword() in ("and", "or"):
            raise QueryError("expected a term after `not`, found %s" % self._found(), self.pos)
        self._enter(start)
        child = self._not()
        self._leave()
        return ast.Not(child)

    def _excluded(self, start: int):
        """`-term` or `!term`: the same as `not term`. The sign must touch the term, which
        is a word, a quoted phrase, a parenthesised group or a field term. A `-` or `!`
        after an operator is part of the value (`delta=-1`) and never gets here."""
        text = self.text
        sign = text[start]
        self.pos = start + 1
        if self._at_term_end() or text[self.pos].isspace():
            raise QueryError(
                "`%s` on its own is not a search term; write `%sword` or `not word` to leave "
                "out the events that have the word, or put the text in quotes to search "
                "for it" % (sign, sign), start)
        self._enter(start)
        child = self._not()
        self._leave()
        return ast.Not(child)

    def _variable(self, word: str, pos: int) -> Optional[ast.Var]:
        """The `let` binding an unquoted word refers to when it is exactly `$name`, else
        None. The name must be bound to a single value; the executor puts the value in."""
        match = _VAR_WORD.match(word)
        if match is None:
            return None
        name = match.group(1)
        if self.bindings is not None:
            kind = self.bindings.get(name)
            if kind is None:
                raise QueryError(
                    "`$%s` is not defined; define it before the query with `let %s = ...;`, "
                    "or write \"$%s\" in quotes to search for that text" % (name, name, name),
                    pos)
            if kind != "scalar":
                raise QueryError(
                    "`$%s` is a table, not a single value; write `field in $%s` to test "
                    "membership, or bind one value with `let name = toscalar($%s);`"
                    % (name, name, name), pos)
        return ast.Var(name)

    def _primary(self):
        text = self.text
        start = self._skip()
        if start >= len(text):
            raise QueryError("expected a search term, found the end of the query", start)
        ch = text[start]
        if ch == "(":
            return self._parenthesised(start)
        if ch in ")|":
            raise QueryError("expected a search term, found `%s`" % ch, start)
        literal = self._literal(start)
        if literal is not None:
            value, end = literal
            if end < len(text) and text[end] in ":=<>" or text.startswith("!=", end):
                raise QueryError(
                    "a quoted string cannot be a field name; write odd field names in "
                    "backticks, for example `my field`:value", start)
            self.pos = end
            return self._bare_term(value, start)
        word = lx.read_word(text, start, in_subquery=self.sub_depth > 0)
        whole = word[0] if word is not None else ""
        if not lx.has_bare_prefix(whole):
            name = lx.read_name(text, start, lx.FILTER)
            if name is not None:
                node = self._field_term(name, start)
                if node is not None:
                    return node
                if name[2]:
                    raise QueryError(
                        "expected an operator (: = != > >= < <=) after the field name, "
                        "found %s" % self._found(name[1]), lx.skip_space(text, name[1]))
        if text.startswith("}}", start):
            raise QueryError("this `}}` has no matching `{{`", start)
        if text.startswith("{{", start):
            raise QueryError(
                "a subquery cannot stand alone in the filter; write `field in {{ ... }}`, "
                "or use it with `join` or toscalar()", start)
        if word is None:
            raise QueryError("expected a search term, found %s" % self._found(start), start)
        self.pos = word[1]
        if whole == "*":
            return ast.MatchAll()
        if whole.lower() in ("and", "or"):
            raise QueryError("expected a term before `%s`" % whole, start)
        if not lx.has_bare_prefix(whole):
            op = _FIRST_OP.search(whole)
            if op is not None and op.start() == 0:
                raise QueryError(
                    "expected a field name before `%s` (the operator must directly follow "
                    "the field); to search for this text, put it in quotes" % op.group(0), start)
            if op is not None:
                raise QueryError(
                    "`%s` is not a valid field name; write odd field names in backticks, or "
                    "put the whole text in quotes to search for it" % whole[:op.start()], start)
        variable = self._variable(whole, start)
        if variable is not None:
            return ast.Term(None, ":", variable)
        return self._bare_term(ast.Value(whole, False), start)

    def _parenthesised(self, start: int):
        self._enter(start)
        self.pos = start + 1
        self._skip()
        if self._at_term_end():
            raise QueryError(
                "expected a term inside the parentheses, found %s" % self._found(), self.pos)
        node = self._or()
        self._skip()
        if not self.text.startswith(")", self.pos):
            raise QueryError(
                "expected `)` to close the `(` at character %d, found %s"
                % (start, self._found()), self.pos)
        self.pos += 1
        self._leave()
        return node

    def _literal(self, pos: int) -> Optional[Tuple[ast.Value, int]]:
        """A quoted, raw or cidr`...` value at `pos`, or None."""
        string = lx.read_string(self.text, pos, value_escapes=True)
        if string is not None:
            return ast.Value(string[0], True), string[1]
        cidr = lx.read_cidr(self.text, pos)
        if cidr is not None:
            return ast.Value(cidr[0], False), cidr[1]
        return None

    def _require_token(self, value: ast.Value, pos: int, bare: bool) -> None:
        if value.quoted:
            found = bool(_HAS_LETTER_OR_DIGIT.search(value.text))
        else:
            found = bool(token_patterns(value.text))
        if found:
            return
        shown = value.text if len(value.text) <= 24 else value.text[:24] + "..."
        if bare:
            raise QueryError(
                "`%s` has no letter or digit to search for; to match exact text use `=` "
                "with a field, for example field=\"%s\"" % (shown, shown), pos)
        raise QueryError(
            "`%s` has no letter or digit, so `:` cannot search for it; use `=` to match "
            "the exact value" % shown, pos)

    def _bare_term(self, value: ast.Value, pos: int):
        self._require_token(value, pos, True)
        return ast.Term(None, ":", value)

    def _value(self, in_group: bool) -> Tuple[Union[ast.Value, ast.Var], int, bool]:
        """Read one value. Returns (value, position, bare); bare marks an unquoted word.
        The value is a Var when the word is `$name`."""
        start = self.pos
        literal = self._literal(start)
        if literal is not None:
            self.pos = literal[1]
            return literal[0], start, False
        word = lx.read_word(self.text, start, in_group, self.sub_depth > 0,
                            self.comma_ends_word)
        if word is None:
            raise QueryError("expected a value, found %s" % self._found(start), start)
        self.pos = word[1]
        variable = self._variable(word[0], start)
        if variable is not None:
            return variable, start, True
        return ast.Value(word[0], False), start, True

    def _group(self) -> List[Tuple[Union[ast.Value, ast.Var], int, bool]]:
        """Read `(a b, c)` at the position: alternatives, with optional commas or `or`."""
        text = self.text
        opened = self.pos
        self.pos += 1
        items: List[Tuple[Union[ast.Value, ast.Var], int, bool]] = []
        while True:
            self._skip()
            while text.startswith(",", self.pos):
                self.pos += 1
                self._skip()
            if self.pos >= len(text):
                raise QueryError(
                    "expected `)` to close the group opened at character %d, found the end "
                    "of the query" % opened, self.pos)
            if text[self.pos] == ")":
                self.pos += 1
                break
            item = self._value(True)
            if item[2] and item[0].text.lower() in _FILTER_KEYWORDS:
                if item[0].text.lower() == "or":
                    continue
                raise QueryError(
                    "a group lists alternatives, so `%s` cannot be used inside it; write "
                    "the terms out, or quote the word to search for it" % item[0].text, item[1])
            items.append(item)
        if not items:
            raise QueryError("expected at least one value inside the parentheses", opened)
        return items

    def _terms(self, field: str, op: str, items, start: int):
        """Build the node for `field op value` or `field op (group)`."""
        if field == "_index":
            # An index name is text. `$name` stays as written here: the executor resolves
            # variables in the filter, and `_index` is not part of the filter.
            return _IndexTerm([item[0].text for item in items], start)
        nodes = []
        for value, pos, bare in items:
            if isinstance(value, ast.Var):
                nodes.append(ast.Term(field, op, value))
                continue
            if bare and value.text == "*" and op in (":", "="):
                nodes.append(ast.Exists(field))
                continue
            if op == ":":
                self._require_token(value, pos, False)
            problem = ast.time_value_problem(field, op, value.text)
            if problem is not None:
                raise QueryError(problem, pos)
            nodes.append(ast.Term(field, op, value))
        return nodes[0] if len(nodes) == 1 else ast.Or(tuple(nodes))

    def _field_term(self, name: Tuple[str, int, bool], start: int):
        """Parse the rest of a field term after its name. None when no operator follows."""
        text = self.text
        field, end, _quoted = name
        if text.startswith(":", end):
            op, op_pos, after = ":", end, end + 1
        else:
            match = _COMPARE.match(text, end)
            if match is None:
                match = _IN.match(text, end)
                if match is None:
                    return None
                return self._in_term(field, start, match.end())
            op, op_pos, after = match.group(1), match.start(1), match.end()
        negate = op == "!="
        if op in ("!=", "=="):
            op = "="
        if field == "_index" and (negate or op not in (":", "=")):
            raise QueryError("`_index` takes `=` or `:` only, for example _index=main", op_pos)
        self.pos = after
        self._skip()
        if self._at_term_end():
            raise QueryError(
                "expected a value after `%s`, found %s" % (text[op_pos:after].strip(),
                                                          self._found()), self.pos)
        if text[self.pos] == "(":
            if negate or op not in (":", "="):
                raise QueryError(
                    "a group of values works only with `:` and `=`; write each comparison "
                    "out instead", self.pos)
            items = self._group()
        else:
            items = [self._value(False)]
        node = self._terms(field, op, items, start)
        return ast.Not(node) if negate else node

    def _in_term(self, field: str, start: int, after: int):
        self.pos = after
        self._skip()
        if field == "_index":
            raise QueryError("`_index` takes `=` or `:` only, for example _index=main", start)
        if self.text.startswith("(", self.pos):
            return self._terms(field, "=", self._group(), start)
        table = self._table()
        if table is None:
            raise QueryError(
                "expected a table after `in`: {{ query }}, $name or lookuptable(\"name\"), "
                "found %s" % self._found(), self.pos)
        return ast.InSet(field, table)

    # ----------------------------------------------------------------- tokens

    def _peek(self, operand: bool = True) -> lx.Token:
        return lx.next_token(self.text, self.pos, operand)

    @staticmethod
    def _is(tok: lx.Token, symbol: str) -> bool:
        return tok.kind == lx.OP and tok.value == symbol

    @staticmethod
    def _is_word(tok: lx.Token, word: str) -> bool:
        return tok.kind == lx.IDENT and not tok.quoted and str(tok.value).lower() == word

    def _shown(self, tok: lx.Token) -> str:
        if tok.kind == lx.EOF:
            return "the end of the query"
        piece = self.text[tok.start:tok.end]
        return "`%s`" % (piece if len(piece) <= 24 else piece[:24] + "...")

    def _expect(self, symbol: str, why: str = "") -> lx.Token:
        tok = self._peek(False)
        if not self._is(tok, symbol):
            raise QueryError(
                "expected `%s`%s, found %s" % (symbol, why, self._shown(tok)), tok.start)
        self.pos = tok.end
        return tok

    def _accept(self, symbol: str) -> bool:
        tok = self._peek(False)
        if self._is(tok, symbol):
            self.pos = tok.end
            return True
        return False

    def _accept_word(self, word: str) -> bool:
        tok = self._peek(False)
        if self._is_word(tok, word):
            self.pos = tok.end
            return True
        return False

    def _field(self, what: str = "a field name") -> str:
        """Read a field or column name in a stage argument list."""
        start = self._skip()
        name = lx.read_name(self.text, start, lx.STAGE)
        if name is None:
            raise QueryError("expected %s, found %s" % (what, self._found(start)), start)
        self.pos = name[1]
        return name[0]

    def _field_list(self, what: str = "a field name") -> Tuple[str, ...]:
        names = [self._field(what)]
        while self._accept(","):
            names.append(self._field(what))
        return tuple(names)

    def _name_or_string(self, what: str) -> str:
        start = self._skip()
        string = lx.read_string(self.text, start)
        if string is not None:
            self.pos = string[1]
            return string[0]
        return self._field(what)

    def _string(self, what: str) -> str:
        start = self._skip()
        string = lx.read_string(self.text, start)
        if string is None:
            raise QueryError("expected %s, found %s" % (what, self._found(start)), start)
        self.pos = string[1]
        return string[0]

    # ----------------------------------------------------------------- tables, subqueries, let

    def _check_binding(self, name: str, want: str, pos: int) -> None:
        if self.bindings is None:
            return
        kind = self.bindings.get(name)
        if kind is None:
            raise QueryError(
                "`$%s` is not defined; define it before the query with `let %s = ...;`"
                % (name, name), pos)
        if kind == want:
            return
        if want == "table":
            raise QueryError(
                "`$%s` is a single value, not a table; a table is {{ query }}, "
                "lookuptable(\"name\") or a `let` bound to one of those" % name, pos)
        raise QueryError(
            "`$%s` is a table, not a single value; use toscalar($%s) for its first value, "
            "or `field in $%s` to test membership" % (name, name, name), pos)

    def _table(self) -> Optional[ast.TableRef]:
        """Read a table reference at the position, or return None when there is none."""
        text = self.text
        start = self._skip()
        if text.startswith("{{", start):
            return self._subquery()
        if text.startswith("$", start):
            tok = lx.next_token(text, start)
            self._check_binding(str(tok.value), "table", start)
            self.pos = tok.end
            return ast.TableVar(str(tok.value))
        match = _LOOKUPTABLE.match(text, start)
        if match is None:
            return None
        self.pos = match.end()
        name = self._string(
            "the lookup table name in quotes, for example lookuptable(\"tor_exit_nodes\")")
        column = None
        if self._accept(","):
            column = self._string("a column name in quotes")
        self._expect(")", " to close `lookuptable(`")
        return ast.LookupTable(name, column)

    def _subquery(self) -> ast.Subquery:
        start = self.pos
        self.sub_count += 1
        if self.sub_count > MAX_SUBQUERIES:
            raise QueryError(
                "too many subqueries: a query can hold at most %d" % MAX_SUBQUERIES, start)
        if self.sub_depth >= MAX_SUBQUERY_DEPTH:
            raise QueryError(
                "subqueries are nested too deeply: at most %d levels" % MAX_SUBQUERY_DEPTH, start)
        saved_comma = self.comma_ends_word
        self.comma_ends_word = False
        self.sub_depth += 1
        self.pos = start + 2
        earliest, latest = self._time_bounds()
        if _LET.match(self.text, self._skip()):
            raise QueryError(
                "`let` statements go before the main query, not inside a subquery", self.pos)
        query = self._query()
        self._skip()
        if not self.text.startswith("}}", self.pos):
            raise QueryError(
                "expected `}}` to close the subquery opened at character %d, found %s"
                % (start, self._found()), self.pos)
        self.pos += 2
        self.sub_depth -= 1
        self.comma_ends_word = saved_comma
        return ast.Subquery(query, earliest, latest)

    def _time_bounds(self) -> Tuple[Optional[str], Optional[str]]:
        """Read `earliest=<t>` and `latest=<t>` at the very start of a subquery."""
        text = self.text
        bounds: Dict[str, str] = {}
        while True:
            start = self._skip()
            match = _TIME_KEY.match(text, start)
            if match is None:
                break
            key = match.group(1).lower()
            if key in bounds:
                raise QueryError("`%s=` is given twice" % key, start)
            value_pos = match.end()
            string = lx.read_string(text, value_pos)
            if string is not None:
                value, end = string
            else:
                word = _TIME_WORD.match(text, value_pos)
                value = word.group(0) if word else ""
                cut = value.find("}}")
                if cut >= 0:
                    value = value[:cut]
                end = value_pos + len(value)
            if not _valid_time_bound(value):
                raise QueryError(
                    "`%s` is not a time for `%s=`; use @start, @end, a signed duration such "
                    "as -7d or @start-30d, or an RFC 3339 time" % (value, key), value_pos)
            bounds[key] = value
            self.pos = end
        return bounds.get("earliest"), bounds.get("latest")

    def _lets(self) -> List[ast.Let]:
        lets: List[ast.Let] = []
        while True:
            start = self._skip()
            match = _LET.match(self.text, start)
            if match is None:
                return lets
            name = match.group(1)
            if self.bindings is not None and name in self.bindings:
                raise QueryError(
                    "`%s` is already defined; each `let` name can be bound once" % name,
                    match.start(1))
            self.pos = match.end()
            value, kind = self._let_value()
            tok = self._peek(False)
            if not self._is(tok, ";"):
                raise QueryError(
                    "expected `;` to end `let %s`, found %s" % (name, self._shown(tok)),
                    tok.start)
            self.pos = tok.end
            if self.bindings is not None:
                self.bindings[name] = kind
            lets.append(ast.Let(name, value))

    def _let_value(self):
        text = self.text
        start = self._skip()
        if text.startswith("{{", start) or _LOOKUPTABLE.match(text, start):
            return self._table(), "table"
        if text.startswith("$", start) and self.bindings is not None:
            tok = lx.next_token(text, start)
            # `let b = $a;` copies a table. Anything longer is an expression, and the
            # expression parser explains that a table is not a value.
            if (self.bindings.get(str(tok.value)) == "table"
                    and self._is(lx.next_token(text, tok.end, False), ";")):
                self.pos = tok.end
                return ast.TableVar(str(tok.value)), "table"
        return self._expr(), "scalar"

    # ----------------------------------------------------------------- expressions

    def _expr(self) -> ast.Expr:
        left = self._expr_and()
        while True:
            tok = self._peek(False)
            if not self._is_word(tok, "or"):
                return left
            self.pos = tok.end
            left = ast.Binary("or", left, self._expr_and())

    def _expr_and(self) -> ast.Expr:
        left = self._expr_not()
        while True:
            tok = self._peek(False)
            if not self._is_word(tok, "and"):
                return left
            self.pos = tok.end
            left = ast.Binary("and", left, self._expr_not())

    def _expr_not(self) -> ast.Expr:
        tok = self._peek(True)
        if not self._is_word(tok, "not"):
            return self._expr_compare()
        self._enter(tok.start)
        self.pos = tok.end
        operand = self._expr_not()
        self._leave()
        return ast.Unary("not", operand)

    def _expr_compare(self) -> ast.Expr:
        left = self._expr_add()
        while True:
            tok = self._peek(False)
            if tok.kind != lx.OP or tok.value not in _COMPARISONS:
                return left
            self.pos = tok.end
            op = "==" if tok.value == "=" else str(tok.value)
            left = ast.Binary(op, left, self._expr_add())

    def _expr_add(self) -> ast.Expr:
        left = self._expr_multiply()
        while True:
            tok = self._peek(False)
            if tok.kind != lx.OP or tok.value not in ("+", "-"):
                return left
            self.pos = tok.end
            left = ast.Binary(str(tok.value), left, self._expr_multiply())

    def _expr_multiply(self) -> ast.Expr:
        left = self._expr_unary()
        while True:
            tok = self._peek(False)
            if tok.kind != lx.OP or tok.value not in ("*", "/", "%"):
                return left
            self.pos = tok.end
            left = ast.Binary(str(tok.value), left, self._expr_unary())

    def _expr_unary(self) -> ast.Expr:
        tok = self._peek(True)
        if not self._is(tok, "-"):
            return self._expr_primary()
        self.pos = tok.end
        number = self._peek(True)
        if number.kind == lx.NUM:
            # `-5` is the number minus five, not a negation of five.
            self.pos = number.end
            return ast.Lit(-number.value)
        self._enter(tok.start)
        operand = self._expr_unary()
        self._leave()
        return ast.Unary("-", operand)

    def _expr_primary(self) -> ast.Expr:
        tok = self._peek(True)
        if tok.kind in (lx.NUM, lx.STR):
            self.pos = tok.end
            return ast.Lit(tok.value)
        if tok.kind == lx.REGEX:
            self.pos = tok.end
            pattern, flags = tok.value
            _check_regex(pattern, flags, tok.start)
            return ast.Regex(pattern, flags)
        if tok.kind == lx.VAR:
            self._check_binding(str(tok.value), "scalar", tok.start)
            self.pos = tok.end
            return ast.Var(str(tok.value))
        if self._is(tok, "("):
            self._enter(tok.start)
            self.pos = tok.end
            inner = self._expr()
            self._expect(")", " to close the `(` at character %d" % tok.start)
            self._leave()
            return inner
        if tok.kind != lx.IDENT:
            raise QueryError(
                "expected a value (a column, number, string or function call), found %s"
                % self._shown(tok), tok.start)
        self.pos = tok.end
        name = str(tok.value)
        if not tok.quoted:
            lowered = name.lower()
            is_call = self.text.startswith("(", lx.skip_space(self.text, tok.end))
            if lowered in ("and", "or", "not"):
                hint = ""
                if lowered == "not":
                    hint = "; put a `not ...` condition in parentheses when it follows an operator"
                raise QueryError("expected a value, found `%s`%s" % (name, hint), tok.start)
            if is_call:
                return self._call(tok, lowered)
            if lowered in ("true", "false"):
                return ast.Lit(lowered == "true")
            if lowered == "null":
                return ast.Lit(None)
        if self.text.startswith(":", tok.end):
            return self._match_term(tok)
        return ast.Col(name)

    def _match_term(self, tok: lx.Token) -> ast.Expr:
        """`column:value` inside an expression: a filter term tested against the row."""
        saved = self.comma_ends_word
        self.comma_ends_word = True
        node = self._field_term((str(tok.value), tok.end, tok.quoted), tok.start)
        self.comma_ends_word = saved
        if isinstance(node, _IndexTerm):
            raise QueryError(
                "`_index` chooses which indexes to search; it cannot be used in an "
                "expression", tok.start)
        return ast.Match(node)

    def _call(self, tok: lx.Token, lowered: str) -> ast.Expr:
        if lowered == "toscalar":
            return self._toscalar()
        if lowered in ("lookuptable", "lookuptable.read"):
            raise QueryError(
                "lookuptable(...) is a table, not a value; use toscalar(lookuptable(...)) "
                "for one value, or `field in lookuptable(...)` in the filter", tok.start)
        name = FUNCTION_ALIASES.get(lowered, lowered)
        if name not in KNOWN_FUNCTIONS:
            choices = set(KNOWN_FUNCTIONS) | set(FUNCTION_ALIASES) | {"toscalar"}
            raise QueryError(
                "unknown function `%s`%s" % (tok.value, _suggest(lowered, choices)), tok.start)
        self._enter(tok.start)
        self._expect("(")
        args: List[ast.Expr] = []
        if not self._is(self._peek(True), ")"):
            args.append(self._expr())
            while self._accept(","):
                args.append(self._expr())
        self._expect(")", " to close `%s(`" % tok.value)
        self._leave()
        low, high = _ARITY[name]
        if len(args) < low or (high is not None and len(args) > high):
            if high is None:
                wanted = "at least %d" % low
            elif low == high:
                wanted = "%d" % low
            else:
                wanted = "%d to %d" % (low, high)
            raise QueryError(
                "`%s` takes %s argument%s, found %d"
                % (tok.value, wanted, "" if wanted == "1" else "s", len(args)), tok.start)
        return ast.Call(name, tuple(args))

    def _toscalar(self) -> ast.Expr:
        self._expect("(")
        table = self._table()
        if table is None:
            raise QueryError(
                "expected a table inside toscalar(): {{ query }}, $name or "
                "lookuptable(\"name\"), found %s" % self._found(), self.pos)
        column = None
        if self._accept(","):
            column = self._name_or_string("a column name")
        self._expect(")", " to close `toscalar(`")
        return ast.ToScalar(table, column)

    # ----------------------------------------------------------------- query and stages

    def _query(self) -> ast.Query:
        node, indexes = _split_indexes(self._filter())
        stages: List[ast.Stage] = []
        while True:
            self._skip()
            if not self.text.startswith("|", self.pos):
                return ast.Query(node, tuple(stages), indexes)
            self.pos += 1
            stages.extend(self._stage())

    def _at_stage_end(self, call: bool = False) -> bool:
        text = self.text
        pos = self._skip()
        if call:
            return text.startswith(")", pos)
        if pos >= len(text) or text[pos] == "|":
            return True
        return self.sub_depth > 0 and text.startswith("}}", pos)

    def _end_stage(self, name: str) -> None:
        if self._at_stage_end():
            return
        hint = ""
        word = lx.read_word(self.text, self.pos)
        if word is not None and word[0].lower() == "in":
            hint = "; in an expression write in(x, a, b)"
        elif name in _LIST_STAGES and lx.read_name(self.text, self.pos, lx.STAGE) is not None:
            hint = "; separate the items of a list with commas"
        raise QueryError(
            "expected `|` or the end of the query after the `%s` stage, found %s%s"
            % (name, self._found(), hint), self.pos)

    def _stage(self) -> List[ast.Stage]:
        text = self.text
        start = self._skip()
        match = _STAGE_NAME.match(text, start)
        if match is None:
            raise QueryError(
                "expected a stage name after `|`, found %s" % self._found(start), start)
        name = match.group(0).lower()
        handler = _STAGES.get(name)
        if handler is None:
            raise QueryError(
                "unknown stage `%s`%s; the stages are %s"
                % (match.group(0), _suggest(name, _STAGES), ", ".join(sorted(_STAGES))), start)
        after = match.end()
        paren = lx.skip_space(text, after)
        if not text.startswith("(", paren):
            self.pos = after
            stages = handler(self, name, False)
            self._end_stage(name)
            return stages
        # `name(args)` is the call form of `name args`, but a parenthesis can also start
        # the plain form: `where (a) or (b)`, or `sum(f) as total by g`, which is a stats
        # body that starts at the stage name. Try one reading, then the other, and report
        # the error that got further.
        saved = (self.nesting, self.sub_count, self.sub_depth, self.comma_ends_word)
        try:
            if name in _SHORTHAND:
                self.pos = start
                stages = [self._stats_body()]
            else:
                self.pos = after
                stages = handler(self, name, False)
            self._end_stage(name)
            return stages
        except QueryError as error:
            plain_error = error
        self.nesting, self.sub_count, self.sub_depth, self.comma_ends_word = saved
        self.pos = paren + 1
        try:
            stages = handler(self, name, True)
            self._expect(")", " to close `%s(`" % name)
            self._end_stage(name)
            return stages
        except QueryError as error:
            call_error = error
        if (call_error.position or 0) > (plain_error.position or 0):
            raise call_error
        raise plain_error

    def _whole_number(self, name: str, minimum: int) -> int:
        tok = self._peek(True)
        if tok.kind != lx.NUM or not isinstance(tok.value, int):
            raise QueryError(
                "expected a whole number after `%s`, found %s" % (name, self._shown(tok)),
                tok.start)
        if tok.value < minimum:
            raise QueryError("`%s` needs a number of at least %d" % (name, minimum), tok.start)
        self.pos = tok.end
        return tok.value

    # ----------------------------------------------------------------- aggregates

    def _stats_body(self) -> ast.Stats:
        aggs = self._agg_list()
        by: Tuple[str, ...] = ()
        if self._accept_word("by"):
            by_pos = self._skip()
            by = self._field_list("a field name after `by`")
            self._columns_apart(by, [agg.alias for agg in aggs], by_pos)
        return ast.Stats(aggs, by)

    def _columns_apart(self, groups: Sequence[str], made: Sequence[str], pos: int,
                       stage: Optional[str] = None) -> None:
        """Refuse a stage that would make two columns of one name which hold different
        things: an aggregate named like a field it is grouped by. A row has one value
        for a name, so the aggregate would be written over the group's value and the
        answer would show the aggregate twice, with the values of the field gone.

        `stage` is given for a stage that names its columns itself (`top`, `rare`,
        `groupbycount`): there is no `as` to change, so the message says what to write
        instead."""
        for name in made:
            if name not in groups:
                continue
            if stage is not None:
                raise QueryError(
                    "`%s` names a column of its own `%s`, so the values of the field `%s` "
                    "would be lost. Use `stats count() as events by %s | sort %sevents` "
                    "instead" % (stage, name, name, ", ".join(groups),
                                 "" if stage == "rare" else "-"), pos)
            raise QueryError(
                "the column name `%s` is used twice: an aggregate is named `%s` and so is a "
                "field after `by`. Give the aggregate another name with `as`, for example "
                "`count() as events`" % (name, name), pos)

    def _agg_list(self) -> Tuple[ast.Agg, ...]:
        aggs: List[ast.Agg] = []
        taken: set = set()
        numbering: Dict[str, int] = {}
        while True:
            aggs.append(self._agg(taken, numbering))
            if not self._accept(","):
                return tuple(aggs)

    def _agg(self, taken: set, numbering: Dict[str, int]) -> ast.Agg:
        tok = self._peek(True)
        if tok.kind != lx.IDENT or tok.quoted:
            raise QueryError(
                "expected an aggregate such as count() or sum(bytes), found %s"
                % self._shown(tok), tok.start)
        written = str(tok.value)
        resolved = _resolve_agg(written.lower())
        if resolved is None:
            choices = set(AGG_FUNCTIONS) | set(AGG_ALIASES) | {"median", "p50", "p90", "p95", "p99"}
            raise QueryError(
                "unknown aggregate `%s`%s; the aggregates are %s"
                % (written, _suggest(written.lower(), choices), ", ".join(sorted(choices))),
                tok.start)
        func, percent, label = resolved
        self.pos = tok.end
        self._expect("(", " after `%s`" % written)
        args: List[Tuple[ast.Expr, int]] = []
        first = self._peek(True)
        if func == "count" and self._is(first, "*"):
            self.pos = first.end
        elif not self._is(first, ")"):
            while True:
                arg_pos = self._skip()
                args.append((self._expr(), arg_pos))
                if not self._accept(","):
                    break
        self._expect(")", " to close `%s(`" % written)

        if func in ("earliest", "latest"):
            if args:
                raise QueryError(
                    "`%s()` takes no argument: it is the %s `_time` of the group"
                    % (func, "smallest" if func == "earliest" else "largest"), args[0][1])
        elif func == "count":
            if len(args) > 1:
                raise QueryError("`count` takes at most one argument", args[1][1])
        elif func == "percentile" and percent is None:
            numbers = [arg for arg in args if _is_number(arg[0])]
            if len(args) != 2 or len(numbers) != 1:
                raise QueryError(
                    "`percentile` takes a field and a percentile number, for example "
                    "percentile(elapsed_ms, 95)", tok.start)
            percent = float(numbers[0][0].value)
            args = [arg for arg in args if not _is_number(arg[0])]
        elif func == "dc":
            if not args:
                raise QueryError("`%s` needs a field, for example dc(sourceIPAddress)" % written,
                                 tok.start)
            for arg, arg_pos in args:
                if len(args) > 1 and not isinstance(arg, ast.Col):
                    raise QueryError(
                        "with several arguments `%s` counts distinct combinations of fields, "
                        "so each argument must be a field name" % written, arg_pos)
        elif len(args) != 1:
            raise QueryError(
                "`%s` takes one argument, found %d" % (written, len(args)), tok.start)
        if percent is not None and not 0 <= percent <= 100:
            raise QueryError("a percentile is a number from 0 to 100", tok.start)

        field: Optional[str] = None
        extra: Tuple[str, ...] = ()
        expr: Optional[ast.Expr] = None
        if args and isinstance(args[0][0], ast.Col):
            field = args[0][0].name
            extra = tuple(arg.name for arg, _pos in args[1:])
        elif args:
            expr = args[0][0]
        if label is None:
            label = "p" + _percent_text(percent) if func == "percentile" else func

        if self._accept_word("as"):
            alias_pos = self._skip()
            alias = self._field("a column name after `as`")
            if alias in taken:
                raise QueryError("the column name `%s` is used twice" % alias, alias_pos)
        else:
            alias = _default_alias(label, field, extra, expr is not None, taken, numbering)
            if alias in taken:
                raise QueryError(
                    "two aggregates would both be named `%s`; name one of them with `as`"
                    % alias, tok.start)
        taken.add(alias)
        return ast.Agg(func, field, percent, alias, extra, expr)

    # ----------------------------------------------------------------- stage handlers

    def _stage_stats(self, name: str, call: bool) -> List[ast.Stage]:
        return [self._stats_body()]

    def _stage_shorthand(self, name: str, call: bool) -> List[ast.Stage]:
        """`| sum f by g` and its relatives: `stats` with one aggregate, without brackets."""
        func, percent, label = _resolve_agg(name)
        field: Optional[str] = None
        extra: Tuple[str, ...] = ()
        if name == "count":
            if not self._at_stage_end(call):
                tok = self._peek(True)
                if not (self._is_word(tok, "by") or self._is_word(tok, "as")):
                    field = self._field("a field name, `by` or `|` after `count`")
        elif func == "percentile" and percent is None:
            tok = self._peek(True)
            if tok.kind == lx.NUM:
                self.pos = tok.end
                percent = float(tok.value)
                self._accept(",")
                field = self._field("a field name after the percentile")
            else:
                field = self._field("a percentile number or a field name after `percentile`")
                self._accept(",")
                tok = self._peek(True)
                if tok.kind != lx.NUM:
                    raise QueryError(
                        "expected a percentile number, for example `percentile 95, %s`, "
                        "found %s" % (field, self._shown(tok)), tok.start)
                self.pos = tok.end
                percent = float(tok.value)
            if not 0 <= percent <= 100:
                raise QueryError("a percentile is a number from 0 to 100", tok.start)
        elif func == "dc":
            names = self._field_list("a field name after `%s`" % name)
            field, extra = names[0], names[1:]
        else:
            field = self._field("a field name after `%s`" % name)
        if label is None:
            label = "p" + _percent_text(percent) if func == "percentile" else func
        if self._accept_word("as"):
            alias = self._field("a column name after `as`")
        else:
            alias = _default_alias(label, field, extra, False, ())
        by: Tuple[str, ...] = ()
        if self._accept_word("by"):
            by_pos = self._skip()
            by = self._field_list("a field name after `by`")
            self._columns_apart(by, [alias], by_pos)
        return [ast.Stats((ast.Agg(func, field, percent, alias, extra),), by)]

    def _stage_groupbycount(self, name: str, call: bool) -> List[ast.Stage]:
        by_pos = self._skip()
        by = self._field_list("a field name after `groupbycount`")
        self._columns_apart(by, ["count"], by_pos, name)
        count = ast.Agg("count", None, None, "count")
        return [ast.Stats((count,), by), ast.Sort((ast.SortKey("count", True),))]

    def _stage_timechart(self, name: str, call: bool) -> List[ast.Stage]:
        text = self.text
        start = self._skip()
        match = _SPAN.match(text, start)
        if match is None:
            raise QueryError(
                "`timechart` needs a bucket size first, for example "
                "`timechart span=5m count()`; found %s" % self._found(start), start)
        duration = _DURATION.match(text, match.end())
        if duration is None:
            raise QueryError(
                "expected a duration after `span=`, such as 30s, 5m, 1h or 1d, found %s"
                % self._found(match.end()), match.end())
        try:
            seconds = parse_duration(duration.group(0))
        except TimeError as err:
            raise QueryError("`span`: %s" % err, match.end())
        if seconds < 1 or seconds != int(seconds):
            raise QueryError("`span` must be a whole number of seconds, at least 1s",
                             match.end())
        self.pos = duration.end()
        self._accept(",")
        aggs = self._agg_list()
        by: Optional[str] = None
        if self._accept_word("by"):
            by_pos = self._skip()
            fields = self._field_list("a field name after `by`")
            if len(fields) > 1:
                raise QueryError("`timechart` takes one `by` field, found %d" % len(fields),
                                 by_pos)
            by = fields[0]
            if by == "_time":
                raise QueryError(
                    "`timechart` already has a column `_time`, the start of each span; "
                    "`by _time` would make a second one", by_pos)
            self._columns_apart(fields, [agg.alias for agg in aggs], by_pos)
        if any(agg.alias == "_time" for agg in aggs):
            raise QueryError(
                "the column name `_time` is used twice: `timechart` keeps the start of each "
                "span in `_time`. Give the aggregate another name with `as`", start)
        return [ast.Timechart(int(seconds), aggs, by)]

    def _stage_top(self, name: str, call: bool) -> List[ast.Stage]:
        count = 10
        if self._peek(True).kind == lx.NUM:
            count = self._whole_number(name, 1)
            self._accept(",")
        fields_pos = self._skip()
        fields = self._field_list("a field name after `%s`" % name)
        self._columns_apart(fields, ["count", "percent"], fields_pos, name)
        return [ast.Top(count, fields, name == "rare")]

    def _stage_sort(self, name: str, call: bool) -> List[ast.Stage]:
        keys: List[ast.SortKey] = []
        while True:
            pos = self._skip()
            descending = self.text.startswith("-", pos)
            if descending or self.text.startswith("+", pos):
                self.pos = pos + 1
            column = self._field("a column name after `sort`")
            tok = self._peek(False)
            if self._is_word(tok, "desc") or self._is_word(tok, "asc"):
                self.pos = tok.end
                descending = descending or self._is_word(tok, "desc")
            keys.append(ast.SortKey(column, descending))
            if not self._accept(","):
                return [ast.Sort(tuple(keys))]

    def _stage_head(self, name: str, call: bool) -> List[ast.Stage]:
        count = 10 if self._at_stage_end(call) else self._whole_number(name, 0)
        return [ast.Tail(count) if name == "tail" else ast.Head(count)]

    def _stage_fields(self, name: str, call: bool) -> List[ast.Stage]:
        pos = self._skip()
        drop = name == "fields" and self.text.startswith("-", pos)
        if drop or (name == "fields" and self.text.startswith("+", pos)):
            self.pos = pos + 1
        return [ast.Fields(self._field_list("a column name after `%s`" % name), drop)]

    def _stage_rename(self, name: str, call: bool) -> List[ast.Stage]:
        pairs: List[Tuple[str, str]] = []
        while True:
            old = self._field("a column name after `rename`")
            if not self._accept_word("as"):
                raise QueryError(
                    "expected `as` after `rename %s`, found %s" % (old, self._found()),
                    self._skip())
            pairs.append((old, self._field("the new column name after `as`")))
            if not self._accept(","):
                return [ast.Rename(tuple(pairs))]

    def _stage_where(self, name: str, call: bool) -> List[ast.Stage]:
        return [ast.Where(self._expr())]

    def _stage_eval(self, name: str, call: bool) -> List[ast.Stage]:
        stages: List[ast.Stage] = []
        while True:
            column = self._field("a column name after `eval`")
            tok = self._peek(False)
            if not self._is(tok, "="):
                raise QueryError(
                    "expected `=` after `eval %s`, found %s" % (column, self._shown(tok)),
                    tok.start)
            self.pos = tok.end
            stages.append(ast.Eval(column, self._expr()))
            if not self._accept(","):
                return stages

    def _stage_dedup(self, name: str, call: bool) -> List[ast.Stage]:
        return [ast.Dedup(self._field_list("a field name after `dedup`"))]

    def _stage_lookup(self, name: str, call: bool) -> List[ast.Stage]:
        start = self._skip()
        table = self._table()
        table_name = ""
        if table is None:
            table_name = self._name_or_string("a lookup table name after `lookup`")
        if self._accept(","):
            # lookup(<table>, left, right, "p" as right): the join spelling of spec 7.1.
            left = self._field("the column to join on")
            right, prefix, short = left, None, True
            if self._accept(","):
                short = False
                right = self._field("the key column of the table")
                if self._accept(","):
                    prefix = self._name_or_string("a prefix for the added columns")
                    if self._accept_word("as"):
                        self._field("a name after `as`")
            if table is None and short:
                return [ast.Lookup(table_name, left)]
            if table is None:
                table = ast.LookupTable(table_name)
            return [ast.Join("left", table, left, right, prefix)]
        if table is not None:
            raise QueryError(
                "`lookup` takes the name of a lookup table; use `join` to join against a "
                "subquery or a `$` table", start)
        key = self._field("the key column after the table name")
        column = self._field("a column name after `as`") if self._accept_word("as") else None
        output: Tuple[str, ...] = ()
        if self._accept_word("output"):
            output = self._field_list("a column name after `output`")
        return [ast.Lookup(table_name, key, column, output)]

    def _stage_join(self, name: str, call: bool) -> List[ast.Stage]:
        kind = "left"
        tok = self._peek(True)
        equals = lx.next_token(self.text, tok.end, False) if self._is_word(tok, "type") else tok
        if self._is(equals, "="):
            kind_tok = lx.next_token(self.text, equals.end, True)
            kind = str(kind_tok.value).lower() if kind_tok.kind == lx.IDENT else ""
            if kind not in ("left", "inner", "anti"):
                raise QueryError(
                    "expected left, inner or anti after `type=`, found %s"
                    % self._shown(kind_tok), kind_tok.start)
            self.pos = kind_tok.end
            self._accept(",")
        table = self._table()
        if table is None:
            raise QueryError(
                "expected a table to join: {{ query }}, $name or lookuptable(\"name\"), "
                "found %s" % self._found(), self.pos)
        if not self._accept_word("on"):
            raise QueryError(
                "expected `on <column>` after the table, found %s" % self._found(),
                self._skip())
        left = self._field("a column name after `on`")
        right = left
        tok = self._peek(False)
        if tok.kind == lx.OP and tok.value in ("=", "=="):
            self.pos = tok.end
            right = self._field("the table's column name after `=`")
        prefix = None
        if self._accept_word("prefix"):
            prefix = self._name_or_string("a prefix after `prefix`")
        return [ast.Join(kind, table, left, right, prefix)]

    def _stage_rex(self, name: str, call: bool) -> List[ast.Stage]:
        field = self._field("a field name after `rex`")
        if field == "field" and self._accept("="):
            field = self._field("a field name after `field=`")
        self._accept(",")
        tok = self._peek(True)
        if tok.kind == lx.STR:
            pattern = str(tok.value)
        elif tok.kind == lx.REGEX:
            pattern = "(?%s)%s" % (tok.value[1], tok.value[0]) if tok.value[1] else tok.value[0]
        else:
            raise QueryError(
                "expected a regex in quotes after the field, for example "
                "rex message \"user=(?P<user>\\w+)\"; found %s" % self._shown(tok), tok.start)
        self.pos = tok.end
        if not _check_regex(pattern, "", tok.start).groupindex:
            raise QueryError(
                "this regex has no named group, so `rex` would add no column; name a group "
                "with (?P<name>...)", tok.start)
        return [ast.Rex(field, pattern)]


_STAGES = {
    "stats": _Parser._stage_stats,
    "timechart": _Parser._stage_timechart,
    "top": _Parser._stage_top,
    "rare": _Parser._stage_top,
    "sort": _Parser._stage_sort,
    "head": _Parser._stage_head,
    "limit": _Parser._stage_head,
    "tail": _Parser._stage_head,
    "fields": _Parser._stage_fields,
    "table": _Parser._stage_fields,
    "rename": _Parser._stage_rename,
    "where": _Parser._stage_where,
    "eval": _Parser._stage_eval,
    "dedup": _Parser._stage_dedup,
    "lookup": _Parser._stage_lookup,
    "join": _Parser._stage_join,
    "rex": _Parser._stage_rex,
    "groupbycount": _Parser._stage_groupbycount,
}

#: Stages that are one aggregate written without `stats` (spec 7.1).
_SHORTHAND = frozenset([
    "count", "sum", "avg", "min", "max", "dc", "countdistinct", "distinct_count",
    "percentile", "stdev", "var", "median", "mode",
])
for _name in _SHORTHAND:
    _STAGES[_name] = _Parser._stage_shorthand
del _name

#: Stages whose arguments are comma-separated lists; used for a hint in one error message.
_LIST_STAGES = frozenset(["stats", "top", "rare", "sort", "fields", "table", "dedup",
                          "groupbycount", "rename"]) | _SHORTHAND


def _is_number(expr: object) -> bool:
    return (isinstance(expr, ast.Lit) and isinstance(expr.value, (int, float))
            and not isinstance(expr.value, bool))


def _resolve_agg(name: str) -> Optional[Tuple[str, Optional[float], Optional[str]]]:
    """(canonical function, percentile, alias label) for a written aggregate name."""
    if name in AGG_FUNCTIONS:
        return name, None, None
    if name in AGG_ALIASES:
        return AGG_ALIASES[name], None, None
    if name == "median":
        return "percentile", 50.0, "median"
    match = _PERCENTILE_NAME.match(name)
    if match is not None:
        return "percentile", float(match.group(1)), None
    return None


def _default_alias(label: str, field: Optional[str], extra, has_expr: bool, taken,
                   numbering: Optional[Dict[str, int]] = None) -> str:
    """The column name of an aggregate that has no `as` (spec 3 and 7.5).

    `taken` holds the names already used in the stage. `numbering` remembers, per name, the
    next number to try, so a long list of expression aggregates is not searched again
    from 2 for every item.
    """
    if has_expr:
        base = label + "_expr"
        if base not in taken:
            return base
        number = numbering.get(base, 2) if numbering is not None else 2
        while "%s%d" % (base, number) in taken:
            number += 1
        if numbering is not None:
            # Every number below this one is taken. This one is too once the caller uses
            # the name; if the caller does not, it is the answer again next time.
            numbering[base] = number
        return "%s%d" % (base, number)
    if field is None:
        return label
    return "_".join((label, field) + tuple(extra))


def _valid_time_bound(value: str) -> bool:
    if _TIME_RELATIVE.match(value):
        return True
    try:
        parse_rfc3339(value)
    except (TimeError, ValueError):
        return False
    return True


def parse(text: str) -> ast.Query:
    """Parse a whole query: optional `let` statements, a filter and pipeline stages."""
    if not isinstance(text, str):
        raise QueryError("a query must be text, not %s" % type(text).__name__)
    parser = _Parser(text, {})
    try:
        lets = parser._lets()
        query = parser._query()
        if parser._skip() < len(text):
            raise QueryError("unexpected %s" % parser._found(), parser.pos)
    except RecursionError:
        raise QueryError("the query is nested too deeply")
    return ast.Query(query.filter, query.stages, query.indexes, tuple(lets))


def parse_expr(text: str) -> ast.Expr:
    """Parse one expression, as used in `where` and `eval`."""
    if not isinstance(text, str):
        raise QueryError("an expression must be text, not %s" % type(text).__name__)
    parser = _Parser(text, None)
    try:
        expr = parser._expr()
        tok = parser._peek(False)
    except RecursionError:
        raise QueryError("the expression is nested too deeply")
    if tok.kind != lx.EOF:
        raise QueryError(
            "expected an operator or the end of the expression, found %s" % parser._shown(tok),
            tok.start)
    return expr


# --------------------------------------------------------------------------- formatting

_UNSAFE_IN_WORD = re.compile(r"[\s()|\"'`]")
_RESERVED_FILTER_FIELDS = frozenset(["and", "or", "not", "in", "let", "earliest", "latest"])
_RESERVED_STAGE_FIELDS = frozenset(["as", "by", "on", "output", "prefix", "asc", "desc"])
_PRECEDENCE = {
    "or": 1, "and": 2,
    "==": 4, "!=": 4, "<": 4, "<=": 4, ">": 4, ">=": 4,
    "+": 5, "-": 5, "*": 6, "/": 6, "%": 6,
}
_NOT_LEVEL = 3
_NEGATE_LEVEL = 7
_ATOM_LEVEL = 8


def _quote(text: str) -> str:
    """`text` as a double-quoted string that reads back as the same characters."""
    out = text.replace("\\", "\\\\").replace('"', '\\"')
    return '"%s"' % out.replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")


def _backtick(name: str) -> str:
    return "`%s`" % name.replace("\\", "\\\\").replace("`", "\\`")


def _bare_ok(text: str, context: str) -> bool:
    """True when an unquoted value can be written as it is.

    context: "bare" (a term with no field), "value" (after a filter operator), "expr" (a
    value in a filter term inside an expression) or "group" (inside `(a b)` there).
    """
    if not text or text == "*" or _UNSAFE_IN_WORD.search(text) or "}}" in text:
        return False
    if _VAR_WORD.match(text):
        return False  # unquoted `$name` is a variable, not this text
    lowered = text.lower()
    if context == "bare":
        if lowered in ("and", "or", "not", "in", "let") or text.startswith("{{"):
            return False
        if text[0] in _EXCLUDE:
            return False  # `-word` and `!word` mean `not word`
        return lx.has_bare_prefix(text) or _FIRST_OP.search(text) is None
    if context in ("expr", "group") and ("," in text or ";" in text):
        return False
    if context == "group" and lowered in _FILTER_KEYWORDS:
        return False
    return not text.startswith("=")


def _format_value(value, context: str) -> str:
    if isinstance(value, ast.Var):
        return "$" + value.name
    if value.quoted:
        return _quote(value.text)
    if _bare_ok(value.text, context):
        return value.text
    # An unquoted value that cannot stand as a bare word. cidr`...` is the one spelling
    # that holds any characters and still reads back as unquoted.
    return "cidr" + _backtick(value.text)


def _filter_field(name: str, rest: str) -> str:
    """A field name in filter text. `rest` is what follows it, to spot `arn:...` words."""
    if (lx.is_plain_name(name, lx.FILTER) and name.lower() not in _RESERVED_FILTER_FIELDS
            and not lx.has_bare_prefix(name + rest)):
        return name
    return _backtick(name)


def _stage_field(name: str) -> str:
    if lx.is_plain_name(name, lx.STAGE) and name.lower() not in _RESERVED_STAGE_FIELDS:
        return name
    return _backtick(name)


def _expr_column(name: str) -> str:
    if lx.is_plain_name(name, lx.EXPR) and name.lower() not in _EXPR_KEYWORDS:
        return name
    return _backtick(name)


def _plain_or_quoted(name: str) -> str:
    """A table name or prefix: a plain word when possible, else a quoted string."""
    if lx.is_plain_name(name, lx.STAGE) and name.lower() not in _RESERVED_STAGE_FIELDS:
        return name
    return _quote(name)


def _format_table(table) -> str:
    if isinstance(table, ast.TableVar):
        return "$" + table.name
    if isinstance(table, ast.LookupTable):
        if table.column is None:
            return "lookuptable(%s)" % _quote(table.name)
        return "lookuptable(%s, %s)" % (_quote(table.name), _quote(table.column))
    if isinstance(table, ast.Subquery):
        parts = ["{{"]
        for key, bound in (("earliest", table.earliest), ("latest", table.latest)):
            if bound is not None:
                plain = _TIME_WORD.match(bound)
                safe = (plain is not None and plain.end() == len(bound) and "}}" not in bound
                        and '"' not in bound and "'" not in bound)
                parts.append("%s=%s" % (key, bound if safe else _quote(bound)))
        parts.append(_format_body(table.query))
        parts.append("}}")
        return " ".join(parts)
    raise TypeError("not a table reference: %r" % (table,))


# Where a filter node sits decides whether it needs parentheses.
_TOP, _IN_OR, _IN_AND, _IN_NOT = 0, 1, 2, 3


def _format_node(node, level: int = _TOP) -> str:
    if isinstance(node, ast.MatchAll):
        return "*"
    if isinstance(node, ast.And):
        if not node.children:
            return "*"
        text = " ".join(_format_node(child, _IN_AND) for child in node.children)
        return "(%s)" % text if level >= _IN_AND else text
    if isinstance(node, ast.Or):
        if not node.children:
            return "not *"
        text = " or ".join(_format_node(child, _IN_OR) for child in node.children)
        return "(%s)" % text if level >= _IN_OR else text
    if isinstance(node, ast.Not):
        return "not " + _format_node(node.child, _IN_NOT)
    if isinstance(node, ast.Term):
        if node.field is None:
            return _format_value(node.value, "bare")
        value = _format_value(node.value, "value")
        return _filter_field(node.field, node.op + value) + node.op + value
    if isinstance(node, ast.Exists):
        return _filter_field(node.field, ":*") + ":*"
    if isinstance(node, ast.InSet):
        return "%s in %s" % (_filter_field(node.field, ""), _format_table(node.table))
    if isinstance(node, ast.InValues):
        # Only the executor makes this node; the text is for people, it does not read back.
        return "%s in (%s)" % (_filter_field(node.field, ""),
                               ", ".join(_quote(value) for value in node.values))
    raise TypeError("not a filter node: %r" % (node,))


def _format_match(node) -> str:
    """A filter term inside an expression. Only `f:value`, `f:*` and `f:(a b)` read back."""
    if isinstance(node, ast.Exists):
        return _expr_column(node.field) + ":*"
    if isinstance(node, ast.Term) and node.field is not None and node.op == ":":
        return _expr_column(node.field) + ":" + _format_value(node.value, "expr")
    if isinstance(node, ast.Or) and len(node.children) > 1:
        fields = set()
        items = []
        for child in node.children:
            if isinstance(child, ast.Exists):
                fields.add(child.field)
                items.append("*")
            elif isinstance(child, ast.Term) and child.field is not None and child.op == ":":
                fields.add(child.field)
                items.append(_format_value(child.value, "group"))
            else:
                fields.add(None)
        if len(fields) == 1 and None not in fields:
            return "%s:(%s)" % (_expr_column(fields.pop()), " ".join(items))
    return "(%s)" % _format_node(node)


def _expr_level(expr) -> int:
    if isinstance(expr, ast.Binary):
        return _PRECEDENCE.get(expr.op, 0)
    if isinstance(expr, ast.Unary):
        return _NOT_LEVEL if expr.op == "not" else _NEGATE_LEVEL
    return _ATOM_LEVEL


def _format_literal(value) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return _quote(value)
    return repr(value)


def _regex_body(pattern: str) -> str:
    """The text between the slashes of a regex literal: bare slashes get a backslash."""
    out = []
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and i + 1 < len(pattern) and pattern[i + 1] != "\n":
            out.append(pattern[i:i + 2])
            i += 2
            continue
        out.append("\\/" if ch == "/" else "\\n" if ch == "\n" else ch)
        i += 1
    return "".join(out)


def _format_expr(expr, minimum: int = 0) -> str:
    """`expr` as text; in parentheses when it binds looser than `minimum`."""
    if isinstance(expr, ast.Binary):
        level = _expr_level(expr)
        text = "%s %s %s" % (_format_expr(expr.left, level), expr.op,
                             _format_expr(expr.right, level + 1))
    elif isinstance(expr, ast.Unary) and expr.op == "not":
        text = "not " + _format_expr(expr.operand, _NOT_LEVEL)
    elif isinstance(expr, ast.Unary):
        if _is_number(expr.operand):
            # `-5` reads back as the number minus five, so a negated number needs brackets.
            text = "-(%s)" % _format_literal(expr.operand.value)
        else:
            text = "-" + _format_expr(expr.operand, _NEGATE_LEVEL)
    elif isinstance(expr, ast.Lit):
        text = _format_literal(expr.value)
    elif isinstance(expr, ast.Col):
        text = _expr_column(expr.name)
    elif isinstance(expr, ast.Var):
        text = "$" + expr.name
    elif isinstance(expr, ast.Regex):
        text = "/%s/%s" % (_regex_body(expr.pattern), expr.flags)
    elif isinstance(expr, ast.Call):
        text = "%s(%s)" % (expr.name, ", ".join(_format_expr(arg) for arg in expr.args))
    elif isinstance(expr, ast.Match):
        text = _format_match(expr.node)
    elif isinstance(expr, ast.ToScalar):
        if expr.column is None:
            text = "toscalar(%s)" % _format_table(expr.table)
        else:
            text = "toscalar(%s, %s)" % (_format_table(expr.table), _quote(expr.column))
    else:
        raise TypeError("not an expression: %r" % (expr,))
    return "(%s)" % text if _expr_level(expr) < minimum else text


def _format_aggs(aggs) -> str:
    out = []
    taken: set = set()
    numbering: Dict[str, int] = {}
    for agg in aggs:
        if agg.expr is not None:
            args = [_format_expr(agg.expr)]
        elif agg.field is not None:
            args = [_expr_column(name) for name in (agg.field,) + tuple(agg.extra_fields)]
        else:
            args = []
        label = agg.func
        if agg.func == "percentile" and agg.arg is not None:
            label = "p" + _percent_text(agg.arg)
            if agg.arg == int(agg.arg) and 0 <= agg.arg <= 99:
                text = "%s(%s)" % (label, ", ".join(args))
            else:
                text = "percentile(%s)" % ", ".join(args + [_percent_text(agg.arg)])
        else:
            text = "%s(%s)" % (agg.func, ", ".join(args))
        default = _default_alias(label, agg.field, agg.extra_fields, agg.expr is not None,
                                 taken, numbering)
        if agg.alias != default:
            text += " as " + _stage_field(agg.alias)
        taken.add(agg.alias)
        out.append(text)
    return ", ".join(out)


def _format_span(seconds: int) -> str:
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds % size == 0:
            return "%d%s" % (seconds // size, unit)
    return "%ds" % seconds


def _names(names) -> str:
    return ", ".join(_stage_field(name) for name in names)


def _format_stage(stage) -> str:
    if isinstance(stage, ast.Stats):
        text = "stats " + _format_aggs(stage.aggs)
        return text + " by " + _names(stage.by) if stage.by else text
    if isinstance(stage, ast.Timechart):
        text = "timechart span=%s %s" % (_format_span(stage.span_seconds),
                                         _format_aggs(stage.aggs))
        return text + " by " + _stage_field(stage.by) if stage.by is not None else text
    if isinstance(stage, ast.Top):
        return "%s %d %s" % ("rare" if stage.rare else "top", stage.n, _names(stage.fields))
    if isinstance(stage, ast.Sort):
        return "sort " + ", ".join(
            ("-" if key.descending else "") + _stage_field(key.column) for key in stage.keys)
    if isinstance(stage, ast.Head):
        return "head %d" % stage.n
    if isinstance(stage, ast.Tail):
        return "tail %d" % stage.n
    if isinstance(stage, ast.Fields):
        return "fields %s%s" % ("- " if stage.drop else "", _names(stage.names))
    if isinstance(stage, ast.Rename):
        return "rename " + ", ".join(
            "%s as %s" % (_stage_field(old), _stage_field(new)) for old, new in stage.pairs)
    if isinstance(stage, ast.Where):
        return "where " + _format_expr(stage.expr)
    if isinstance(stage, ast.Eval):
        return "eval %s = %s" % (_stage_field(stage.name), _format_expr(stage.expr))
    if isinstance(stage, ast.Dedup):
        return "dedup " + _names(stage.fields)
    if isinstance(stage, ast.Lookup):
        text = "lookup %s %s" % (_plain_or_quoted(stage.table), _stage_field(stage.key))
        if stage.column is not None:
            text += " as " + _stage_field(stage.column)
        if stage.output:
            text += " output " + _names(stage.output)
        return text
    if isinstance(stage, ast.Join):
        text = "join type=%s %s on %s" % (stage.kind, _format_table(stage.table),
                                          _stage_field(stage.left))
        if stage.right != stage.left:
            text += " = " + _stage_field(stage.right)
        if stage.prefix is not None:
            text += " prefix " + _plain_or_quoted(stage.prefix)
        return text
    if isinstance(stage, ast.Rex):
        pattern = stage.pattern
        if "\\" in pattern and not re.search(r"[\"\n\r\t]", pattern):
            return "rex %s r\"%s\"" % (_stage_field(stage.field), pattern)
        return "rex %s %s" % (_stage_field(stage.field), _quote(pattern))
    raise TypeError("not a stage: %r" % (stage,))


def _format_index(pattern: str) -> str:
    return pattern if pattern == "*" or _bare_ok(pattern, "value") else _quote(pattern)


def _format_body(query: ast.Query) -> str:
    """The filter and stages of a query, without its `let` statements."""
    parts = ["_index=" + _format_index(pattern) for pattern in query.indexes]
    if not parts:
        parts.append(_format_node(query.filter, _TOP))
    elif not isinstance(query.filter, ast.MatchAll):
        parts.append(_format_node(query.filter, _IN_OR))
    parts.extend("| " + _format_stage(stage) for stage in query.stages)
    return " ".join(parts)


def format_expr(expr: ast.Expr) -> str:
    """Canonical text of one expression: parse_expr(format_expr(e)) == e."""
    return _format_expr(expr)


def format_query(query: ast.Query) -> str:
    """Canonical text of a query: parse(format_query(q)) == q for every query that parse
    can return. Values and names are quoted whenever they need it."""
    parts = []
    for let in query.lets:
        if ast.is_table_ref(let.value):
            parts.append("let %s = %s;" % (let.name, _format_table(let.value)))
        else:
            parts.append("let %s = %s;" % (let.name, _format_expr(let.value)))
    parts.append(_format_body(query))
    return " ".join(parts)
