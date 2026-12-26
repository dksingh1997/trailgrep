"""Building blocks shared by the translators: conditions that are exact or refused.

The source languages compare whole values without regard to case; the Trailgrep filter has
`=` (whole value, case-sensitive) and `:` (words inside the value, any case). So a
condition is carried here in two forms at once:

- `flt`: a filter node that matches every event the condition matches, and possibly more.
  `exact` says whether it matches exactly those events.
- `expr`: an expression for a `where` stage that decides exactly. It reads the first value
  of a field that holds several.

`finish` puts the pieces together: exact conditions go into the filter alone, the others
leave their narrowing filter there and their expression in one `where` stage. A filter that
is only a narrowing is never placed under `not`, because that would drop events.

Nothing here emits text except `render`, which goes through `trailgrep.query.format_query`
and checks that what it wrote parses back to the same query.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, List, Optional, Sequence, Tuple, Union

from ..core.flatten import leaf_to_str
from ..query import ast
from ..query.errors import QueryError
from ..query.parser import format_query, parse
from ..query.predicate import parse_network, parse_number
from .result import Unsupported

__all__ = [
    "Cond", "TRUE", "FALSE", "MANY", "ONE", "all_of", "any_of", "negate", "exists",
    "equals_number", "equals_bool", "string_match", "match_values", "regex_match", "cidr_match",
    "number_compare", "field_compare", "keyword", "raw", "finish", "render", "literal_parts",
    "has_wildcard", "plain_text", "and_nodes", "or_nodes", "caseless", "MULTI_VALUE_NOTE",
    "OneOf", "KEYWORD_NOTE", "KEYWORD_WILDCARD_NOTE", "KEYWORD_WHERE_NOTE", "aggregate",
    "pattern_expr", "IndexCond", "has_index", "any_with_indexes", "negate_checked",
    "split_indexes", "known_source", "source_type",
]

MULTI_VALUE_NOTE = ("Comparisons in the `where` stage read the first value when a field holds "
                    "several values.")


class _Wild(object):
    __slots__ = ("char",)

    def __init__(self, char: str):
        self.char = char

    def __repr__(self) -> str:
        return "<%s>" % self.char


#: Wildcards inside a pattern: any run of characters, and exactly one character.
MANY = _Wild("*")
ONE = _Wild("?")


class OneOf(object):
    """Exactly one character out of `chars`, for example any of the dash characters."""

    __slots__ = ("chars",)

    def __init__(self, chars: str):
        self.chars = chars

    def __eq__(self, other: Any) -> bool:
        return isinstance(other, OneOf) and other.chars == self.chars

    def __hash__(self) -> int:
        return hash(("OneOf", self.chars))

    def __repr__(self) -> str:
        return "<[%s]>" % self.chars


Part = Union[str, _Wild, OneOf]

_TOKEN = re.compile(r"[^\W_]+")
_BARE_SAFE = re.compile(r"[^\s()|\"'`]+\Z")
_REGEX_SPECIAL = re.compile(r"([\\.^$*+?{}\[\]|()])")
_MAX_PREFILTER_TOKEN_BYTES = 200


class Cond(object):
    """One condition. See the module docstring. `parts` is set on a conjunction so that
    `finish` can place each conjunct on its own. `notes` are approximations made."""

    __slots__ = ("flt", "exact", "expr", "parts", "notes", "where_notes")

    def __init__(self, flt: Any, exact: bool, expr: Any,
                 parts: Optional[Tuple["Cond", ...]] = None, notes: Tuple[str, ...] = (),
                 where_notes: Tuple[str, ...] = ()):
        self.flt = flt
        self.exact = exact
        self.expr = expr
        self.parts = parts
        self.notes = notes
        #: Notes that apply only when the expression form ends up in a `where` stage.
        self.where_notes = where_notes

    def __repr__(self) -> str:
        return "Cond(%r, exact=%r, expr=%r)" % (self.flt, self.exact, self.expr)


TRUE = Cond(ast.MatchAll(), True, ast.Lit(True))
FALSE = Cond(ast.Or(()), True, ast.Lit(False))


class IndexCond(Cond):
    """An index selection on its way to the top of a filter, where it leaves the filter:
    a Trailgrep query names its indexes beside the filter, not inside `or` or `not`."""

    __slots__ = ("patterns",)

    def __init__(self, patterns: Sequence[str]):
        Cond.__init__(self, ast.MatchAll(), True, ast.Lit(True))
        self.patterns = tuple(patterns)


def has_index(cond: Cond) -> bool:
    return isinstance(cond, IndexCond) or any(isinstance(part, IndexCond)
                                              for part in (cond.parts or ()))


def any_with_indexes(conds: Sequence[Cond], written: str) -> Cond:
    """`or` over conditions that may select indexes. Index selections merge with each
    other; mixed with anything else they cannot be expressed."""
    conds = list(conds)
    if len(conds) > 1 and all(isinstance(cond, IndexCond) for cond in conds):
        return IndexCond([pattern for cond in conds for pattern in cond.patterns])
    if len(conds) > 1 and any(has_index(cond) for cond in conds):
        raise Unsupported(
            "`%s` inside `or` together with other terms" % written,
            "Name the indexes once with `_index=(a b)` and tell the data apart by `_type`.")
    return any_of(conds)


def negate_checked(cond: Cond, written: str) -> Cond:
    if has_index(cond):
        raise Unsupported("`not %s`" % written,
                          "Name the indexes to search instead: `_index=(a b)`.")
    return negate(cond)


def split_indexes(cond: Cond) -> Tuple[Cond, List[str]]:
    """The condition without its index selections, and the index patterns."""
    patterns: List[str] = []
    rest: List[Cond] = []
    for part in (cond.parts or (cond,)):
        if isinstance(part, IndexCond):
            patterns.extend(p for p in part.patterns if p not in patterns)
        else:
            rest.append(part)
    return all_of(rest), patterns


def known_source(name: str) -> bool:
    """True when `name` is a source type this build knows. A convenience for warnings."""
    try:
        from ..sources import get_source
        return get_source(name) is not None
    except Exception:  # never a reason to fail a translation
        return False

# --------------------------------------------------------------------------- node helpers


def and_nodes(nodes: Sequence[Any]) -> Any:
    out: List[Any] = []
    for node in nodes:
        for child in (node.children if isinstance(node, ast.And) else (node,)):
            if isinstance(child, ast.MatchAll) or child in out:
                continue
            out.append(child)
    if not out:
        return ast.MatchAll()
    return out[0] if len(out) == 1 else ast.And(tuple(out))


def or_nodes(nodes: Sequence[Any]) -> Any:
    out: List[Any] = []
    for node in nodes:
        for child in (node.children if isinstance(node, ast.Or) and node.children else (node,)):
            if isinstance(child, ast.MatchAll):
                return ast.MatchAll()
            if child not in out:
                out.append(child)
    if not out:
        return ast.Or(())
    return out[0] if len(out) == 1 else ast.Or(tuple(out))


def _not_node(node: Any) -> Any:
    return node.child if isinstance(node, ast.Not) else ast.Not(node)


def _chain(op: str, exprs: Sequence[Any]) -> Any:
    if any(expr is None for expr in exprs):
        return None
    out = exprs[0]
    for expr in exprs[1:]:
        out = ast.Binary(op, out, expr)
    return out


def _notes(conds: Sequence[Cond], attribute: str = "notes") -> Tuple[str, ...]:
    out: List[str] = []
    for cond in conds:
        for note in getattr(cond, attribute):
            if note not in out:
                out.append(note)
    return tuple(out)


def all_of(conds: Sequence[Cond]) -> Cond:
    flat: List[Cond] = []
    for cond in conds:
        flat.extend(cond.parts if cond.parts else (cond,))
    flat = [cond for cond in flat if cond is not TRUE]
    if not flat:
        return TRUE
    if len(flat) == 1:
        return flat[0]
    return Cond(and_nodes([c.flt for c in flat]), all(c.exact for c in flat),
                _chain("and", [c.expr for c in flat]), tuple(flat), _notes(flat),
                _notes(flat, "where_notes"))


def any_of(conds: Sequence[Cond]) -> Cond:
    conds = list(conds)
    if not conds:
        return FALSE
    if len(conds) == 1:
        return conds[0]
    return Cond(or_nodes([c.flt for c in conds]), all(c.exact for c in conds),
                _chain("or", [c.expr for c in conds]), None, _notes(conds),
                _notes(conds, "where_notes"))


def negate(cond: Cond) -> Cond:
    expr = None
    if cond.expr is not None:
        expr = (cond.expr.operand if isinstance(cond.expr, ast.Unary) and cond.expr.op == "not"
                else ast.Unary("not", cond.expr))
    if cond.exact:
        return Cond(_not_node(cond.flt), True, expr, None, cond.notes, cond.where_notes)
    return Cond(ast.MatchAll(), False, expr, None, cond.notes, cond.where_notes)


def raw(node: Any, expr: Any = None, notes: Tuple[str, ...] = ()) -> Cond:
    """A filter node that is already exact, with an optional expression form."""
    return Cond(node, True, expr, None, notes)


# --------------------------------------------------------------------------- small helpers


def _column(field: str) -> ast.Col:
    if "*" in field:
        raise Unsupported(
            "the field wildcard `%s` cannot be used in a comparison that needs a `where` "
            "stage" % field, "Name the field, or compare with `:`.")
    return ast.Col(field)


def _lower(field: str) -> ast.Call:
    return ast.Call("lower", (_column(field),))


def caseless(text: str) -> bool:
    """True when the text has no letter with an upper and a lower form."""
    return text.lower() == text.upper()


def _canonical_number(text: str) -> bool:
    number = parse_number(text)
    return number is not None and leaf_to_str(number) == text


def _plain_filter_value(text: str) -> bool:
    """Can `f="text"` stand for "the string form of a leaf equals text"? Not when the
    matcher would read the text as a network or as a differently written number."""
    if parse_network(text) is not None:
        return False
    return parse_number(text) is None or _canonical_number(text)


def _glob_ok(text: str) -> bool:
    """Can `text` be written as an unquoted glob after `=`?"""
    return (bool(_BARE_SAFE.match(text)) and not text.startswith("=") and "}}" not in text
            and text.strip("*") != "" and parse_network(text) is None)


def literal_parts(text: str) -> List[Part]:
    return [text] if text else []


def has_wildcard(parts: Sequence[Part]) -> bool:
    return any(not isinstance(part, str) for part in parts)


def plain_text(parts: Sequence[Part]) -> str:
    """The pattern as text, wildcards written as `*` and `?`, a character set as its
    first character."""
    return "".join(part if isinstance(part, str) else
                   part.chars[:1] if isinstance(part, OneOf) else part.char for part in parts)


def _is_break(part: Any) -> bool:
    """True for a character set holding only punctuation: a word cannot run across it."""
    return isinstance(part, OneOf) and not any(_TOKEN.match(char) for char in part.chars)


def _normalise(parts: Sequence[Part]) -> List[Part]:
    out: List[Part] = []
    for part in parts:
        if isinstance(part, str):
            if not part:
                continue
            if out and isinstance(out[-1], str):
                out[-1] = out[-1] + part
                continue
        elif part is MANY and out and out[-1] is MANY:
            continue
        out.append(part)
    return out


def _safe_phrase(text: str, left_anchored: bool, right_anchored: bool) -> Optional[str]:
    """The longest run of whole words in `text` that must appear as whole words in any
    value containing `text`. A word at an edge that is not anchored may be a piece of a
    longer word, so it is left out."""
    spans = [(m.start(), m.end()) for m in _TOKEN.finditer(text)]
    best: Optional[Tuple[int, int]] = None
    run: Optional[Tuple[int, int]] = None
    for start, end in spans:
        whole = ((start > 0 or left_anchored) and (end < len(text) or right_anchored)
                 and len(text[start:end].encode("utf-8")) <= _MAX_PREFILTER_TOKEN_BYTES)
        if not whole:
            run = None
            continue
        run = (run[0], end) if run is not None else (start, end)
        if best is None or run[1] - run[0] > best[1] - best[0]:
            best = run
    return text[best[0]:best[1]] if best is not None else None


def _prefilter(field: str, parts: Sequence[Part]) -> Any:
    """A `:` filter that every value matching the pattern also matches."""
    nodes = []
    last = len(parts) - 1
    for index, part in enumerate(parts):
        if isinstance(part, str):
            phrase = _safe_phrase(part, index == 0 or _is_break(parts[index - 1]),
                                  index == last or _is_break(parts[index + 1]))
            if phrase:
                nodes.append(ast.Term(field, ":", ast.Value(phrase, True)))
    return and_nodes(nodes) if nodes else ast.Exists(field)


def _regex_escape(text: str) -> str:
    return _REGEX_SPECIAL.sub(r"\\\1", text).replace("\n", "\\n").replace("\r", "\\r") \
        .replace("\t", "\\t")


def _pattern_regex(parts: Sequence[Part]) -> str:
    out = ["^"]
    for part in parts:
        if isinstance(part, str):
            out.append(_regex_escape(part))
        elif isinstance(part, OneOf):
            out.append("[%s]" % "".join(
                "\\" + char if char in "\\]^-" else char for char in part.chars))
        else:
            out.append(".*" if part is MANY else ".")
    out.append("$")
    return "".join(out)


def _text_equals(field: str, text: str) -> Any:
    left: Any = _column(field)
    if parse_number(text) is not None or parse_network(text) is not None:
        left = ast.Call("tostring", (left,))
    return ast.Binary("==", left, ast.Lit(text))


# --------------------------------------------------------------------------- atoms


def exists(field: str, wanted: bool = True) -> Cond:
    expr = None if "*" in field else ast.Unary("not", ast.Call("isnull", (ast.Col(field),)))
    cond = Cond(ast.Exists(field), True, expr)
    return cond if wanted else negate(cond)


def source_type(name: str) -> Cond:
    """`_type=name`, compared exactly; a `*` in the name is a wildcard."""
    plain = _glob_ok(name) and "?" not in name and (
        "*" in name or _plain_filter_value(name))
    value = ast.Value(name, not plain)
    if "*" in name and plain:
        expr = pattern_expr(ast.Col("_type"), [part or MANY for part in _star_split(name)])
    else:
        expr = ast.Binary("==", ast.Col("_type"), ast.Lit(name))
    return Cond(ast.Term("_type", "=", value), True, expr)


def _star_split(text: str) -> List[str]:
    """`a*b` as ["a", "", "b"]: the empty string marks a wildcard."""
    out: List[str] = []
    for index, piece in enumerate(text.split("*")):
        if index:
            out.append("")
        if piece:
            out.append(piece)
    return out


def equals_number(field: str, number: Union[int, float]) -> Cond:
    expr = None if "*" in field else ast.Binary("==", ast.Col(field), ast.Lit(number))
    return Cond(ast.Term(field, "=", ast.Value(leaf_to_str(number))), True, expr)


def equals_bool(field: str, value: bool) -> Cond:
    text = "true" if value else "false"
    expr = None if "*" in field else ast.Binary("==", ast.Call("lower", (ast.Col(field),)),
                                                ast.Lit(text))
    # A boolean leaf has the string form `true`; text such as `True` needs the expression.
    return Cond(ast.Term(field, ":", ast.Value(text, True)), False, expr)


def string_match(field: str, parts: Sequence[Part], cased: bool = False) -> Cond:
    """A whole-value match of `field` against a pattern of literals and wildcards.
    `cased=False` ignores case, as Sigma, SPL and the competitor's `=` do."""
    parts = _normalise(parts)
    if not parts:
        expr = None if "*" in field else ast.Binary("==", ast.Col(field), ast.Lit(""))
        return Cond(ast.Term(field, "=", ast.Value("", True)), True, expr)
    if parts == [MANY]:
        return exists(field)
    literals = [part for part in parts if isinstance(part, str)]
    sensitive = cased or all(caseless(text) for text in literals)
    wild = has_wildcard(parts)
    glob_text = plain_text(parts)
    # A literal `*` or `?` cannot be written in a glob, which has no escape.
    glob_exact = (sensitive and wild and _glob_ok(glob_text)
                  and not any(isinstance(part, OneOf) for part in parts)
                  and not any("*" in text or "?" in text for text in literals))

    if not wild:
        text = literals[0]
        if sensitive:
            if _plain_filter_value(text):
                expr = None if "*" in field else _text_equals(field, text)
                return Cond(ast.Term(field, "=", ast.Value(text, True)), True, expr)
            return Cond(ast.Exists(field), False, _text_equals(field, text))
        return Cond(_prefilter(field, parts), False,
                    ast.Binary("==", _lower(field), ast.Lit(text.lower())))

    if glob_exact:
        expr = None if "*" in field else _shape_expr(field, parts, True)
        return Cond(ast.Term(field, "=", ast.Value(glob_text, False)), True, expr)
    return Cond(_prefilter(field, parts), False, _shape_expr(field, parts, sensitive))


def _shape_expr(field: str, parts: Sequence[Part], sensitive: bool) -> Any:
    """The expression for a pattern with wildcards: contains, startswith, endswith when it
    has that shape, a regular expression otherwise."""
    subject: Any = _column(field) if sensitive else _lower(field)

    def lit(text: str) -> ast.Lit:
        return ast.Lit(text if sensitive else text.lower())

    if len(parts) == 3 and parts[0] is MANY and parts[2] is MANY and isinstance(parts[1], str):
        return ast.Call("contains", (subject, lit(parts[1])))
    if len(parts) == 2 and parts[1] is MANY and isinstance(parts[0], str):
        return ast.Call("startswith", (subject, lit(parts[0])))
    if len(parts) == 2 and parts[0] is MANY and isinstance(parts[1], str):
        return ast.Call("endswith", (subject, lit(parts[1])))
    return ast.Call("match", (_column(field),
                              ast.Regex(_pattern_regex(parts), "s" if sensitive else "is")))


def match_values(field: str, patterns: Sequence[Sequence[Part]], cased: bool = False,
                 require_all: bool = False) -> Cond:
    """Several patterns for one field, linked by `or` (or `and` with `require_all`).
    Plain values that need a case-insensitive comparison share one `in(lower(f), ...)`."""
    patterns = [_normalise(parts) for parts in patterns]
    if require_all or len(patterns) < 2:
        conds = [string_match(field, parts, cased) for parts in patterns]
        return all_of(conds) if require_all else any_of(conds)
    folded: List[str] = []
    conds = []
    slot: Optional[int] = None
    for parts in patterns:
        plain = len(parts) == 1 and isinstance(parts[0], str)
        if plain and not cased and not caseless(parts[0]):  # type: ignore[arg-type]
            if slot is None:
                slot = len(conds)
                conds.append(None)
            folded.append(parts[0])  # type: ignore[arg-type]
        else:
            conds.append(string_match(field, parts, cased))
    if slot is not None:
        if len(folded) == 1:
            conds[slot] = string_match(field, [folded[0]], cased)
        else:
            lowered: List[str] = []
            for text in folded:
                if text.lower() not in lowered:
                    lowered.append(text.lower())
            conds[slot] = Cond(
                or_nodes([_prefilter(field, [text]) for text in folded]), False,
                ast.Call("in", (_lower(field),) + tuple(ast.Lit(text) for text in lowered)))
    return any_of(conds)


def regex_match(field: str, pattern: str, flags: str = "") -> Cond:
    """An unanchored regular expression search, case-sensitive unless `flags` has `i`."""
    for mark, name in (("\\p{", "\\p{...}"), ("\\P{", "\\P{...}"), ("[[:", "POSIX classes"),
                       ("(?>", "atomic groups"), ("\\h", "\\h"), ("\\R", "\\R"),
                       ("\\K", "\\K")):
        if mark in pattern:
            raise Unsupported(
                "the regular expression %r uses %s, which Trailgrep's regular expressions "
                "do not have" % (pattern, name))
    try:
        bits = 0
        for flag in flags:
            bits |= {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL}[flag]
        re.compile(pattern, bits)
    except (re.error, KeyError, RecursionError, OverflowError) as err:
        raise Unsupported("the regular expression %r does not compile here: %s" % (pattern, err))
    ordered = "".join(flag for flag in "imsx" if flag in flags)
    return Cond(ast.Exists(field), False,
                ast.Call("match", (_column(field), ast.Regex(pattern, ordered))))


def cidr_match(field: str, network: str) -> Cond:
    try:
        ipaddress.ip_network(network.strip(), strict=False)
    except ValueError:
        raise Unsupported("%r is not a network in CIDR form" % (network,))
    network = network.strip()
    expr = None if "*" in field else ast.Call("cidrmatch", (ast.Lit(network), ast.Col(field)))
    return Cond(ast.Term(field, "=", ast.Value(network)), True, expr)


def number_compare(field: str, op: str, number: Union[int, float]) -> Cond:
    """`field op number` as numbers. The filter comparison reads text values as text, so
    the decision is made by `tonumber()` in the `where` stage."""
    if op not in (">", ">=", "<", "<="):
        raise ValueError("not a comparison: %r" % (op,))
    return Cond(ast.Exists(field), False,
                ast.Binary(op, ast.Call("tonumber", (_column(field),)), ast.Lit(number)))


def field_compare(field: str, other: str, shape: str = "equals", cased: bool = False) -> Cond:
    """Compare two fields of the same event. shape: equals, contains, startswith, endswith."""
    left: Any = _column(field) if cased else _lower(field)
    right: Any = _column(other) if cased else _lower(other)
    if shape == "equals":
        expr: Any = ast.Binary("==", left, right)
    elif shape in ("contains", "startswith", "endswith"):
        expr = ast.Call(shape, (left, right))
    else:
        raise ValueError("unknown shape %r" % (shape,))
    return Cond(and_nodes([ast.Exists(field), ast.Exists(other)]), False, expr)


KEYWORD_NOTE = ("Keywords are matched on words anywhere in the event: punctuation between "
                "words is ignored, and a run of more than 255 letters and digits is not "
                "searchable.")
KEYWORD_WILDCARD_NOTE = ("A `*` inside a keyword was read as a break: each side must appear "
                         "in the event, not necessarily in the same value or in that order.")
KEYWORD_WHERE_NOTE = ("Inside the `where` stage a keyword is searched in every field, "
                      "including `_file` and the other fields Trailgrep adds.")


def keyword(parts: Sequence[Part]) -> Cond:
    """A value searched in every field. There is no expression form."""
    parts = _normalise(parts)
    pieces: List[List[Part]] = [[]]
    for part in parts:
        if part is MANY:
            pieces.append([])
        else:
            pieces[-1].append(part)
    pieces = [piece for piece in pieces if piece]
    nodes = []
    for piece in pieces:
        text = "".join(
            part.replace("*", " ").replace("?", " ") if isinstance(part, str)
            else " " if isinstance(part, OneOf) else "?" for part in piece)
        if not _TOKEN.search(text.replace("?", " ")) and "?" not in text:
            continue
        open_left = text[:1] == "?" or bool(_TOKEN.match(text[:1]))
        open_right = text[-1:] == "?" or bool(_TOKEN.match(text[-1:]))
        if not _TOKEN.search(text):
            continue
        if not open_left and not open_right and "?" not in text:
            nodes.append(ast.Term(None, ":", ast.Value(text.strip(), True)))
        else:
            pattern = ("*" if open_left else "") + text.strip() + ("*" if open_right else "")
            nodes.append(ast.Term(None, ":", ast.Value(pattern, False)))
    if not nodes:
        raise Unsupported("the keyword %r has no letter or digit to search for"
                          % plain_text(parts))
    notes = (KEYWORD_NOTE,) + ((KEYWORD_WILDCARD_NOTE,) if len(pieces) > 1 else ())
    # In an expression a filter term needs a field; `**` is "any field".
    expr = _chain("and", [ast.Match(ast.Term("**", ":", node.value)) for node in nodes])
    return Cond(and_nodes(nodes), True, expr, None, notes, (KEYWORD_WHERE_NOTE,))


def pattern_expr(subject: Any, parts: Sequence[Part]) -> Any:
    """A case-sensitive whole-value match of an expression against a pattern."""
    parts = _normalise(parts)
    if not has_wildcard(parts):
        return ast.Binary("==", subject, ast.Lit(plain_text(parts)))
    if parts == [MANY]:
        return ast.Unary("not", ast.Call("isnull", (subject,)))
    if len(parts) == 3 and parts[0] is MANY and parts[2] is MANY and isinstance(parts[1], str):
        return ast.Call("contains", (subject, ast.Lit(parts[1])))
    if len(parts) == 2 and parts[1] is MANY and isinstance(parts[0], str):
        return ast.Call("startswith", (subject, ast.Lit(parts[0])))
    if len(parts) == 2 and parts[0] is MANY and isinstance(parts[1], str):
        return ast.Call("endswith", (subject, ast.Lit(parts[1])))
    return ast.Call("match", (subject, ast.Regex(_pattern_regex(parts), "s")))


# --------------------------------------------------------------------------- aggregates


def _percent_text(value: float) -> str:
    return "%d" % value if value == int(value) else repr(float(value))


def aggregate(func: str, field: Optional[str] = None, percent: Optional[float] = None,
              alias: Optional[str] = None, extra: Sequence[str] = (), expr: Any = None,
              taken: Optional[List[str]] = None) -> ast.Agg:
    """One aggregate with the column name the Trailgrep parser would give it when `alias`
    is None. `taken` collects the names used in the stage, so that no two are the same."""
    used = taken if taken is not None else []
    if alias is None:
        label = "p" + _percent_text(percent) if func == "percentile" else func
        if expr is not None:
            alias = label + "_expr"
            number = 2
            while alias in used:
                alias = "%s_expr%d" % (label, number)
                number += 1
        elif field is None:
            alias = label
        else:
            alias = "_".join((label, field) + tuple(extra))
    if alias in used:
        raise Unsupported("two aggregates would both be named `%s`" % alias,
                          "Name one of them with `as`.")
    used.append(alias)
    return ast.Agg(func, None if expr is not None else field, percent, alias,
                   tuple(extra), expr)


# --------------------------------------------------------------------------- assembling


def finish(cond: Cond, lead: Sequence[Any] = (), stages: Sequence[Any] = (),
           indexes: Sequence[str] = (), notes: Optional[List[str]] = None) -> ast.Query:
    """Make a query: `lead` filter nodes, then the condition, then `stages`.

    Raises Unsupported when a part needs a `where` stage but has no expression form.
    """
    filters: List[Any] = list(lead)
    checks: List[Any] = []
    for part in (cond.parts if cond.parts else (cond,)):
        if part.exact:
            filters.append(part.flt)
            continue
        if part.expr is None:
            raise Unsupported(
                "a term that only the filter can express (a field wildcard or a subquery) is "
                "combined by `or` or `not` with a comparison that needs a `where` stage",
                "Name the field, or split the query in two.")
        filters.append(part.flt)
        checks.append(part.expr)
        if notes is not None:
            for note in part.where_notes:
                if note not in notes:
                    notes.append(note)
    if notes is not None:
        for note in cond.notes:
            if note not in notes:
                notes.append(note)
        if checks and MULTI_VALUE_NOTE not in notes:
            notes.append(MULTI_VALUE_NOTE)
    out_stages: Tuple[Any, ...] = tuple(stages)
    if checks:
        out_stages = (ast.Where(_chain("and", checks)),) + out_stages
    return ast.Query(and_nodes(filters), out_stages, tuple(indexes))


def _leaf_text(node: Any) -> str:
    return format_query(ast.Query(node))


def _group_text(node: ast.Or) -> Optional[str]:
    """`f=(a b c)` for an `or` of terms on one field with one operator, when that reads
    back as the same node."""
    first = node.children[0]
    if not isinstance(first, ast.Term) or first.field is None or first.op not in (":", "="):
        return None
    values = []
    lead = _leaf_text(ast.Exists(first.field))[:-2] + first.op
    for child in node.children:
        if (not isinstance(child, ast.Term) or child.field != first.field
                or child.op != first.op):
            return None
        text = _leaf_text(child)
        if not text.startswith(lead):
            return None
        values.append(text[len(lead):])
    text = "%s(%s)" % (lead, " ".join(values))
    try:
        return text if parse(text).filter == node else None
    except QueryError:
        return None


_TOP, _IN_OR, _IN_AND, _IN_NOT = 0, 1, 2, 3


def _pretty(node: Any, level: int = _TOP) -> str:
    if isinstance(node, ast.And) and node.children:
        text = " ".join(_pretty(child, _IN_AND) for child in node.children)
        return "(%s)" % text if level >= _IN_AND else text
    if isinstance(node, ast.Or) and len(node.children) > 1:
        grouped = _group_text(node)
        if grouped is not None:
            return grouped
        text = " or ".join(_pretty(child, _IN_OR) for child in node.children)
        return "(%s)" % text if level >= _IN_OR else text
    if isinstance(node, ast.Not):
        return "not " + _pretty(node.child, _IN_NOT)
    return _leaf_text(node)


def render(query: ast.Query, multiline: bool = True) -> str:
    """Query text for `query`. Lists of values on one field are written as a group and
    each stage starts a new line; if that does not read back as the same query, the
    canonical one-line text from `format_query` is returned instead."""
    canonical = format_query(query)
    try:
        expected = parse(canonical)
        head = format_query(ast.Query(ast.MatchAll(), (), query.indexes)) if query.indexes else ""
        body = "" if isinstance(query.filter, ast.MatchAll) else _pretty(
            query.filter, _IN_OR if head else _TOP)
        lets = format_query(ast.Query(ast.MatchAll(), (), (), query.lets))[:-1].rstrip() \
            if query.lets else ""
        first = " ".join(part for part in (head, body) if part) or "*"
        lines = ([lets] if lets else []) + [first]
        for stage in query.stages:
            lines.append("| " + format_query(ast.Query(ast.MatchAll(), (stage,)))[4:])
        text = ("\n" if multiline else " ").join(lines)
        if parse(text) == expected:
            return text
    except (QueryError, TypeError, IndexError):
        pass
    return canonical
