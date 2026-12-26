"""A small filter matcher for the mock backend. Standard library only, Python 3.9.

It implements enough of docs/spec/query-language.md sections 1 and 2 for demos: bare
terms, `field:value`, `field=value`, `!=`, comparisons, `field:*`, groups, wildcards,
IPv4 and IPv6 networks, `and`, `or`, `not` and parentheses. It is not the product's query
engine (that is `trailgrep.query`); `let` bindings, subqueries and `in` are refused with a
clear error and a position, the same error shape the real API returns.
"""

import ipaddress
import re
from typing import Any, Callable, Dict, List, Optional, Tuple  # noqa: F401 (used in type comments)

RESERVED_NO_BARE = ("_time", "_id", "_file", "_ingest_time")
OPS = (">=", "<=", "!=", ":", "=", ">", "<")
BARE_PREFIXES = ("arn:", "urn:", "http://", "https://", "s3://")
FIELD_RE = re.compile(r"[@%]?[A-Za-z_*][A-Za-z0-9_\-*]*(?:\.[A-Za-z_*@%][A-Za-z0-9_\-*]*)*")
TOKEN_RE = re.compile(r"[^\W_]+", re.UNICODE)

Flat = Dict[str, List[Any]]


class QueryError(Exception):
    """A query the matcher cannot read. `position` is a character offset or None."""

    def __init__(self, message, position=None):
        # type: (str, Optional[int]) -> None
        Exception.__init__(self, message)
        self.message = message
        self.position = position


def tokenize(text):
    # type: (str) -> List[str]
    """Lowercase runs of letters and digits; everything else is a boundary."""
    return TOKEN_RE.findall(str(text).lower())


def leaf_text(leaf):
    # type: (Any) -> str
    if isinstance(leaf, bool):
        return "true" if leaf else "false"
    if isinstance(leaf, float) and leaf == int(leaf):
        return repr(leaf)
    return str(leaf)


def flatten(event):
    # type: (Dict[str, Any]) -> Flat
    """event-model.md section 2: dotted paths, arrays add no segment, no null leaves."""
    out = {}  # type: Flat

    def walk(value, path):
        # type: (Any, str) -> None
        if value is None:
            return
        if isinstance(value, dict):
            for key, child in value.items():
                if not path and key == "_all":
                    continue
                walk(child, path + "." + key if path else key)
        elif isinstance(value, list):
            for child in value:
                walk(child, path)
        elif path:
            out.setdefault(path, []).append(value)

    walk(event, "")
    return out


# --- lexer -----------------------------------------------------------------------

def _lex(text):
    # type: (str) -> List[Tuple[str, str, int, bool]]
    """Tokens: (kind, text, position, quoted). Kinds: word, lparen, rparen."""
    out = []  # type: List[Tuple[str, str, int, bool]]
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
        elif ch == "(":
            out.append(("lparen", ch, i, False))
            i += 1
        elif ch == ")":
            out.append(("rparen", ch, i, False))
            i += 1
        elif ch == ",":
            i += 1  # commas are allowed between group values
        elif ch in "\"'":
            j = i + 1
            buf = []
            closed = False
            while j < n:
                if text[j] == "\\" and j + 1 < n:
                    nxt = text[j + 1]
                    buf.append({"n": "\n", "t": "\t", "r": "\r"}.get(nxt, nxt))
                    j += 2
                    continue
                if text[j] == ch:
                    closed = True
                    break
                buf.append(text[j])
                j += 1
            if not closed:
                raise QueryError("This quote is never closed. Add a matching %s." % ch, i)
            out.append(("word", "".join(buf), i, True))
            i = j + 1
        elif ch == "|":
            raise QueryError("A pipe starts a stage; it cannot appear inside the filter here.", i)
        elif text.startswith("{{", i) or ch in "$;":
            raise QueryError("The demo backend does not run let bindings, sets or subqueries. Connect a real API server for those.", i)
        else:
            j = i
            while j < n and not text[j].isspace() and text[j] not in "()|\"'":
                j += 1
            out.append(("word", text[i:j], i, False))
            i = j
    return out


# --- parser ----------------------------------------------------------------------
# AST nodes are tuples: ("all",) ("and", [..]) ("or", [..]) ("not", node)
# ("term", field or None, op, value, quoted, position) ("exists", field)

class _Parser(object):
    def __init__(self, tokens, end):
        # type: (List[Tuple[str, str, int, bool]], int) -> None
        self.tokens = tokens
        self.i = 0
        self.end = end

    def peek(self):
        return self.tokens[self.i] if self.i < len(self.tokens) else None

    def take(self):
        tok = self.tokens[self.i]
        self.i += 1
        return tok

    def is_word(self, tok, value):
        return tok is not None and tok[0] == "word" and not tok[3] and tok[1].lower() == value

    def parse(self):
        if not self.tokens:
            return ("all",)
        node = self.or_expr()
        tok = self.peek()
        if tok is not None:
            raise QueryError("Unexpected %s here." % ("closing parenthesis" if tok[0] == "rparen" else repr(tok[1])), tok[2])
        return node

    def or_expr(self):
        parts = [self.and_expr()]
        while self.is_word(self.peek(), "or"):
            op = self.take()
            if self.peek() is None or self.peek()[0] == "rparen":
                raise QueryError("'or' needs something after it.", op[2])
            parts.append(self.and_expr())
        return parts[0] if len(parts) == 1 else ("or", parts)

    def and_expr(self):
        parts = [self.not_expr()]
        while True:
            tok = self.peek()
            if tok is None or tok[0] == "rparen" or self.is_word(tok, "or"):
                break
            if self.is_word(tok, "and"):
                op = self.take()
                nxt = self.peek()
                if nxt is None or nxt[0] == "rparen":
                    raise QueryError("'and' needs something after it.", op[2])
            parts.append(self.not_expr())
        return parts[0] if len(parts) == 1 else ("and", parts)

    def not_expr(self):
        tok = self.peek()
        if self.is_word(tok, "not"):
            op = self.take()
            if self.peek() is None:
                raise QueryError("'not' needs something after it.", op[2])
            return ("not", self.not_expr())
        return self.primary()

    def primary(self):
        tok = self.peek()
        if tok is None:
            raise QueryError("The filter ends where a term was expected.", self.end)
        if tok[0] == "lparen":
            open_tok = self.take()
            if self.peek() is not None and self.peek()[0] == "rparen":
                raise QueryError("Empty parentheses. Put a term inside or remove them.", open_tok[2])
            node = self.or_expr()
            close = self.peek()
            if close is None or close[0] != "rparen":
                raise QueryError("This parenthesis is never closed.", open_tok[2])
            self.take()
            return node
        if tok[0] == "rparen":
            raise QueryError("Unexpected closing parenthesis.", tok[2])
        return self.term()

    def term(self):
        kind, text, pos, quoted = self.take()
        if quoted:
            return self.bare(text, True, pos)
        lower = text.lower()
        if lower == "in":
            raise QueryError("The demo backend does not run 'in' with sets. Connect a real API server for that.", pos)
        if text == "*":
            return ("all",)
        if lower.startswith(BARE_PREFIXES):
            return self.bare(text, False, pos)
        m = FIELD_RE.match(text)
        if m:
            rest = text[m.end():]
            for op in OPS:
                if rest.startswith(op):
                    return self.field_term(m.group(0), op, rest[len(op):], pos, pos + m.end() + len(op))
            if rest == "":
                # "status >= 400": the operator may stand alone as the next word.
                nxt = self.peek()
                if nxt is not None and nxt[0] == "word" and not nxt[3]:
                    for op in OPS:
                        if op != ":" and nxt[1].startswith(op):
                            self.take()
                            return self.field_term(text, op, nxt[1][len(op):], pos, nxt[2] + len(op))
        if ":" in text or "=" in text:
            raise QueryError("'%s' is not a field term. Quote it to search for the text, or write field:value." % text, pos)
        return self.bare(text, False, pos)

    def bare(self, text, quoted, pos):
        if not tokenize(text):
            raise QueryError("'%s' has no letters or digits to search for. Use field=value for punctuation." % text, pos)
        return ("term", None, ":", text, quoted, pos)

    def field_term(self, field, op, value, pos, value_pos):
        field = _canonical_field(field)
        if value == "":
            nxt = self.peek()
            if nxt is not None and nxt[0] == "lparen" and nxt[2] == value_pos:
                if op not in (":", "="):
                    raise QueryError("A group of values works with ':' and '=' only.", nxt[2])
                self.take()
                values = []
                while self.peek() is not None and self.peek()[0] == "word":
                    values.append(self.take())
                close = self.peek()
                if close is None or close[0] != "rparen":
                    raise QueryError("This group of values is never closed.", nxt[2])
                self.take()
                if not values:
                    raise QueryError("This group has no values.", nxt[2])
                return ("or", [self.one(field, op, v[1], v[3], v[2]) for v in values])
            if nxt is not None and nxt[0] == "word" and (nxt[3] or nxt[2] == value_pos or op != ":" or nxt[2] > value_pos):
                # field="quoted value", "field: value" and "field >= value"
                tok = self.take()
                return self.one(field, op, tok[1], tok[3], tok[2])
            raise QueryError("'%s%s' needs a value after the operator." % (field, op), value_pos)
        return self.one(field, op, value, False, value_pos)

    def one(self, field, op, value, quoted, pos):
        if op == "!=":
            return ("not", ("term", field, "=", value, quoted, pos))
        if op == ":" and value == "*" and not quoted:
            return ("exists", field)
        if op == ":" and not tokenize(value):
            raise QueryError("'%s' has no letters or digits to search for. Use %s=%s for an exact match." % (value, field, value), pos)
        return ("term", field, op, value, quoted, pos)


def _canonical_field(field):
    # type: (str) -> str
    if field == "@index":
        return "_index"
    if field == "%ingest.source_type":
        return "_type"
    return field


def parse_filter(text):
    # type: (str) -> Any
    """Parse a filter (no stages). Raises QueryError with a position."""
    m = re.match(r"\s*let\s", text)
    if m:
        raise QueryError("The demo backend does not run let bindings, sets or subqueries. Connect a real API server for those.", m.end() - 4)
    return _Parser(_lex(text), len(text)).parse()


# --- matching --------------------------------------------------------------------

def _glob_to_regex(pattern, case_sensitive):
    # type: (str, bool) -> Any
    parts = []
    for ch in pattern:
        if ch == "*":
            parts.append(".*")
        elif ch == "?":
            parts.append(".")
        else:
            parts.append(re.escape(ch))
    return re.compile("^" + "".join(parts) + "$", 0 if case_sensitive else re.IGNORECASE | re.DOTALL)


def _field_paths(flat, field):
    # type: (Flat, str) -> List[str]
    """Paths that a field name (possibly a glob with * or **) refers to."""
    if "*" not in field:
        return [field] if field in flat else []
    regex = re.compile("^" + re.escape(field).replace(r"\*\*", ".*").replace(r"\*", r"[^.]*") + "$")
    return [path for path in flat if regex.match(path)]


def _phrase_matcher(value, quoted):
    # type: (str, bool) -> Callable[[Any], bool]
    """True when the value's tokens appear consecutively, in order, in one leaf."""
    wild = (not quoted) and ("*" in value or "?" in value)
    if wild:
        raw = [p for p in re.split(r"[^\w*?]|_", value.lower()) if p]
        patterns = [_glob_to_regex(p, False) for p in raw]
        only_star = [p == "*" for p in raw]

        def match_wild(leaf):
            tokens = tokenize(leaf_text(leaf))
            n = len(patterns)
            for start in range(0, len(tokens) - n + 1):
                if all(only_star[k] or patterns[k].match(tokens[start + k]) for k in range(n)):
                    return True
            return False
        return match_wild
    want = tokenize(value)

    def match(leaf):
        tokens = tokenize(leaf_text(leaf))
        n = len(want)
        if n == 0:
            return False
        for start in range(0, len(tokens) - n + 1):
            if tokens[start:start + n] == want:
                return True
        return False
    return match


def _number(text):
    # type: (Any) -> Optional[float]
    if isinstance(text, bool):
        return None
    if isinstance(text, (int, float)):
        return float(text)
    try:
        return float(str(text))
    except ValueError:
        return None


def _network(value):
    # type: (str) -> Any
    if "/" not in value:
        return None
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


def _leaf_test(op, value, quoted):
    # type: (str, str, bool) -> Callable[[Any], bool]
    net = None if quoted else _network(value)
    if net is not None and op in (":", "="):
        def in_net(leaf):
            try:
                return ipaddress.ip_address(leaf_text(leaf)) in net
            except ValueError:
                return False
        return in_net
    if op == ":":
        return _phrase_matcher(value, quoted)
    if op == "=":
        if not quoted and ("*" in value or "?" in value):
            regex = _glob_to_regex(value, True)
            return lambda leaf: bool(regex.match(leaf_text(leaf)))
        num = None if quoted else _number(value)

        def equal(leaf):
            if num is not None and isinstance(leaf, (int, float)) and not isinstance(leaf, bool):
                return float(leaf) == num
            return leaf_text(leaf) == value
        return equal
    num = _number(value)

    def compare(leaf):
        left = _number(leaf) if num is not None else None
        a, b = (left, num) if left is not None else (leaf_text(leaf), value)
        if op == ">":
            return a > b
        if op == ">=":
            return a >= b
        if op == "<":
            return a < b
        return a <= b
    return compare


def compile_node(node):
    # type: (Any) -> Callable[[Flat], bool]
    """Turn an AST into a predicate over a flattened event."""
    kind = node[0]
    if kind == "all":
        return lambda flat: True
    if kind == "and":
        parts = [compile_node(child) for child in node[1]]
        return lambda flat: all(p(flat) for p in parts)
    if kind == "or":
        parts = [compile_node(child) for child in node[1]]
        return lambda flat: any(p(flat) for p in parts)
    if kind == "not":
        inner = compile_node(node[1])
        return lambda flat: not inner(flat)
    if kind == "exists":
        field = node[1]
        return lambda flat: any(flat.get(path) for path in _field_paths(flat, field))
    _, field, op, value, quoted, _pos = node
    test = _leaf_test(op, value, quoted)
    if field is None:
        def bare(flat):
            for path, leaves in flat.items():
                if path in RESERVED_NO_BARE:
                    continue
                for leaf in leaves:
                    if test(leaf):
                        return True
            return False
        return bare

    def field_match(flat):
        for path in _field_paths(flat, field):
            for leaf in flat[path]:
                if test(leaf):
                    return True
        return False
    return field_match


def compile_filter(text):
    # type: (str) -> Callable[[Dict[str, Any]], bool]
    """Filter text -> predicate over a raw event."""
    pred = compile_node(parse_filter(text))
    return lambda event: pred(flatten(event))


def split_stages(text):
    # type: (str) -> Tuple[str, List[Tuple[str, int]]]
    """Split a query at top-level pipes: (filter text, [(stage text, offset), ...]).

    Pipes inside quotes and parentheses do not split.
    """
    parts = []  # type: List[Tuple[str, int]]
    depth = 0
    quote = None  # type: Optional[str]
    start = 0
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif ch == "|" and depth == 0:
            parts.append((text[start:i], start))
            start = i + 1
        i += 1
    parts.append((text[start:], start))
    return parts[0][0], parts[1:]
