"""Values and expressions inside alert templates.

A plain dotted path (`rule.id`, `rows[0].user`) is always looked up here, so lists and
objects keep their shape for loops and filters. Anything else is an expression. When
`trailgrep.query` can parse and evaluate expressions, it does the work; otherwise the small
evaluator in this file handles comparisons, `and`/`or`/`not`, `in` and arithmetic.
"""

import json
import re
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

from .errors import TemplateError


class _Missing(object):
    """The value of a path that does not exist. Renders as an empty string."""

    def __repr__(self) -> str:
        return "MISSING"

    def __bool__(self) -> bool:
        return False


MISSING = _Missing()

Segment = Union[str, int]

_PATH = re.compile(
    r"(?:`[^`]+`|[A-Za-z_@][A-Za-z0-9_@]*(?:-[A-Za-z0-9_@]+)*)"
    r"(?:\.(?:`[^`]+`|[A-Za-z0-9_@]+(?:-[A-Za-z0-9_@]+)*)|\[-?\d+\])*"
)
_PATH_PART = re.compile(r"`([^`]+)`|\[(-?\d+)\]|([A-Za-z0-9_@]+(?:-[A-Za-z0-9_@]+)*)")
_KEYWORDS = {"and", "or", "not", "in", "true", "false", "null", "none"}


def to_text(value: Any) -> str:
    """How a value prints in a template. Missing and null are empty; lists join with ", "."""
    if value is None or value is MISSING:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float):
        return str(int(value)) if value.is_integer() and abs(value) < 1e15 else repr(value)
    if isinstance(value, (list, tuple)):
        return ", ".join(to_text(item) for item in value)
    if isinstance(value, dict):
        return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    return str(value)


def truthy(value: Any) -> bool:
    if value is None or value is MISSING:
        return False
    if isinstance(value, (str, list, tuple, dict)):
        return len(value) > 0
    return bool(value)


def is_path(text: str) -> bool:
    text = text.strip()
    if not text or text.lower() in _KEYWORDS:
        return False
    return _PATH.fullmatch(text) is not None


def parse_path(text: str) -> List[Segment]:
    out = []  # type: List[Segment]
    for quoted, index, name in _PATH_PART.findall(text.strip()):
        if quoted:
            out.append(quoted)
        elif index:
            out.append(int(index))
        else:
            out.append(name)
    return out


def descend(value: Any, segments: Sequence[Segment]) -> Any:
    """Follow `segments` into dicts and lists. Never touches object attributes.

    A dict key may itself contain dots (`group` keys are field paths), so longer joined
    keys are tried after the nested reading. A name applied to a list is applied to every
    element, as flattening does.
    """
    if not segments:
        return value
    if isinstance(value, dict):
        for end in range(1, len(segments) + 1):
            key = ".".join(str(part) for part in segments[:end])
            if key in value:
                found = descend(value[key], segments[end:])
                if found is not MISSING:
                    return found
        return MISSING
    if isinstance(value, (list, tuple)):
        head = segments[0]
        if isinstance(head, int) or (isinstance(head, str) and head.isdigit()):
            index = int(head)
            if -len(value) <= index < len(value):
                return descend(value[index], segments[1:])
            return MISSING
        found_all = []  # type: List[Any]
        for item in value:
            found = descend(item, segments)
            if found is MISSING:
                continue
            if isinstance(found, list):
                found_all.extend(found)
            else:
                found_all.append(found)
        if not found_all:
            return MISSING
        return found_all[0] if len(found_all) == 1 else found_all
    return MISSING


class Scope(object):
    """Names visible to a template: the base context plus loop variables.

    `trusted` lists base names whose values come from the rule or from Trailgrep itself, not
    from events. Only those may supply the host of a link.
    """

    def __init__(self, base: Dict[str, Any], trusted: Sequence[str] = ()):
        self.frames = [base]  # type: List[Dict[str, Any]]
        self.trusted = frozenset(trusted)

    def push(self, frame: Dict[str, Any]) -> None:
        self.frames.append(frame)

    def pop(self) -> None:
        self.frames.pop()

    def lookup(self, segments: Sequence[Segment]) -> Tuple[Any, bool]:
        """Return (value, trusted)."""
        if not segments:
            return MISSING, False
        for depth in range(len(self.frames) - 1, -1, -1):
            found = descend(self.frames[depth], segments)
            if found is not MISSING:
                return found, depth == 0 and str(segments[0]) in self.trusted
        return MISSING, False

    def as_row(self) -> "Row":
        merged = {}  # type: Dict[str, Any]
        for frame in self.frames:
            merged.update(frame)
        return Row(merged)


class Row(dict):
    """The scope as one row for `trailgrep.query.expr.evaluate`.

    It is a normal nested dict (so flattening works) that also answers dotted keys
    directly (so a plain `row.get("a.b")` works).
    """

    def _find(self, key: Any) -> Any:
        if dict.__contains__(self, key):
            return dict.__getitem__(self, key)
        if isinstance(key, str) and is_path(key):
            return descend(dict(self), parse_path(key))
        return MISSING

    def __contains__(self, key: Any) -> bool:
        return self._find(key) is not MISSING

    def __getitem__(self, key: Any) -> Any:
        found = self._find(key)
        if found is MISSING:
            raise KeyError(key)
        return found

    def get(self, key: Any, default: Any = None) -> Any:
        found = self._find(key)
        return default if found is MISSING else found


# --------------------------------------------------------------------------- built-in evaluator

_TOKEN = re.compile(
    r"\s*(?:(?P<num>\d+(?:\.\d+)?)"
    r"|(?P<str>\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*')"
    r"|(?P<path>" + _PATH.pattern + r")"
    r"|(?P<op>==|!=|<=|>=|[=<>+\-*/%(),\[\]]))"
)
_UNESCAPE = re.compile(r"\\(.)")
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r"}


def unquote(literal: str) -> str:
    return _UNESCAPE.sub(lambda m: _ESCAPES.get(m.group(1), m.group(1)), literal[1:-1])


def _tokenize(text: str) -> List[Tuple[str, Any]]:
    tokens = []  # type: List[Tuple[str, Any]]
    position = 0
    while position < len(text):
        if text[position:].strip() == "":
            break
        match = _TOKEN.match(text, position)
        if not match:
            raise TemplateError("unexpected character %r in expression %r"
                                % (text[position:].strip()[:1], text))
        position = match.end()
        if match.group("num") is not None:
            raw = match.group("num")
            tokens.append(("lit", float(raw) if "." in raw else int(raw)))
        elif match.group("str") is not None:
            tokens.append(("lit", unquote(match.group("str"))))
        elif match.group("path") is not None:
            word = match.group("path")
            lowered = word.lower()
            if lowered in ("true", "false"):
                tokens.append(("lit", lowered == "true"))
            elif lowered in ("null", "none"):
                tokens.append(("lit", None))
            elif lowered in ("and", "or", "not", "in"):
                tokens.append(("op", lowered))
            else:
                tokens.append(("path", word))
        else:
            tokens.append(("op", match.group("op")))
    return tokens


def _number(value: Any) -> Optional[float]:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except ValueError:
            return None
    return None


def compare(op: str, left: Any, right: Any) -> bool:
    if left is MISSING:
        left = None
    if right is MISSING:
        right = None
    if op in ("==", "=", "!="):
        a, b = _number(left), _number(right)
        if a is not None and b is not None:
            same = a == b
        elif isinstance(left, (list, dict)) or isinstance(right, (list, dict)):
            same = left == right
        else:
            same = to_text(left) == to_text(right)
        return same if op != "!=" else not same
    a, b = _number(left), _number(right)
    if a is None or b is None:
        if left is None or right is None:
            return False
        a, b = to_text(left), to_text(right)  # type: ignore
    if op == "<":
        return a < b  # type: ignore
    if op == "<=":
        return a <= b  # type: ignore
    if op == ">":
        return a > b  # type: ignore
    return a >= b  # type: ignore


def contains(needle: Any, haystack: Any) -> bool:
    if isinstance(haystack, dict):
        return to_text(needle) in haystack
    if isinstance(haystack, (list, tuple)):
        return any(compare("==", needle, item) for item in haystack)
    if haystack is None or haystack is MISSING:
        return False
    return to_text(needle) in to_text(haystack)


class _Parser(object):
    """Recursive descent over the token list, evaluating as it goes."""

    def __init__(self, text: str, scope: Scope):
        self.text = text
        self.tokens = _tokenize(text)
        self.at = 0
        self.scope = scope

    def peek(self) -> Tuple[str, Any]:
        return self.tokens[self.at] if self.at < len(self.tokens) else ("end", None)

    def take(self) -> Tuple[str, Any]:
        token = self.peek()
        self.at += 1
        return token

    def accept(self, *ops: str) -> Optional[str]:
        kind, value = self.peek()
        if kind == "op" and value in ops:
            self.at += 1
            return value
        return None

    def fail(self, what: str) -> TemplateError:
        return TemplateError("%s in expression %r" % (what, self.text))

    def parse(self) -> Any:
        value = self.or_()
        if self.peek()[0] != "end":
            raise self.fail("unexpected %r" % (self.peek()[1],))
        return value

    def or_(self) -> Any:
        value = self.and_()
        while self.accept("or"):
            right = self.and_()
            value = truthy(value) or truthy(right)  # a boolean, as in the query language
        return value

    def and_(self) -> Any:
        value = self.not_()
        while self.accept("and"):
            right = self.not_()
            value = truthy(value) and truthy(right)
        return value

    def not_(self) -> Any:
        if self.accept("not"):
            return not truthy(self.not_())
        return self.comparison()

    def comparison(self) -> Any:
        left = self.sum_()
        op = self.accept("==", "=", "!=", "<", "<=", ">", ">=", "in")
        if op is None:
            if self.peek() == ("op", "not"):
                self.at += 1
                if not self.accept("in"):
                    raise self.fail("expected 'in' after 'not'")
                return not contains(left, self.sum_())
            return left
        right = self.sum_()
        return contains(left, right) if op == "in" else compare(op, left, right)

    def sum_(self) -> Any:
        value = self.product()
        while True:
            op = self.accept("+", "-")
            if op is None:
                return value
            right = self.product()
            a, b = _number(value), _number(right)
            if a is None or b is None:
                # As in the query language, `+` adds numbers only. Text is joined by
                # writing two placeholders side by side.
                value = MISSING
            else:
                value = _tidy(a + b if op == "+" else a - b)

    def product(self) -> Any:
        value = self.unary()
        while True:
            op = self.accept("*", "/", "%")
            if op is None:
                return value
            right = self.unary()
            a, b = _number(value), _number(right)
            if a is None or b is None or (op != "*" and b == 0):
                value = MISSING
            elif op == "*":
                value = _tidy(a * b)
            elif op == "/":
                value = _tidy(a / b)
            else:
                value = _tidy(a % b)

    def unary(self) -> Any:
        if self.accept("-"):
            number = _number(self.unary())
            return MISSING if number is None else _tidy(-number)
        return self.atom()

    def atom(self) -> Any:
        kind, value = self.take()
        if kind == "lit":
            return value
        if kind == "path":
            if self.peek() == ("op", "("):
                raise self.fail("function %r needs the query engine, which is not available"
                                % value)
            return self.scope.lookup(parse_path(value))[0]
        if kind == "op" and value == "(":
            inner = self.or_()
            if not self.accept(")"):
                raise self.fail("missing ')'")
            return inner
        if kind == "op" and value == "[":
            items = []  # type: List[Any]
            if not self.accept("]"):
                while True:
                    items.append(self.or_())
                    if self.accept("]"):
                        break
                    if not self.accept(","):
                        raise self.fail("missing ']'")
            return items
        raise self.fail("unexpected end" if kind == "end" else "unexpected %r" % (value,))


def _tidy(number: float) -> Union[int, float]:
    return int(number) if float(number).is_integer() and abs(number) < 1e15 else number


def evaluate_builtin(text: str, scope: Scope) -> Any:
    return _Parser(text, scope).parse()


# --------------------------------------------------------------------------- query engine bridge


class QueryExpressionEngine(object):
    """Evaluates template expressions with the query language's own evaluator."""

    def __init__(self, parse_expr: Callable[[str], Any], evaluate: Callable[..., Any]):
        self._parse = parse_expr
        self._evaluate = evaluate
        self._cache = {}  # type: Dict[str, Any]

    def evaluate(self, text: str, row: Dict[str, Any], now: Any = None) -> Any:
        node = self._cache.get(text)
        if node is None:
            node = self._parse(text)
            if len(self._cache) < 1024:
                self._cache[text] = node
        return self._evaluate(node, row, now=now)


_ENGINE = None  # type: Optional[QueryExpressionEngine]


def query_engine() -> Optional[QueryExpressionEngine]:
    """The query-language engine, or None while `trailgrep.query` cannot supply one.

    The answer is cached only once it succeeds, so the engine is picked up as soon as the
    module exists.
    """
    global _ENGINE
    if _ENGINE is None:
        try:
            from trailgrep.query.expr import evaluate as query_evaluate
            from trailgrep.query.parser import parse_expr
        except Exception:  # missing, or half-written and failing to import
            return None
        _ENGINE = QueryExpressionEngine(parse_expr, query_evaluate)
    return _ENGINE


def check_syntax(text: str, engine: Any = "auto") -> None:
    """Raise TemplateError when no evaluator can read `text`. Needs no data.

    The query engine parses it when one is available. Otherwise, and when the query
    engine refuses it, the built-in evaluator runs it against an empty row, which fails
    only on a syntax mistake.
    """
    text = text.strip()
    if not text:
        raise TemplateError("empty expression")
    if is_path(text):
        return
    if engine == "auto":
        engine = query_engine()
    first = None  # type: Optional[str]
    parse = getattr(engine, "_parse", None)
    if callable(parse):
        try:
            parse(text)
            return
        except Exception as err:
            first = str(err)
    elif engine is not None:
        return  # an injected engine with no parser: only it knows what it accepts
    try:
        evaluate_builtin(text, Scope({}))
    except TemplateError as err:
        raise TemplateError("cannot evaluate %r: %s" % (text, first) if first else err.message)
    except Exception as err:
        raise TemplateError("cannot evaluate %r: %s" % (text, type(err).__name__))


def evaluate(text: str, scope: Scope, engine: Any = "auto", now: Any = None) -> Tuple[Any, bool]:
    """Evaluate one template expression. Returns (value, trusted).

    `engine` is "auto" (use the query engine when importable), None (built-in evaluator
    only) or any object with `evaluate(text, row, now)`.
    """
    text = text.strip()
    if not text:
        raise TemplateError("empty expression")
    if is_path(text):
        return scope.lookup(parse_path(text))
    if engine == "auto":
        engine = query_engine()
    if engine is None:
        return evaluate_builtin(text, scope), False
    try:
        value = engine.evaluate(text, scope.as_row(), now)
    except Exception as err:
        # The query language is stricter in places (and may not know a template-only
        # form); give the built-in evaluator a chance before reporting the failure.
        try:
            return evaluate_builtin(text, scope), False
        except TemplateError:
            raise TemplateError("cannot evaluate %r: %s" % (text, err))
    return (MISSING if value is None else value), False


def split_top(text: str, separator: str) -> List[str]:
    """Split on `separator` where it is not inside quotes, backticks or brackets."""
    parts = []  # type: List[str]
    depth = 0
    quote = ""
    start = 0
    index = 0
    while index < len(text):
        char = text[index]
        if quote:
            if char == "\\" and quote != "`":
                index += 1
            elif char == quote:
                quote = ""
        elif char in "\"'`":
            quote = char
        elif char in "([":
            depth += 1
        elif char in ")]":
            depth -= 1
        elif char == separator and depth == 0:
            # `||` is never a filter separator.
            parts.append(text[start:index])
            start = index + 1
        index += 1
    parts.append(text[start:])
    return parts
