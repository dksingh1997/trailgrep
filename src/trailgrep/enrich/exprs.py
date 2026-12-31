"""Expressions in transform steps: the query language's expressions, compiled once.

`set`, `filter`, `drop`, the `when` option and the `script` step all take expressions in
the same language as `where` and `eval` (docs/spec/query-language.md, sections 3 and
7.6). This module parses one with `trailgrep.query.parser.parse_expr`, refuses the parts of
the language that need a running query (`$name` bindings, subqueries, lookup-table
sets), checks what can be checked ahead of time, and returns a plain function of the
event.

An expression can only call the functions in `trailgrep.query.expr.FUNCTIONS`. There is no
attribute access, no indexing and no way to name a Python object: `a.b` is the field
`b` inside the object `a` of the event and nothing else.

One thing an expression could still do is build a very large value: `replace` and
`mvjoin` can multiply the size of what they are given. Expressions that could do that
are measured before they run (see `_bound`), and one whose result could pass
`MAX_RESULT_CHARS` for the event at hand is not evaluated.
"""

from __future__ import annotations

import dataclasses
import re
from typing import Any, Callable, Dict, Iterator, Optional, Tuple

from .fields import Event, TransformError

#: What an expression returned when evaluating it failed. Steps treat it as "leave the
#: event alone".
FAILED = object()

MAX_EXPRESSION_CHARS = 8192
MAX_CALL_ARGUMENTS = 64
#: An expression that could make a value larger than this for an event is not evaluated.
MAX_RESULT_CHARS = 64 * 1024 * 1024
#: An expression that can never make a value more than this many times the size of what
#: it reads is not measured at all.
UNMEASURED_FACTOR = 64.0
#: Functions whose result can be as large as the product of two argument sizes.
_PRODUCT = frozenset(("replace", "replace_first", "mvjoin"))
#: Functions whose result has a fixed small size.
_FIXED = frozenset(("md5", "sha256", "len", "mvcount", "abs", "ceil", "floor", "round", "now",
                    "to_epoch", "time_bucket", "tonumber", "isnull", "contains", "startswith",
                    "endswith", "match", "cidrmatch", "is_private_ip", "in", "entropy"))
#: Functions whose result can be longer than their arguments, and by how much.
_SCALE = {"urlencode": 12.0, "strftime": 16.0, "split": 2.0, "upper": 3.0, "lower": 3.0,
          "tostring": 4.0}
#: Functions whose second argument is a regular expression.
_REGEX_ARGUMENT = {"match": 1, "extract": 1, "replace": 1, "replace_first": 1}
_NAMED_GROUP = re.compile(r"\(\?<(?![=!])")


class ExpressionError(TransformError):
    """An expression that cannot be used. `position` is the character offset in the
    expression text when the parser gave one."""

    def __init__(self, message: str, position: Optional[int] = None) -> None:
        TransformError.__init__(self, message)
        self.message = message
        self.position = position


def _query_modules() -> Tuple[Any, Any, Any, Any]:
    """The query package's pieces, imported on first use so that a transform without
    expressions never needs them."""
    from trailgrep.query import ast
    from trailgrep.query.errors import QueryError
    from trailgrep.query import expr as expr_module
    from trailgrep.query.parser import parse_expr
    return ast, QueryError, expr_module, parse_expr


def text_limit() -> Tuple[Callable[[], int], Callable[[], int]]:
    """Two questions for the functions of the query language: how many texts they gave
    null for in this thread because the text would be too long, and how long a text
    they make may be (`TRAILGREP_QUERY_MAX_VALUE_CHARS`)."""
    expr_module = _query_modules()[2]
    return expr_module.unmade, expr_module.searchlimits.max_value_chars


def walk(node: Any) -> Iterator[Any]:
    """Every dataclass node of an expression tree, the root first."""
    stack = [node]
    while stack:
        item = stack.pop()
        if isinstance(item, (tuple, list)):
            stack.extend(item)
        elif dataclasses.is_dataclass(item) and not isinstance(item, type):
            yield item
            for field in dataclasses.fields(item):
                stack.append(getattr(item, field.name))


def parse(text: Any) -> Any:
    """Parse and check an expression. Returns the AST. Raises ExpressionError."""
    ast, QueryError, expr_module, parse_expr = _query_modules()
    if not isinstance(text, str) or not text.strip():
        raise ExpressionError("an expression must be text such as status >= 500, not %r"
                              % (text,))
    if len(text) > MAX_EXPRESSION_CHARS:
        raise ExpressionError("the expression is longer than %d characters"
                              % (MAX_EXPRESSION_CHARS,))
    try:
        tree = parse_expr(text)
    except QueryError as err:
        raise ExpressionError(err.message, err.position)
    except RecursionError:
        raise ExpressionError("the expression is nested too deeply")
    for node in walk(tree):
        if isinstance(node, ast.Var):
            raise ExpressionError("$%s: bindings exist only in queries, not in transforms"
                                  % (node.name,))
        if isinstance(node, (ast.ToScalar, ast.Subquery, ast.InSet, ast.LookupTable,
                             ast.TableVar)):
            raise ExpressionError("subqueries and lookup-table sets exist only in queries; "
                                  "use a lookup step in a transform")
        if isinstance(node, ast.Call):
            if len(node.args) > MAX_CALL_ARGUMENTS:
                raise ExpressionError("%s() is called with more than %d arguments"
                                      % (node.name, MAX_CALL_ARGUMENTS))
            position = _REGEX_ARGUMENT.get(node.name)
            if position is not None and len(node.args) > position:
                pattern = node.args[position]
                if isinstance(pattern, ast.Lit) and isinstance(pattern.value, str):
                    try:
                        re.compile(_NAMED_GROUP.sub("(?P<", pattern.value))
                    except (re.error, RecursionError, OverflowError) as err:
                        raise ExpressionError("%s(): the regular expression %r is not valid: %s"
                                              % (node.name, pattern.value, err))
    return tree


def text_size(value: Any) -> int:
    """Roughly how many characters a value takes: its text, its keys, one per value."""
    kind = type(value)
    if kind is str:
        return len(value) + 1
    if kind is list or kind is tuple:
        return sum(map(text_size, value)) + 1
    if kind is dict:
        return sum(len(str(key)) + text_size(item) for key, item in value.items()) + 1
    return 1 if value is None else 8


class _Bound(object):
    """How large the value of an expression node can get.

    size(event): an upper bound for this node's value, in characters, for this event.
    peak(event): the largest bound of this node and of everything inside it.
    factor, degree: without looking at an event, the value is never larger than
        `factor * S ** degree`, S being the size of the text the expression reads.
    risky: this node or one inside it can pass `UNMEASURED_FACTOR` times S.
    """

    __slots__ = ("size", "peak", "factor", "degree", "risky")

    def __init__(self, size: Callable[[Event], float], inner: Tuple["_Bound", ...],
                 factor: float, degree: int) -> None:
        self.size = size
        self.factor = factor
        self.degree = degree
        self.risky = (degree > 1 or factor > UNMEASURED_FACTOR
                      or any(child.risky for child in inner))
        if inner:
            peaks = [child.peak for child in inner]
            self.peak: Callable[[Event], float] = lambda event: max(
                size(event), max(peak(event) for peak in peaks))
        else:
            self.peak = size


def _bound(node: Any, ast: Any) -> _Bound:
    """Work out how large the value of `node` can get (see `_Bound`)."""
    if isinstance(node, ast.Lit):
        length = float(len(node.value)) if isinstance(node.value, str) else 8.0
        return _Bound(lambda event: length, (), length, 0)
    if isinstance(node, ast.Col):
        from trailgrep.query.predicate import path_leaves
        name = node.name
        leaves = path_leaves(name)

        def column(event: Event) -> float:
            # The same two places the evaluator reads a column from.
            total = float(text_size(leaves(event)))
            if name in event:
                total += text_size(event[name])
            return total

        return _Bound(column, (), 2.0, 1)
    if not isinstance(node, ast.Call):
        inner = tuple(_bound(child, ast) for child in _children(node))
        return _Bound(lambda event: 8.0, inner, 8.0, 0)  # a number or true/false
    inner = tuple(_bound(arg, ast) for arg in node.args)
    if node.name in _FIXED or not inner:
        return _Bound(lambda event: 64.0, inner, 64.0, 0)
    if node.name in _PRODUCT and len(inner) >= 2:
        # replace(value, pattern, replacement) can put the replacement at every position
        # of the value, and a replacement can repeat what was matched (\1, \g<0>).
        # mvjoin(list, separator) puts the separator between every two items.
        value, other = inner[0], inner[-1]
        last = node.args[-1]
        plain = isinstance(last, ast.Lit) and "\\" not in str(last.value)
        times = 1.0 if plain else 2.0
        return _Bound(lambda event: times * (value.size(event) + 1.0) * (other.size(event) + 1.0),
                      inner, times * (value.factor + 1.0) * (other.factor + 1.0),
                      value.degree + other.degree)
    scale = _SCALE.get(node.name, 1.0)
    return _Bound(lambda event: scale * sum(child.size(event) for child in inner) + 8.0,
                  inner, scale * sum(child.factor for child in inner) + 8.0,
                  max(child.degree for child in inner))


def _children(node: Any) -> Iterator[Any]:
    """The expression nodes directly inside a node."""
    if not dataclasses.is_dataclass(node) or isinstance(node, type):
        return
    for field in dataclasses.fields(node):
        value = getattr(node, field.name)
        for item in (value if isinstance(value, (tuple, list)) else (value,)):
            if dataclasses.is_dataclass(item) and not isinstance(item, type):
                yield item


def compile_tree(tree: Any) -> Callable[[Event], Any]:
    """Turn a checked AST into `evaluate(event)`.

    The function never raises: when evaluation fails for an event it returns `FAILED`.
    """
    ast, QueryError, expr_module, parse_expr = _query_modules()
    try:
        compiler = getattr(expr_module, "compile_expr", None)
        if compiler is not None:
            compiled = compiler(tree)
        else:
            evaluate = expr_module.evaluate
            evaluate(tree, {})  # surfaces a wrong argument count now, not per event

            def compiled(row: Dict[str, Any], now: Any) -> Any:
                return evaluate(tree, row, now)
        bound = _bound(tree, ast)
    except QueryError as err:
        raise ExpressionError(err.message, err.position)
    except RecursionError:
        raise ExpressionError("the expression is nested too deeply")
    measure = bound.peak if bound.risky else None

    def run(event: Event) -> Any:
        try:
            if measure is not None and measure(event) > MAX_RESULT_CHARS:
                return FAILED
            return compiled(event, None)
        except Exception:  # noqa: BLE001 - bad event data must never stop ingest
            return FAILED

    run.measured = measure is not None  # type: ignore[attr-defined]
    return run


def compile_expression(text: Any, option: str = "expression") -> Callable[[Event], Any]:
    """Parse, check and compile an expression given as a step option.

    Raises TransformError naming the option, with the position of the mistake.
    """
    try:
        return compile_tree(parse(text))
    except ExpressionError as err:
        where = "" if err.position is None else " (at character %d)" % (err.position + 1,)
        raise TransformError("%r: %s%s" % (option, err.message, where))


def truthy(value: Any) -> bool:
    """The query language's idea of true: not null, false, zero or the empty string.
    A failed evaluation is not true."""
    if value is FAILED or value is None:
        return False
    if value is True:
        return True
    if type(value) is str:
        return len(value) > 0
    if type(value) in (list, tuple):
        for item in value:
            if item is not None:
                return truthy(item)
        return False
    if type(value) is dict:
        return False
    return bool(value)
