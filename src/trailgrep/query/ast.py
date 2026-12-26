"""Query AST: the contract between the parser, the row matcher, the engine compiler and
the executor. See docs/spec/query-language.md.

Every node is a frozen dataclass and holds tuples, never lists, so nodes compare and hash
by value. Nodes carry no source positions; the parser reports positions through
QueryError.
"""

import re
from dataclasses import dataclass
from typing import Optional, Tuple, Union

from ..core.timeutil import TimeError, parse_rfc3339
from .errors import QueryError

# --------------------------------------------------------------------------- values


@dataclass(frozen=True)
class Value:
    """A literal on the right of a filter operator, or a bare term.

    quoted=True means the text is literal: `*` and `?` are ordinary characters.
    """

    text: str
    quoted: bool = False


# --------------------------------------------------------------------------- table references


@dataclass(frozen=True)
class LookupTable:
    """An uploaded lookup table: lookuptable("name") or lookuptable("name", "column")."""

    name: str
    column: Optional[str] = None


@dataclass(frozen=True)
class TableVar:
    """A `let` binding that holds a table, written $name."""

    name: str


@dataclass(frozen=True)
class Subquery:
    """{{ [earliest=<t>] [latest=<t>] query }}. Time bounds are kept as written."""

    query: "Query"
    earliest: Optional[str] = None
    latest: Optional[str] = None


TableRef = Union[LookupTable, TableVar, Subquery]

# --------------------------------------------------------------------------- filter nodes


@dataclass(frozen=True)
class MatchAll:
    pass


@dataclass(frozen=True)
class And:
    children: Tuple["Node", ...]


@dataclass(frozen=True)
class Or:
    children: Tuple["Node", ...]


@dataclass(frozen=True)
class Not:
    child: "Node"


@dataclass(frozen=True)
class Term:
    """field op value. field=None is a bare term (op is then ":").

    op is one of ":", "=", ">", ">=", "<", "<=". `!=` is parsed as Not(Term("=")).
    field may contain `*` (inside one path segment) or `**` (across segments).

    value is a Value, or a Var when the query wrote `$name` (`user=$who`). The executor
    resolves a Var to a Lit like any other; a Term built with a Lit turns it into a Value
    at once (see value_of_literal), so the matcher and the engine compiler only ever see
    a Value. A Var that reaches them unresolved is a QueryError there.
    """

    field: Optional[str]
    op: str
    value: Union[Value, "Var"]

    def __post_init__(self) -> None:
        if isinstance(self.value, Lit):
            object.__setattr__(
                self, "value", value_of_literal(self.field, self.op, self.value.value))


@dataclass(frozen=True)
class Exists:
    field: str


@dataclass(frozen=True)
class InSet:
    """field in <table>: unresolved set membership. The executor replaces it with InValues
    before the matcher or the engine compiler sees the filter."""

    field: str
    table: TableRef


@dataclass(frozen=True)
class InValues:
    """Resolved set membership: a leaf of `field` equals one of `values` (as strings), or
    is an IP address inside one of the values that is a network in CIDR form."""

    field: str
    values: Tuple[str, ...]


Node = Union[MatchAll, And, Or, Not, Term, Exists, InSet, InValues]

# --------------------------------------------------------------------------- expressions


@dataclass(frozen=True)
class Lit:
    value: Union[None, bool, int, float, str]


@dataclass(frozen=True)
class Col:
    name: str


@dataclass(frozen=True)
class Var:
    """$name: a scalar `let` binding. Resolved to Lit by the executor.

    A Var is also the value of a filter term that wrote `$name`. `text` and `quoted` give
    what a Value in that place would give for the unresolved text, so code that reads a
    term's value as it was written keeps working.
    """

    name: str

    @property
    def text(self) -> str:
        return "$" + self.name

    @property
    def quoted(self) -> bool:
        return False


@dataclass(frozen=True)
class Regex:
    """/pattern/flags literal. Flags are a subset of "imsx"."""

    pattern: str
    flags: str = ""


@dataclass(frozen=True)
class Unary:
    op: str  # "-" or "not"
    operand: "Expr"


@dataclass(frozen=True)
class Binary:
    op: str  # + - * / % == != < <= > >= and or
    left: "Expr"
    right: "Expr"


@dataclass(frozen=True)
class Call:
    name: str  # lower-cased, canonical name (aliases already mapped by the parser)
    args: Tuple["Expr", ...]


@dataclass(frozen=True)
class Match:
    """A filter term used inside an expression, for example `where emp.email:*`.
    The node is evaluated against the row as if the row were an event."""

    node: Node


@dataclass(frozen=True)
class ToScalar:
    """toscalar(<table>[, column]): first row's value. Resolved to Lit by the executor."""

    table: TableRef
    column: Optional[str] = None


Expr = Union[Lit, Col, Var, Regex, Unary, Binary, Call, Match, ToScalar]

# --------------------------------------------------------------------------- stages


@dataclass(frozen=True)
class Agg:
    """One aggregate in stats or timechart.

    func: canonical lower-case name (count, dc, sum, avg, min, max, percentile, stdev, var,
    mode, values, first, last, earliest, latest). p50/p90/p95/p99/median are parsed to
    percentile with arg set.
    field: the input field, or None for count(), earliest(), latest().
    arg: the percentile for func="percentile", else None.
    alias: output column name (always set; the parser fills the default).
    extra_fields: further fields for dc(a, b, ...), counting distinct combinations.
    expr: when set, the input is this expression per event and `field` is None.
    """

    func: str
    field: Optional[str]
    arg: Optional[float]
    alias: str
    extra_fields: Tuple[str, ...] = ()
    expr: Optional[Expr] = None


@dataclass(frozen=True)
class Stats:
    aggs: Tuple[Agg, ...]
    by: Tuple[str, ...] = ()


@dataclass(frozen=True)
class Timechart:
    span_seconds: int
    aggs: Tuple[Agg, ...]
    by: Optional[str] = None


@dataclass(frozen=True)
class Top:
    n: int
    fields: Tuple[str, ...]
    rare: bool = False


@dataclass(frozen=True)
class SortKey:
    column: str
    descending: bool = False


@dataclass(frozen=True)
class Sort:
    keys: Tuple[SortKey, ...]


@dataclass(frozen=True)
class Head:
    n: int


@dataclass(frozen=True)
class Tail:
    n: int


@dataclass(frozen=True)
class Fields:
    names: Tuple[str, ...]
    drop: bool = False


@dataclass(frozen=True)
class Rename:
    pairs: Tuple[Tuple[str, str], ...]  # (old, new)


@dataclass(frozen=True)
class Where:
    expr: Expr


@dataclass(frozen=True)
class Eval:
    name: str
    expr: Expr


@dataclass(frozen=True)
class Dedup:
    fields: Tuple[str, ...]


@dataclass(frozen=True)
class Lookup:
    """lookup <table> <key> [as <column>] [output a, b]: left join on an uploaded table.

    key is the column in the lookup table; column is the column in the rows (defaults to
    key). output limits which table columns are added (empty means all).
    """

    table: str
    key: str
    column: Optional[str] = None
    output: Tuple[str, ...] = ()


@dataclass(frozen=True)
class Join:
    """join [type=left|inner|anti] <table> on <left> [= <right>] [prefix <p>].

    kind: "left", "inner" or "anti". left is the column in the rows, right the column in
    the table (defaults to left). Added columns are named prefix + "." + column when a
    prefix is given, else the column name itself.
    """

    kind: str
    table: TableRef
    left: str
    right: str
    prefix: Optional[str] = None


@dataclass(frozen=True)
class Rex:
    """rex <field> "<regex>": add one column per named capture group."""

    field: str
    pattern: str


Stage = Union[
    Stats, Timechart, Top, Sort, Head, Tail, Fields, Rename, Where, Eval, Dedup, Lookup, Join, Rex
]

#: Stages that turn events into a table. Anything after one of these works on rows.
TRANSFORMING = (Stats, Timechart, Top)

# --------------------------------------------------------------------------- query


@dataclass(frozen=True)
class Let:
    """let name = <expr>;  or  let name = <table>;"""

    name: str
    value: Union[Expr, TableRef]


@dataclass(frozen=True)
class Query:
    """A parsed query.

    filter never contains `_index` terms: the parser moves them into `indexes` (patterns,
    possibly with `*`). An empty `indexes` means every index the caller may read.
    """

    filter: Node
    stages: Tuple[Stage, ...] = ()
    indexes: Tuple[str, ...] = ()
    lets: Tuple[Let, ...] = ()


# --------------------------------------------------------------------------- filter values

#: Fields that hold a moment. The matcher compares them as instants, not as text.
TIME_FIELDS = ("_time", "_ingest_time")

_TIME_COMPARISONS = (">", ">=", "<", "<=")
_TIME_UNITS = r"(?:ms|s|m|h|d|w)"
#: `now`, `-1h`, `@start-30d`: what the time range of a request accepts and a filter does not.
_RELATIVE_TIME = re.compile(
    r"\s*(?:(?ai:now)(?:\(\))?(?:[+-][0-9]+%s)?|@(?ai:start|end)(?:[+-][0-9]+%s)?"
    r"|[+-][0-9]+%s)\s*\Z" % (_TIME_UNITS, _TIME_UNITS, _TIME_UNITS))


def time_value_problem(field: Optional[str], op: str, text: str) -> Optional[str]:
    """Why `text` cannot be the value of a term on a time field, or None when it can.

    The matcher compares `_time` as an instant only when the value is an RFC 3339 time.
    Anything else is compared as text, so `_time>-1h` is true for every event. Such a
    term is refused instead: with `>`, `>=`, `<` and `<=` the value must be an RFC 3339
    time, and with any operator it cannot be a relative time or `now`.
    """
    if field not in TIME_FIELDS:
        return None
    if op in _TIME_COMPARISONS:
        try:
            parse_rfc3339(text)
            return None
        except (TimeError, ValueError, OverflowError):
            pass
    elif not _RELATIVE_TIME.match(text):
        return None
    shown = text if len(text) <= 32 else text[:32] + "..."
    return ("`%s` takes a full RFC 3339 time such as 2026-12-20T09:00:00Z, not `%s`; for a "
            "relative time such as -1h or now, set the time range of the request instead "
            "(`start` and `end`)" % (field, shown))


def value_of_literal(field: Optional[str], op: str, value: object) -> Value:
    """The Value a resolved `$name` stands for as the value of a filter term.

    A string is taken literally (as if quoted: `*` and `?` are ordinary characters, and a
    network in CIDR form is text). A number or a boolean reads as the unquoted word a
    person would have typed. null is refused: there is nothing to compare with.
    """
    what = "a search term" if field is None else "the value of `%s%s`" % (field, op)
    if value is None:
        raise QueryError(
            "the variable used as %s is null (for example toscalar() of an empty table); "
            "a filter value must be a string, a number or a boolean. Give the `let` a "
            "default with coalesce()" % what)
    if isinstance(value, bool):
        found = Value("true" if value else "false")
    elif isinstance(value, int):
        found = Value(str(value))
    elif isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise QueryError("the variable used as %s is not a finite number" % what)
        found = Value(repr(value))  # the form the matcher gives a float leaf
    elif isinstance(value, str):
        found = Value(value, True)
    else:
        raise QueryError("the variable used as %s is not a single value: %r" % (what, value))
    if op == ":" and re.search(r"[^\W_]", found.text) is None:
        raise QueryError(
            "the variable used as %s holds `%s`, which has no letter or digit to search "
            "for; use `=` with a field to match the exact value" % (what, found.text[:32]))
    problem = time_value_problem(field, op, found.text)
    if problem is not None:
        raise QueryError(problem)
    return found


def is_table_ref(value: object) -> bool:
    return isinstance(value, (LookupTable, TableVar, Subquery))


def is_transforming(stage: object) -> bool:
    return isinstance(stage, TRANSFORMING)
