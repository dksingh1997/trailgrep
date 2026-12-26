"""Which fields a query names, and which event fields each result column is made from.

A result is sometimes judged after the fact. An alert keeps text that a rule made from its
result (a title, summary fields); a caller whose role hides a field may see that text only
when the hidden field had no part in it. `column_sources` answers that for one query:

    sources = column_sources(parse("... | stats values(src.ip) as ips by user | eval who = user"))
    sources.of("ips")    -> {"src.ip"}
    sources.of("who")    -> {"user"}
    sources.of("count")  -> {}            a plain count is made from no field's value
    sources.of("other")  -> {"other"}     not a column: a field of the event itself

The answer is about values, not about which rows exist: a filter decides whether a row is
there, it puts nothing of a field into a column. When a stage adds columns this module
cannot name (a lookup without `output`, a join, a `let`, a subquery), every name is
answered with itself plus every field the query names, which errs towards hiding.
"""

import dataclasses
import re
from typing import Any, Dict, FrozenSet, Iterable, Iterator, List

from . import ast

__all__ = ["walk", "referenced_fields", "column_sources", "Sources"]

_FOREIGN = (ast.Subquery, ast.InSet, ast.TableVar, ast.Var, ast.ToScalar)
_GROUP_NAME = re.compile(r"\(\?P?<([A-Za-z_][A-Za-z0-9_]*)>")
_NOTHING = frozenset()  # type: FrozenSet[str]


def walk(node: Any) -> Iterator[Any]:
    """Every dataclass node below `node`, itself included, subqueries too."""
    if isinstance(node, tuple):
        for item in node:
            for found in walk(item):
                yield found
    elif dataclasses.is_dataclass(node) and not isinstance(node, type):
        yield node
        for spec in dataclasses.fields(node):
            for found in walk(getattr(node, spec.name)):
                yield found


def referenced_fields(query: Any) -> List[str]:
    """Every field or column name a query names, in filters, expressions and stages."""
    found = []  # type: List[str]

    def add(name: Any) -> None:
        if isinstance(name, str) and name and name not in found:
            found.append(name)

    for node in walk(query):
        if isinstance(node, (ast.Term, ast.Exists, ast.InSet, ast.InValues, ast.Rex)):
            add(node.field)
        elif isinstance(node, ast.Col):
            add(node.name)
        elif isinstance(node, ast.Agg):
            add(node.field)
            for name in node.extra_fields:
                add(name)
        elif isinstance(node, ast.Stats):
            for name in node.by:
                add(name)
        elif isinstance(node, ast.Timechart):
            add(node.by)
        elif isinstance(node, (ast.Top, ast.Dedup)):
            for name in node.fields:
                add(name)
        elif isinstance(node, ast.SortKey):
            add(node.column)
        elif isinstance(node, ast.Fields):
            for name in node.names:
                add(name)
        elif isinstance(node, ast.Rename):
            for pair in node.pairs:
                add(pair[0])
        elif isinstance(node, ast.Lookup):
            add(node.column or node.key)
        elif isinstance(node, ast.Join):
            add(node.left)
    return found


class Sources(object):
    """What `column_sources` found. `exact` is False when a stage added columns that could
    not be named; `of` then answers every name with every field of the query as well."""

    __slots__ = ("columns", "exact", "everything")

    def __init__(self, columns: Dict[str, FrozenSet[str]], exact: bool,
                 everything: Iterable[str]):
        self.columns = dict(columns)
        self.exact = bool(exact)
        self.everything = frozenset(everything)

    def of(self, name: str) -> FrozenSet[str]:
        """The event fields the values of the column or field `name` are made from."""
        name = str(name).replace("`", "")
        if not self.exact:
            return self.everything | frozenset([name])
        found = self.columns.get(name)
        if found is not None:
            return found
        for column, fields in self.columns.items():
            if name.startswith(column + "."):      # a path into a column's value
                return fields
        return frozenset([name])

    def of_all(self, names: Iterable[str]) -> FrozenSet[str]:
        out = set()  # type: set
        for name in names:
            out |= self.of(name)
        return frozenset(out)


def column_sources(query: Any) -> Sources:
    """See the module docstring. `query` is a parsed `ast.Query`; anything else (None, a
    rule without a parsed query) gives an empty, exact answer."""
    if not isinstance(query, ast.Query):
        return Sources({}, True, ())
    everything = referenced_fields(query)
    columns = {}  # type: Dict[str, FrozenSet[str]]
    exact = not getattr(query, "lets", ())

    def of(name: Any) -> FrozenSet[str]:
        if not isinstance(name, str) or not name:
            return _NOTHING
        found = columns.get(name)
        return frozenset([name]) if found is None else found

    def of_tree(node: Any) -> FrozenSet[str]:
        """Sources of every name inside an expression or filter subtree."""
        if node is None:
            return _NOTHING
        out = set()  # type: set
        for name in referenced_fields(node):
            out |= of(name)
        return frozenset(out)

    def of_agg(agg: ast.Agg) -> FrozenSet[str]:
        out = set(of(agg.field))
        for name in agg.extra_fields:
            out |= of(name)
        out |= of_tree(agg.expr)
        return frozenset(out)

    for stage in query.stages:
        if any(isinstance(node, _FOREIGN) for node in walk(stage)):
            exact = False
        if isinstance(stage, ast.Stats):
            made = {name: of(name) for name in stage.by}
            for agg in stage.aggs:
                made[agg.alias] = of_agg(agg)
            columns = made
        elif isinstance(stage, ast.Timechart):
            if stage.by:
                exact = False              # one column per value of the `by` field
            made = {"_time": frozenset(["_time"])}
            for agg in stage.aggs:
                made[agg.alias] = of_agg(agg)
            columns = made
        elif isinstance(stage, ast.Top):
            made = {name: of(name) for name in stage.fields}
            made["count"] = _NOTHING
            made["percent"] = _NOTHING
            columns = made
        elif isinstance(stage, ast.Eval):
            columns[stage.name] = of_tree(stage.expr)
        elif isinstance(stage, ast.Rename):
            for old, new in stage.pairs:
                columns[new] = of(old)
                columns.pop(old, None)
        elif isinstance(stage, ast.Rex):
            source = of(stage.field)
            for group in _GROUP_NAME.findall(stage.pattern or ""):
                columns[group] = source
        elif isinstance(stage, ast.Lookup):
            if stage.output:
                source = of(stage.column or stage.key)
                for name in stage.output:
                    columns[name] = source
            else:
                exact = False              # every column of the table, names unknown
        elif isinstance(stage, (ast.Where, ast.Sort, ast.Head, ast.Tail, ast.Dedup,
                                ast.Fields)):
            pass                           # these drop or order rows; they make no column
        else:
            exact = False                  # a join, or a stage newer than this module
    return Sources(columns, exact, everything)
