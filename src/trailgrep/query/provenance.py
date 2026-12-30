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
answered with itself plus every field the query names, which errs towards hiding. A
subquery that returns whole events hands on fields that nobody named (`join {{ * }} on
host prefix got` makes `got.user.email`); the answer then also holds `ANY_FIELD`, which
stands for every field of an event.

A name is a path, and a value can be reached by more than one. After `rename user as u`
the path `u.email` reads what `user` held, and after `eval a.b = x | rename a as c` the
column `c` holds a value made from `x`. So a name is answered with the sources of the
column of that name, of every column above it (the name is a path into its value) and
of every column below it (they lie inside what the name holds). While the query still
returns events, a name that is not a column is a field of the event as well.

`sample_changes` answers a second question for a query that returns events: what did
its stages change in them? A record made from events (the sample events of an alert) is
judged later by rules about the stored event, a hidden path or a filter on a field, and
those rules mean nothing for a part of the event that the query wrote.

`event_facts` answers a third: what holds for every event that a record of this query was
made from? A record keeps a few of its events, and a count or a text made from all of
them. A reader whose role hides rows may have the record only when none of those events
is a hidden row, and the events the record did not keep can no longer be asked. Two
things can still be said of them from the query alone: the parts of its filter that each
of them passed (`filter_parts`, `part_text`), and the group fields whose value in the
record is the value that field holds in each of them (`equal_to` reads a filter part
that asks for exactly that).
"""

import dataclasses
import json
import re
from typing import Any, Dict, FrozenSet, Iterable, Iterator, List, Optional, Sequence, Tuple

from . import ast

__all__ = ["walk", "referenced_fields", "column_sources", "Sources", "sample_changes",
           "ANY_FIELD", "event_facts", "filter_parts", "part_text", "equal_to"]

#: In an answer: any field of an event. As a field glob it reaches every hidden field.
ANY_FIELD = "**"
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


def _hands_on_events(query: Any) -> bool:
    """True when a query inside `query` (a subquery, the value of a `let`) returns events
    and not a table of named columns: whoever takes its result takes every field."""
    for node in walk(query):
        if node is query or not isinstance(node, ast.Query):
            continue
        if not any(isinstance(stage, ast.TRANSFORMING)
                   or (isinstance(stage, ast.Fields) and not stage.drop)
                   for stage in node.stages or ()):
            return True
    return False


def _reached(columns: Dict[str, FrozenSet[str]], name: str, events: bool) -> FrozenSet[str]:
    """The event fields that what lies at the path `name` is made from, for these columns.

    The column of that name; every column above it, since the name is then a path into
    that column's value; and every column below it, since those lie inside what the name
    holds (`rename` moves all of it). A name that is not a column is a field of the
    event: always when no column lies above it, and for as long as the records are still
    events (`events`) also when one does, because an event can hold the key `a.b` beside
    an object `a` that a stage wrote."""
    out = set()  # type: set
    own = columns.get(name)
    if own is not None:
        out |= own
    above = False
    for column, fields in columns.items():
        if name.startswith(column + "."):
            above = True
            out |= fields
        elif column.startswith(name + "."):
            out |= fields
    if own is None and (events or not above):
        out.add(name)
    return frozenset(out)


class Sources(object):
    """What `column_sources` found. `exact` is False when a stage added columns that could
    not be named; `of` then answers every name with every field of the query as well.
    `events` is True while the query still returns events and not a table."""

    __slots__ = ("columns", "exact", "everything", "events")

    def __init__(self, columns: Dict[str, FrozenSet[str]], exact: bool,
                 everything: Iterable[str], events: bool = False):
        self.columns = dict(columns)
        self.exact = bool(exact)
        self.everything = frozenset(everything)
        self.events = bool(events)

    def of(self, name: str) -> FrozenSet[str]:
        """The event fields the values of the column or field `name` are made from."""
        name = str(name).replace("`", "")
        if not self.exact:
            return self.everything | frozenset([name])
        return _reached(self.columns, name, self.events)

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
    if _hands_on_events(query):
        everything.append(ANY_FIELD)
    columns = {}  # type: Dict[str, FrozenSet[str]]
    exact = not getattr(query, "lets", ())
    events = True       # no stage has made a table yet: a record is still an event

    def of(name: Any) -> FrozenSet[str]:
        if not isinstance(name, str) or not name:
            return _NOTHING
        return _reached(columns, name, events)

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
            columns, events = made, False
        elif isinstance(stage, ast.Timechart):
            if stage.by:
                exact = False              # one column per value of the `by` field
            made = {"_time": frozenset(["_time"])}
            for agg in stage.aggs:
                made[agg.alias] = of_agg(agg)
            columns, events = made, False
        elif isinstance(stage, ast.Top):
            made = {name: of(name) for name in stage.fields}
            made["count"] = _NOTHING
            made["percent"] = _NOTHING
            columns, events = made, False
        elif isinstance(stage, ast.Eval):
            columns[stage.name] = of_tree(stage.expr)
        elif isinstance(stage, ast.Rename):
            for old, new in stage.pairs:
                if old == new:
                    continue
                columns[new] = of(old)
                # What the old name held has moved, the columns inside it too.
                for name in [name for name in columns
                             if name == old or name.startswith(old + ".")]:
                    del columns[name]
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
        elif isinstance(stage, ast.Fields):
            if not stage.drop:
                # A table of the leaves of these names. Each cell is made from what its
                # name reached, and nothing of the event is left beside the cells.
                columns, events = {name: of(name) for name in stage.names}, False
        elif isinstance(stage, (ast.Where, ast.Sort, ast.Head, ast.Tail, ast.Dedup)):
            pass                           # these drop or order rows; they make no column
        else:
            exact = False                  # a join, or a stage newer than this module
    return Sources(columns, exact, everything, events)


#: Stages that leave every event as it was read: they drop events or put them in order.
_AS_READ = (ast.Where, ast.Sort, ast.Head, ast.Tail, ast.Dedup)


def sample_changes(query: Any) -> Any:
    """What the stages of a query change in the events it returns. One of:

    None    nothing: its events are the stored events (no stage, or only `where`, `sort`,
            `head`, `tail` and `dedup`).
    {"changed": [...], "made": {...}}
            `changed`: every name the stages wrote, renamed away or dropped (the target
            of `eval`, both names of `rename`, the groups of `rex`, the `output` of
            `lookup`, the names of `fields -`). Every other path of an event holds what
            was stored. `made`: for each column the stages left in the event, the event
            fields its value was made from (`column_sources`).
    {}      it cannot be said: a join, a lookup without `output`, `let`, a subquery, a
            stage newer than this module, a query that returns a table, or something
            that is not a parsed query. Nothing is known about what such an event holds.

    Read it to hide more, never to show more: a rule about the stored event (a hidden
    path, a filter on a field) holds for a path of the event only when no name in
    `changed` is that path, lies above it or lies below it."""
    if not isinstance(query, ast.Query):
        return {}
    stages = tuple(query.stages or ())
    if all(isinstance(stage, _AS_READ) for stage in stages):
        return None
    changed = set()  # type: set
    for stage in stages:
        if isinstance(stage, _AS_READ):
            continue
        if isinstance(stage, ast.Eval):
            changed.add(stage.name)
        elif isinstance(stage, ast.Rename):
            for old, new in stage.pairs:
                changed.update((old, new))
        elif isinstance(stage, ast.Rex):
            changed.update(_GROUP_NAME.findall(stage.pattern or ""))
            try:
                from .expr import compile_regex
                changed.update(compile_regex(stage.pattern).groupindex)
            except Exception:  # noqa: BLE001 - a pattern that does not compile makes no column
                pass
        elif isinstance(stage, ast.Lookup) and stage.output:
            changed.update(stage.output)
        elif isinstance(stage, ast.Fields) and stage.drop:
            changed.update(stage.names)
        else:
            return {}                      # a table, a join, a lookup of every column
    sources = column_sources(query)
    if not sources.exact or not sources.events:
        return {}
    names = sorted(str(name).replace("`", "") for name in changed
                   if isinstance(name, str) and name)
    return {"changed": names,
            "made": {name: sorted(fields) for name, fields in sorted(sources.columns.items())}}


# --------------------------------------------------------------------------- every event


def _stored_name(name: Any) -> bool:
    """A name that is one field of the stored event: no glob, and not a built-in field
    (`_time` is compared with the moment of the search, `_index` is not in the event)."""
    return isinstance(name, str) and bool(name) and "*" not in name \
        and not name.startswith("_") and "`" not in name


def filter_parts(node: Any) -> List[Any]:
    """The parts of a filter that are and-ed together, however they are bracketed: an
    event passes the filter when it passes each of them. `*` has none."""
    if isinstance(node, ast.And):
        return [part for child in node.children for part in filter_parts(child)]
    if node is None or isinstance(node, ast.MatchAll):
        return []
    return [node]


def _shape(node: Any) -> Any:
    if isinstance(node, ast.Term):
        if not _stored_name(node.field) or not isinstance(node.value, ast.Value):
            return None                 # free text, a glob, a built-in field, a variable
        return ["term", node.field, node.op, node.value.text, bool(node.value.quoted)]
    if isinstance(node, ast.Exists):
        return ["exists", node.field] if _stored_name(node.field) else None
    if isinstance(node, ast.InValues):
        if not _stored_name(node.field):
            return None
        return ["in", node.field, sorted(set(str(value) for value in node.values))]
    if isinstance(node, ast.Not):
        inner = _shape(node.child)
        return None if inner is None else ["not", inner]
    if isinstance(node, (ast.And, ast.Or)):
        inner = [_shape(child) for child in node.children]
        if not inner or any(item is None for item in inner):
            return None
        return ["and" if isinstance(node, ast.And) else "or",
                sorted(json.dumps(item, sort_keys=True) for item in inner)]
    return None                         # a table, a subquery, anything newer than this


def part_text(node: Any) -> Optional[str]:
    """One part of a filter as a text that is the same wherever the same part is written,
    or None for a part that cannot be compared that way: free text, a field glob, a
    built-in field, a table, a subquery or a variable. An event passes a part with a
    text whenever it is asked, now or later, by whoever asks: the part reads only what
    the stored event holds."""
    shape = _shape(node)
    return None if shape is None else json.dumps(shape, sort_keys=True)


_WHOLE_NUMBER = re.compile(r"-?[0-9]{1,15}(?:\.[0-9]{1,15})?\Z")
_NOT_TEXT = frozenset(["True", "False", "None", "nan", "inf", "-inf", "infinity", "-infinity"])


def equal_to(node: Any) -> Optional[Tuple[str, str]]:
    """`(field, text)` when a filter part says "this stored field equals this text" and
    nothing else, in a way that holds for every value whose text is `text`: a word or a
    plain number, with no wildcard and no network. Else None.

    It is read with a record that names a group value: the value of a field as text. A
    text can come from more than one kind of value (`"7"` from the number and from the
    string), and the part has to be true of each. So a text that only some kinds of
    value pass (`True`, `nan`, a list or an object written out) is not taken."""
    if not isinstance(node, ast.Term) or node.op != "=" or not _stored_name(node.field) \
            or not isinstance(node.value, ast.Value):
        return None
    text = node.value.text
    if not text or text in _NOT_TEXT or text.lower() in _NOT_TEXT or text[0] in "{[(":
        return None
    if not node.value.quoted and ("*" in text or "?" in text):
        return None
    from .predicate import parse_number, term_network
    if term_network(node.value) is not None:
        return None
    if parse_number(text) is not None and not _WHOLE_NUMBER.match(text):
        return None                     # `1e3`, `0x10`: one number, several spellings
    return node.field, text


def _nested(query: Any) -> bool:
    """True when the query reads rows through another query: a subquery, a `let`, a
    join. What it returns then depends on events its own filter never saw."""
    if getattr(query, "lets", ()):
        return True
    return any(isinstance(node, (ast.Subquery, ast.TableVar, ast.Var, ast.ToScalar, ast.Join))
               or (isinstance(node, ast.Query) and node is not query)
               for node in walk(query))


def event_facts(query: Any, group_by: Sequence[str] = (), is_table: bool = False
                ) -> Dict[str, Any]:
    """What holds for every event that a record made by this query was made from: the
    events of one group of its result, the kept ones and the ones only counted.

    where     `part_text` of each and-ed part of the query's filter that has one. Each
              of those events passed each of these parts.
    same      the names of `group_by` whose group value is the value of that very field
              in each of those events: a `by` field of a `stats` that comes straight
              after the filter (only `where` between them, and only stages that keep
              rows as they are after it), or, for a query that returns events, a field
              that no stage wrote, renamed or dropped.

    `{}` when nothing can be said: the query was not parsed, or it reads rows through
    another query (a subquery, a `let`, a join), whose events its filter never saw."""
    if not isinstance(query, ast.Query) or _nested(query):
        return {}
    where = sorted(set(text for text in (part_text(part) for part in filter_parts(query.filter))
                       if text is not None))
    names = [str(name) for name in group_by if _stored_name(name)]
    stages = tuple(query.stages or ())
    same = []  # type: List[str]
    if is_table:
        place = 0
        while place < len(stages) and isinstance(stages[place], ast.Where):
            place += 1
        first = stages[place] if place < len(stages) else None
        if isinstance(first, ast.Stats) and all(
                isinstance(stage, (ast.Where, ast.Sort, ast.Head, ast.Tail))
                for stage in stages[place + 1:]):
            same = [name for name in names if name in first.by]
    else:
        changes = sample_changes(query)
        if changes is None:
            same = names
        elif changes:
            touched = list(changes["changed"]) + list(changes["made"])
            if not any("*" in other for other in touched):
                same = [name for name in names
                        if not any(name == other or name.startswith(other + ".")
                                   or other.startswith(name + ".") for other in touched)]
    return {"where": where, "same": sorted(set(same))}
