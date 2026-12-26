"""Choose how a rule is evaluated. See docs/spec/detections.md, section 2.

    plan = plan_rule(rule)
    plan.mode      # "stream", "scheduled" or "correlation"
    plan.reason    # one sentence: why this mode

**Stream** is for rules of the shape `filter [| where ...]`, optionally followed by
`| stats <count, sum, min, max, dc, values> [by ...] [| where ...]`. The filter and the
`where` stages before `stats` are tested on every event at ingest; matches go into
per-minute buckets of partial aggregates that the evaluator merges.

**Scheduled** is everything else: the query runs through `trailgrep.query.execute`.

A rule of the stream shape is still scheduled when per-minute buckets could not give the
same answer as the engine would:

- the query names indexes with `_index` (an event at ingest does not say where it goes);
- it uses `let`, a subquery, a set or a lookup table;
- a `where` before `stats` calls `now()`;
- an aggregate takes an expression, or `dc` takes several fields;
- `window` or `every` is not a whole number of minutes, or `window` is longer than a day.

The plan also carries what the stream matcher indexes the rule by: the `_type` values the
filter requires and one further set of keys (an exact field value, or a token that must
appear in a field or anywhere in the event).
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from trailgrep.core.tokenize import has_wildcard, tokenize
from trailgrep.query import ast
from trailgrep.query.predicate import parse_network, parse_number

from .rules import Rule

__all__ = ["RulePlan", "plan_rule", "index_keys", "STREAM_AGGREGATES", "MAX_STREAM_WINDOW"]

STREAM_AGGREGATES = ("count", "sum", "min", "max", "dc", "values")
MAX_STREAM_WINDOW = 86400
_ALIASES = {"countdistinct": "dc", "distinct_count": "dc"}
_UNRESOLVED = (ast.InSet, ast.Subquery, ast.ToScalar, ast.Var, ast.TableVar, ast.LookupTable)

#: An index key: ("eq", field, value) or ("tok", field or None, token).
Key = Tuple[str, Optional[str], str]


@dataclass(frozen=True)
class RulePlan(object):
    rule_id: str
    mode: str                                  # stream | scheduled | correlation
    reason: str
    filter: Any = None                         # the filter node
    pre: Tuple[Any, ...] = ()                  # `where` stages tested on every event
    stats: Any = None                          # the `stats` stage, if any
    post: Tuple[Any, ...] = ()                 # `where` stages after `stats`
    types: Tuple[str, ...] = ()                # `_type` values the filter requires
    keys: Tuple[Key, ...] = ()                 # the event must have one of these

    @property
    def is_stream(self) -> bool:
        return self.mode == "stream"

    def to_dict(self) -> Dict[str, Any]:
        return {"mode": self.mode, "reason": self.reason, "types": list(self.types)}


def _walk(node: Any) -> Any:
    if isinstance(node, tuple):
        for item in node:
            for found in _walk(item):
                yield found
    elif dataclasses.is_dataclass(node) and not isinstance(node, type):
        yield node
        for spec in dataclasses.fields(node):
            for found in _walk(getattr(node, spec.name)):
                yield found


def aggregate_name(agg: Any) -> str:
    name = str(agg.func).lower()
    return _ALIASES.get(name, name)


def _split(stages: Tuple[Any, ...]) -> Optional[Tuple[Tuple[Any, ...], Any, Tuple[Any, ...]]]:
    """`(where before stats, stats, where after stats)`, or None for another shape."""
    pre: List[Any] = []
    post: List[Any] = []
    stats = None
    for stage in stages:
        if isinstance(stage, ast.Where):
            (post if stats is not None else pre).append(stage)
        elif isinstance(stage, ast.Stats) and stats is None:
            stats = stage
        else:
            return None
    return tuple(pre), stats, tuple(post)


def _why_scheduled(rule: Rule) -> Optional[str]:
    query = rule.parsed
    if query is None:
        return "the query did not parse"
    if query.lets:
        return "the query uses let"
    if query.indexes:
        return "the query names indexes with _index"
    if any(isinstance(node, _UNRESOLVED) for node in _walk(query)):
        return "the query uses a set, a subquery or a lookup table"
    shape = _split(tuple(query.stages or ()))
    if shape is None:
        for stage in query.stages:
            if not isinstance(stage, (ast.Where, ast.Stats)):
                return "the stage `%s` runs in the engine" % type(stage).__name__.lower()
        return "the query has more than one stats stage"
    pre, stats, _ = shape
    for stage in pre:
        if any(isinstance(node, ast.Call) and node.name == "now" for node in _walk(stage)):
            return "a where before stats calls now()"
    if stats is not None:
        for agg in stats.aggs:
            name = aggregate_name(agg)
            if name not in STREAM_AGGREGATES:
                return "the aggregate %s() cannot be merged from per-minute buckets" % name
            if agg.expr is not None:
                return "the aggregate %s() takes an expression" % name
            if agg.extra_fields:
                return "dc() over several fields is counted in the engine"
            if agg.field is None and name != "count":
                return "the aggregate %s() needs a field" % name
    if rule.window % 60 or rule.every % 60:
        return "window and every are not whole minutes"
    if rule.window > MAX_STREAM_WINDOW:
        return "the window is longer than a day"
    return None


# --------------------------------------------------------------------------- index keys


def _term_keys(term: ast.Term) -> Optional[List[Key]]:
    value = term.value
    if not isinstance(value, ast.Value):
        return None
    text = value.text
    if not value.quoted and has_wildcard(text):
        return None
    if term.field is not None and ("*" in term.field or "`" in term.field):
        return None
    if term.op == "=":
        if term.field is None or text == "":
            return None
        # A number compares numerically and a network matches addresses inside it, so
        # neither is the plain text of a leaf.
        if parse_number(text) is not None or parse_network(text) is not None:
            return None
        return [("eq", term.field, text)]
    if term.op == ":":
        if term.field is not None and parse_network(text) is not None:
            return None
        tokens = tokenize(text)
        if not tokens or any(len(token) > 60 for token in tokens):
            return None
        return [("tok", term.field, max(tokens, key=len))]
    return None


def _keys(node: Any) -> Optional[List[Key]]:
    """Keys such that the node can only be true for an event that has one of them, or
    None when no such set is known."""
    if isinstance(node, ast.Term):
        return _term_keys(node)
    if isinstance(node, ast.Or):
        found: List[Key] = []
        for child in node.children:
            keys = _keys(child)
            if keys is None:
                return None
            found.extend(keys)
        return list(dict.fromkeys(found)) or None
    if isinstance(node, ast.And):
        options = [keys for keys in (_keys(child) for child in node.children) if keys]
        return _best(options)
    return None


def _score(keys: List[Key]) -> Tuple[int, int, int]:
    """Lower is more selective: fewer keys, exact values before tokens, longer values."""
    exact = all(key[0] == "eq" for key in keys)
    return (len(keys), 0 if exact else 1, -min(len(key[2]) for key in keys))


def _best(options: List[List[Key]]) -> Optional[List[Key]]:
    return min(options, key=_score) if options else None


def index_keys(node: Any) -> Tuple[Tuple[str, ...], Tuple[Key, ...]]:
    """`(types, keys)` for a filter: the `_type` values it requires (empty for any type)
    and one more key set (empty when the rule must see every event of those types)."""
    conjuncts = list(node.children) if isinstance(node, ast.And) else [node]
    types: Optional[List[str]] = None
    options: List[List[Key]] = []
    for child in conjuncts:
        keys = _keys(child)
        if not keys:
            continue
        if all(key[0] == "eq" and key[1] == "_type" for key in keys):
            values = [key[2] for key in keys]
            # Two `_type` requirements: an event must satisfy both.
            types = values if types is None else [value for value in types if value in values]
        else:
            options.append(keys)
    best = _best(options)
    return tuple(types or ()), tuple(best or ())


def plan_rule(rule: Rule) -> RulePlan:
    """The evaluation mode of a rule, with the reason and the parts each mode needs."""
    if rule.is_correlation:
        return RulePlan(rule.id, "correlation", "a correlation rule reads the detections store")
    reason = _why_scheduled(rule)
    query = rule.parsed
    if reason is not None:
        return RulePlan(rule.id, "scheduled", reason,
                        filter=query.filter if query is not None else None)
    pre, stats, post = _split(tuple(query.stages or ()))  # type: ignore[misc]
    types, keys = index_keys(query.filter)
    shape = "filter" + (", per-event where" if pre else "") + \
        (", mergeable stats" if stats is not None else "")
    return RulePlan(rule.id, "stream", "stream shape: %s" % shape, filter=query.filter,
                    pre=pre, stats=stats, post=post, types=types, keys=keys)
