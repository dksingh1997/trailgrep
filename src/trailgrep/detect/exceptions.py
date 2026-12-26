"""Rule exceptions: filters that take matches away from a rule.

An exception belongs to one rule and holds a filter in the query language, an author, a
reason and an optional expiry (docs/spec/product.md, section 6). It works in two places:

1. **Events.** The filter is AND-NOT-ed onto the rule's filter, so an event that matches
   the exception never reaches the rule's stages. The stream matcher applies it when the
   event is observed; a scheduled rule gets it in its query.
2. **Result rows.** A row that matches the exception is dropped after the stages ran.
   This is what makes an exception on a `stats ... by` column or on the alert's group
   value take effect at once, also for events already counted. It is only applied when
   every field the exception names is a column of the row; a row that lacks the field
   says nothing about it.

An exception with `expires_at` stops applying to events whose `_time` is at or after the
expiry, and to rows of evaluations at or after it.
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass
from typing import Any, Callable, Dict, FrozenSet, Iterable, List, Optional

from trailgrep.query import QueryError, ast, compile_predicate, parse

from .alerting import epoch, iso
from .rules import RuleError

__all__ = ["RuleException", "ExceptionSet", "compile_exception"]

_NOT_ALLOWED = (ast.InSet, ast.Subquery, ast.ToScalar, ast.Var, ast.TableVar, ast.LookupTable)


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


@dataclass
class RuleException(object):
    id: str
    rule_id: str
    filter: str
    node: Any
    predicate: Callable[[Dict[str, Any]], bool]
    fields: Optional[FrozenSet[str]]      # None: cannot be judged on a result row
    expires: Optional[float] = None       # epoch seconds
    author: Optional[str] = None
    reason: Optional[str] = None
    enabled: bool = True

    def active_at(self, moment: float) -> bool:
        return self.enabled and (self.expires is None or float(moment) < self.expires)

    def excludes_event(self, event: Dict[str, Any], event_seconds: Optional[float]) -> bool:
        if not self.enabled:
            return False
        if self.expires is not None and (event_seconds is None or event_seconds >= self.expires):
            return False
        return bool(self.predicate(event))

    def excludes_row(self, row: Dict[str, Any], moment: float) -> bool:
        if self.fields is None or not self.active_at(moment):
            return False
        if not all(name in row for name in self.fields):
            return False
        return bool(self.predicate(row))


def _row_fields(node: Any) -> Optional[FrozenSet[str]]:
    names = set()
    for found in _walk(node):
        if isinstance(found, ast.Term):
            if found.field is None or "*" in found.field:
                return None
            names.add(found.field)
        elif isinstance(found, (ast.Exists, ast.InValues)):
            if "*" in found.field:
                return None
            names.add(found.field)
    return frozenset(names) if names else None


def compile_exception(doc: Dict[str, Any]) -> RuleException:
    """Check and compile one exception. Raises `RuleError` naming the field."""
    if not isinstance(doc, dict):
        raise RuleError("an exception is a mapping with `filter` and `reason`")
    text = doc.get("filter")
    if not isinstance(text, str) or not text.strip():
        raise RuleError("is required: a filter such as `userIdentity.arn=...`", field="filter")
    try:
        query = parse(text)
    except QueryError as err:
        raise RuleError("does not parse: %s" % (err,), field="filter",
                        position=getattr(err, "position", None))
    if query.stages or query.lets:
        raise RuleError("an exception is a filter; it cannot have pipeline stages or let",
                        field="filter")
    if query.indexes:
        raise RuleError("an exception cannot name an index", field="filter")
    if isinstance(query.filter, ast.MatchAll):
        raise RuleError("would suppress every match; pause the rule instead", field="filter")
    if any(isinstance(node, _NOT_ALLOWED) for node in _walk(query.filter)):
        raise RuleError("an exception cannot use sets, subqueries or lookup tables",
                        field="filter")
    try:
        predicate = compile_predicate(query.filter)
    except QueryError as err:
        raise RuleError("cannot be matched: %s" % (err,), field="filter")
    expires = None
    if doc.get("expires_at") not in (None, ""):
        expires = epoch(doc["expires_at"])
        if expires is None:
            raise RuleError("must be an RFC 3339 time such as 2027-01-31T00:00:00Z",
                            field="expires_at")
    for key in ("reason", "author"):
        if doc.get(key) is not None and not isinstance(doc[key], str):
            raise RuleError("must be text", field=key)
    if doc.get("enabled") is not None and not isinstance(doc["enabled"], bool):
        raise RuleError("must be true or false", field="enabled")
    return RuleException(
        id=str(doc.get("id") or ""), rule_id=str(doc.get("rule_id") or ""), filter=text,
        node=query.filter, predicate=predicate, fields=_row_fields(query.filter),
        expires=expires, author=doc.get("author"), reason=doc.get("reason"),
        enabled=doc.get("enabled", True) is not False)


class ExceptionSet(object):
    """The exceptions of every rule, compiled. Exceptions that do not compile are kept in
    `errors` and otherwise ignored, so one bad record cannot stop a rule."""

    def __init__(self, exceptions: Iterable[Any] = ()):
        self._by_rule: Dict[str, List[RuleException]] = {}
        self.errors: List[Dict[str, Any]] = []
        for item in exceptions:
            if isinstance(item, RuleException):
                compiled = item
            else:
                try:
                    compiled = compile_exception(item)
                except RuleError as err:
                    self.errors.append({"id": item.get("id") if isinstance(item, dict) else None,
                                        "error": str(err)})
                    continue
            if compiled.enabled and compiled.rule_id:
                self._by_rule.setdefault(compiled.rule_id, []).append(compiled)

    def __len__(self) -> int:
        return sum(len(items) for items in self._by_rule.values())

    def for_rule(self, rule_id: str) -> List[RuleException]:
        return self._by_rule.get(rule_id, [])

    def event_excluded(self, rule_id: str, event: Dict[str, Any],
                       event_seconds: Optional[float]) -> Optional[RuleException]:
        for item in self._by_rule.get(rule_id, ()):
            if item.excludes_event(event, event_seconds):
                return item
        return None

    def row_excluded(self, rule_id: str, row: Dict[str, Any],
                     moment: float) -> Optional[RuleException]:
        for item in self._by_rule.get(rule_id, ()):
            if item.excludes_row(row, moment):
                return item
        return None

    def filter_for(self, rule_id: str, node: Any, window_start: float) -> Any:
        """The rule's filter with every exception AND-NOT-ed on. An exception that expired
        at or before `window_start` cannot match an event of the window and is left out;
        one that expires later only takes events before its expiry."""
        extra = []
        for item in self._by_rule.get(rule_id, ()):
            if item.expires is None:
                extra.append(ast.Not(item.node))
            elif item.expires > float(window_start):
                before = ast.Term("_time", "<", ast.Value(iso(item.expires), True))
                extra.append(ast.Not(ast.And((item.node, before))))
        if not extra:
            return node
        if node is None or isinstance(node, ast.MatchAll):
            return extra[0] if len(extra) == 1 else ast.And(tuple(extra))
        return ast.And((node,) + tuple(extra))
