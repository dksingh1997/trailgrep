"""Running a query as a caller: allowed indexes, restriction filter and masked fields.

    result = run_scoped(query, engine, access.scope, execute, start, end, limit=100, ...)

What it enforces (docs/spec/product.md, section 7):

- **Indexes.** Every query and subquery is rewritten to name exactly the indexes it will
  read. Without `_index` that is every ordinary index the caller may read; the built-in
  indexes (`_audit`, `_usage`, `_detections`) are read only when named, and only with the
  permission that grants them. Naming an index outside the scope is refused.
- **Detections made from a built-in index.** A detection keeps text and sample events of
  the index its rule read. One made from `_audit` or `_usage` is left out of a search
  of `_detections` for a caller who does not read that index whole, as it is left out
  of their alert list (`_made_from_hidden`). The filter that leaves them out is
  AND-NOT-ed into the query and every subquery that reads `_detections` alone, after
  the caller's own words were checked; a query that reads it together with other
  indexes gets it as a restriction of that one index.
- **Restriction filter.** The filter of the caller's roles is AND-ed into the query and
  every subquery by the executor.
- **Masked fields.** A query that names a masked field is refused. Masked fields are
  removed from every event and table that comes back. So are the lists that repeat a
  masked field: a role that hides `ecs.source.ip` is not shown `ecs.related.ip`, which
  holds the same address, and cannot name it in a query (`trailgrep.server.related`).

Two cases need more care than one call to the executor, and are run in memory instead
(scan, mask, then stages):

- the indexes a query reads are restricted or masked differently by the caller's roles;
- the caller has masked fields and the query holds a free-text term. A free-text term
  searches every field, so the engine would also match it inside a masked field. The
  engine is asked the query without it (`_for_engine`), and the events are matched
  against the whole filter after masking; only those that match are kept. The same
  for `field=*` on a field that a masked field can lie below.
- the caller has masked fields and the query names a normalised field (`ecs.*`), or a
  field glob that can match one. A normalised value is computed from the vendor's own
  fields, so it may be a copy of a masked one; `trailgrep.server.derived` removes those
  copies event by event, and the filter and the stages then see only what is left.

Queries with subqueries or `let` bindings cannot be run that way and are refused in those
two cases with a message that says what to change.

- **Events being deleted.** A deletion hides its events at once and the engine removes
  them later (`trailgrep.lifecycle`). `exclusions` is that package's `exclusion_groups` for
  the app: the filters of the pending deletions of the indexes a query reads. They are
  AND-NOT-ed into the query and every subquery here, for every caller, the system
  included, so a search, a dashboard panel, an entity page, a rule test and an export all
  leave the same events out. The engine answers these filters on the stored event, so a
  masked field in one hides nothing from it; what the caller wrote is still checked
  against what the caller may see. When a pending filter also matches live events of
  another index the query reads, the indexes are read apart, in memory, as indexes with
  different restrictions are.

Either way `meta` means what the executor's means: `more` is true when matching events
remain beyond the ones returned, and a scan that stopped at `max_scan` sets `partial`,
clears `exact`, sets `more` and adds a note. A query that has no index to read is pinned
to `NO_INDEX`, a stand-in that is never shown: the note quotes what the caller wrote.
"""

import copy
import dataclasses
import fnmatch
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from trailgrep import searchguard
from trailgrep.api import ApiError
from trailgrep.query import ast
from trailgrep.query.provenance import referenced_fields, walk
from trailgrep.query.result import Result, new_meta
from trailgrep.query.stages import LOOK_EVERY, newest_first_key

from . import derived, related
from .visibility import Visibility

__all__ = ["SYSTEM_INDEXES", "run_scoped", "referenced_fields", "mask_result", "mask_event",
           "hide_pending", "Refused"]

#: Query name of each built-in index and the engine index behind it.
SYSTEM_INDEXES = {"_audit": "audit", "_usage": "usage", "_detections": "detections"}
SYSTEM_PERMISSIONS = {"_audit": "audit:read", "_usage": "usage:read",
                      "_detections": "alerts:read"}
_RESERVED = {name: alias for alias, name in SYSTEM_INDEXES.items()}
#: Where a detection in the `_detections` index says which indexes its events came from:
#: the indexes it names and the index of each sample event it keeps
#: (`trailgrep.detect.alerting.provenance`).
_MADE_FROM = ("provenance.indexes", "samples._index")
#: An index pattern that matches no index name; stands for "nothing readable".
NO_INDEX = "~none*"
#: What a caller reads in place of any note that would hold `NO_INDEX`.
NO_INDEX_NOTE = "no index that you may read matches the query; nothing was searched"
#: The note of a result that was put together here because a deletion is pending.
APART_NOTE = ("run in memory: events are being deleted from one of the indexes read, and "
              "the others hold events that match the same filter")
#: `exclusions(index names)`: `[(index names, filters as query text), ...]`.
Exclusions = Callable[[List[str]], List[Tuple[List[str], List[str]]]]
_EXCLUSION_NODES = {}  # type: Dict[str, Any]
_NEEDS_RESOLVING = (ast.Subquery, ast.InSet, ast.TableVar, ast.Var, ast.ToScalar)


class Refused(ApiError):
    """A query the caller's data scope does not allow. `audit_reason` goes to the audit
    log; the message goes to the caller."""

    def __init__(self, message: str, code: str = "forbidden", reason: str = "",
                 **details: Any):
        ApiError.__init__(self, 403, code, message, **details)
        self.audit_reason = reason or message


# --------------------------------------------------------------------------- AST helpers


def _map_queries(node: Any, change: Callable[[ast.Query], ast.Query]) -> Any:
    """Rebuild `node` with `change` applied to every `Query` in it, innermost first."""
    if isinstance(node, tuple):
        changed = tuple(_map_queries(item, change) for item in node)
        return changed if any(new is not old for new, old in zip(changed, node)) else node
    if dataclasses.is_dataclass(node) and not isinstance(node, type):
        updates = {}
        for spec in dataclasses.fields(node):
            old = getattr(node, spec.name)
            new = _map_queries(old, change)
            if new is not old:
                updates[spec.name] = new
        if updates:
            node = dataclasses.replace(node, **updates)
        if isinstance(node, ast.Query):
            node = change(node)
    return node


def _has_free_text(query: Any) -> bool:
    return any(isinstance(node, ast.Term) and node.field is None for node in walk(query))


def _names_normalised(query: Any) -> bool:
    """True when the query names a field of the normalised copy, or a field glob that
    can match one."""
    return any(derived.names_normalised(field) for field in referenced_fields(query))


def _asks_below(query: Any, scopes: Sequence[Any]) -> bool:
    """True when the query asks whether a field holds anything (`user=*`) and one of
    `scopes` masks a field that can lie below it. The question is answered by any value
    at or below the field, so the answer of the engine would count the hidden ones."""
    return any(isinstance(node, ast.Exists) and _reads_hidden(node, scopes)
               for node in walk(query))


def _reads_hidden(part: Any, scopes: Sequence[Any]) -> bool:
    """True when what one part of a filter says about an event can depend on a field
    that one of `scopes` masks, though the part names no masked field (that is refused):

    - a free-text term: it is looked for in every field;
    - a normalised field: `ecs.source.ip` is computed from the vendor's field, which
      may be the masked one;
    - `field=*` on a field that a masked one can lie below: it asks whether anything
      is there.

    A part that is not known here reads hidden data until it is known not to."""
    field = getattr(part, "field", None)
    if not isinstance(field, str) or derived.names_normalised(field):
        return True
    if isinstance(part, ast.Exists):
        return any(not scope.may_reference(field + ".**") for scope in scopes)
    return not isinstance(part, (ast.Term, ast.InValues))


def _for_engine(node: Any, scopes: Sequence[Any], wanted: bool = True) -> Any:
    """The filter `node` as the engine is asked it for a caller with masks: without the
    parts that read hidden data (`_reads_hidden`). The engine answers on the stored
    event. Asked such a part, what it returns, how much it reads and how long it takes
    would all follow from the hidden values: `NOT s3cr3t` drops the events that hold
    the word in a masked field, and that an event is missing says what its masked
    field holds.

    The answer is a filter that every event passes which passes `node` once its masked
    fields are gone (the events are then checked against `node` itself, masked), and
    that asks nothing about a hidden value. A part that reads hidden data is taken for
    true where it can only add events and for false below a `NOT` (`wanted` says which
    side this is). The answer is a filter node, or True or False for a filter that says
    nothing any more."""
    if isinstance(node, ast.MatchAll):
        return True
    if isinstance(node, ast.Not):
        inner = _for_engine(node.child, scopes, not wanted)
        return (not inner) if isinstance(inner, bool) else ast.Not(inner)
    if isinstance(node, (ast.And, ast.Or)):
        both = isinstance(node, ast.And)
        parts = [_for_engine(child, scopes, wanted) for child in node.children]
        if any(part is (not both) for part in parts):
            return not both             # `and` with a false part, `or` with a true one
        parts = [part for part in parts if not isinstance(part, bool)]
        if not parts:
            return both
        return parts[0] if len(parts) == 1 else type(node)(tuple(parts))
    return wanted if _reads_hidden(node, scopes) else node


def _is_simple(query: ast.Query) -> bool:
    """True when the query can be run as "scan, then stages" without resolving anything."""
    if query.lets:
        return False
    return not any(isinstance(node, _NEEDS_RESOLVING) for node in walk(query))


def _event_only(query: ast.Query) -> bool:
    stages = query.stages or ()
    return not stages or (len(stages) == 1 and isinstance(stages[0], ast.Head))


# --------------------------------------------------------------------------- indexes


def readable_indexes(scope: Any, engine_names: Sequence[str]) -> Dict[str, Any]:
    """Engine index name to its `IndexScope`, for every index the caller may read."""
    found = {}  # type: Dict[str, Any]
    for name in engine_names:
        if name in _RESERVED:
            continue
        index_scope = scope.for_index(name)
        if index_scope.allowed:
            found[name] = index_scope
    for alias, name in SYSTEM_INDEXES.items():
        if name in engine_names:
            index_scope = scope.for_index(alias)
            if index_scope.allowed:
                found[name] = index_scope
    return found


def _made_from_hidden(scope: Any) -> Optional[str]:
    """A filter that matches the detections made from a built-in index this caller does
    not read whole (`_audit`, `_usage`), or None when they read both whole.

    Reading `_detections` takes `alerts:read`, and a detection made from audit events
    carries them: its title, its group values and its samples. `Visibility.alert` keeps
    such an alert from a caller without `audit:read`; this keeps the detection from
    their searches, by what the detection says of its origin (`_MADE_FROM`). A rule
    that names the index is held to the name as it wrote it (`_audit`), a read to the
    engine's name (`audit`), so both are looked for. A role that grants the index with
    a filter or with masks reads a part of it, and no filter here can say which
    detections that part made: all of them are left out."""
    names = []  # type: List[str]
    for alias in sorted(SYSTEM_INDEXES):
        if alias == "_detections":
            continue
        try:
            found = scope.for_index(alias)
            whole = found.allowed and not found.restriction_filters and not found.mask_sets
        except Exception:  # noqa: BLE001 - a scope that cannot be read reads none of it
            whole = False
        if not whole:
            names.extend((SYSTEM_INDEXES[alias], alias))
    if not names:
        return None
    listed = ", ".join('"%s"' % name for name in names)
    return " or ".join("%s in (%s)" % (field, listed) for field in _MADE_FROM)


def _hidden_node(hidden: str, parse: Callable[[str], Any]) -> Any:
    """The filter node of `_made_from_hidden`. Fails closed: when the filter cannot be
    read the query is not run, it does not show the detections."""
    try:
        parsed = parse(hidden)
    except Exception:  # noqa: BLE001 - never run without the filter
        parsed = None
    if parsed is None or parsed.stages or parsed.indexes or parsed.lets \
            or isinstance(parsed.filter, ast.MatchAll):
        raise Refused(
            "The built-in index _detections cannot be searched for you at the moment: "
            "what to leave out of it could not be worked out, so the query was not run.",
            reason="the filter on _detections does not parse", index="_detections")
    return parsed.filter


def _without_hidden(index_scope: Any, hidden: str) -> Any:
    """The scope of the `_detections` index with the detections `hidden` matches left
    out: the caller's own restriction filters, each with `and not (hidden)`."""
    kept = copy.copy(index_scope)
    kept.restriction_filters = ["(%s) and not (%s)" % (text, hidden)
                                for text in index_scope.restriction_filters] \
        or ["not (%s)" % hidden]
    return kept


def _choose(patterns: Sequence[str], scope: Any, readable: Dict[str, Any],
            engine_names: Sequence[str]) -> List[str]:
    """The engine indexes one query reads."""
    ordinary = [name for name in sorted(readable) if name not in _RESERVED]
    if not patterns:
        return ordinary
    chosen = []  # type: List[str]
    for pattern in patterns:
        if not isinstance(pattern, str) or not pattern:
            raise ApiError.bad_request("An index name must be text.", "invalid_query")
        if pattern in SYSTEM_INDEXES:
            name = SYSTEM_INDEXES[pattern]
            if not scope.for_index(pattern).allowed:
                needed = SYSTEM_PERMISSIONS[pattern]
                raise Refused(
                    "Your role cannot read the built-in index %s. It needs the permission "
                    "%s." % (pattern, needed), reason="missing permission %s" % needed,
                    needs=[needed], index=pattern)
            if pattern == "_detections" and not Visibility(scope).unrestricted:
                # A detection carries text and sample events from any index. A caller
                # whose roles limit indexes, rows or fields reads alerts through the
                # alert list, which applies that limit alert by alert.
                raise Refused(
                    "Your role limits the data you may read, so the built-in index "
                    "_detections cannot be searched. The alert list shows the alerts you "
                    "may see.", reason="_detections with a limited data scope",
                    index=pattern)
            if name not in engine_names:
                raise ApiError.bad_request(
                    "The built-in index %s has no data yet. It is created when the server "
                    "first writes to it." % pattern, "unknown_index", index=pattern)
            found = [name]
        elif pattern in _RESERVED or pattern.startswith("_"):
            raise ApiError.bad_request(
                "There is no index named %s. The built-in indexes are written _audit, "
                "_usage and _detections." % pattern, "unknown_index", index=pattern)
        elif "*" in pattern:
            found = [name for name in ordinary if fnmatch.fnmatchcase(name, pattern)]
        elif pattern in readable:
            found = [pattern]
        elif scope.for_index(pattern).allowed:
            raise ApiError.bad_request("There is no index named %s." % pattern,
                                       "unknown_index", index=pattern)
        else:
            raise Refused("Your role cannot read the index %s." % pattern,
                          reason="index is outside the data scope", index=pattern)
        for name in found:
            if name not in chosen:
                chosen.append(name)
    return chosen


# --------------------------------------------------------------------------- masking


def mask_event(index_scope: Any, event: Any, lists: Optional[Sequence[str]] = None) -> Any:
    """One event as a caller with this scope may see it: without the masked fields,
    without the `ecs` values computed from them (`trailgrep.server.derived`) and without
    the lists that repeat a masked field (`trailgrep.server.related`). `lists` is
    `related.hidden(index_scope)` for a caller that already has it."""
    if not index_scope.mask_sets:
        return event
    if lists is None:
        lists = related.hidden(index_scope)
    return related.strip(derived.mask_event(index_scope, event), lists)


def _masker(index_scope: Any) -> Callable[[Any], Any]:
    """`mask_event` for one scope, as the executor takes it (`execute`'s `mask`)."""
    lists = related.hidden(index_scope)
    return lambda event: mask_event(index_scope, event, lists)


def mask_result(result: Result, index_scope: Any) -> Result:
    """Remove masked fields from the events or the table of a result, in place."""
    if not index_scope.mask_sets:
        return result
    lists = related.hidden(index_scope)
    if result.events is not None:
        result.events = [mask_event(index_scope, event, lists) for event in result.events]
    if result.columns is not None:
        columns = list(result.columns)
        kept = related.columns([name for name in columns
                                if not index_scope.is_masked(name)], lists)
        rows = []
        for row in result.rows or []:
            shown = index_scope.mask_event(dict(zip(columns, row)))
            rows.append([shown.get(name) for name in kept])
        result.columns, result.rows = kept, rows
    return result


def _restriction(index_scope: Any, parse: Callable[[str], Any]) -> Any:
    """The restriction filter of a scope as a filter node, or None. Fails closed."""
    text = index_scope.restriction_filter
    if not text:
        return None
    try:
        parsed = parse(text)
    except Exception:  # noqa: BLE001 - a filter that no longer parses must not open the data
        parsed = None
    if parsed is None or parsed.stages or parsed.indexes or parsed.lets:
        raise Refused(
            "The restriction filter of your role cannot be applied, so the query was not "
            "run. Ask an administrator to correct the role.", "restriction_invalid",
            reason="restriction filter does not parse")
    return None if isinstance(parsed.filter, ast.MatchAll) else parsed.filter


def _check_fields(query: ast.Query, groups: Sequence[Tuple[List[str], Any]]) -> None:
    if not any(index_scope.mask_sets for _, index_scope in groups):
        return
    lists = [related.hidden(index_scope) for _, index_scope in groups]
    for field in referenced_fields(query):
        for (_, index_scope), hidden in zip(groups, lists):
            if not index_scope.may_reference(field):
                raise Refused(
                    "Your role hides the field %s, so a query cannot use it. Remove it "
                    "from the query." % field, "masked_field",
                    reason="query names the masked field %s" % field, field=field)
            repeats = related.names(field, hidden)
            if repeats is not None:
                # A filter or a group on the list would give the hidden values back.
                raise Refused(
                    "Your role hides a field whose values %s repeats, so a query cannot "
                    "use %s. Remove it from the query."
                    % (repeats, field if field == repeats else "%s (it can match %s)"
                       % (field, repeats)), "masked_field",
                    reason="query names %s, which repeats a masked field" % repeats,
                    field=field)


# --------------------------------------------------------------------------- deletions


def _unavailable() -> ApiError:
    return ApiError.unavailable(
        "Events are being deleted from this deployment, and what to leave out of a search "
        "could not be worked out, so the query was not run. Try again in a moment.",
        "deletions_unavailable")


def _exclusion_node(text: str, parse: Callable[[str], Any]) -> Any:
    """The filter node of one pending deletion. Fails closed: a filter that cannot be
    read stops the query, it does not show the events."""
    node = _EXCLUSION_NODES.get(text)
    if node is None:
        try:
            parsed = parse(text)
        except Exception:  # noqa: BLE001 - never run without the filter
            parsed = None
        if parsed is None or parsed.stages or parsed.indexes or parsed.lets:
            raise _unavailable()
        if len(_EXCLUSION_NODES) > 500:
            _EXCLUSION_NODES.clear()
        node = _EXCLUSION_NODES[text] = parsed.filter
    return node


def _without(node: Any, filters: Sequence[Any]) -> Any:
    """`node and not f1 and not f2 ...`."""
    parts = [] if isinstance(node, ast.MatchAll) else [node]
    parts.extend(ast.Not(item) for item in filters)
    if not parts:
        return node
    return parts[0] if len(parts) == 1 else ast.And(tuple(parts))


def _pending(exclusions: Exclusions, names: Sequence[str], parse: Callable[[str], Any]
             ) -> List[Tuple[List[str], List[Any]]]:
    """`[(engine index names, filter nodes), ...]` for the indexes one query reads: the
    groups that can each be searched with one list of filters to leave out. The answer
    must account for every index asked about; one that does not stops the query."""
    shown = dict((_shown(name), name) for name in names)
    found = exclusions(list(shown))
    groups = []  # type: List[Tuple[List[str], List[Any]]]
    seen = set()  # type: Set[str]
    for members, texts in found:
        mine = [shown[name] for name in members if name in shown and shown[name] not in seen]
        seen.update(mine)
        if mine:
            groups.append((mine, [_exclusion_node(item, parse) for item in texts]))
    if seen != set(names):
        raise _unavailable()
    return groups


def hide_pending(query: Any, exclusions: Optional[Exclusions], parse: Callable[[str], Any]
                 ) -> Tuple[Any, List[Tuple[Any, List[Tuple[List[str], List[Any]]]]]]:
    """`(query, apart)`: the query with the filter of every pending deletion AND-NOT-ed
    into it and into each subquery, for a query whose `indexes` are already engine names.

    `apart` lists the query nodes that could not be changed that way, each with its
    groups: a pending filter also matches live events of another index the node reads,
    so its indexes must be searched one group at a time. Empty in the usual case."""
    apart = []  # type: List[Tuple[Any, List[Tuple[List[str], List[Any]]]]]
    if exclusions is None:
        return query, apart
    asked = {}  # type: Dict[Tuple[str, ...], List[Tuple[List[str], List[Any]]]]

    def hide(node: ast.Query) -> ast.Query:
        names = tuple(name for name in node.indexes or () if name != NO_INDEX)
        if not names:
            return node
        if names not in asked:
            asked[names] = _pending(exclusions, names, parse)
        groups = asked[names]
        if len(groups) == 1:
            filters = groups[0][1]
            return dataclasses.replace(node, filter=_without(node.filter, filters)) \
                if filters else node
        apart.append((node, groups))
        return node

    return _map_queries(query, hide), apart


# --------------------------------------------------------------------------- running


def run_scoped(query: Any, engine: Any, scope: Any, execute: Callable[..., Result],
               start: Optional[int], end: Optional[int], limit: int = 100,
               max_scan: int = 200000, lookups: Any = None, now: Any = None,
               parse: Optional[Callable[[str], Any]] = None,
               exclusions: Optional[Exclusions] = None, after: Any = None) -> Result:
    """Run a parsed query inside a data scope. See the module docstring.

    scope: a `trailgrep.auth.DataScope`. execute: `trailgrep.query.execute` or a stand-in with
    the same signature. exclusions: `trailgrep.lifecycle.exclusion_groups` for the app, or
    None when nothing can be pending. Raises `Refused` (403) or `ApiError` (400, or 503
    when the pending deletions cannot be applied) with plain messages.

    after: the `cursor` of an earlier result of this query for this caller; the events
    that follow it are returned (`trailgrep.query.execute`). A result has a cursor only
    when one call to the executor answered it. A query that is put together in memory
    here has none, and `after` with such a query is a 409 (`cursor_invalid`): what the
    query reads changed between the two calls.
    """
    if parse is None:
        from trailgrep.query import parse as parse_query
        parse = parse_query
    engine_names = sorted(engine.list_indexes())
    readable = readable_indexes(scope, engine_names)
    detections = SYSTEM_INDEXES["_detections"]
    # What to leave out of `_detections` for this caller, and whether a query in here
    # reads that index together with others: see "Detections made from a built-in index".
    hidden = _made_from_hidden(scope) if detections in readable else None
    together = []  # type: List[bool]
    touched = set()  # type: Set[str]
    written = tuple(getattr(query, "indexes", None) or ())  # `_index` as the caller wrote it

    def pin(node: ast.Query) -> ast.Query:
        names = _choose(node.indexes, scope, readable, engine_names)
        touched.update(names)
        if detections in names and len(names) > 1:
            together.append(True)
        return dataclasses.replace(node, indexes=tuple(names) or (NO_INDEX,))

    query = _map_queries(query, pin)
    if hidden is not None and together:
        readable[detections] = _without_hidden(readable[detections], hidden)
    buckets = {}  # type: Dict[Any, Tuple[List[str], Any]]
    for name in sorted(touched):
        index_scope = readable[name]
        key = (tuple(index_scope.restriction_filters), index_scope.mask_sets)
        if key not in buckets:
            buckets[key] = ([], index_scope)
        buckets[key][0].append(name)
    groups = list(buckets.values())
    _check_fields(query, groups)

    hiding = [index_scope for _, index_scope in groups if index_scope.mask_sets]
    # Three kinds of query can match on a value the caller may not see: a free-text term
    # (it searches every field), a normalised field (`ecs.source.ip` is computed from
    # the vendor's field, which may be the masked one) and `field=*` on an object that a
    # masked field can lie below. They are answered from the events as the caller sees
    # them, not by the engine. See `trailgrep.server.derived`.
    recheck = bool(hiding) and (_has_free_text(query) or _names_normalised(query)
                                or _asks_below(query, hiding))
    # Everything above looked at the query as the caller wrote it. From here on it also
    # leaves out the events of pending deletions; `own` is the caller's filter, which is
    # what gets checked again against the masked events.
    own = query.filter
    if recheck:
        # The engine is not asked the parts that read hidden data: see `_for_engine`.
        seen = _for_engine(own, hiding)
        query = dataclasses.replace(
            query, filter=ast.MatchAll() if isinstance(seen, bool) else seen)
    if hidden is not None and not together and detections in touched:
        made_from = _hidden_node(hidden, parse)

        def leave_out(node: ast.Query) -> ast.Query:
            if tuple(node.indexes or ()) != (detections,):
                return node
            return dataclasses.replace(node, filter=_without(node.filter, [made_from]))

        query = _map_queries(query, leave_out)
    query, apart = hide_pending(query, exclusions, parse)
    split = None  # type: Optional[List[Tuple[List[str], List[Any]]]]
    if apart:
        if len(apart) > 1 or apart[0][0] is not query or not _is_simple(query):
            names = sorted(set(_shown(name) for _, found in apart for members, _ in found
                               for name in members))
            raise ApiError.bad_request(
                "Events are being deleted from one of the indexes this query reads, and the "
                "others hold events that match the same filter. Until the search engine has "
                "finished, a query with subqueries or let bindings must name one index: add "
                "_index=<name> (%s)." % ", ".join(names), "deletion_pending")
        split = apart[0][1]
    if len(groups) <= 1 and not recheck and split is None:
        restrict = _restriction(groups[0][1], parse) if groups else None
        options = {}  # type: Dict[str, Any]
        if written and tuple(getattr(query, "indexes", ())) == (NO_INDEX,):
            # Nothing the caller may read matches what they wrote. The executor's note
            # must quote their words, never the stand-in the query now holds.
            options["asked_indexes"] = written
        if after is not None:
            options["after"] = after
        if groups and groups[0][1].mask_sets:
            # A mask is a path in the stored event. The executor applies it to the events
            # it reads before a stage or a subquery can move a hidden value to another
            # name (`rename user as u`); `mask_result` below then hides by name.
            options["mask"] = _masker(groups[0][1])
        result = execute(query, engine, start, end, limit=limit, max_scan=max_scan,
                         lookups=lookups, now=now, restrict=restrict,
                         allowed_indexes=sorted(touched), **options)
        _hide_stand_in(result)
        return mask_result(result, groups[0][1]) if groups else result

    if after is not None:
        # The earlier result came from one call to the executor; this one would be put
        # together from several. There is no place in it to go on from.
        raise ApiError.conflict(
            "The query cannot be continued where it stopped: what it reads changed "
            "meanwhile (your roles, or events that are being deleted). Run it again.",
            "cursor_invalid")
    if not _is_simple(query):
        if len(groups) > 1:
            shown = "; ".join(", ".join(_shown(name) for name in names) for names, _ in groups)
            raise ApiError.bad_request(
                "Your roles restrict the indexes this query reads in different ways (%s), "
                "and a query with subqueries or let bindings needs indexes that share one "
                "restriction. Add _index=<name> to choose them." % shown, "scope_conflict")
        raise ApiError.bad_request(
            "Your role hides some fields, so a free-text term or a normalised field "
            "(ecs.*) cannot be combined with subqueries or let bindings. Name the field "
            "to search, for example message:error, and use the vendor's own field in "
            "place of an ecs.* one, for example eventName=ConsoleLogin. The same holds "
            "for field=* on a field that a hidden field lies below.", "scope_conflict")
    parts = []  # type: List[Tuple[List[str], Any, List[Any]]]
    for names, index_scope in groups:
        if split is None:
            parts.append((names, index_scope, []))   # the query already leaves them out
            continue
        for members, filters in split:
            mine = [name for name in names if name in members]
            if mine:
                parts.append((mine, index_scope, filters))
    return _run_in_memory(query, engine, parts, execute, start, end, limit, max_scan,
                          lookups, now, parse, recheck, own, len(groups), split is not None)


def _shown(name: str) -> str:
    return _RESERVED.get(name, name)


def _hide_stand_in(result: Result) -> None:
    """`NO_INDEX` is how this module says "nothing readable" to the executor. It is not
    a name anybody wrote, so it is never shown: not in a note, not in the index list."""
    meta = result.meta if isinstance(result.meta, dict) else {}
    notes = meta.get("notes")
    if isinstance(notes, list) and any(NO_INDEX in str(note) for note in notes):
        meta["notes"] = [NO_INDEX_NOTE if NO_INDEX in str(note) else note for note in notes]
    names = meta.get("indexes")
    if isinstance(names, list) and NO_INDEX in names:
        meta["indexes"] = [name for name in names if name != NO_INDEX]


def _scan_note(read: int, max_scan: int, scans: int, scopes: int = 0) -> str:
    """What to say when a scan in memory stopped at its budget, in the words the
    executor uses for the same thing. `read` counts only events the caller may see.
    With several scans each one has the whole budget, so the count can be above it; the
    note says why: indexes the caller's roles restrict in different ways (`scopes` of
    them), or indexes read apart because of a pending deletion."""
    if scans <= 1:
        return ("Read the newest {:,} matching events and stopped at the scan limit of "
                "{:,}; the result covers those only. Narrow the time range or the filter."
                .format(read, max_scan))
    if scopes == 1:
        return ("Read {:,} matching events and stopped at the scan limit of {:,}, which is "
                "applied to each set of indexes read apart while events are being deleted; "
                "the result covers those only. Narrow the time range or the filter, or "
                "name one index.".format(read, max_scan))
    return ("Read {:,} matching events and stopped at the scan limit of {:,}, which is "
            "applied to each set of indexes your roles restrict in one way; the result "
            "covers those only. Narrow the time range or the filter."
            .format(read, max_scan))


def _run_in_memory(query: ast.Query, engine: Any,
                   groups: Sequence[Tuple[List[str], Any, List[Any]]],
                   execute: Callable[..., Result], start: Optional[int], end: Optional[int],
                   limit: int, max_scan: int, lookups: Any, now: Any,
                   parse: Callable[[str], Any], recheck: bool, own: Any = None,
                   scopes: int = 0, apart: bool = False) -> Result:
    """Scan each group of indexes with its own restriction, mask, check free-text terms
    against what is left, then run the stages over the merged events.

    A group is `(index names, index scope, filters to leave out)`: the last are the
    pending deletions of those indexes when they differ between groups (`apart`). `own`
    is the filter as the caller wrote it; `query.filter` may also leave out the events
    of pending deletions, which the engine decides on the stored event and which is
    therefore not checked again against the masked one. `scopes` is how many ways the
    caller's roles restrict the indexes read.

    `meta` says the same things as the executor's (`trailgrep.query.execute`):

    - `more`: matching events the caller may see remain beyond the ones returned: the
      limit cut the list, or a scan stopped early. `head n` below the limit asked for
      n events and got them, which is not "more".
    - `partial`: a scan stopped at `max_scan` (or the engine cut a read short). Then
      `exact` is false, `more` is true and a note says how much was read.
    - `exact`: false as well when a scan ended at the limit with matching events left
      unread. `matched` then counts the events read so far and not the events that
      match, and nobody may take it for the total (an export decides from it whether
      its file is cut).
    - `matched`: None when it would be the events read so far and `more` does not say
      so: a `head` had its rows with matching events left unread. `at_least` then holds
      that number, as in the executor's `meta`.

    Under a mask with a free-text term the engine also matches inside hidden fields, so
    nothing the engine says about its own hits is passed on from such a scan: not its
    count (`scanned` and `matched` count what was kept), not its notes (they quote the
    count), and not its "there is more". Whether more remains is found by looking for
    one event beyond the limit that the caller may see.
    """
    from trailgrep.query import compile_predicate, run_stages
    began = time.time()
    event_only = _event_only(query)
    ceiling = max(int(limit), 0)
    want = ceiling
    limited = True  # the limit decides how many events come back, not `head`
    if event_only and query.stages:
        asked = max(int(query.stages[0].n), 0)
        want = min(want, asked)
        # `head n` up to the limit asked for n events and gets them: nothing is cut
        # short, as for the executor. Only a `head` above the limit leaves rows out.
        limited = asked > ceiling
    matches = compile_predicate(query.filter if own is None else own) if recheck else None
    meta = new_meta()
    notes = []  # type: List[str]
    events = []  # type: List[Dict[str, Any]]
    searched = []  # type: List[str]
    budget = max(int(max_scan), 0)
    cut = False   # a scan stopped before it had read every matching event
    left = False  # a scan reached the limit with matching events unread
    counted = True  # every scan read every matching event: `matched` is their number

    for names, index_scope, leave_out in groups:
        restrict = _restriction(index_scope, parse)
        scan = dataclasses.replace(query, stages=(), lets=(), indexes=tuple(names),
                                   filter=_without(query.filter, leave_out))
        # With `recheck` the engine was asked less than the caller wrote (`_for_engine`),
        # for every group of indexes: what it returns is checked whatever the group masks.
        verify = matches
        lists = related.hidden(index_scope)
        need = want + 1 if (verify is not None and limited) else want
        ask = budget if not event_only else min(budget, need + (max(50, want // 2)
                                                                if verify else 0))
        while True:
            found = execute(scan, engine, start, end, limit=ask, max_scan=budget,
                            lookups=lookups, now=now, restrict=restrict,
                            allowed_indexes=list(names))
            raw = found.events or []
            kept = []
            for place, event in enumerate(raw):
                if not place % LOOK_EVERY:
                    searchguard.check()         # the deadline of the search holds here too
                event = mask_event(index_scope, event, lists)
                if verify is None or verify(event):
                    kept.append(event)
            if found.meta.get("unacknowledged"):
                meta["unacknowledged"] = True
            stopped = bool(found.meta.get("partial"))
            exhausted = len(raw) < ask or stopped
            meta["engine_queries"] += int(found.meta.get("engine_queries") or 0)
            meta["engine_ms"] += int(found.meta.get("engine_ms") or 0)
            if not event_only or len(kept) >= need or exhausted or ask >= budget:
                break
            ask = min(budget, max(ask * 4, 1))
        unread = stopped or bool(found.meta.get("more"))
        if unread:
            counted = False
        if stopped or (unread and (not event_only or len(kept) < need)):
            cut = True   # the budget, not the limit, ended this scan; more may match
        elif unread and verify is None:
            left = True  # the limit was reached and the engine has more for this caller
        events.extend(kept)
        searched.extend(name for name in names if name not in searched)
        # The engine's count includes events that matched only inside a hidden field.
        # Showing it would tell the caller such events exist, so count what was kept.
        meta["scanned"] += len(kept) if verify is not None \
            else int(found.meta.get("scanned") or 0)
        if verify is None:
            for note in found.meta.get("notes") or []:
                if NO_INDEX not in str(note) and note not in notes:
                    notes.append(note)

    # Newest first by the instant, not by the text of `_time` (`newest_first_key`).
    events.sort(key=newest_first_key, reverse=True)
    result = Result(meta=meta)
    meta["indexes"] = sorted(searched)
    meta["matched"] = len(events)
    if not counted:
        # The events read so far, not the events that match: see `trailgrep.query.Result`.
        meta["exact"] = False
    if event_only:
        result.events = events[:want]
        meta["more"] = limited and (left or len(events) > want)
    else:
        table = run_stages(events, query.stages, dict(lookups or {}), now)
        result.columns, result.rows, result.events = table.columns, table.rows, table.events
        if result.events is not None:
            meta["more"] = len(result.events) > ceiling
            result.events = result.events[:ceiling]
    if cut:
        # The result does not cover every matching event: never call it exact or whole.
        meta["partial"] = True
        meta["exact"] = False
        meta["more"] = True
        if not any("scan limit" in str(note) for note in notes):
            notes.append(_scan_note(len(events), budget, len(groups), scopes))
    if scopes > 1 or (not apart and len(groups) > 1):
        notes.append("run in memory: your roles restrict the indexes read in different ways")
    if apart:
        notes.append(APART_NOTE)
    if recheck:
        notes.append("free-text terms were matched against the fields your role can see")
    if not counted and not meta["more"]:
        # A `head` had its rows and the scans stopped there. The result is whole, so
        # nothing else says that `matched` is the events read by then: there is no
        # count (`trailgrep.query.execute`, `_uncounted`).
        meta["at_least"] = meta["matched"]
        meta["matched"] = None
    meta["notes"] = notes
    meta["total_ms"] = int(round((time.time() - began) * 1000.0))
    return result
