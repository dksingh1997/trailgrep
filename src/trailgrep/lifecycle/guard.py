"""Hide events whose deletion is pending, in the query API layer.

    app = wrap(app)        # the same app, with a `query` that leaves those events out

The place for this is the server's scoped query layer, which already ANDs a filter into
every query and subquery. Until it calls `trailgrep.lifecycle.exclusion_groups` itself, the
query endpoints (run, histogram, export, jobs, context, suggestions, field catalogue,
index list) run their queries through this wrapper. When the server does it, it sets
`applies_pending_exclusions = True` on the app and the wrapper passes queries through.

What the wrapper does with a query while a deletion is pending:

- every query and subquery in it gets `and not (<filter of the deletion>)`, when the
  indexes it reads can be searched with one list of filters
  (`Deletions.groups`: the usual case). The filters are ones the engine answers exactly,
  so counts and aggregations still come from the engine;
- when they cannot (a pending filter also matches live events of another index the query
  reads), the indexes are read apart, each group with its own filters, and the stages
  run here over the merged events. Such a result is cut at the server's event limit and
  says so. A query with subqueries is refused with the indexes to name.
"""

import dataclasses
import inspect
from typing import Any, Callable, Dict, List, Optional, Tuple

from ..query import QueryError, ast
from ..query.result import Result, new_meta

__all__ = ["wrap", "Guarded", "WIRED"]

WIRED = "applies_pending_exclusions"
SPLIT_READ = 10000   # events read of each group of indexes when a query is run here
_NEEDS_RESOLVING = (ast.Subquery, ast.InSet, ast.TableVar, ast.Var, ast.ToScalar)


def wrap(app: Any) -> Any:
    """`app` with a guarded `query`; an app that is already wrapped is returned as is."""
    return app if isinstance(app, Guarded) else Guarded(app)


def _map_queries(node: Any, change: Callable[[Any], Any]) -> Any:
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


def _without(node: Any, filters: List[Any]) -> Any:
    """`node and not f1 and not f2 ...`."""
    parts = [] if isinstance(node, ast.MatchAll) else [node]
    parts.extend(ast.Not(item) for item in filters)
    return parts[0] if len(parts) == 1 else ast.And(tuple(parts))


class Guarded(object):
    """The app with `query` replaced. Every other attribute is the app's own."""

    def __init__(self, app: Any):
        self._app = app

    def __getattr__(self, name: str) -> Any:
        return getattr(self._app, name)

    def query(self, request: Any, text: str, start: Any = None, end: Any = None,
              limit: int = 100, max_scan: Optional[int] = None, source: str = "api",
              **options: Any) -> Any:
        """`app.query` with the events of pending deletions left out. `options` are
        passed on when the app's `query` takes them (the server app takes
        `record=False`) and dropped when it does not. `after` (go on after the cursor
        of an earlier result) is never dropped: an app that cannot go on would answer
        with the first events again, so asking it to is an error."""
        app = self._app
        if options.get("after") is None:
            options.pop("after", None)
        elif not _takes(app.query, "after"):
            raise TypeError("this app's query cannot go on after a cursor")
        if options:
            options = dict((name, value) for name, value in options.items()
                           if _takes(app.query, name))
        plain = lambda: app.query(request, text, start, end, limit=limit,  # noqa: E731
                                  max_scan=max_scan, source=source, **options)
        if getattr(app, WIRED, False):
            return plain()
        life = _life(app)
        if not life.deletions.any_pending():
            return plain()
        from ..query import format_query, parse
        try:
            parsed = parse(text)
        except QueryError:
            return plain()  # the app says what is wrong with it
        deletions = life.deletions
        split = []  # type: List[Tuple[Any, List[Tuple[List[str], List[str]]]]]

        def guard(node: Any) -> Any:
            groups = deletions.groups(self._reads(request, node))
            if len(groups) == 1:
                filters = [deletions.node(item) for item in groups[0][1]]
                return dataclasses.replace(node, filter=_without(node.filter, filters)) \
                    if filters else node
            split.append((node, groups))
            return node

        changed = _map_queries(parsed, guard)
        if not split:
            if changed is parsed:
                return plain()
            return app.query(request, format_query(changed), start, end, limit=limit,
                             max_scan=max_scan, source=source, **options)
        if len(split) > 1 or split[0][0] is not changed or changed.lets or any(
                isinstance(node, _NEEDS_RESOLVING) for node in _walk(changed)):
            from ..queryapi.errors import bad_request
            names = sorted(set(name for _, groups in split for members, _ in groups
                               for name in members))
            raise bad_request(
                "Events are being deleted from one of the indexes this query reads, and the "
                "others hold events that match the same filter. Until the search engine has "
                "finished, a query with subqueries or let bindings must name one index: add "
                "_index=<name> (%s)." % ", ".join(names), "query", "deletion_pending")
        return self._apart(request, changed, split[0][1], start, end, limit, max_scan, source,
                           options)

    def _reads(self, request: Any, node: Any) -> List[str]:
        """The names of the indexes a query node reads for this caller."""
        from ..queryapi.indexes import searched_indexes
        caller = request if getattr(request, "access", None) is not None else None
        return [name for name, _ in searched_indexes(self._app, caller, node.indexes)]

    def _apart(self, request: Any, query: Any, groups: List[Tuple[List[str], List[str]]],
               start: Any, end: Any, limit: int, max_scan: Optional[int], source: str,
               options: Optional[Dict[str, Any]] = None) -> Any:
        """Read each group of indexes with its own filters, then run the stages here."""
        from ..query import format_query, run_stages
        from ..query.stages import newest_first_key
        if (options or {}).get("after") is not None:
            # The earlier result was one read; this one is put together from several.
            from ..queryapi.errors import conflict
            raise conflict("The query cannot be continued where it stopped: events are "
                           "being deleted from one of the indexes it reads. Run it again.",
                           "cursor_invalid")
        app = self._app
        life_node = _life(app).deletions.node
        stages = query.stages or ()
        event_only = not stages or (len(stages) == 1 and isinstance(stages[0], ast.Head))
        want = max(int(limit), 0)
        if event_only and stages:
            want = min(want, max(int(stages[0].n), 0))
        meta = new_meta()
        events = []  # type: List[Dict[str, Any]]
        notes = []  # type: List[str]
        read_all = True
        for members, texts in groups:
            scan = dataclasses.replace(
                query, stages=(), lets=(), indexes=tuple(members),
                filter=_without(query.filter, [life_node(item) for item in texts]))
            found = app.query(request, format_query(scan), start, end,
                              limit=want if event_only else SPLIT_READ, max_scan=max_scan,
                              source=source, **(options or {}))
            events.extend(found.events or [])
            read_all = read_all and not found.meta.get("more")
            meta["exact"] = meta["exact"] and bool(found.meta.get("exact", True))
            meta["partial"] = meta["partial"] or bool(found.meta.get("partial"))
            for key in ("matched", "scanned", "engine_ms", "engine_queries", "total_ms"):
                meta[key] = int(meta.get(key) or 0) + int(found.meta.get(key) or 0)
            for name in found.meta.get("indexes") or []:
                if name not in meta.setdefault("indexes", []):
                    meta["indexes"].append(name)
            for note in found.meta.get("notes") or []:
                if note not in notes:
                    notes.append(note)
        # Newest first by the instant, not by the text of `_time` (`newest_first_key`).
        events.sort(key=newest_first_key, reverse=True)
        result = Result(meta=meta)
        if event_only:
            result.events = events[:want]
            meta["more"] = not read_all or len(events) > want
        else:
            lookups = app.services.get("lookups")
            try:
                tables = dict(lookups or {})
            except (TypeError, ValueError):
                tables = {}
            table = run_stages(events, stages, tables, app.now())
            result.columns, result.rows, result.events = table.columns, table.rows, table.events
            if result.events is not None:
                result.events = result.events[:max(int(limit), 0)]
            if not read_all:
                meta["partial"], meta["exact"], meta["more"] = True, False, True
                notes.append("Computed from the newest %d events of each group of indexes: a "
                             "deletion is being applied, and the other indexes hold events "
                             "that match its filter. Name one index (_index=<name>) for the "
                             "whole answer." % SPLIT_READ)
        meta["notes"] = notes
        return result


def _life(app: Any) -> Any:
    from .service import get
    return get(app)


def _takes(function: Any, parameter: str) -> bool:
    """True when `function` takes the keyword `parameter`."""
    try:
        parameters = inspect.signature(function).parameters
    except (TypeError, ValueError):
        return False
    return parameter in parameters or any(
        item.kind is inspect.Parameter.VAR_KEYWORD for item in parameters.values())


def _walk(node: Any) -> Any:
    from ..query.provenance import walk
    return walk(node)
