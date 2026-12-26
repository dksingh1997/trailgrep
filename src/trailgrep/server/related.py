"""A masked field stays masked in the lists that repeat it.

The normalised copy of an event holds some values twice. `ecs.related.ip` is every
address the event names, so it holds the address of `ecs.source.ip` again. A role's
masked fields name paths, and a mask on `ecs.source.ip` alone would leave the same
address readable one field further down.

The rule: when a scope hides any field that feeds a related list, it hides that list
too. The whole list goes, not only the hidden entry: a list with one address missing
still says how many addresses there were, and which entry is the hidden one cannot be
told from the list alone.

    hidden(index_scope)            # ("ecs.related.ip",) for a scope that masks ecs.source.ip
    strip(event, hidden_paths)     # the event without those lists (nested or flattened)
    names(field, hidden_paths)     # the hidden list a query's field name or glob can reach

`trailgrep.server.scoped` applies it to every result row and refuses a query that names a
hidden list, exactly as it does for a field masked by name. The table is `LISTS`. Only
`ecs.related.ip` is written by a source today (`trailgrep.sources._common.ENTITY_FIELDS`);
`ecs.related.user` and `ecs.related.hosts` are the Elastic Common Schema names for the
same idea and are covered so that a source that starts to write them is safe from its
first event.

What this rule does not do, and no rule at this layer does:

- The vendor's own field is a different path. A mask on `ecs.source.ip` does not hide
  CloudTrail's `sourceIPAddress`, which holds the same address. Mask the vendor's field:
  `trailgrep.server.derived` then removes every `ecs` value computed from it, the related
  list included.
- `_all` is the engine's search-only copy of every value. It is never returned and a
  query cannot read it, but a bare word searches it; `scoped` therefore checks a bare
  word again on what the caller may see.

This module imports nothing from `scoped`, `derived` or `visibility`, so each of them can
use it.
"""

from typing import Any, Dict, List, Optional, Sequence, Tuple

__all__ = ["LISTS", "hidden", "strip", "names", "columns", "feeders"]

#: Each related list and the normalised fields whose values it repeats. A field counts
#: when the scope masks it by name, by a parent (`ecs.source`) or by a glob (`ecs.*.ip`).
LISTS = (
    ("ecs.related.ip", (
        "ecs.source.ip", "ecs.destination.ip", "ecs.client.ip", "ecs.server.ip",
        "ecs.host.ip", "ecs.observer.ip", "ecs.source.nat.ip", "ecs.destination.nat.ip")),
    ("ecs.related.user", (
        "ecs.user.name", "ecs.user.id", "ecs.user.email", "ecs.user.full_name",
        "ecs.user.target.name", "ecs.user.target.id", "ecs.user.target.email",
        "ecs.user.effective.name", "ecs.user.effective.id",
        "ecs.source.user.name", "ecs.destination.user.name")),
    ("ecs.related.hosts", (
        "ecs.host.name", "ecs.host.hostname", "ecs.host.id", "ecs.url.domain",
        "ecs.dns.question.name", "ecs.source.domain", "ecs.destination.domain",
        "ecs.observer.hostname")),
)  # type: Tuple[Tuple[str, Tuple[str, ...]], ...]


def feeders(path: str) -> Tuple[str, ...]:
    """The fields a related list repeats; empty for any other path."""
    for name, fields in LISTS:
        if name == path:
            return fields
    return ()


def hidden(index_scope: Any) -> Tuple[str, ...]:
    """The related lists this scope may not be shown: those that repeat a field the
    scope masks. `index_scope` is a `trailgrep.auth.scope.IndexScope`; its own `is_masked`
    decides, so globs, parents and roles that mask differently mean what they mean
    everywhere else. Empty for a scope that masks nothing."""
    if not getattr(index_scope, "mask_sets", None):
        return ()
    return tuple(name for name, fields in LISTS
                 if any(index_scope.is_masked(field) for field in fields))


def _drop(node: Dict[str, Any], parts: Sequence[str]) -> Optional[Dict[str, Any]]:
    """`node` without the value at `parts`; None when `node` holds no such value. A
    parent that is left empty goes too. Nothing is changed in place."""
    head = parts[0]
    if head not in node:
        return None
    if len(parts) == 1:
        kept = dict(node)
        del kept[head]
        return kept
    child = node[head]
    if not isinstance(child, dict):
        return None
    inner = _drop(child, parts[1:])
    if inner is None:
        return None
    kept = dict(node)
    if inner:
        kept[head] = inner
    else:
        del kept[head]
    return kept


def strip(event: Any, paths: Sequence[str]) -> Any:
    """An event without the lists at `paths`. Both shapes are handled: nested
    (`{"ecs": {"related": {"ip": [...]}}}`) and flattened (`{"ecs.related.ip": [...]}`,
    and any key below it). The event is returned as it is when it holds none of them."""
    if not paths or not isinstance(event, dict):
        return event
    shown = event
    for path in paths:
        prefix = path + "."
        if any(isinstance(key, str) and (key == path or key.startswith(prefix))
               for key in shown):
            shown = dict((key, value) for key, value in shown.items()
                         if not (isinstance(key, str)
                                 and (key == path or key.startswith(prefix))))
        nested = _drop(shown, path.split("."))
        if nested is not None:
            shown = nested
    return shown


def names(field: Any, paths: Sequence[str]) -> Optional[str]:
    """The hidden list that a field name or field glob of a query names or could match,
    or None. This is the test `IndexScope.may_reference` makes for a field masked by
    name, made for the lists `hidden` found."""
    if not paths or not isinstance(field, str) or not field:
        return None
    from trailgrep.auth.globs import field_globs_overlap, field_masked_by
    if "*" not in field:
        for path in paths:
            if field_masked_by((path,), field):
                return path
        return None
    parts = field.split(".")
    prefixes = [".".join(parts[:count]) for count in range(1, len(parts) + 1)]
    for path in paths:
        if any(field_globs_overlap(path, prefix) for prefix in prefixes):
            return path
    return None


def columns(names_of_columns: Sequence[str], paths: Sequence[str]) -> List[str]:
    """The column names of a table that are not a hidden list or a value below one."""
    return [name for name in names_of_columns
            if not any(name == path or str(name).startswith(path + ".") for path in paths)]
