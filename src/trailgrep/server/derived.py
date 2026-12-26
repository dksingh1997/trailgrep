"""Masked fields stay masked in the normalised copy of an event.

Every source writes an `ecs` object beside the vendor's own fields: `ecs.source.ip` is
computed from CloudTrail's `sourceIPAddress`, `ecs.user.target.name` from
`requestParameters.userName`, and so on. A role's masked fields name paths, so a mask on
`sourceIPAddress` alone would leave the same address readable under `ecs.source.ip`.

This module closes that. The normaliser of a source is a function of the event, so
whether an `ecs` value came from a masked field can be decided for each event, exactly,
with no table to keep in step with ninety normalisers:

    remove the masked fields, run the normaliser again on what is left, and keep only the
    `ecs` values that come out the same.

A value the normaliser can no longer produce was made from something the caller may not
see. When the source type of an event is unknown, or it has no normaliser, its `ecs`
object cannot be checked and is removed whole. Explicit masks on `ecs.*` paths apply as
before. Fields added by enrichment steps (lookups, GeoIP, threat intelligence) are not
recomputed here: mask those by their own names.

    shown = mask_event(index_scope, event)        # for a result row or a sample event
    lost = tainted(index_scope, event)            # ["ecs.source.ip", ...]

`index_scope` is a `trailgrep.auth.scope.IndexScope`. An event passes through unchanged when
the scope masks nothing.
"""

from typing import Any, Dict, Iterator, List, Optional, Tuple

__all__ = ["mask_event", "tainted", "names_normalised", "NORMALISED"]

#: The top-level key of the normalised copy.
NORMALISED = "ecs"
_MISSING = object()


def _normaliser(event: Dict[str, Any]) -> Any:
    kind = event.get("_type")
    if not isinstance(kind, str) or not kind:
        return None
    try:
        from trailgrep.sources import get_source
        source = get_source(kind)
    except Exception:  # noqa: BLE001 - an unreadable registry is an unknown source
        return None
    return getattr(source, "normalize", None)


def _same(stored: Any, again: Any) -> Any:
    """The part of `stored` that `again` reproduces: equal leaves, and objects that still
    hold at least one of them. `_MISSING` when nothing is left."""
    if isinstance(stored, dict):
        if not isinstance(again, dict):
            return _MISSING
        kept = {}
        for key, value in stored.items():
            found = _same(value, again.get(key, _MISSING))
            if found is not _MISSING:
                kept[key] = found
        return kept if kept else _MISSING
    return stored if again is not _MISSING and stored == again else _MISSING


def mask_event(index_scope: Any, event: Any) -> Any:
    """A copy of a nested event without the fields this scope masks, and without the
    `ecs` values that were computed from them. See the module docstring."""
    shown = index_scope.mask_event(event)
    if not index_scope.mask_sets or not isinstance(event, dict):
        return shown
    stored = shown.get(NORMALISED) if isinstance(shown, dict) else None
    if not isinstance(stored, dict):
        return shown
    normalise = _normaliser(event)
    if normalise is None:
        shown.pop(NORMALISED, None)          # cannot be checked: not shown
        return shown
    left = dict((key, value) for key, value in shown.items() if key != NORMALISED)
    try:
        again = normalise(left)
    except Exception:  # noqa: BLE001 - a normaliser that fails reproduces nothing
        again = None
    kept = _same(stored, again if isinstance(again, dict) else {})
    if kept is _MISSING:
        shown.pop(NORMALISED, None)
    else:
        shown[NORMALISED] = kept
    return shown


def _leaves(node: Any, prefix: str) -> Iterator[Tuple[str, Any]]:
    if isinstance(node, dict):
        for key, value in node.items():
            for found in _leaves(value, "%s.%s" % (prefix, key) if prefix else str(key)):
                yield found
    else:
        yield prefix, node


def tainted(index_scope: Any, event: Any) -> List[str]:
    """The `ecs` paths of this event that `mask_event` removes for this scope: the ones
    masked by name and the ones computed from a masked field."""
    if not index_scope.mask_sets or not isinstance(event, dict):
        return []
    stored = event.get(NORMALISED)
    if not isinstance(stored, dict):
        return []
    shown = mask_event(index_scope, event)
    kept = dict(_leaves(shown.get(NORMALISED) or {}, NORMALISED)) \
        if isinstance(shown, dict) else {}
    return sorted(path for path, _ in _leaves(stored, NORMALISED) if path not in kept)


def names_normalised(field: Optional[str]) -> bool:
    """True when a field name or field glob in a query can name a normalised field, so
    the query must be answered from masked events for a caller whose role masks
    anything."""
    if not isinstance(field, str) or not field:
        return False
    first = field.split(".", 1)[0]
    if "*" in first:
        return True                       # `*`, `**.ip`, `e*.user`: may match ecs.*
    return first == NORMALISED
