"""The events around one event: `GET /v1/query/context`.

    around(app, request, index, event_id, before=300, after=300, fields=["userIdentity.arn"])

Finds the event by `_id`, then reads the events from `before` seconds before it to
`after` seconds after it that share the event's values of the chosen fields (with no
field: every event in the window). This is the "show surrounding events" pivot of the
event drawer: same user, same IP, same host. With `index` both searches stay in that
index; without it they cover every index the caller may read, so the same user's
activity in another index is shown too. `_index` may be one of the chosen fields: it
keeps the neighbours to the index the event was read from.

Three `app.query` calls, all as the caller: the event itself; the window up to and
including the event's second, newest first; and the window after it, oldest first. Each
side returns the `limit` events nearest to the event, so a busy window is cut at its far
ends and never around the event. `truncated` says a side was cut: the query said more
events match (`meta.more`), or, for the side read oldest first, it came back full.
"""

import math
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..core.flatten import flatten, leaf_to_str
from ..core.timeutil import TimeError, parse_rfc3339
from ..query import ast
from .errors import QueryApiError, bad_request, not_found
from ..engine import EngineError
from .fields import index_term
from .indexes import readable_indexes
from .timerange import rfc3339

__all__ = ["around", "DEFAULT_WINDOW", "MAX_WINDOW", "DEFAULT_LIMIT", "MAX_LIMIT"]

DEFAULT_WINDOW = 300
MAX_WINDOW = 7 * 86400
DEFAULT_LIMIT = 100
MAX_LIMIT = 1000
MAX_FIELDS = 8
MAX_LEAVES = 20


def _field_filter(event: Dict[str, Any], fields: Sequence[str]) -> List[Any]:
    """One term per chosen field: the field equals one of the event's values for it."""
    flat = flatten(event)
    terms = []  # type: List[Any]
    for name in fields:
        leaves = flat.get(name)
        if not leaves:
            raise bad_request("The event has no value for `%s`, so it cannot be used to find "
                              "related events. Choose a field the event has." % name, "fields")
        values = []
        for leaf in leaves:
            text = leaf_to_str(leaf)
            if text not in values:
                values.append(text)
        same = [ast.Term(name, "=", ast.Value(text, quoted=True)) for text in values[:MAX_LEAVES]]
        terms.append(same[0] if len(same) == 1 else ast.Or(tuple(same)))
    return terms


def _home(app: Any, request: Any, event: Dict[str, Any], index: Optional[str]) -> Optional[str]:
    """The index the event is in: the one asked for, else the event's own `_index`, which
    the executor puts on every event it returns. An event that came without it (an
    engine that does not say where a hit is from) is in the only index the caller may
    search, or, when there are several, in none that can be named: None."""
    if index is not None:
        return index
    own = event.get("_index")
    if isinstance(own, str) and own:
        return own
    if getattr(request, "access", None) is None:
        return None
    try:
        names = readable_indexes(app, request)
    except EngineError:
        return None
    return names[0] if len(names) == 1 else None


def around(app: Any, request: Any, index: Optional[str], event_id: str,
           before: int = DEFAULT_WINDOW, after: int = DEFAULT_WINDOW,
           fields: Sequence[str] = (), limit: int = DEFAULT_LIMIT) -> Dict[str, Any]:
    """Returns `anchor_id`, `index` (the event's index, see `_home`), `fields` (the names
    chosen),
    `before` and `after` (the window, as `300s`), `events` (newest first, the event
    among them), and beside those: `event`, `values` (the event's values of the chosen
    fields), `position` of the event in `events` (None when its own second held more
    than `limit` events), how many are `older` and `newer`, the `query` and its `start`
    and `end`, and `truncated`."""
    from ..query import format_query
    if index is not None:
        index_term(index)  # refuses a name that is not an index name
    if not isinstance(event_id, str) or not event_id:
        raise bad_request("`event_id` is required: the `_id` of the event.", "event_id")
    if len(fields) > MAX_FIELDS:
        raise bad_request("Choose at most %d fields." % MAX_FIELDS, "fields")
    source = getattr(request, "source", "api")
    indexes = (index,) if index is not None else ()  # type: Tuple[str, ...]
    same_id = ast.Term("_id", "=", ast.Value(event_id, quoted=True))
    found = app.query(request, format_query(ast.Query(same_id, (), indexes)), None, None,
                      limit=1, source=source)
    if not found.events:
        raise not_found("event in index %s" % index if index is not None else "event")
    event = found.events[0]
    try:
        moment = parse_rfc3339(str(event.get("_time"))).timestamp()
    except (TimeError, ValueError):
        raise QueryApiError(422, "event_without_time", "The event has no usable `_time`, so "
                            "there is no window around it.")
    home = _home(app, request, event, index)
    if "_index" in fields:
        # No filter term sees `_index`: it chooses the indexes to search.
        if home is None:
            raise bad_request("The event does not say which index it is in, so `_index` "
                              "cannot be used to find related events.", "fields")
        indexes = (home,)
    terms = _field_filter(event, [name for name in fields if name != "_index"])
    node = ast.MatchAll() if not terms else terms[0] if len(terms) == 1 else ast.And(tuple(terms))
    split = int(math.floor(moment)) + 1  # the first whole second after the event
    start, end = int(math.floor(moment)) - int(before), split + int(after)

    earlier = app.query(request, format_query(ast.Query(node, (), indexes)), start, split,
                        limit=limit, source=source)
    oldest_first = (ast.Sort((ast.SortKey("_time", False),)), ast.Head(limit))
    later = app.query(request, format_query(ast.Query(node, oldest_first, indexes)), split, end,
                      limit=limit, source=source)

    after_events = list(reversed(later.events or []))
    before_events = list(earlier.events or [])
    events = after_events + before_events
    position = None  # type: Optional[int]
    for number, candidate in enumerate(events):
        if candidate.get("_id") == event_id:
            position = number
            break
    # `sort | head` hides what lies beyond the head, so that side is judged by being full.
    truncated = bool(earlier.meta.get("more")) or bool(later.meta.get("more")) \
        or len(after_events) >= limit \
        or bool(earlier.meta.get("partial")) or bool(later.meta.get("partial"))
    if position is None:  # the event's own second held more than `limit` events
        newer, older = len(after_events), len(before_events)
    else:
        newer, older = position, len(events) - position - 1
    flat = flatten(event)
    return {
        "anchor_id": event_id,
        "index": home,
        "fields": list(fields),
        "before": "%ds" % int(before), "after": "%ds" % int(after),
        "events": events,
        "event": event,
        "values": dict((name, flat.get(name)) for name in fields),
        "position": position,
        "older": older,
        "newer": newer,
        "query": format_query(ast.Query(node, (), indexes)),
        "start": rfc3339(start), "end": rfc3339(end),
        "truncated": truncated,
    }
