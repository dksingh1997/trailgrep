"""Data lifecycle: retention that reaches the engine, legal hold, deleting the events
that match a filter, and ingest budgets. See docs/site/admin/data-lifecycle.md.

    retention.py   push `retention_days` of an index to the engine; reconcile daily
    holds.py       legal hold: keep everything, block deletions
    deletions.py   delete matching events: hidden at once, removed by the engine later
    querytext.py   an engine query in the engine's own query language (for delete tasks)
    guard.py       the app with a `query` that leaves out events being deleted
    budget.py      monthly GB budget, thresholds, pausing connections
    service.py     NAME = "lifecycle"; `tick(now)` for the scheduler; `get(app)`

For the code that runs queries (the server's scoped query layer):

    from trailgrep import lifecycle
    for names, filters in lifecycle.exclusion_groups(index_names, app=app):
        # search `names` with every filter of `filters` AND-NOT-ed in

    lifecycle.pending_exclusions(["main"], app=app)   # the filters of one group

Both are cheap when no deletion is pending: the list is held in memory.
"""

from typing import Any, Dict, Iterable, List, Tuple

__all__ = ["pending_exclusions", "exclusion_groups", "pending_deletion_events", "get",
           "NAME"]

NAME = "lifecycle"
_LAST = [None]  # type: List[Any]


def get(app: Any) -> Any:
    """The lifecycle service of `app`, created on first use."""
    from .service import get as find
    service = find(app)
    _LAST[0] = service
    return service


def _service(app: Any) -> Any:
    if app is not None:
        return get(app)
    return _LAST[0]


def exclusion_groups(index_names: Iterable[str], app: Any = None
                     ) -> List[Tuple[List[str], List[str]]]:
    """Split the indexes a query reads into groups that can each be searched with one
    list of filters: `[(index names, filters), ...]`. Each filter is query language
    text (no stages, no `_index`), the engine answers it exactly, and it is to be
    AND-NOT-ed into the query and its subqueries: it matches the events of those indexes
    whose deletion the engine has not applied yet.

    Almost always one group, and `filters` is empty when nothing is pending. Several
    groups only when a pending filter also matches live events of another index in the
    list; then each group must be searched apart, as indexes with different restriction
    filters are.

    `index_names` are index names as queries write them. `app` is the app; without it
    the service that was used last in this process answers."""
    names = list(index_names)
    service = _service(app)
    if service is None:
        return [(names, [])]
    return service.deletions.groups(names)


def pending_deletion_events(app: Any) -> Dict[str, int]:
    """Index name -> how many of its events are being removed: the events that pending
    deletions cover, which the engine still counts and queries no longer return. An index
    with nothing pending is not in the answer."""
    from .deletions import pending_counts
    return pending_counts(app)


def pending_exclusions(index_names: Iterable[str], app: Any = None) -> List[str]:
    """The filters to AND-NOT into a query that reads exactly `index_names`: one entry
    for each pending deletion of any of them, as query language text. Empty when nothing
    is pending.

    Right for one index, and for several when `exclusion_groups` puts them in one group
    (the usual case). A caller that passes several indexes should use
    `exclusion_groups`, which says when they must be searched apart."""
    names = list(index_names)
    service = _service(app)
    if service is None:
        return []
    found = []  # type: List[str]
    for texts in service.deletions.exclusions(names).values():
        for text in texts:
            if text not in found:
                found.append(text)
    return found
