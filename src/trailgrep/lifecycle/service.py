"""The long-lived object behind the data lifecycle features (docs/spec/server.md,
section 4).

    NAME = "lifecycle"; create(app) -> Lifecycle; the scheduler calls tick(now)

`tick` does three things, each on its own so that one failing does not stop the others:

- deletions: moves pending deletions on (`Deletions.tick`);
- budget: fires thresholds, pauses and resumes connections (`Budget.tick`);
- retention: retries changes that did not reach the engine every tick, and once a day
  compares every managed index with the engine (`retention.reconcile`);
- expiry: once an hour, asks an engine that does not remove old events by itself to do
  so (`apply_retention`, an optional method of the engine contract). Quickwit removes
  them on its own schedule and has no such method, so nothing happens there. Old events
  are removed by the period in force, never by one that is out of date or unknown: an
  index is passed over, and the log says so, when its period could not be brought in
  line with the engine in this round, when the engine does not hold the period its
  record asks for, and when it is under legal hold (`retention.may_expire`). When the
  retention step itself failed, no index is asked in that round.

The routes reach the service with `get(app)`, which creates it on first use when the
server did not load it. Then nothing calls `tick`.
"""

import threading
from typing import Any, Dict, Iterable, List, Optional

from . import holds, retention
from .budget import Budget
from .deletions import Deletions

NAME = "lifecycle"
TICK_SECONDS = 60
RECONCILE_SECONDS = 86400.0
EXPIRY_SECONDS = 3600.0

_CREATE = threading.Lock()


class Lifecycle(object):
    def __init__(self, app: Any):
        self.app = app
        self.deletions = Deletions(app)
        self.budget = Budget(app)
        self._reconciled = None  # type: Optional[float]
        self._expired = None  # type: Optional[float]

    def tick(self, now: Optional[float] = None) -> Dict[str, Any]:
        moment = self.app.now() if now is None else now
        out = {}  # type: Dict[str, Any]
        whole = self._reconciled is None or moment - self._reconciled >= RECONCILE_SECONDS
        for name, step in (
                ("deletions", lambda: self.deletions.tick(moment)),
                ("budget", lambda: self.budget.tick(moment)),
                ("retention", lambda: retention.reconcile(self.app, moment,
                                                          only_pending=not whole)),
                ("expiry", lambda: self._expiry(moment, out.get("retention")))):
            try:
                out[name] = step()
            except Exception as err:  # noqa: BLE001 - the other steps still run
                out[name] = None
                self.app.log("lifecycle: %s could not be checked: %s: %s"
                             % (name, type(err).__name__, err))
        if whole and out.get("retention") is not None:
            self._reconciled = moment
        return out

    def _due(self, now: float) -> Any:
        """The engine's `apply_retention` when it has one and an hour has passed since
        it was last called, else None."""
        apply = getattr(self.app.engine, "apply_retention", None)
        if apply is None or (self._expired is not None
                             and now - self._expired < EXPIRY_SECONDS):
            return None
        return apply

    def _expiry(self, now: float, reconciled: Optional[Dict[str, Any]]) -> Optional[Dict[str, int]]:
        """`expire` as one step of `tick`, after the retention step, which answered
        `reconciled`. None there means that step failed: which period is in force is not
        known for any index, so no old event is removed in this round."""
        if reconciled is None:
            if self._due(now) is not None:
                self.app.log("lifecycle: no old events were removed in this round: the "
                             "retention periods could not be checked first")
            return None
        return self.expire(now, blocked=reconciled.get("failed") or ())

    def expire(self, now: float, blocked: Iterable[str] = ()) -> Optional[Dict[str, int]]:
        """Have the engine remove what is older than each index's retention period, when
        the engine leaves that to its caller. Returns `{index: events removed}` for the
        indexes that lost events, or None when it was not time yet or the engine does it
        by itself. An index that fails is logged and the others still run.

        blocked: indexes whose period could not be brought in line with the engine in
        this round. They are passed over, as is every index whose period in the engine
        is not, for sure, the one its record asks for, and every index under legal hold
        (`retention.may_expire`). The log says which and why; they are asked again when
        expiry next runs."""
        apply = self._due(now)
        if apply is None:
            return None
        held_back = set(blocked)
        removed = {}  # type: Dict[str, int]
        for name in self.app.engine.list_indexes():
            try:
                # With the gate: a hold that is being written is waited for and then
                # seen, and one that is written next waits until the engine is done.
                with holds.gate(self.app, name):
                    if name in held_back:
                        allowed, why = False, ("its retention period could not be brought "
                                               "in line with the search engine")
                    else:
                        allowed, why = retention.may_expire(self.app, name)
                    if not allowed:
                        if why:
                            self.app.log("lifecycle: old events of %s were not removed in "
                                         "this round: %s" % (name, why))
                        continue
                    count = int(apply(name, now) or 0)
            except Exception as err:  # noqa: BLE001 - the next index still runs
                self.app.log("lifecycle: old events of %s could not be removed: %s: %s"
                             % (name, type(err).__name__, err))
                continue
            if count:
                removed[name] = count
                self.app.log("lifecycle: removed %d events of %s that were older than its "
                             "retention period" % (count, name))
        self._expired = now
        return removed

    def health_items(self, now: Optional[float] = None) -> List[Dict[str, Any]]:
        """Items for the health page and Home, in the shape of `HealthService.attention`:
        the parts that have not settled since the data directory was restored from a
        backup, the budget when it is close or used up, and deletions that are stuck."""
        from trailgrep.server import restored   # here: that package loads the whole server
        items = self.budget.health_items(now)
        waiting = restored.health_item(self.app.store)
        if waiting is not None:
            items.insert(0, waiting)
        for item in self.deletions.items():
            if item.get("state") == "pending" and item.get("note") \
                    and (item.get("stuck") or "still in the index" in item["note"]):
                # `index`: the item names an index and says how many of its events are
                # left, so the health service shows it to a caller who reads that index
                # whole and to nobody else.
                items.append({"kind": "deletion_stuck", "severity": "warning",
                              "index": item.get("index"),
                              "title": "A deletion in %s is not finishing" % item.get("index"),
                              "detail": item["note"], "count": 1,
                              "since": item.get("created_at"),
                              "link": {"path": "/settings/indexes/%s" % item.get("index"),
                                       "query": {}}, "action": "Open index"})
        return items


def create(app: Any) -> Lifecycle:
    return Lifecycle(app)


def get(app: Any) -> Lifecycle:
    service = app.services.get(NAME)
    if service is None:
        with _CREATE:
            service = app.services.get(NAME)
            if service is None:
                service = app.services[NAME] = create(app)
    return service
