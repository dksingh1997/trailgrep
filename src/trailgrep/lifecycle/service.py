"""The long-lived object behind the data lifecycle features (docs/spec/server.md,
section 4).

    NAME = "lifecycle"; create(app) -> Lifecycle; the scheduler calls tick(now)

`tick` does these things, each on its own so that one failing does not stop the others:

- holds: brings the legal holds of the store and the marks the engine keeps with its
  indexes in line (`holds.reconcile`): every index in the first round of a process,
  once a day and after a restore, else the held ones;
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

After a restore the store is as old as its backup, and the engine holds the events as
they were when the server stopped. The restored store is then never a reason to remove
an event. `trailgrep restore` leaves a note in the store (`trailgrep.server.restored`),
and while a part of it that belongs here is open, `tick` removes nothing on the word of
the store:

- `holds` is open until `holds.reconcile` has looked at every index without a failure.
  Until then no deletion is moved on and no old event is removed: a hold that was
  placed after the backup is known to the index alone;
- `retention` is open until `retention.keep_longer` has run without a failure: where
  the engine keeps events longer than the restored record asks for, the engine's
  period stays. Until then no period is pushed to the engine and no old event is
  removed;
- `deletions`: `trailgrep restore` itself says on the deletions the backup holds as
  pending that they wait, in the store it restores, so none of them is sent again by
  itself from the first moment. The part is settled when a round has counted them
  (`Deletions.tick`).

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
        self._held = None  # type: Optional[float]

    def tick(self, now: Optional[float] = None) -> Dict[str, Any]:
        moment = self.app.now() if now is None else now
        out = {}  # type: Dict[str, Any]
        whole = self._reconciled is None or moment - self._reconciled >= RECONCILE_SECONDS
        for name, step in (
                ("holds", lambda: self._holds(moment)),
                ("deletions", lambda: self._deletions(moment)),
                ("budget", lambda: self.budget.tick(moment)),
                ("retention", lambda: self._retention(moment, whole)),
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

    def _waits(self, part: str) -> Optional[Dict[str, Any]]:
        """The note of the last restore while `part` of it is open, else None. A store
        that keeps no settings (a stand-in) was not restored. What the store raises is
        for the step that asked, which then does nothing."""
        store = self.app.store
        if not callable(getattr(store, "get_setting", None)):
            return None
        from trailgrep.server import restored   # here: that package loads the whole server
        return restored.last(store) if restored.waits(store, part) else None

    def _settle(self, part: str) -> None:
        from trailgrep.server import restored
        if restored.settle(self.app.store, part):
            self.app.log("lifecycle: after the restore, the %s are settled" % {
                "holds": "legal holds", "retention": "retention periods"}.get(part, part))

    def _holds(self, now: float) -> Dict[str, Any]:
        """The holds of the store and the marks of the indexes, brought in line."""
        restored = self._waits("holds")
        whole = restored is not None or self._held is None \
            or now - self._held >= RECONCILE_SECONDS
        found = holds.reconcile(self.app, now, whole=whole)
        if whole and not found["failed"]:
            self._held = now
            if restored is not None:
                if not found["marks"]:
                    self.app.log("lifecycle: this search engine keeps no mark of a legal "
                                 "hold with its indexes, so a hold that was placed after "
                                 "the backup was written is not known here. Place it again")
                self._settle("holds")
        return found

    def _deletions(self, now: float) -> Optional[Dict[str, int]]:
        if self._waits("holds") is not None:
            self.app.log("lifecycle: no deletion was moved on in this round: the legal "
                         "holds could not be checked first, after the restore")
            return None
        return self.deletions.tick(now)

    def _retention(self, now: float, whole: bool) -> Optional[Dict[str, List[str]]]:
        """`retention.reconcile` as one step of `tick`; after a restore,
        `retention.keep_longer` first. None while that has not run without a failure:
        then no period was pushed, and `_expiry` removes nothing."""
        if self._waits("holds") is not None:
            self.app.log("lifecycle: no retention period was compared in this round: the "
                         "legal holds could not be checked first, after the restore")
            return None
        restored = self._waits("retention")
        kept = []  # type: List[str]
        if restored is not None:
            found = retention.keep_longer(self.app, now, restored)
            if found["failed"]:
                return None
            kept = found["kept"]
            self._settle("retention")
        out = retention.reconcile(self.app, now, only_pending=not whole)
        if kept:
            out["kept"] = kept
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
        if self._waits("holds") is not None:
            if self._due(now) is not None:
                self.app.log("lifecycle: no old events were removed in this round: the "
                             "legal holds could not be checked first, after the restore")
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
        for record in self._restored_periods():
            asked = record.body[retention.RESTORED]
            items.append({"kind": "retention_restored", "severity": "warning",
                          "title": "The index %s keeps its events longer than the restored "
                                   "backup asks for" % record.id,
                          "detail": "The search engine kept the events of %s for %s when "
                                    "the server was restored (%s). The backup asked for "
                                    "%s, which was not applied: it would remove events. "
                                    "Set the period again, with `confirm` when it is "
                                    "shorter, to settle this."
                                    % (record.id, retention._words(asked.get("engine_days")),
                                       asked.get("restored_at"),
                                       retention._words(asked.get("days"))),
                          "count": 1, "since": asked.get("restored_at"),
                          "link": {"path": "/settings/indexes/%s" % record.id, "query": {}},
                          "action": "Open index"})
        for item in self.deletions.items():
            if item.get("state") == "pending" and item.get("restored") and item.get("note"):
                since = item["restored"] if isinstance(item["restored"], dict) else {}
                items.append({"kind": "deletion_waiting", "severity": "warning",
                              "title": "A deletion in %s waits since the restore"
                                       % item.get("index"),
                              "detail": item["note"], "count": 1, "since": since.get("at"),
                              "link": {"path": "/settings/indexes/%s" % item.get("index"),
                                       "query": {}}, "action": "Open index"})
                continue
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


    def _restored_periods(self) -> List[Any]:
        """The records of the indexes whose period a restore did not cut back."""
        try:
            return [record for record in self.app.store.list_all(retention.KIND)
                    if isinstance(record.body.get(retention.RESTORED), dict)]
        except Exception:  # noqa: BLE001 - the health page still shows the rest
            return []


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
