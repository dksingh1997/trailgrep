"""The health service: runs the checks, remembers when each one changed, and answers
the health routes and the Home page.

    health = app.services["health"]
    health.overall()            # the top-bar dot: status, the reason, each part
    health.check("sinks")       # one part in full
    health.tick(now)            # called by the scheduler; keeps the history current

The checks are in `trailgrep.health.checks`. A reading is kept for a few seconds so that a
page with five panels, or twenty open browser tabs, costs one round of checks. History
is kept in memory: it starts again when the server restarts.

The lifecycle service (`trailgrep.lifecycle`) has things to say that are not a part of the
system: the ingest budget is close or used up, a connection reached its daily cap, a
deletion does not finish. They are read from its `health_items()` when that service is
there, shown under `lifecycle` in the overall reading and listed on Home. They do not
change the status: a used-up budget is a decision someone made, not a fault.

The service also owns the platform monitor (`trailgrep.health.platform`), which raises a
system alert when the server itself is in trouble (the engine cannot be reached, the
scheduler stalled, the disk is nearly full, audit events are not written) and clears it
on recovery. It runs on a watchdog thread from `start()` to `stop()` and on every tick.
"""

import collections
import threading
from typing import Any, Deque, Dict, List, Mapping, Optional

from trailgrep.store import timestamp

from .checks import (CHECKS, STATUS_WORDS, plural, rules_for, rules_in_brief, rules_unnamed,
                     run_check, worst)
from .platform import PlatformMonitor

__all__ = ["NAME", "TICK_SECONDS", "HealthService", "create"]

NAME = "health"
TICK_SECONDS = 60

#: A reading younger than this answers a request without running the checks again.
MAX_AGE_SECONDS = 15
HISTORY_LIMIT = 200
ATTENTION_LIMIT = 10
PAGE = "/settings/health"
#: What every server process keeps in its own memory, not in the store.
PER_PROCESS = ("rate_limits", "idempotency_keys", "health_history", "metrics")
_BRIEF_KEYS = ("id", "name", "status", "level", "summary", "detail", "fix", "since", "path")
#: The service whose `health_items()` are listed, and who may see each kind of item
#: beside a caller with `health:read`. A kind that is not named needs `health:read`.
LIFECYCLE = "lifecycle"
LIFECYCLE_PERMISSIONS = {
    "budget_exceeded": ("usage:read",),
    "budget_warning": ("usage:read",),
    "connection_cap": ("usage:read", "connections:read"),
    "deletion_stuck": ("indexes:read",),
}
_ITEM_KEYS = ("kind", "severity", "title", "detail", "count", "since", "link", "action")
#: What the overall reading says while the platform watchdog is meant to run in this
#: process and does not, and what to do about it.
WATCHDOG_DOWN = "the platform watchdog is not running"
WATCHDOG_FIX = ("The server asks for the watchdog's thread again by itself. If this stays, "
                "the system gives the server no thread: check its limits on threads and "
                "memory, then restart the server.")
#: Kinds that are about one index: they name it and say something of its events (how
#: many a deletion left). Beside the permission, such an item is for a caller whose data
#: scope shows them the whole index. The lifecycle service says which index in `index`;
#: it is kept under `_INDEX` and is not a part of the answer.
INDEX_KINDS = ("deletion_stuck",)
_INDEX = "_index"
#: The rules part counts alerts: how many rules never fired, how many are noisy. The
#: reading all callers share counts every alert, so a caller whose data scope is limited
#: is not shown it: the part in full is made for them from the alerts they may see, and
#: where it is shown in brief its words leave those counts out. A change of level of the
#: part keeps those words under `_LIMITED`, which is not a part of the answer.
#: The rows of the part name the rules and quote their errors, which is what the rule
#: list shows: a caller without `rules:read` is given the part without rows, and without
#: the fix that names a rule (`rules_unnamed`). A caller without `alerts:read` is shown
#: no alert anywhere, so for them the part counts none.
_LIMITED = "_limited"


def _stamp(now: float) -> str:
    return timestamp(now)[:19] + "Z"


#: What the Home item about failing rules says to a caller who may not read rules.
_UNNAMED_RULES = ("Someone whose role reads rules (`rules:read`) sees which rules these "
                  "are and what to do about each.")


def _no_alert(alert: Any) -> None:
    """What `HealthService._counted` gives for a caller who may not read alerts: none
    of them is theirs to see."""
    return None


def _sentence(text: str) -> str:
    return text[:1].upper() + text[1:] if text else text


class HealthService(object):
    """Runs the checks for one app and keeps their recent history."""

    def __init__(self, app: Any, max_age: float = MAX_AGE_SECONDS):
        self.app = app
        self.max_age = max_age
        self._lock = threading.RLock()
        #: Held by the thread that runs the checks. The readings are not locked while it
        #: does: a check can take seconds on a busy server, and whoever asks meanwhile
        #: gets the reading there is.
        self._reading = threading.Lock()
        self._checks = {}  # type: Dict[str, Dict[str, Any]]
        self._overall = None  # type: Optional[Dict[str, Any]]
        self._read_at = None  # type: Optional[float]
        self._since = {}  # type: Dict[str, str]
        self._levels = {}  # type: Dict[str, str]
        self._history = collections.deque(maxlen=HISTORY_LIMIT)  # type: Deque[Dict[str, Any]]
        self._lifecycle = None  # type: Optional[Any]   # (read at, items)
        self.platform = PlatformMonitor(app)

    # -- lifecycle ----------------------------------------------------------------------

    def start(self) -> None:
        """Start the platform watchdog. Called by the server when it starts. When the
        system gives no thread for it, what it raised is raised here, and the watchdog
        stays wanted: `keep` asks again."""
        self.platform.start()

    def keep(self) -> bool:
        """Ask again for a watchdog that is meant to run and does not: its thread was
        refused at `start`, or ended. The app calls this at every renewal of the worker
        lease. True when the watchdog runs. Never raises."""
        return self.platform.retry()

    def stop(self) -> None:
        self.platform.stop()

    # -- reading ------------------------------------------------------------------------

    def tick(self, now: Optional[float] = None) -> None:
        """Run every check and note what changed, then raise or clear the platform
        alerts. The scheduler calls this."""
        self.refresh(now)
        try:
            self.platform.check(now)
        except Exception as err:  # noqa: BLE001 - the readings above are still good
            log = getattr(self.app, "log", None)
            if callable(log):
                log("health: the platform check failed: %s: %s" % (type(err).__name__, err))

    def refresh(self, now: Optional[float] = None) -> Dict[str, Any]:
        """Run every check now and return the overall reading."""
        moment = float(self.app.now() if now is None else now)
        with self._reading:
            found = {}
            for ident, check in CHECKS:
                result = run_check(ident, check, self.app, moment)
                result["checked_at"] = _stamp(moment)
                found[ident] = result
            with self._lock:
                for ident, _ in CHECKS:
                    self._note(ident, found[ident], moment)
                    found[ident]["since"] = self._since[ident]
                self._checks, self._read_at = found, moment
                self._overall = self._summarise(found, moment)
                return self._watched(moment)

    def _watched(self, moment: float) -> Dict[str, Any]:
        """The overall reading as it is at `moment`: what the checks found, and whether
        the platform watchdog runs, which is looked at now and not with the checks. The
        caller holds the lock.

        The watchdog is what reports a scheduler that stopped. While it is meant to run
        in this process and does not, the parts can all read `ok` with nothing looking
        at them, so the whole is not `ok`. A change of level is noted in the history
        like any other, at the moment it is first seen."""
        overall = dict(self._overall or {})
        if not overall:
            return overall
        state = self.platform.watchdog()
        if state["expected"] and not state["running"]:
            if overall["level"] in ("ok", "unknown"):
                overall["level"], overall["status"] = "warn", STATUS_WORDS["warn"]
                overall["summary"] = _sentence(WATCHDOG_DOWN)
            else:
                overall["summary"] = "%s, %s" % (overall["summary"], WATCHDOG_DOWN)
            overall["reason"] = overall["summary"]
            overall["fix"] = overall["fix"] or WATCHDOG_FIX
        self._note("overall", overall, moment)
        overall["since"] = self._since["overall"]
        return overall

    def _note(self, ident: str, result: Dict[str, Any], now: float) -> None:
        """Record a change of level. `since` is when the current level was first seen."""
        level = result["level"]
        before = self._levels.get(ident)
        if before == level:
            return
        self._levels[ident] = level
        self._since[ident] = _stamp(now)
        if before is None and level in ("ok", "unknown"):
            return  # the first reading of a healthy part is not news
        entry = {
            "id": ident, "name": result.get("name"), "at": _stamp(now), "level": level,
            "status": STATUS_WORDS[level], "previous": before,
            "summary": result.get("summary")}
        if ident == "rules":
            entry[_LIMITED] = rules_in_brief(result).get("summary")
        self._history.append(entry)

    @staticmethod
    def _summarise(found: Mapping[str, Dict[str, Any]], now: float) -> Dict[str, Any]:
        order = [ident for ident, _ in CHECKS]
        level = worst([found[ident]["level"] for ident in order])
        # A check that did not finish is not known, and it is trouble: something it
        # asks does not answer. It is named with the failing parts and the whole is
        # never `ok` beside it.
        unfinished = [found[ident] for ident in order if found[ident].get("unfinished")]
        if unfinished and level in ("ok", "unknown"):
            level = "warn"
        troubled = [found[ident] for ident in order if found[ident]["level"] == "fail"] + \
                   [found[ident] for ident in order if found[ident]["level"] == "warn"] + \
                   unfinished
        unknown = [ident for ident in order if found[ident]["level"] == "unknown"]
        if troubled:
            summary = _sentence(", ".join(str(item.get("headline") or item["summary"])
                                          for item in troubled))
            fix = troubled[0].get("fix")
        elif level == "unknown":
            summary = "Health is not known: none of the checks could run."
            fix = found[order[0]].get("fix") if order else None
        else:
            summary = "All systems normal"
            fix = None
            if unknown:
                summary += "; %s could not be checked (%s)" % (
                    plural(len(unknown), "part"), ", ".join(unknown))
        return {
            "id": "overall", "name": "System health", "status": STATUS_WORDS[level],
            "level": level, "summary": summary, "reason": summary, "fix": fix,
            "checked_at": _stamp(now), "unknown": unknown,
            "components": [],
        }

    def _stale(self, now: float) -> bool:
        with self._lock:
            return (self._read_at is None or now < self._read_at
                    or now - self._read_at >= self.max_age)

    def _fresh(self, refresh: bool, wait: bool = True) -> bool:
        """See that there is a reading no older than `max_age`, and say whether there is
        one to use. While another thread runs the checks, the reading there is is used.
        With none yet, that thread is waited for, unless `wait` is False.

        Never called with the lock of the readings held: the thread that runs the checks
        takes that lock when it is done."""
        now = float(self.app.now())
        if not refresh:
            if not self._stale(now):
                return True
            if self._reading.locked():
                with self._lock:
                    known = self._read_at is not None
                if known or not wait:
                    return known
                with self._reading:     # the first reading is under way
                    pass
                if not self._stale(float(self.app.now())):
                    return True
        self.refresh(now)
        return True

    # -- answers ------------------------------------------------------------------------

    @staticmethod
    def _brief(check: Mapping[str, Any]) -> Dict[str, Any]:
        return {key: check.get(key) for key in _BRIEF_KEYS}

    def overall(self, refresh: bool = False, request: Any = None) -> Dict[str, Any]:
        """The whole system: status, the reason in words, and each part in brief. With a
        `request`, the lifecycle items are the ones its caller may see, and the rules
        part says nothing counted from alerts to a caller whose data scope is limited,
        and names no rule to a caller who may not read rules."""
        self._fresh(refresh)
        named = self._names_rules(request)
        limited = self._counted(request) is not None
        with self._lock:
            out = self._watched(float(self.app.now()))
            rules = self._checks.get("rules") or {}
            shown = rules if named and not limited else \
                rules_in_brief(rules) if named else rules_unnamed(rules)
            out["components"] = [self._brief(shown if ident == "rules"
                                             else self._checks[ident]) for ident, _ in CHECKS]
            if not named and out.get("fix") and out.get("fix") == rules.get("fix"):
                out["fix"] = shown.get("fix")    # the fix of the whole was that of a rule
            out["history"] = self.history(limit=50, request=request)
            out["platform"] = self.platform.status()
            out["processes"] = self.processes()
            out["lifecycle"] = {"items": self.lifecycle_items(request, refresh=refresh)}
            return out

    def lifecycle_items(self, request: Any = None, refresh: bool = False
                        ) -> List[Dict[str, Any]]:
        """What the lifecycle service wants listed: the ingest budget when it is close
        or used up, a connection at its daily cap, a deletion that does not finish. Each
        is in the shape of `attention`. Empty when that service is not there, has no
        `health_items`, or fails; a failure is logged and health still answers.

        With a `request`, only what its caller may see: by their permissions, and an
        item about one index (`INDEX_KINDS`) only when their data scope shows them the
        whole index. Like the checks, a reading is kept for `max_age` seconds."""
        now = float(self.app.now())
        with self._lock:
            held = self._lifecycle
            if refresh or held is None or not 0 <= now - held[0] < self.max_age:
                held = self._lifecycle = (now, self._read_lifecycle())
            items = [dict(item) for item in held[1]]
        if request is not None:
            items = [item for item in items if self._may(
                request, "health:read", *LIFECYCLE_PERMISSIONS.get(item.get("kind"), ()))
                and self._reads(request, item)]
        for item in items:
            item.pop(_INDEX, None)
        return items

    @staticmethod
    def _reads(request: Any, item: Mapping[str, Any]) -> bool:
        """False for an item about one index when the caller's data scope hides a part
        of that index: rows, fields or all of it. An item that does not say which index
        it is about is for a caller whose scope is not limited."""
        if item.get("kind") not in INDEX_KINDS:
            return True
        from trailgrep.server.visibility import Visibility
        view = Visibility.of(request)
        index = item.get(_INDEX)
        if isinstance(index, str) and index:
            return view.every_event(index, whole=True)
        return bool(view.unrestricted)

    def _read_lifecycle(self) -> List[Dict[str, Any]]:
        services = getattr(self.app, "services", None)
        service = services.get(LIFECYCLE) if isinstance(services, Mapping) else None
        read = getattr(service, "health_items", None)
        if not callable(read):
            return []
        try:
            found = read()
        except Exception as err:  # noqa: BLE001 - health answers without them
            log = getattr(self.app, "log", None)
            if callable(log):
                log("health: the lifecycle items could not be read: %s: %s"
                    % (type(err).__name__, err))
            return []
        items = []
        for item in found if isinstance(found, (list, tuple)) else []:
            if isinstance(item, Mapping) and item.get("kind") and item.get("title"):
                shown = {key: item.get(key) for key in _ITEM_KEYS}
                shown["count"] = shown["count"] if isinstance(shown["count"], int) else 1
                if shown["kind"] in INDEX_KINDS:
                    shown[_INDEX] = item.get("index")
                items.append(shown)
        return items

    def processes(self) -> Dict[str, Any]:
        """How many server processes share the data directory and what that means for
        the things each process keeps in its own memory. `note` is None with one."""
        coordinator = getattr(self.app, "coordinator", None)
        rows = []  # type: List[Dict[str, Any]]
        role = None
        if coordinator is not None:
            try:
                rows = list(coordinator.processes())
                role = coordinator.role
            except Exception:  # noqa: BLE001 - health must answer
                rows = []
        count = max(1, len(rows))
        note = None
        if count > 1:
            note = ("%d server processes share this data directory. Rate limits, "
                    "idempotency keys, the health history and the measurements on the "
                    "metrics page are kept in memory by each process: a caller is allowed "
                    "each limit once per process, and a repeated request is recognised "
                    "only by the process that answered the first one. The background "
                    "work runs in one process, the holder of the worker lease." % count)
        return {"count": count, "role": role, "per_process": list(PER_PROCESS),
                "note": note, "items": rows}

    def check(self, ident: str, refresh: bool = False,
              request: Any = None) -> Optional[Dict[str, Any]]:
        """One part in full, or None when there is no such part. The engine reading
        carries the ingest lag with it. With a `request`, the rules part counts only
        the alerts its caller may see, and has no rows for a caller who may not read
        rules."""
        self._fresh(refresh)
        named = ident != "rules" or self._names_rules(request)
        mine = self._rules_for(request) if ident == "rules" and named else None
        with self._lock:
            found = self._checks.get(ident)
            if found is None:
                return None
            out = dict(found) if named else rules_unnamed(found)
            if mine is not None:
                out = dict(mine, since=found.get("since"))
            out.pop("headline", None)
            if ident == "engine":
                ingest = self._checks.get("ingest") or {}
                out["ingest"] = {key: value for key, value in ingest.items()
                                 if key not in ("headline", "id", "name", "path")}
                out["ingest_lag_seconds"] = ingest.get("lag_p95_seconds")
                if out["level"] == "ok" and ingest.get("level") == "warn":
                    out["level"], out["status"] = "warn", STATUS_WORDS["warn"]
                    out["summary"] = "%s; %s" % (out["summary"], ingest.get("summary"))
                    out["detail"] = out["summary"]
                    out["fix"] = ingest.get("fix")
                    out["since"] = ingest.get("since")
                elif out["level"] == "ok" and ingest.get("level") == "ok":
                    out["summary"] = "%s; %s" % (out["summary"], ingest.get("summary"))
                    out["detail"] = out["summary"]
            out["history"] = self.history(ident, limit=20, request=request)
            return out

    @classmethod
    def _names_rules(cls, request: Any) -> bool:
        """False for a caller who may not read rules (`rules:read`): the rule list is
        refused to them, so no health answer names a rule to them. True when nobody
        asks."""
        return request is None or cls._may(request, "rules:read")

    @classmethod
    def _counted(cls, request: Any) -> Any:
        """What a count of alerts made for the caller of `request` counts: None when
        they see every alert as stored, and when nobody asks (every alert, as in the
        reading all callers share), else `Visibility.alert`, which gives an alert only
        when they may see it. A caller who may not read alerts (`alerts:read`) is given
        none: the alert list is refused to them, and what the rules part says of alerts
        says no more. Every rule then reads as one whose alerts are all hidden."""
        if request is None:
            return None
        if not cls._may(request, "alerts:read"):
            return _no_alert
        from trailgrep.server.visibility import Visibility
        view = Visibility.of(request)
        return None if view.as_stored else view.alert

    def _rules_for(self, request: Any) -> Optional[Dict[str, Any]]:
        """The rules part made for the caller of `request` alone, or None when the
        reading all callers share is theirs to see: they see every alert as stored, or
        that reading has no rows and so says nothing of alerts (no rule runs, the
        detect service is not there, the check did not finish). Every alert of the last
        days is read for it, as for `GET /v1/rules/health`, so no lock is held."""
        visible = self._counted(request)
        if visible is None:
            return None
        with self._lock:
            shared = self._checks.get("rules") or {}
        if not shared.get("items"):
            return None
        now = float(self.app.now())
        from trailgrep.server.visibility import Visibility
        mine = rules_for(self.app, now, visible, Visibility.of(request))
        mine["checked_at"] = _stamp(now)
        return mine

    def history(self, ident: Optional[str] = None, limit: int = 50,
                request: Any = None) -> List[Dict[str, Any]]:
        """Changes of level, newest first: when a problem started and when it ended.
        With a `request` whose caller has a limited data scope, a change of the rules
        part is told without what was counted from alerts. So it is to a caller who may
        not read rules."""
        limited = self._counted(request) is not None or not self._names_rules(request)
        with self._lock:
            found = [dict(entry) for entry in reversed(self._history)
                     if ident is None or entry["id"] == ident]
        for entry in found:
            brief = entry.pop(_LIMITED, None)
            if limited and brief is not None:
                entry["summary"] = brief
        return found[:max(0, int(limit))]

    # -- the Home page ------------------------------------------------------------------

    def home_panel(self, name: str, request: Any) -> Optional[Dict[str, Any]]:
        """Counts and problems for Home and `GET /v1/status` (see trailgrep.server.home).
        None hands the panel back to the caller's own default. So does a first reading
        that is still being made: Home and the status answer at once, from what the
        store says, and are not held up by the checks of a server that just started."""
        if not self._fresh(False, wait=False):
            return None
        if name == "sources":
            found = self.check("sources") or {}
            if found.get("level") == "unknown" and not found.get("items"):
                return None
            counts = found.get("counts") or {}
            total = int(found.get("total") or 0)
            paused = int(counts.get("paused", 0))
            return {"total": total, "active": total - paused, "paused": paused,
                    "healthy": int(counts.get("healthy", 0)) + int(counts.get("waiting", 0)),
                    "delayed": int(counts.get("delayed", 0)),
                    "quiet": int(counts.get("quiet", 0)),
                    "failing": int(counts.get("failing", 0))}
        if name == "sinks":
            found = self.check("sinks") or {}
            if found.get("level") == "unknown":
                return None
            counts = found.get("counts") or {}
            return {"total": int(found.get("total") or 0),
                    "healthy": int(counts.get("healthy", 0)) + int(counts.get("idle", 0)),
                    "failing": int(counts.get("failing", 0)) + int(counts.get("degraded", 0))}
        if name == "rules":
            found = self.check("rules", request=request) or {}
            if found.get("level") == "unknown":
                return None
            counts = found.get("counts") or {}
            return {"errors": int(counts.get("error", 0)), "slow": int(counts.get("slow", 0)),
                    "never_fired": int(counts.get("never_fired", 0))}
        if name == "needs_attention":
            return {"items": self.attention(request)}
        return None

    @staticmethod
    def _may(request: Any, *permissions: str) -> bool:
        access = getattr(request, "access", None)
        allowed = getattr(access, "allowed", None)
        if not callable(allowed):
            return False
        return any(allowed(permission) for permission in permissions)

    def attention(self, request: Any) -> List[Dict[str, Any]]:
        """What Home lists under "needs attention", limited to what the caller may see.
        The engine being down is reported by Home itself, so it is not repeated here."""
        items = []  # type: List[Dict[str, Any]]

        def link(path: str) -> Dict[str, Any]:
            return {"path": path, "query": {}}

        if self._may(request, "health:read", "connections:read"):
            words = {"failing": "is failing", "quiet": "went quiet", "delayed": "is delayed",
                     "warning": "delivers data that is wrong"}
            rows = [row for row in (self.check("sources") or {}).get("items") or []
                    if row.get("status") in words]
            for row in rows[:ATTENTION_LIMIT]:
                label = row.get("name") or row.get("connection_id")
                items.append({
                    "kind": "source_%s" % row["status"],
                    "severity": "critical" if row["status"] == "failing" else "warning",
                    "title": "%s %s" % (label, words[row["status"]]),
                    "detail": row.get("reason"), "count": 1,
                    "since": row.get("last_event_at"),
                    "link": link("/connections/%s" % row.get("connection_id")),
                    "action": "Open connection"})
        if self._names_rules(request):
            rows = [row for row in (self.check("rules") or {}).get("items") or []
                    if row.get("status") == "error"]
            for row in rows[:ATTENTION_LIMIT]:
                items.append({
                    "kind": "rule_error", "severity": "warning",
                    "title": "Rule \"%s\" is failing" % (row.get("name") or row.get("rule_id")),
                    "detail": row.get("last_error"),
                    "count": int(row.get("errors_24h") or 1),
                    "since": row.get("last_error_at") or row.get("last_run_at"),
                    "link": link("/detections/%s" % row.get("rule_id")),
                    "action": "Fix rule"})
        elif self._may(request, "health:read"):
            # The rule list is refused to this caller, so no rule is named and no error
            # is quoted here either: one item says how many rules fail, as the rules
            # part of `GET /v1/health` does for them (`rules_unnamed`).
            part = self.check("rules", request=request) or {}
            failing = int((part.get("counts") or {}).get("error") or 0)
            if failing:
                items.append({
                    "kind": "rule_error", "severity": "warning",
                    "title": "%s failing" % ("1 rule is" if failing == 1
                                             else "%d rules are" % failing),
                    "detail": _UNNAMED_RULES, "count": failing,
                    "since": part.get("since"), "link": link(PAGE),
                    "action": "Open system health"})
        if self._may(request, "health:read", "sinks:read"):
            rows = [row for row in (self.check("sinks") or {}).get("items") or []
                    if row.get("status") in ("failing", "degraded")]
            for row in rows[:ATTENTION_LIMIT]:
                failed = int(row.get("failures_24h") or 0)
                label = row.get("name") or row.get("sink_id")
                items.append({
                    "kind": "sink_failing", "severity": "warning",
                    "title": "Alert destination \"%s\" is %s" % (
                        label, "failing" if row["status"] == "failing"
                        else "losing some deliveries"),
                    "detail": "%s failed in 24 hours: %s" % (
                        plural(failed, "delivery", "deliveries"),
                        row.get("last_error") or "no error text was recorded"),
                    "count": failed, "since": row.get("last_failure_at"),
                    "link": link("/settings/sinks/%s" % row.get("sink_id")),
                    "action": "Fix destination"})
        if self._may(request, "health:read"):
            for ident, kind, title in (("storage", "storage_low", "The disk is filling up"),
                                       ("ingest", "ingest_lag", "Live data is arriving late")):
                found = self.check(ident) or {}
                if found.get("level") in ("warn", "fail"):
                    items.append({
                        "kind": kind,
                        "severity": "critical" if found["level"] == "fail" else "warning",
                        "title": title, "detail": found.get("summary"), "count": 1,
                        "since": found.get("since"), "link": link(PAGE),
                        "action": "Open system health"})
        items.extend(self.lifecycle_items(request)[:ATTENTION_LIMIT])
        return items


def create(app: Any) -> HealthService:
    return HealthService(app)

