"""Ingest budgets: a ceiling on GB ingested in a calendar month (UTC), and optional daily
caps for single connections.

    PUT /v1/usage/budget  {"monthly_gb": 500, "warn_at": [0.8, 1.0], "on_exceed": "pause",
                           "budget_sink_id": "snk_...", "connection_caps": [...]}
    GET /v1/usage/budget

The figures are the usage counters the usage pages read (`trailgrep.sysindex.usage`): GB
ingested this month to date, and the same projection the home page shows (month to date
scaled to the length of the month).

`tick` compares them with the budget. Each threshold of `warn_at` fires once a month:
an audit event, a health item and, when `budget_sink_id` names an alert destination, a
notification through it. With `on_exceed: "pause"`, reaching the budget pauses every
active connection through the connections service, and they are resumed when the month
ends or the budget is raised. Nothing is dropped: a paused connection that reads a
bucket, a queue or an API continues from its saved position when it is resumed, and a
paused push connection refuses events (503 `paused`) so that the sender keeps and
retries them. A connection somebody resumes by hand while the budget is used up stays
resumed.

A daily cap pauses its one connection for the rest of the UTC day.

Settings: `lifecycle.budget` (what was asked for) and `lifecycle.budget-state` (what
`tick` has done this month).
"""

import threading
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from ..queryapi.errors import bad_request
from ..queryapi.timerange import rfc3339

__all__ = ["Budget", "SETTING", "STATE", "FIELDS"]

SETTING = "lifecycle.budget"
STATE = "lifecycle.budget-state"
FIELDS = ("monthly_gb", "warn_at", "on_exceed", "budget_sink_id", "connection_caps")
DEFAULT_WARN_AT = (0.8, 1.0)
ON_EXCEED = ("notify", "pause")
MAX_GB = 1e9
BYTES_PER_GB = 1000000000
PAGE = "/settings/usage"


def _system() -> Any:
    from ..auth import Principal
    return Principal.system()


def _number(value: Any, name: str, what: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or not 0 < float(value) <= MAX_GB:
        raise bad_request("`%s` must be %s." % (name, what), name)
    return float(value)


def _gb(count: Any) -> float:
    return round(float(count or 0) / BYTES_PER_GB, 6)


def _thresholds(budget: Dict[str, Any]) -> List[float]:
    """The fractions of the monthly budget that are announced. Pausing is always
    announced, so `pause` adds 1.0."""
    if not budget.get("monthly_gb"):
        return []
    found = set(budget.get("warn_at") or [])
    if budget.get("on_exceed") == "pause":
        found.add(1.0)
    return sorted(found)


class Budget(object):
    def __init__(self, app: Any, deliver: Optional[Callable[[Any, Dict[str, Any]], Any]] = None):
        self.app = app
        self.deliver = deliver or self._through_sink
        self._lock = threading.RLock()

    # -- what was asked for ----------------------------------------------------------

    def config(self) -> Optional[Dict[str, Any]]:
        value = self.app.store.get_setting(SETTING, None)
        return dict(value) if isinstance(value, dict) and value else None

    def put(self, request: Any, body: Any) -> Dict[str, Any]:
        """`PUT /v1/usage/budget`. The whole budget is replaced; `monthly_gb: null` with
        no caps removes it. With `version` (the one `view` gave) it is replaced only
        while the stored budget is still at that version, so that a save from a page
        that was open for a while does not undo what someone else saved since."""
        if not isinstance(body, dict):
            raise bad_request("Send a JSON object with: %s." % ", ".join(FIELDS))
        unknown = sorted(set(body) - set(FIELDS) - {"version"})
        if unknown:
            raise bad_request("`%s` is not a field of the budget, so nothing was saved. It "
                              "takes: %s." % (unknown[0], ", ".join(FIELDS)), unknown[0])
        store = self.app.store
        monthly = body.get("monthly_gb")
        if monthly is not None:
            monthly = _number(monthly, "monthly_gb", "a number of GB above 0, or null for "
                                                     "no monthly budget")
        warn_at = body.get("warn_at", list(DEFAULT_WARN_AT))
        if not isinstance(warn_at, list) or len(warn_at) > 10 or any(
                isinstance(item, bool) or not isinstance(item, (int, float))
                or not 0 < item <= 10 for item in warn_at):
            raise bad_request("`warn_at` must be a list of at most 10 fractions of the "
                              "budget, for example [0.8, 1.0].", "warn_at")
        warn_at = sorted(set(round(float(item), 4) for item in warn_at))
        mode = body.get("on_exceed", "notify")
        if mode not in ON_EXCEED:
            raise bad_request("`on_exceed` must be notify (tell people) or pause (also pause "
                              "every connection until the month ends or the budget is "
                              "raised).", "on_exceed")
        sink = body.get("budget_sink_id")
        if sink is not None and (not isinstance(sink, str) or not store.exists("sinks", sink)):
            raise bad_request("`budget_sink_id` must be the id of an alert destination; "
                              "GET /v1/sinks lists them.", "budget_sink_id")
        caps = []  # type: List[Dict[str, Any]]
        given = body.get("connection_caps") or []
        if not isinstance(given, list) or len(given) > 200:
            raise bad_request("`connection_caps` must be a list of {connection_id, "
                              "daily_gb}.", "connection_caps")
        for item in given:
            if not isinstance(item, dict) or set(item) != {"connection_id", "daily_gb"} \
                    or not isinstance(item["connection_id"], str):
                raise bad_request("Each entry of `connection_caps` is {connection_id, "
                                  "daily_gb}.", "connection_caps")
            if not store.exists("connections", item["connection_id"]):
                raise bad_request("There is no connection %s." % item["connection_id"],
                                  "connection_caps")
            if any(cap["connection_id"] == item["connection_id"] for cap in caps):
                raise bad_request("The connection %s has two caps." % item["connection_id"],
                                  "connection_caps")
            caps.append({"connection_id": item["connection_id"],
                         "daily_gb": _number(item["daily_gb"], "connection_caps",
                                             "a number of GB above 0 in each `daily_gb`")})
        saved = {"monthly_gb": monthly, "warn_at": warn_at, "on_exceed": mode,
                 "budget_sink_id": sink, "connection_caps": caps}
        # One transaction, so that the audit event says what this save replaced and not
        # what was there a moment earlier, before someone else's save.
        with store.transaction():
            before = self.config()
            store.set_setting(SETTING, saved if monthly is not None or caps else {},
                              actor=request.principal, version=body.get("version"))
            self.app.audit(request, "budget.update", target="budget",
                           detail={"from": before, "to": saved})
        self.tick(self.app.now())   # a raised budget resumes what it had paused, now
        return self.view()

    # -- the figures -----------------------------------------------------------------

    def _summary(self, first: str, last: str, by: str, now: float) -> Dict[str, Any]:
        service = self.app.services.get("sysindex")
        if callable(getattr(service, "usage_summary", None)):
            return service.usage_summary(first, last, by)
        from ..sysindex import usage as rollups
        return rollups.usage_summary(self.app.store, first, last, by, now=now)

    def figures(self, now: float) -> Dict[str, Any]:
        """Month to date and the projection for the whole month, in GB."""
        moment = datetime.fromtimestamp(now, timezone.utc)
        first, last = moment.strftime("%Y-%m-01"), moment.strftime("%Y-%m-%d")
        used = int(self._summary(first, last, "day", now)["totals"].get("bytes_ingested") or 0)
        following = moment.replace(year=moment.year + moment.month // 12,
                                   month=moment.month % 12 + 1, day=1,
                                   hour=0, minute=0, second=0, microsecond=0)
        begun = moment.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        elapsed = (moment - begun).total_seconds() / 86400.0
        scale = (following - begun).days / elapsed if elapsed > 0 else None
        gb = _gb(used)
        return {"month": moment.strftime("%Y-%m"), "day": last, "month_to_date_gb": gb,
                "projected_gb": round(gb * scale, 1) if scale else None}

    def _today(self, now: float) -> Dict[str, Optional[int]]:
        """Connection id -> bytes ingested today (UTC); None when the connection shares
        its index and source type with another, so its share cannot be told."""
        day = datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%d")
        found = {}  # type: Dict[str, Optional[int]]
        for item in self._summary(day, day, "connection", now).get("items") or []:
            if item.get("shared"):
                for ident in item.get("connection_ids") or []:
                    found[ident] = None
            elif item.get("connection_id"):
                ident = item["connection_id"]
                if found.get(ident, 0) is not None:
                    found[ident] = int(found.get(ident) or 0) + int(
                        item.get("bytes_ingested") or 0)
        return found

    # -- state ------------------------------------------------------------------------

    def _state(self, month: str) -> Dict[str, Any]:
        value = self.app.store.get_setting(STATE, None)
        state = dict(value) if isinstance(value, dict) else {}
        if state.get("month") != month:
            # A new month: thresholds may fire again. What is paused is kept, so that
            # `tick` resumes it.
            state = {"month": month, "fired": {}, "paused": state.get("paused") or {},
                     "paused_this_month": False, "pause_unavailable": False,
                     "capped": state.get("capped") or {}, "notified": []}
        for key, empty in (("fired", {}), ("paused", {}), ("capped", {}), ("notified", [])):
            if not isinstance(state.get(key), type(empty)):
                state[key] = empty
        return state

    def view(self, now: Optional[float] = None) -> Dict[str, Any]:
        """`GET /v1/usage/budget`."""
        moment = self.app.now() if now is None else now
        version = self.app.store.setting_version(SETTING)       # before the value is read
        budget = self.config()
        found = self.figures(moment)
        state = self._state(found["month"])
        monthly = (budget or {}).get("monthly_gb")
        used = found["month_to_date_gb"]
        fraction = round(used / monthly, 4) if monthly else None
        warn_at = _thresholds(budget or {})
        status = "ok"
        if monthly:
            if used >= monthly:
                status = "exceeded"
            elif warn_at and fraction >= min(warn_at):
                status = "warning"
        today = self._today(moment) if (budget or {}).get("connection_caps") else {}
        caps = []
        for cap in (budget or {}).get("connection_caps") or []:
            ingested = today.get(cap["connection_id"], 0)
            caps.append({"connection_id": cap["connection_id"], "daily_gb": cap["daily_gb"],
                         "today_gb": None if ingested is None else _gb(ingested),
                         "state": "unknown" if ingested is None
                         else "exceeded" if _gb(ingested) >= cap["daily_gb"] else "ok",
                         "paused": cap["connection_id"] in state["capped"]})
        return {"budget": budget, "version": version, "month": found["month"],
                "month_to_date_gb": used,
                "projected_gb": found["projected_gb"], "used_fraction": fraction,
                "state": status,
                "thresholds": [{"at": at, "gb": round(monthly * at, 3),
                                "crossed": str(at) in state["fired"],
                                "crossed_at": state["fired"].get(str(at))}
                               for at in warn_at] if monthly else [],
                "paused_connections": sorted(state["paused"]),
                "pause_unavailable": bool(state.get("pause_unavailable")),
                "connection_caps": caps, "checked_at": rfc3339(moment)}

    def health_items(self, now: Optional[float] = None) -> List[Dict[str, Any]]:
        """What the health page and Home should list (the shape of
        `HealthService.attention`). Empty while usage is under every threshold."""
        shown = self.view(now)
        if shown["state"] == "ok" and not any(cap["state"] == "exceeded"
                                              for cap in shown["connection_caps"]):
            return []
        items = []
        link = {"path": PAGE, "query": {}}
        monthly = (shown["budget"] or {}).get("monthly_gb")
        if shown["state"] != "ok":
            over = shown["state"] == "exceeded"
            crossed = [item["crossed_at"] for item in shown["thresholds"] if item["crossed_at"]]
            detail = "%s GB of %s GB ingested in %s" % (shown["month_to_date_gb"], monthly,
                                                        shown["month"])
            if shown["paused_connections"]:
                detail += "; %d connections are paused until the month ends or the budget " \
                          "is raised" % len(shown["paused_connections"])
            elif shown["pause_unavailable"]:
                detail += "; connections could not be paused"
            items.append({"kind": "budget_exceeded" if over else "budget_warning",
                          "severity": "critical" if over else "warning",
                          "title": "The monthly ingest budget is used up" if over
                          else "Ingest is close to the monthly budget",
                          "detail": detail, "count": 1,
                          "since": min(crossed) if crossed else None, "link": link,
                          "action": "Open usage"})
        for cap in shown["connection_caps"]:
            if cap["state"] == "exceeded":
                items.append({"kind": "connection_cap", "severity": "warning",
                              "title": "A connection reached its daily cap",
                              "detail": "%s: %s GB of %s GB today" % (
                                  cap["connection_id"], cap["today_gb"], cap["daily_gb"]),
                              "count": 1, "since": None,
                              "link": {"path": "/connections/%s" % cap["connection_id"],
                                       "query": {}}, "action": "Open connection"})
        return items

    # -- acting ------------------------------------------------------------------------

    def tick(self, now: Optional[float] = None) -> Dict[str, Any]:
        """Fire thresholds that were crossed, pause and resume. Returns what it did:
        `{"fired": [...], "paused": [...], "resumed": [...]}`."""
        with self._lock:
            moment = self.app.now() if now is None else now
            out = {"fired": [], "paused": [], "resumed": []}  # type: Dict[str, List[Any]]
            budget = self.config() or {}
            found = self.figures(moment)
            state = self._state(found["month"])
            before = repr(sorted(state.items()))
            monthly = budget.get("monthly_gb")
            used = found["month_to_date_gb"]
            over = bool(monthly) and used >= monthly
            if over and budget.get("on_exceed") == "pause":
                if not state.get("paused_this_month"):
                    state["paused_this_month"] = True
                    out["paused"] = self._pause_all(state, moment, found)
            elif state["paused"]:
                out["resumed"] = self._resume(state, list(state["paused"]), "paused", moment)
                state["paused_this_month"] = False
            if not over:
                state["paused_this_month"] = False
                state["pause_unavailable"] = False
            for at in _thresholds(budget):
                if used >= monthly * at and str(at) not in state["fired"]:
                    state["fired"][str(at)] = rfc3339(moment)
                    out["fired"].append(at)
                    self._announce(budget, state, found, at, moment)
            self._caps(budget, state, found, moment, out)
            if repr(sorted(state.items())) != before:
                self.app.store.set_setting(STATE, state)
            return out

    def _connections(self) -> Tuple[Any, Dict[str, Any]]:
        service = self.app.services.get("connections")
        records = dict((record.id, record) for record in self.app.store.list_all("connections"))
        return service, records

    def _pause_all(self, state: Dict[str, Any], now: float, found: Dict[str, Any]) -> List[str]:
        service, records = self._connections()
        pause = getattr(service, "pause", None)
        active = [ident for ident, record in sorted(records.items())
                  if (record.body.get("status") or "active") == "active"]
        if not callable(pause):
            state["pause_unavailable"] = True
            self._audit("budget.pause", {"month": found["month"], "paused": [],
                                         "pause_unavailable": True}, "failure")
            return []
        state["pause_unavailable"] = False
        done = []
        for ident in active:
            try:
                pause(ident, _system())
                state["paused"][ident] = rfc3339(now)
                done.append(ident)
            except Exception as err:  # noqa: BLE001 - the others are still paused
                self.app.log("lifecycle: the connection %s could not be paused: %s: %s"
                             % (ident, type(err).__name__, err))
        self._audit("budget.pause", {"month": found["month"], "paused": done,
                                     "month_to_date_gb": found["month_to_date_gb"]})
        return done

    def _resume(self, state: Dict[str, Any], idents: List[str], where: str, now: float
                ) -> List[str]:
        service, records = self._connections()
        resume = getattr(service, "resume", None)
        done = []
        for ident in idents:
            record = records.get(ident)
            if record is not None and record.body.get("status") == "paused" and callable(resume):
                try:
                    resume(ident, _system())
                    done.append(ident)
                except Exception as err:  # noqa: BLE001 - tried again on the next tick
                    self.app.log("lifecycle: the connection %s could not be resumed: %s: %s"
                                 % (ident, type(err).__name__, err))
                    continue
            state[where].pop(ident, None)   # resumed, or gone, or resumed by hand
        if done:
            self._audit("budget.resume", {"resumed": done})
        return done

    def _caps(self, budget: Dict[str, Any], state: Dict[str, Any], found: Dict[str, Any],
              now: float, out: Dict[str, List[Any]]) -> None:
        caps = dict((cap["connection_id"], cap["daily_gb"])
                    for cap in budget.get("connection_caps") or [])
        today = self._today(now) if caps or state["capped"] else {}
        release = [ident for ident, day in state["capped"].items()
                   if day != found["day"] or ident not in caps
                   or _gb(today.get(ident) or 0) < caps[ident]]
        if release:
            out["resumed"] = out["resumed"] + self._resume(state, release, "capped", now)
        service = self.app.services.get("connections")
        pause = getattr(service, "pause", None)
        for ident, limit in sorted(caps.items()):
            ingested = today.get(ident, 0)
            if ingested is None or _gb(ingested) < limit or ident in state["capped"] \
                    or ident in state["paused"]:
                continue
            if not callable(pause):
                state["pause_unavailable"] = True
                continue
            try:
                pause(ident, _system())
            except Exception as err:  # noqa: BLE001 - tried again on the next tick
                self.app.log("lifecycle: the connection %s could not be paused: %s: %s"
                             % (ident, type(err).__name__, err))
                continue
            state["capped"][ident] = found["day"]
            out["paused"].append(ident)
            self._audit("budget.cap", {"connection_id": ident, "daily_gb": limit,
                                       "today_gb": _gb(ingested), "day": found["day"]})

    def _audit(self, action: str, detail: Dict[str, Any], outcome: str = "success") -> None:
        try:
            self.app.audit(_system(), action, target="budget", detail=detail, outcome=outcome)
        except Exception as err:  # noqa: BLE001 - the budget still acts
            self.app.log("lifecycle: %s was not audited: %s" % (action, err))

    def _announce(self, budget: Dict[str, Any], state: Dict[str, Any], found: Dict[str, Any],
                  at: float, now: float) -> None:
        monthly = budget["monthly_gb"]
        over = at >= 1.0
        pausing = over and budget.get("on_exceed") == "pause"
        title = "Ingest reached %d%% of the monthly budget" % round(at * 100)
        text = ("%s GB of the %s GB budget for %s are ingested%s."
                % (found["month_to_date_gb"], monthly, found["month"],
                   "" if found["projected_gb"] is None
                   else "; at this pace the month ends at %s GB" % found["projected_gb"]))
        if pausing and state.get("pause_unavailable"):
            text += (" The budget says to pause the connections, but the connections "
                     "service is not running, so they are still collecting.")
        elif pausing:
            text += (" %d connections are paused until the month ends or the budget is "
                     "raised. Paused sources catch up when they are resumed; push sources "
                     "are refused meanwhile and must retry." % len(state["paused"]))
        self._audit("budget.threshold", {"threshold": at, "month": found["month"],
                                         "month_to_date_gb": found["month_to_date_gb"],
                                         "monthly_gb": monthly,
                                         "projected_gb": found["projected_gb"]})
        sink = budget.get("budget_sink_id")
        if not sink:
            return
        detection = {
            "_time": rfc3339(now), "_type": "trailgrep:detection",
            "detection_id": "d_budget_%s_%d" % (found["month"].replace("-", ""),
                                                round(at * 100)),
            "rule_id": "trailgrep.budget", "rule_name": "Ingest budget",
            "severity": "high" if over else "medium", "status": "active",
            "tags": ["trailgrep.budget"], "group": {"month": found["month"], "threshold": at},
            "window_start": "%s-01T00:00:00Z" % found["month"], "window_end": rfc3339(now),
            "count": 1, "title": title, "description": text,
            "fields": [{"label": "Ingested this month",
                        "value": "%s GB" % found["month_to_date_gb"]},
                       {"label": "Budget", "value": "%s GB" % monthly}],
            "samples": [], "mode": "system"}
        try:
            result = self.deliver(sink, detection)
            status = getattr(result, "status", None) or str(result)
        except Exception as err:  # noqa: BLE001 - a broken destination must not stop the budget
            status = "failed: %s: %s" % (type(err).__name__, err)
            self.app.log("lifecycle: the budget notification was not sent: %s" % status)
        state["notified"] = (state["notified"] + [{"threshold": at, "sink_id": sink,
                                                   "at": rfc3339(now),
                                                   "status": str(status)}])[-20:]

    def _through_sink(self, sink_id: str, detection: Dict[str, Any]) -> Any:
        """Send through one alert destination, past its routing rules and rate limit."""
        from ..sinks import deliver
        record = self.app.store.reveal("sinks", sink_id)
        return deliver(detection, dict(record.body, id=record.id), now=self.app.now,
                       force=True)
