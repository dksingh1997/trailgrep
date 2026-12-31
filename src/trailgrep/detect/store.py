"""Where detections, alerts and delivery records live.

    store = DetectionStore()                    # in memory, for tests and backtests
    store = StoreDetectionStore(app.store)      # the metadata store (SQLite), for the server

A **detection** is what a rule evaluation produced (docs/spec/detections.md, section 3).
An **alert** is the triage record opened for a detection that was not suppressed and did
not come from a staging rule: status `open`, `acknowledged` or `closed`, an assignee,
notes, a resolution (`true_positive`, `false_positive`, `benign`, `duplicate`; the API
also calls it the verdict) and a linked case id. A **delivery** records what happened
when one detection was sent to one sink, with every attempt.
"""

from __future__ import annotations

import copy
import threading
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .alerting import epoch, iso

__all__ = ["DetectionStore", "StoreDetectionStore", "AlertError", "apply_alert_changes",
           "ALERT_STATUSES", "RESOLUTIONS"]

ALERT_STATUSES = ("open", "acknowledged", "closed")
RESOLUTIONS = ("true_positive", "false_positive", "benign", "duplicate")
_ALERT_CHANGES = ("status", "assignee", "note", "resolution", "verdict", "case_id")
_COPIED = ("rule_id", "rule_name", "severity", "title", "group", "dedup_key", "count", "tags",
           "fields", "samples", "window_start", "window_end", "mode", "runbook", "event_time",
           "provenance", "origin", "opened_at", "opened_by", "backtest_id", "partial")
#: What an evaluation that counted more of a window writes into the detection that an
#: earlier one made from a part of it, and into its alert (`recount_detection`).
_RECOUNTED = ("count", "title", "fields", "samples", "event_time", "mode")
MAX_NOTE_CHARS = 10000
#: `keep(alert)` of `list_alerts` and `count_alerts`: the alert as it is to be shown, or
#: None to leave it out.
Keep = Callable[[Dict[str, Any]], Optional[Dict[str, Any]]]
#: Alerts read at once while a page is filled alert by alert (`keep`).
_KEEP_READ = 1000
#: What the metadata store is asked for the detections that are not suppressed: a
#: detection that does not say is not (`Detection.suppressed`), and None stands for those.
_NOT_SUPPRESSED = (False, None)


class AlertError(ValueError):
    """A change to an alert that cannot be made. `field` names what was wrong. `status`
    is 400, or 409 when the change contradicts what is stored (the alert is in another
    case)."""

    def __init__(self, message: str, field: Optional[str] = None, status: int = 400):
        ValueError.__init__(self, message)
        self.message = message
        self.field = field
        self.status = status


def _actor_name(actor: Any) -> str:
    if actor is None:
        return "system"
    if isinstance(actor, str):
        return actor
    for name in ("username", "id"):
        value = getattr(actor, name, None)
        if isinstance(value, str) and value:
            return value
    if isinstance(actor, dict):
        return str(actor.get("name") or actor.get("id") or "unknown")
    return "unknown"


def raised_at(detection: Dict[str, Any], now: Optional[float] = None) -> Optional[str]:
    """When a detection was raised, as the text an alert keeps as its `time`: the
    detection's `_time`. For a detection that does not say, the end of the window it
    was found in, or the time of its newest event; and with none of these `now`, the
    moment the alert is opened (None without one)."""
    for name in ("_time", "window_end", "event_time"):
        value = detection.get(name)
        if isinstance(value, str) and value:
            return value
    return iso(now) if now is not None else None


def alert_from_detection(detection: Dict[str, Any],
                         now: Optional[float] = None) -> Dict[str, Any]:
    """The alert opened for a detection. It carries a copy of what triage needs.

    This is the one place the body of an alert is made, whoever opens it (a rule's
    evaluation, a check of past data that keeps its alerts, the server about itself,
    the demo). Every alert gets a `time` here (`raised_at`): the lists and the counts
    that ask for a period ask the database for a range of it, and an alert without it
    would be in none of their answers. `now` is the moment the alert is opened.
    """
    raised = raised_at(detection, now)
    alert: Dict[str, Any] = {"detection_id": detection.get("detection_id"), "status": "open",
                             "assignee": None, "notes": [], "resolution": None, "case_id": None,
                             "created_at": raised,
                             "updated_at": raised,
                             "time": raised,
                             "acknowledged_at": None, "closed_at": None,
                             "resolved_at": None, "reopened_count": 0}
    for key in _COPIED:
        if key in detection:
            alert[key] = copy.deepcopy(detection[key])
    return alert


def _counts_more(stored: Dict[str, Any], detection: Dict[str, Any]) -> bool:
    """Whether `detection`, the same group and window as the recorded `stored`, is to
    be written over its count. Only a record that was made from a part of its window
    (`partial`) is: by a detection of the whole window, or of a larger part."""
    if stored.get("partial") is not True:
        return False
    if detection.get("partial") is not True:
        return True
    try:
        return int(detection.get("count") or 0) > int(stored.get("count") or 0)
    except (TypeError, ValueError):
        return False


def _recount(body: Dict[str, Any], detection: Dict[str, Any], alert: bool = False) -> None:
    """Write what `detection` counted into `body`, a recorded detection or its alert, in
    place. The mark of a part (`partial`) goes when `detection` does not carry it. Where
    the record came from (`provenance.origin`) stays. An alert says when it was changed."""
    for key in _RECOUNTED:
        if key in detection:
            body[key] = copy.deepcopy(detection[key])
    made = detection.get("provenance")
    if isinstance(made, dict):
        before = body.get("provenance")
        origin = before.get("origin") if isinstance(before, dict) else None
        body["provenance"] = copy.deepcopy(made)
        if origin is not None:
            body["provenance"]["origin"] = origin
    if detection.get("partial") is True:
        body["partial"] = True
    else:
        body.pop("partial", None)
    if alert:
        moment = detection.get("_time")
        if isinstance(moment, str) and moment > str(body.get("updated_at") or ""):
            body["updated_at"] = moment


def apply_alert_changes(alert: Dict[str, Any], changes: Dict[str, Any], actor: Any = None,
                        now: Optional[float] = None) -> Dict[str, Any]:
    """Apply a triage change to an alert, in place, and return it.

    changes: `status` (open, acknowledged, closed), `assignee` (text or null), `note`
    (text, appended to the thread), `resolution` or `verdict` (or null), `case_id` (text
    or null). Raises `AlertError` naming the field for anything else.
    """
    if not isinstance(changes, dict) or not changes:
        raise AlertError("Send at least one of: %s." % ", ".join(_ALERT_CHANGES))
    for key in changes:
        if key not in _ALERT_CHANGES:
            raise AlertError("`%s` cannot be changed on an alert. Use one of: %s."
                             % (key, ", ".join(_ALERT_CHANGES)), key)
    moment = iso(now) if now is not None else alert.get("updated_at")
    who = _actor_name(actor)
    if "verdict" in changes and "resolution" in changes \
            and changes["verdict"] != changes["resolution"]:
        raise AlertError("`verdict` and `resolution` are the same field; send one.", "verdict")
    if "verdict" in changes or "resolution" in changes:
        value = changes.get("verdict", changes.get("resolution"))
        if value is not None and value not in RESOLUTIONS:
            raise AlertError("`verdict` must be one of: %s." % ", ".join(RESOLUTIONS), "verdict")
        alert["resolution"] = value
    if "status" in changes:
        status = changes["status"]
        if status not in ALERT_STATUSES:
            raise AlertError("`status` must be one of: %s." % ", ".join(ALERT_STATUSES),
                             "status")
        if status != alert.get("status"):
            # `acknowledged_at` and `resolved_at` are the first time each happened and
            # stay when the alert is reopened: they are what response times and targets
            # are measured by (`trailgrep.detect.sla`). `closed_at` is the close in force.
            if alert.get("status") == "closed":
                alert["reopened_count"] = int(alert.get("reopened_count") or 0) + 1
                alert["reopened_at"], alert["reopened_by"] = moment, who
                if not alert.get("resolved_at"):          # closed before it was stamped
                    alert["resolved_at"] = alert.get("closed_at")
            alert["status"] = status
            if status == "acknowledged":
                if not alert.get("acknowledged_at"):
                    alert["acknowledged_at"], alert["acknowledged_by"] = moment, who
                alert["closed_at"] = None
            elif status == "closed":
                alert["closed_at"], alert["closed_by"] = moment, who
                if not alert.get("resolved_at"):
                    alert["resolved_at"], alert["resolved_by"] = moment, who
                if not alert.get("acknowledged_at"):
                    alert["acknowledged_at"], alert["acknowledged_by"] = moment, who
            else:
                alert["closed_at"] = None
    if "assignee" in changes:
        assignee = changes["assignee"]
        if assignee is not None and (not isinstance(assignee, str) or not assignee.strip()):
            raise AlertError("`assignee` must be a user name, or null to unassign.", "assignee")
        alert["assignee"] = assignee.strip() if assignee else None
    if "case_id" in changes:
        case_id = changes["case_id"]
        if case_id is not None and (not isinstance(case_id, str) or not case_id.strip()):
            raise AlertError("`case_id` must be a case id, or null to unlink.", "case_id")
        alert["case_id"] = case_id
    if "note" in changes:
        text = changes["note"]
        if not isinstance(text, str) or not text.strip():
            raise AlertError("`note` must be text.", "note")
        if len(text) > MAX_NOTE_CHARS:
            raise AlertError("`note` may hold at most %d characters." % MAX_NOTE_CHARS, "note")
        notes = list(alert.get("notes") or [])
        notes.append({"id": "n%d" % (len(notes) + 1), "author": who, "text": text.strip(),
                      "time": moment})
        alert["notes"] = notes
    alert["updated_at"] = moment
    return alert


def _matches(alert: Dict[str, Any], status: Any, severity: Any, rule_id: Any, assignee: Any,
             tag: Any, start: Optional[float], end: Optional[float]) -> bool:
    def one_of(value: Any, wanted: Any) -> bool:
        if wanted is None or wanted == "" or wanted == []:
            return True
        return value in wanted if isinstance(wanted, (list, tuple, set)) else value == wanted

    if not (one_of(alert.get("status"), status) and one_of(alert.get("severity"), severity)
            and one_of(alert.get("rule_id"), rule_id)):
        return False
    if assignee not in (None, ""):
        if assignee == "none":
            if alert.get("assignee"):
                return False
        elif alert.get("assignee") != assignee:
            return False
    if tag not in (None, "") and tag not in (alert.get("tags") or []):
        return False
    if start is not None or end is not None:
        created = epoch(alert.get("created_at"))
        if created is None or (start is not None and created < start) \
                or (end is not None and created >= end):
            return False
    return True


class DetectionStore(object):
    """Detections, alerts and deliveries in memory. Safe to use from several threads."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._detections: Dict[str, Dict[str, Any]] = {}
        self._alerts: Dict[str, Dict[str, Any]] = {}
        self._deliveries: List[Dict[str, Any]] = []

    # -- detections --------------------------------------------------------------

    def add_detection(self, detection: Dict[str, Any]) -> bool:
        """Record a detection. False when one with the same id is already there."""
        with self._lock:
            identity = detection["detection_id"]
            if identity in self._detections:
                return False
            self._detections[identity] = copy.deepcopy(dict(detection))
            return True

    def recount_detection(self, detection: Dict[str, Any]) -> bool:
        """Write the count of a detection that is recorded already. Something is written
        only when the record was made from a part of its window (`partial`) and
        `detection`, the same group and window evaluated again, counted the whole
        window or a larger part of it: then the count, the title, the summary fields,
        the sample events and the time of the newest event are written into the record
        and into its alert, and `partial` is taken away when `detection` does not carry
        it. What people did to the alert (status, assignee, notes) stays. A record
        made from a whole window is never changed. True when something was written."""
        with self._lock:
            identity = detection["detection_id"]
            stored = self._detections.get(identity)
            if stored is None or not _counts_more(stored, detection):
                return False
            _recount(stored, detection)
            for alert in self._alerts.values():
                if alert.get("detection_id") == identity:
                    _recount(alert, detection, alert=True)
            return True

    def has_detection(self, detection_id: str) -> bool:
        with self._lock:
            return detection_id in self._detections

    def get_detection(self, detection_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            found = self._detections.get(detection_id)
            return copy.deepcopy(found) if found is not None else None

    def list_detections(self, rule_id: Optional[str] = None,
                        rule_ids: Optional[Sequence[str]] = None,
                        start: Optional[float] = None, end: Optional[float] = None,
                        time_field: str = "event_time", suppressed: Optional[bool] = None,
                        limit: Optional[int] = None) -> List[Dict[str, Any]]:
        """Detections in the order they were recorded. `start` and `end` (epoch seconds,
        end exclusive) apply to `time_field`."""
        wanted = set(rule_ids) if rule_ids is not None else None
        if rule_id is not None:
            wanted = {rule_id}
        out = []
        with self._lock:
            for detection in self._detections.values():
                if wanted is not None and detection.get("rule_id") not in wanted:
                    continue
                if suppressed is not None and bool(detection.get("suppressed")) != suppressed:
                    continue
                if start is not None or end is not None:
                    moment = epoch(detection.get(time_field))
                    if moment is None or (start is not None and moment < start) \
                            or (end is not None and moment >= end):
                        continue
                out.append(copy.deepcopy(detection))
        return out[-limit:] if limit else out

    def fired_times(self, rule_id: str, dedup_key: str,
                    status: Optional[str] = None) -> List[float]:
        """Evaluation times (`window_end`) of the unsuppressed detections of one group.
        `status` keeps only those raised while the rule had that status, so that what a
        rule raised in staging does not silence it once it is active."""
        out = []
        with self._lock:
            for detection in self._detections.values():
                if detection.get("rule_id") == rule_id and not detection.get("suppressed") \
                        and detection.get("dedup_key") == dedup_key \
                        and (status is None or detection.get("status") == status):
                    moment = epoch(detection.get("window_end"))
                    if moment is not None:
                        out.append(moment)
        return sorted(out)

    # -- alerts ------------------------------------------------------------------

    def open_alert(self, detection: Dict[str, Any]) -> Dict[str, Any]:
        """Open the alert for a detection and return it. Its `time` is what the detection
        says (`raised_at`); this store has no clock to give one to a detection that
        says nothing."""
        alert = alert_from_detection(detection)
        with self._lock:
            alert["id"] = "alr_" + str(detection.get("detection_id") or len(self._alerts))[2:]
            self._alerts[alert["id"]] = alert
            return copy.deepcopy(alert)

    def add_alerted(self, detection: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Record a detection and open its alert, both or neither. Returns the alert, or
        None when a detection with the same id is already there (nothing is written
        then). When the alert cannot be opened the detection is not kept either and the
        error is raised: a detection that stayed without its alert would be taken for
        a duplicate when its window is evaluated again, and the alert would never be
        opened."""
        with self._lock:
            if not self.add_detection(detection):
                return None
            try:
                return self.open_alert(detection)
            except BaseException:
                self._detections.pop(detection["detection_id"], None)
                raise

    def get_alert(self, alert_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            found = self._alerts.get(alert_id)
            return copy.deepcopy(found) if found is not None else None

    def all_alerts(self, status: Any = None, severity: Any = None, rule_id: Any = None,
                   assignee: Any = None, tag: Any = None, start: Optional[float] = None,
                   end: Optional[float] = None) -> List[Dict[str, Any]]:
        """Every matching alert, newest first."""
        with self._lock:
            found = [copy.deepcopy(alert) for alert in self._alerts.values()
                     if _matches(alert, status, severity, rule_id, assignee, tag, start, end)]
        found.reverse()
        return found

    def list_alerts(self, status: Any = None, severity: Any = None, rule_id: Any = None,
                    assignee: Any = None, tag: Any = None, start: Optional[float] = None,
                    end: Optional[float] = None, limit: int = 50,
                    cursor: Optional[str] = None, keep: Optional[Keep] = None
                    ) -> Tuple[List[Dict[str, Any]], Optional[str]]:
        """One page of alerts, newest first: `(items, next cursor or None)`.

        The cursor is a position in the order the alerts were opened in, not a count of
        alerts to skip and not an alert that must still be in the list: an alert that
        leaves the filter between two pages (acknowledged, while the list is of open
        alerts) or one that arrives moves no other alert, so a pass that follows the
        cursors sees every alert once. A cursor this list did not give out, or one of
        another filter, is refused with `AlertError` (or the store's `ValidationError`).

        keep: decides alert by alert after the filters, for what the store cannot test
        (a caller's data scope, a response target): it returns the alert as it is to be
        shown, or None to leave it out. The alerts are read on until the page is full.
        The cursor is None exactly when nothing that passes is left.
        """
        with self._lock:
            order = list(self._alerts.values())     # oldest first; none is ever removed
        position = _position(cursor, len(order))
        limit = max(1, int(limit))
        found = []  # type: List[Dict[str, Any]]
        while position > 0:
            position -= 1
            alert = order[position]
            if not _matches(alert, status, severity, rule_id, assignee, tag, start, end):
                continue
            shown = copy.deepcopy(alert)  # type: Optional[Dict[str, Any]]
            if keep is not None:
                shown = keep(shown)
                if shown is None:
                    continue
            if len(found) == limit:
                return found, "p%d" % (position + 1)
            found.append(shown)
        return found, None

    def count_alerts(self, status: Any = None, severity: Any = None, rule_id: Any = None,
                     assignee: Any = None, tag: Any = None, start: Optional[float] = None,
                     end: Optional[float] = None, keep: Optional[Keep] = None) -> int:
        """How many alerts match, over all of them. With `keep` (see `list_alerts`),
        how many of those it passes: they are read one by one, to the last."""
        found = self.all_alerts(status, severity, rule_id, assignee, tag, start, end)
        if keep is None:
            return len(found)
        return sum(1 for alert in found if keep(alert) is not None)

    def alert_counts(self, start: Optional[float] = None, end: Optional[float] = None
                     ) -> Dict[str, Dict[str, Any]]:
        """Per rule, over every alert opened in `[start, end)`: `{rule id: {"alerts",
        "last_fired_at", "judged", "false_positive", "closed", "closed_false_positive"}}`.
        `judged` counts the alerts with a verdict. Nothing is sampled and nothing stops
        at a number of alerts: the figures beside a rule are made of these."""
        out = {}  # type: Dict[str, Dict[str, Any]]
        for alert in self.all_alerts(start=start, end=end):
            row = out.setdefault(str(alert.get("rule_id")), _no_alerts())
            row["alerts"] += 1
            fired = alert.get("time") or alert.get("created_at")
            if fired and (row["last_fired_at"] is None or fired > row["last_fired_at"]):
                row["last_fired_at"] = fired
            wrong = alert.get("resolution") == "false_positive"
            if alert.get("resolution"):
                row["judged"] += 1
                row["false_positive"] += wrong
            if alert.get("status") == "closed":
                row["closed"] += 1
                row["closed_false_positive"] += wrong
        return out

    def detection_counts(self, rule_ids: Sequence[str], start: Optional[float] = None,
                         status: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
        """Per rule of `rule_ids`, over every detection recorded since `start` that was
        not suppressed: `{rule id: {"detections", "last_fired_at"}}`. `status` keeps
        those raised while the rule had that status. A staging rule opens no alert; this
        is what it would have opened."""
        out = {}  # type: Dict[str, Dict[str, Any]]
        for found in self.list_detections(rule_ids=rule_ids, start=start, time_field="_time",
                                          suppressed=False):
            if status is not None and found.get("status") != status:
                continue
            row = out.setdefault(str(found.get("rule_id")),
                                 {"detections": 0, "last_fired_at": None})
            row["detections"] += 1
            fired = found.get("_time")
            if fired and (row["last_fired_at"] is None or fired > row["last_fired_at"]):
                row["last_fired_at"] = fired
        return out

    def update_alert(self, alert_id: str, changes: Dict[str, Any], actor: Any = None,
                     now: Optional[float] = None) -> Optional[Dict[str, Any]]:
        """Apply a triage change. None when there is no such alert; `AlertError` for a
        change that cannot be made."""
        with self._lock:
            found = self._alerts.get(alert_id)
            if found is None:
                return None
            changed = apply_alert_changes(copy.deepcopy(found), changes, actor, now)
            self._alerts[alert_id] = changed
            return copy.deepcopy(changed)

    # -- deliveries --------------------------------------------------------------

    def record_delivery(self, record: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            record = copy.deepcopy(dict(record))
            record.setdefault("id", "dlv_%06d" % (len(self._deliveries) + 1))
            self._deliveries.append(record)
            return copy.deepcopy(record)

    def list_deliveries(self, alert_id: Optional[str] = None,
                        detection_id: Optional[str] = None, sink_id: Optional[str] = None,
                        limit: Optional[int] = None) -> List[Dict[str, Any]]:
        with self._lock:
            out = [copy.deepcopy(record) for record in self._deliveries
                   if (alert_id is None or record.get("alert_id") == alert_id)
                   and (detection_id is None or record.get("detection_id") == detection_id)
                   and (sink_id is None or record.get("sink_id") == sink_id)]
        return out[-limit:] if limit else out

    def delivery_counts(self, sink_id: str, since: Optional[float] = None) -> Dict[str, Any]:
        """Of every delivery to one destination: `last_delivered_at`, `last_failed_at`,
        `last_error` (what the newest failure said), `failures` (how many failed since
        `since`, all of them without it; a failure without a time counts) and `newest`
        (`delivered` or `failed`, whichever the newest attempt was; None without one).
        Nothing stops at a number of records: the health of a destination is made of
        these."""
        last_ok = last_failed = last_error = newest = None
        failures = 0
        for item in self.list_deliveries(sink_id=sink_id):
            moment = epoch(item.get("time"))
            status = item.get("status")
            if status == "delivered":
                if last_ok is None or (moment or 0) > (epoch(last_ok) or 0):
                    last_ok = item.get("time")
            elif status == "failed":
                if since is None or moment is None or moment >= since:
                    failures += 1
                if last_failed is None or (moment or 0) >= (epoch(last_failed) or 0):
                    last_failed = item.get("time")
                    last_error = item.get("error") or item.get("reason")
            if status in ("delivered", "failed") and (
                    newest is None or (moment or 0) >= (epoch(newest.get("time")) or 0)):
                newest = item
        return {"last_delivered_at": last_ok, "last_failed_at": last_failed,
                "last_error": last_error, "failures": failures,
                "newest": newest.get("status") if newest is not None else None}


def _position(cursor: Optional[str], size: int) -> int:
    """Where a page of the store in memory starts: the number of alerts, in the order
    they were opened in, that are still to be read. Without a cursor that is all of
    them. An alert is never removed, so the number names the same place for good."""
    if not cursor:
        return size
    if not isinstance(cursor, str) or not cursor.startswith("p") \
            or not cursor[1:].isdigit() or not cursor.isascii() or int(cursor[1:]) > size:
        raise AlertError("The cursor is not valid; start again without it.", "cursor")
    return int(cursor[1:])


def _no_alerts() -> Dict[str, Any]:
    return {"alerts": 0, "last_fired_at": None, "judged": 0, "false_positive": 0,
            "closed": 0, "closed_false_positive": 0}


class StoreDetectionStore(DetectionStore):
    """The same contract on the metadata store (`trailgrep.store.Store`, SQLite): kinds
    `detections`, `alerts` and `deliveries`. Writes are made as the system unless an
    actor is given."""

    def __init__(self, store: Any) -> None:
        DetectionStore.__init__(self)
        self.store = store

    # -- detections --------------------------------------------------------------

    def add_detection(self, detection: Dict[str, Any]) -> bool:
        from trailgrep.store import DuplicateError
        try:
            self.store.create("detections", dict(detection), id=detection["detection_id"])
        except DuplicateError:
            return False
        return True

    def recount_detection(self, detection: Dict[str, Any]) -> bool:
        """See `DetectionStore.recount_detection`. The detection and its alert are
        written in one transaction of the metadata store: both say the new count, or
        neither does."""
        identity = detection["detection_id"]
        with self.store.transaction():
            found = self.store.find("detections", identity)
            if found is None or not _counts_more(found.body, detection):
                return False
            self.store.mutate("detections", identity,
                              lambda body: _recount(body, detection))
            page = self.store.list("alerts", {"rule_id": found.body.get("rule_id"),
                                              "detection_id": identity}, limit=1)
            for record in page.items:
                self.store.mutate("alerts", record.id,
                                  lambda body: _recount(body, detection, alert=True))
            return True

    def has_detection(self, detection_id: str) -> bool:
        return self.store.exists("detections", detection_id)

    def get_detection(self, detection_id: str) -> Optional[Dict[str, Any]]:
        found = self.store.find("detections", detection_id)
        return dict(found.body) if found is not None else None

    def list_detections(self, rule_id: Optional[str] = None,
                        rule_ids: Optional[Sequence[str]] = None,
                        start: Optional[float] = None, end: Optional[float] = None,
                        time_field: str = "event_time", suppressed: Optional[bool] = None,
                        limit: Optional[int] = None) -> List[Dict[str, Any]]:
        filters: Dict[str, Any] = {}
        if rule_id is not None:
            filters["rule_id"] = rule_id
        elif rule_ids is not None:
            filters["rule_id"] = list(rule_ids)
        if suppressed is not None:
            filters["suppressed"] = True if suppressed else list(_NOT_SUPPRESSED)
        if start is not None or end is not None:
            span: Dict[str, Any] = {}
            if start is not None:
                span["gte"] = iso(start)
            if end is not None:
                span["lt"] = iso(end)
            filters[time_field] = span
        if limit:
            page = self.store.list("detections", filters, limit=min(int(limit), 1000),
                                   order="desc")
            return [dict(record.body) for record in reversed(page.items)]
        return [dict(record.body) for record in self.store.list_all("detections", filters)]

    def fired_times(self, rule_id: str, dedup_key: str,
                    status: Optional[str] = None) -> List[float]:
        filters: Dict[str, Any] = {"rule_id": rule_id, "dedup_key": dedup_key,
                                   "suppressed": list(_NOT_SUPPRESSED)}
        if status is not None:
            filters["status"] = status
        page = self.store.list("detections", filters, limit=200, order="desc")
        times = [epoch(record.body.get("window_end")) for record in page.items]
        return sorted(moment for moment in times if moment is not None)

    # -- alerts ------------------------------------------------------------------

    @staticmethod
    def _alert(record: Any) -> Dict[str, Any]:
        alert = dict(record.body)
        alert["id"] = record.id
        return alert

    def open_alert(self, detection: Dict[str, Any]) -> Dict[str, Any]:
        """The one place a record of an alert is created. It always has a `time`: a
        detection that says nothing of when it was raised is an alert of this moment."""
        body = alert_from_detection(detection, self.store.now())
        return self._alert(self.store.create("alerts", body))

    def add_alerted(self, detection: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """The detection and its alert in one transaction of the metadata store: a
        failure of either write, or a stop between them, leaves neither."""
        with self.store.transaction():
            if not self.add_detection(detection):
                return None
            return self.open_alert(detection)

    def get_alert(self, alert_id: str) -> Optional[Dict[str, Any]]:
        found = self.store.find("alerts", alert_id)
        return self._alert(found) if found is not None else None

    @staticmethod
    def _alert_filters(status: Any, severity: Any, rule_id: Any, assignee: Any,
                       start: Optional[float], end: Optional[float],
                       tag: Any = None) -> Dict[str, Any]:
        filters: Dict[str, Any] = {}
        if tag not in (None, ""):
            # Tags are a list inside the body: the store looks for the tag in it, so a
            # list or a count with a tag is paged and counted like any other.
            filters["tags"] = {"contains": tag}
        for name, value in (("status", status), ("severity", severity), ("rule_id", rule_id)):
            if value not in (None, "", []):
                filters[name] = list(value) if isinstance(value, (list, tuple, set)) else value
        if assignee not in (None, ""):
            filters["assignee"] = None if assignee == "none" else assignee
        if start is not None or end is not None:
            span: Dict[str, Any] = {}
            if start is not None:
                span["gte"] = iso(start)
            if end is not None:
                span["lt"] = iso(end)
            filters["time"] = span
        return filters

    def all_alerts(self, status: Any = None, severity: Any = None, rule_id: Any = None,
                   assignee: Any = None, tag: Any = None, start: Optional[float] = None,
                   end: Optional[float] = None) -> List[Dict[str, Any]]:
        filters = self._alert_filters(status, severity, rule_id, assignee, start, end, tag)
        found = [self._alert(record) for record in self.store.list_all("alerts", filters)]
        found.reverse()
        return found

    def list_alerts(self, status: Any = None, severity: Any = None, rule_id: Any = None,
                    assignee: Any = None, tag: Any = None, start: Optional[float] = None,
                    end: Optional[float] = None, limit: int = 50,
                    cursor: Optional[str] = None, keep: Optional[Keep] = None
                    ) -> Tuple[List[Dict[str, Any]], Optional[str]]:
        """See `DetectionStore.list_alerts`. The cursor is the metadata store's: the
        sequence number of the last alert read, with the filters it belongs to."""
        filters = self._alert_filters(status, severity, rule_id, assignee, start, end, tag)
        limit = max(1, int(limit))
        if keep is None:
            page = self.store.list("alerts", filters, limit=limit, cursor=cursor,
                                   order="desc")
            return [self._alert(record) for record in page.items], page.next_cursor
        found = []  # type: List[Dict[str, Any]]
        following = None  # type: Optional[str]    # just after the last alert of the page
        while True:
            page = self.store.list("alerts", filters, limit=_KEEP_READ, cursor=cursor,
                                   order="desc")
            for position, record in enumerate(page.items):
                shown = keep(self._alert(record))
                if shown is None:
                    continue
                if len(found) == limit:
                    return found, following       # one more passes: there is a next page
                found.append(shown)
                if len(found) == limit:
                    following = page.next_cursor if position == len(page.items) - 1 \
                        else self.store.list("alerts", filters, limit=position + 1,
                                             cursor=cursor, order="desc").next_cursor
                    if following is None:
                        return found, None
            cursor = page.next_cursor
            if cursor is None:
                return found, None

    def count_alerts(self, status: Any = None, severity: Any = None, rule_id: Any = None,
                     assignee: Any = None, tag: Any = None, start: Optional[float] = None,
                     end: Optional[float] = None, keep: Optional[Keep] = None) -> int:
        """Counted by the database over every matching alert. With `keep` the alerts
        are read page by page, to the last, and the ones it passes are counted."""
        filters = self._alert_filters(status, severity, rule_id, assignee, start, end, tag)
        if keep is None:
            return self.store.count("alerts", filters)
        count, cursor = 0, None
        while True:
            page = self.store.list("alerts", filters, limit=_KEEP_READ, cursor=cursor,
                                   order="desc")
            count += sum(1 for record in page.items if keep(self._alert(record)) is not None)
            cursor = page.next_cursor
            if cursor is None:
                return count

    def alert_counts(self, start: Optional[float] = None, end: Optional[float] = None
                     ) -> Dict[str, Dict[str, Any]]:
        """See `DetectionStore.alert_counts`: one grouped count in the database."""
        found = self.store.count_by(
            "alerts", "rule_id", self._alert_filters(None, None, None, None, start, end),
            latest="time", tallies={
                "judged": {"resolution": {"exists": True}},
                "false_positive": {"resolution": "false_positive"},
                "closed": {"status": "closed"},
                "closed_false_positive": {"status": "closed",
                                          "resolution": "false_positive"}})
        out = {}  # type: Dict[str, Dict[str, Any]]
        for rule_id, row in found.items():
            out[str(rule_id)] = {
                "alerts": row["count"], "last_fired_at": row["latest"],
                "judged": row["judged"], "false_positive": row["false_positive"],
                "closed": row["closed"],
                "closed_false_positive": row["closed_false_positive"]}
        return out

    def detection_counts(self, rule_ids: Sequence[str], start: Optional[float] = None,
                         status: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
        """See `DetectionStore.detection_counts`: one grouped count in the database."""
        filters: Dict[str, Any] = {"rule_id": list(rule_ids),
                                   "suppressed": list(_NOT_SUPPRESSED)}
        if start is not None:
            filters["_time"] = {"gte": iso(start)}
        if status is not None:
            filters["status"] = status
        found = self.store.count_by("detections", "rule_id", filters, latest="_time")
        return dict((str(rule_id), {"detections": row["count"], "last_fired_at": row["latest"]})
                    for rule_id, row in found.items())

    def update_alert(self, alert_id: str, changes: Dict[str, Any], actor: Any = None,
                     now: Optional[float] = None) -> Optional[Dict[str, Any]]:
        from trailgrep.store import NotFoundError

        def change(body: Dict[str, Any]) -> Dict[str, Any]:
            return apply_alert_changes(body, changes, actor, now)

        try:
            return self._alert(self.store.mutate("alerts", alert_id, change, actor=actor))
        except NotFoundError:
            return None

    # -- deliveries --------------------------------------------------------------

    def record_delivery(self, record: Dict[str, Any]) -> Dict[str, Any]:
        created = self.store.create("deliveries", dict(record))
        out = dict(created.body)
        out["id"] = created.id
        return out

    def list_deliveries(self, alert_id: Optional[str] = None,
                        detection_id: Optional[str] = None, sink_id: Optional[str] = None,
                        limit: Optional[int] = None) -> List[Dict[str, Any]]:
        filters: Dict[str, Any] = {}
        for name, value in (("alert_id", alert_id), ("detection_id", detection_id),
                            ("sink_id", sink_id)):
            if value is not None:
                filters[name] = value
        if limit:
            page = self.store.list("deliveries", filters, limit=min(int(limit), 1000),
                                   order="desc")
            records = list(reversed(page.items))
        else:
            records = self.store.list_all("deliveries", filters)
        return [dict(record.body, id=record.id) for record in records]

    def delivery_counts(self, sink_id: str, since: Optional[float] = None) -> Dict[str, Any]:
        """See `DetectionStore.delivery_counts`: grouped and counted in the database."""
        mine = {"sink_id": sink_id}  # type: Dict[str, Any]
        groups = self.store.count_by("deliveries", "status", mine, latest="time")
        delivered, failed = groups.get("delivered"), groups.get("failed")
        last_ok = delivered["latest"] if delivered else None
        last_failed = failed["latest"] if failed else None

        def newest_of(status: Any, time: Any) -> Optional[Dict[str, Any]]:
            page = self.store.list("deliveries", dict(mine, status=status, time=time),
                                   limit=1, order="desc")
            return page.items[0].body if page.items else None

        last_error, failures, newest = None, 0, None
        if failed:
            found = newest_of("failed", last_failed) or {}
            last_error = found.get("error") or found.get("reason")
            failures = failed["count"]
            if since is not None:
                failures = self.store.count("deliveries", dict(
                    mine, status="failed", time={"gte": iso(since)})) + self.store.count(
                        "deliveries", dict(mine, status="failed", time=None))
        if delivered or failed:
            ok, bad = epoch(last_ok) or 0, epoch(last_failed) or 0
            if not failed or (delivered and ok > bad):
                newest = "delivered"
            elif not delivered or bad > ok:
                newest = "failed"
            else:       # the same instant: the one recorded last
                found = newest_of(["delivered", "failed"], last_ok) or {}
                newest = found.get("status") or "failed"
        return {"last_delivered_at": last_ok, "last_failed_at": last_failed,
                "last_error": last_error, "failures": failures, "newest": newest}
