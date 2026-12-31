"""Cases: the record of one investigation.

    cases = CaseManager(store, now=app.now, services=app.services)
    case = cases.create({"title": "Key created for deploy-bot", "severity": "high",
                         "alerts": ["alr_..."]}, actor=principal)
    cases.add_note(case.id, "Rotated the key.", actor=principal)
    cases.update(case.id, {"status": "resolved", "resolution": "Key revoked"}, actor=principal)

A case is one record of the store kind `cases`. Its body holds everything the case page
shows: linked alert ids, notes, tasks, pins, tags and an append-only `activity` list of
what changed and when, which is what the timeline is built from (`timeline.py`).

Rules:

- An alert belongs to at most one case. Linking sets the alert's `case_id` through the
  detect service (`set_alert_case(alert_id, case_id, actor=)`) when that service offers
  it, and on the alert record otherwise. Linking an alert that is in another case is
  refused; merge the cases instead. So is linking one to a case that was merged away.
- The alert's `case_id` and the case's list of alerts are one fact, written in one
  store transaction whichever side a request names: the case (`link_alerts`,
  `unlink_alert`, `merge`, `delete`) or the alert (`move_alert`, which the detect
  service calls for a change of `case_id` on an alert). What an earlier release left
  otherwise is put right by the check in `links.py`, which `tick` runs.
- Resolving a case needs a `resolution` in words. Reopening keeps the old resolution in
  the activity list and clears it on the case.
- A note keeps every earlier text in its `history`.
- Every time written here comes from the `now` callable, so tests control it.
"""

import copy
import json
import os
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from trailgrep.core.timeutil import TimeError, parse_rfc3339
from trailgrep.entities.alerts import (alert_entities, alert_summary, alert_time,
                                    sorted_entities)
from trailgrep.entities.fields import entities_of_event

from trailgrep.store.errors import (NotFoundError, StoreError, ValidationError,
                                 VersionConflictError)
from trailgrep.store.records import new_id, timestamp
from trailgrep.store.validators import CASE_STATUSES, SEVERITIES

from .evidence import event_sha256
from .links import LinkCheck
from .pins import HIDDEN_NOTE, hidden_pin
from .timeline import build_timeline

__all__ = ["CaseManager", "CaseConflict", "who", "note_view", "task_view", "pin_view",
           "pin_kind", "one_owner", "PIN_KINDS", "MAX_NOTE_CHARS", "MAX_PIN_BYTES"]

MAX_NOTE_CHARS = 50000
MAX_NOTES = 1000
MAX_TASKS = 500
MAX_PINS = 200
MAX_ALERTS = 2000
MAX_TAGS = 50
#: A pinned event is a copy. Larger events are refused so one case stays a small record.
MAX_PIN_BYTES = 256 * 1024
PIN_KINDS = ("event", "query", "saved_query")
#: The fields that give away the kind of a pin that does not name it.
_PIN_HINTS = (("event", ("event", "event_id")), ("query", ("query",)),
              ("saved_query", ("saved_query_id",)))
#: The most alerts one call for suggestions looks through, of those that fired around the
#: case: `TRAILGREP_CASES_SUGGEST_SCAN`, from 100 to 1,000,000. When the time around a
#: case holds more, the answer says so (`partial` and `note`).
SUGGEST_SCAN_VARIABLE = "TRAILGREP_CASES_SUGGEST_SCAN"
DEFAULT_SUGGEST_SCAN = 10000


def _suggest_scan() -> int:
    """`TRAILGREP_CASES_SUGGEST_SCAN`, read once when the program starts: the default
    when it is not set or is no whole number, and never outside 100 to 1,000,000."""
    text = os.environ.get(SUGGEST_SCAN_VARIABLE, "").strip()
    try:
        found = int(text) if text else DEFAULT_SUGGEST_SCAN
    except ValueError:
        found = DEFAULT_SUGGEST_SCAN
    return max(100, min(found, 1000000))


SUGGEST_SCAN = _suggest_scan()
_EDITABLE = ("title", "description", "severity", "owner", "status", "resolution", "tags")
_CREATE = _EDITABLE + ("alerts",)
_TRACKED = ("title", "severity", "owner")


class CaseConflict(StoreError):
    """The change contradicts the state of a case or an alert."""

    code = "conflict"
    status = 409


def who(actor: Any) -> str:
    """The name shown as the author of a change: a principal's username, else its id."""
    if actor is None:
        return "system"
    if isinstance(actor, str):
        return actor
    name = getattr(actor, "username", None) or getattr(actor, "id", None)
    if not name and isinstance(actor, dict):
        name = actor.get("name") or actor.get("id")
    return str(name or "system")


def _text(value: Any, field: str, limit: int, required: bool = True) -> Optional[str]:
    if value is None or value == "":
        if required:
            raise ValidationError("%s is required" % field, field=field)
        return None
    if not isinstance(value, str):
        raise ValidationError("%s must be text" % field, field=field)
    if not value.strip():
        if required:
            raise ValidationError("%s is required" % field, field=field)
        return None
    if len(value) > limit:
        raise ValidationError("%s may be at most %d characters" % (field, limit), field=field)
    return value


def _tags(value: Any) -> List[str]:
    if value is None:
        return []
    good = isinstance(value, list) and len(value) <= MAX_TAGS and all(
        isinstance(item, str) and item == item.strip() and 0 < len(item) <= 64
        for item in value)
    if not good or len(set(value)) != len(value):
        raise ValidationError("tags must be a list of at most %d distinct, non-empty "
                              "strings of at most 64 characters" % MAX_TAGS, field="tags")
    return list(value)


def _ids(value: Any, field: str) -> List[str]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list) or not value or not all(
            isinstance(item, str) and item for item in value):
        raise ValidationError("%s must be a non-empty list of ids" % field, field=field)
    return list(dict.fromkeys(value))


def _choice(value: Any, field: str, choices: Sequence[str]) -> str:
    if not isinstance(value, str) or value not in choices:
        raise ValidationError("%s must be one of: %s" % (field, ", ".join(choices)),
                              field=field)
    return value


def _find(items: List[Dict[str, Any]], item_id: str, what: str, case_id: str) -> Dict[str, Any]:
    for item in items:
        if item.get("id") == item_id:
            return item
    raise NotFoundError("no %s with id %r in case %s" % (what, item_id, case_id),
                        kind="cases", id=case_id)


def note_view(note: Dict[str, Any]) -> Dict[str, Any]:
    """A stored note as the API shows it."""
    out = {"id": note.get("id"), "at": note.get("created_at"), "author": note.get("author"),
           "text": note.get("text"), "edited_at": note.get("edited_at"),
           "edited_by": note.get("edited_by"), "history": list(note.get("history") or [])}
    if note.get("from_case"):
        out["from_case"] = note["from_case"]
    return out


def task_view(task: Dict[str, Any]) -> Dict[str, Any]:
    """A stored task as the API shows it."""
    out = {"id": task.get("id"), "text": task.get("title"), "done": bool(task.get("done")),
           "done_by": task.get("done_by"), "done_at": task.get("done_at"),
           "assignee": task.get("assignee"), "at": task.get("created_at"),
           "created_by": task.get("created_by")}
    if task.get("from_case"):
        out["from_case"] = task["from_case"]
    return out


def pin_view(pin: Dict[str, Any]) -> Dict[str, Any]:
    """A stored pin as the API shows it. `event_id` and `index` say where a pinned event
    came from; `event` is the copy kept with the case and `sha256` the digest of that
    copy, taken when it was pinned (`evidence.py`)."""
    origin = pin.get("origin") if isinstance(pin.get("origin"), dict) else {}
    out = {"id": pin.get("id"), "kind": pin.get("kind"), "event_id": origin.get("event_id"),
           "index": origin.get("index"), "note": pin.get("note") or "",
           "at": pin.get("pinned_at"), "pinned_by": pin.get("pinned_by")}
    for key in ("title", "query", "start", "end", "saved_query_id", "event", "sha256",
                "origin", "from_case"):
        if pin.get(key) is not None:
            out[key] = copy.deepcopy(pin[key])
    if pin.get("hidden"):       # withheld from this reader (`pins.py`): say so, and why
        out["hidden"] = True
        out["hidden_note"] = HIDDEN_NOTE
    return out


def pin_kind(pin: Any) -> str:
    """The kind of a pin: the one it names, else the one its fields give away. `event`
    or `event_id` means an event, `query` a query, `saved_query_id` a saved query. A pin
    that names no kind and gives away none, or more than one, is refused."""
    if not isinstance(pin, dict):
        raise ValidationError("the body must be a JSON object")
    if pin.get("kind") is not None:
        return _choice(pin["kind"], "kind", PIN_KINDS)
    hints = [kind for kind, names in _PIN_HINTS
             if any(pin.get(name) is not None for name in names)]
    if len(hints) == 1:
        return hints[0]
    if not hints:
        raise ValidationError(
            "a pin holds an event (`event` or `event_id`), a `query` or a "
            "`saved_query_id`; or say its kind: %s" % ", ".join(PIN_KINDS), field="kind")
    raise ValidationError(
        "this pin has the fields of more than one kind (%s); say which with kind: %s"
        % (", ".join(hints), ", ".join(PIN_KINDS)), field="kind")


def one_owner(body: Dict[str, Any]) -> Dict[str, Any]:
    """`assignee` is another name for `owner`, the one field a case stores. A body that
    sends both must say the same in both."""
    if "assignee" not in body:
        return body
    out = dict(body)
    assignee = out.pop("assignee")
    if "owner" in out and out["owner"] != assignee:
        raise ValidationError("owner and assignee are two names for the same field and "
                              "they differ; send one of them", field="assignee")
    out["owner"] = assignee
    return out


class CaseManager(object):
    """Creates and changes cases. Takes a store, a clock and the service registry;
    `log` is where the check of the alerts in cases says what it put right."""

    def __init__(self, store: Any, now: Callable[[], float],
                 services: Optional[Dict[str, Any]] = None,
                 log: Optional[Callable[[str], Any]] = None):
        self.store = store
        self.now = now
        self.services = services if services is not None else {}
        #: The walk through the cases and the alerts that name one (`links.py`).
        self.links = LinkCheck(self, log)

    def tick(self, now: Optional[float] = None) -> Dict[str, Any]:
        """What the scheduler calls every `service.TICK_SECONDS`: a few pages of the
        check that every alert is in the case it names and in no other. Once the check
        has been through the cases and the alerts, a while after the start, this does
        nothing. Returns how far the check is (`LinkCheck.status`)."""
        self.links.work()
        return self.links.status()

    # -- small helpers ----------------------------------------------------------------

    def _stamp(self) -> str:
        return timestamp(self.now())

    def _act(self, body: Dict[str, Any], kind: str, actor: Any,
             detail: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        entry = {"id": new_id("act", self.now()), "time": self._stamp(), "kind": kind,
                 "actor": who(actor), "detail": detail or {}}
        body.setdefault("activity", []).append(entry)
        return entry

    def get(self, case_id: str) -> Any:
        """The case record. Raises `NotFoundError` (404) when there is none."""
        return self.store.get("cases", case_id)

    def _set_alert_case(self, alert_id: str, case_id: Optional[str], actor: Any) -> None:
        detect = self.services.get("detect")
        setter = getattr(detect, "set_alert_case", None) if detect is not None else None
        if callable(setter):
            setter(alert_id, case_id, actor=actor)
        else:
            self.store.patch("alerts", alert_id, {"case_id": case_id}, actor=actor)

    # -- create, update, delete ---------------------------------------------------------

    def create(self, body: Any, actor: Any = None) -> Any:
        """Open a case. `body` may hold title, description, severity, owner (or its other
        name, assignee), status, resolution, tags and `alerts` (ids to link at once)."""
        if not isinstance(body, dict):
            raise ValidationError("the body must be a JSON object")
        body = one_owner(body)
        unknown = sorted(set(body) - set(_CREATE))
        if unknown:
            raise ValidationError("unknown field %s; a case is created with: %s"
                                  % (unknown[0], ", ".join(_CREATE)), field=unknown[0])
        status = _choice(body.get("status", "open"), "status", CASE_STATUSES)
        case = {
            "title": _text(body.get("title"), "title", 300),
            "severity": _choice(body.get("severity", "medium"), "severity", SEVERITIES),
            "status": status,
            "tags": _tags(body.get("tags")),
            "alerts": [], "notes": [], "tasks": [], "pins": [], "activity": [],
            "opened_at": self._stamp(), "opened_by": who(actor),
        }  # type: Dict[str, Any]
        description = _text(body.get("description"), "description", MAX_NOTE_CHARS, False)
        if description is not None:
            case["description"] = description
        owner = _text(body.get("owner"), "owner", 255, False)
        if owner is not None:
            case["owner"] = owner
        resolution = _text(body.get("resolution"), "resolution", MAX_NOTE_CHARS, False)
        if status == "resolved":
            if resolution is None:
                raise ValidationError("a resolved case needs a resolution: say in a "
                                      "sentence what was found and done", field="resolution")
            case["resolution"] = resolution
            case["resolved_at"] = case["opened_at"]
        elif resolution is not None:
            raise ValidationError("resolution is set when the status is resolved",
                                  field="resolution")
        self._act(case, "created", actor, {"title": case["title"],
                                           "severity": case["severity"], "status": status})
        alerts = _ids(body["alerts"], "alerts") if body.get("alerts") else []
        with self.store.transaction():
            record = self.store.create("cases", case, actor=actor)
            if alerts:
                record = self.link_alerts(record.id, alerts, actor=actor)
        return record

    def update(self, case_id: str, changes: Any, actor: Any = None,
               version: Optional[int] = None) -> Any:
        """Change title, description, severity, owner, status, resolution or tags.
        `assignee` is another name for `owner`.

        A null value clears description or owner. `version` is the version the caller
        read; a stale one is refused with a 409.
        """
        if not isinstance(changes, dict):
            raise ValidationError("the body must be a JSON object")
        changes = one_owner(changes)
        unknown = sorted(set(changes) - set(_EDITABLE))
        if unknown:
            raise ValidationError(
                "%s cannot be changed here; use the alerts, notes, tasks and pins "
                "endpoints for those, or change: %s" % (unknown[0], ", ".join(_EDITABLE)),
                field=unknown[0])
        with self.store.transaction():
            record = self.store.get("cases", case_id)
            if version is not None and version != record.version:
                raise VersionConflictError(
                    "case %s was changed by someone else: you sent version %s, the "
                    "current version is %d; read it again and retry"
                    % (case_id, version, record.version),
                    expected=version if isinstance(version, int) else None,
                    actual=record.version)
            body = copy.deepcopy(record.body)
            before = copy.deepcopy(body)
            if "title" in changes:
                body["title"] = _text(changes["title"], "title", 300)
            if "severity" in changes:
                body["severity"] = _choice(changes["severity"], "severity", SEVERITIES)
            if "tags" in changes:
                body["tags"] = _tags(changes["tags"])
            for field, limit in (("description", MAX_NOTE_CHARS), ("owner", 255)):
                if field in changes:
                    value = _text(changes[field], field, limit, False)
                    if value is None:
                        body.pop(field, None)
                    else:
                        body[field] = value
            status = body.get("status", "open")
            if "status" in changes:
                status = _choice(changes["status"], "status", CASE_STATUSES)
            resolution = body.get("resolution")
            if "resolution" in changes:
                resolution = _text(changes["resolution"], "resolution", MAX_NOTE_CHARS, False)
            if status == "resolved":
                if resolution is None:
                    raise ValidationError(
                        "a resolved case needs a resolution: say in a sentence what was "
                        "found and done", field="resolution")
                body["resolution"] = resolution
                if before.get("status") != "resolved":
                    body["resolved_at"] = self._stamp()
            else:
                if "resolution" in changes and resolution is not None:
                    raise ValidationError("resolution is set when the status is resolved",
                                          field="resolution")
                body.pop("resolution", None)
                body.pop("resolved_at", None)
            if status != before.get("status", "open"):
                detail = {"from": before.get("status", "open"), "to": status}
                if status == "resolved":
                    detail["resolution"] = body["resolution"]
                elif before.get("resolution"):
                    detail["previous_resolution"] = before["resolution"]
                self._act(body, "status_changed", actor, detail)
            elif status == "resolved" and body.get("resolution") != before.get("resolution"):
                self._act(body, "resolution_changed", actor,
                          {"from": before.get("resolution"), "to": body["resolution"]})
            body["status"] = status
            for field in _TRACKED:
                if body.get(field) != before.get(field):
                    self._act(body, "%s_changed" % field, actor,
                              {"from": before.get(field), "to": body.get(field)})
            if body == before:
                return record
            return self.store.update("cases", case_id, body, actor=actor)

    def delete(self, case_id: str, actor: Any = None) -> None:
        """Delete a case. Its alerts are unlinked, not deleted."""
        with self.store.transaction():
            record = self.store.get("cases", case_id)
            for alert_id in record.body.get("alerts") or []:
                if self.store.exists("alerts", alert_id):
                    self._set_alert_case(alert_id, None, actor)
            self.store.delete("cases", case_id, actor=actor)

    # -- alerts -------------------------------------------------------------------------

    def _case_of(self, alert: Any) -> Optional[str]:
        """The id of the case that holds this alert (a store record), or None.

        The alert names its case, and that case lists the alert. A name that is not
        borne out, a case that is gone or does not list the alert, is left from the
        time when `case_id` could be set on the alert alone: then the cases are asked
        which of them lists it."""
        named = alert.body.get("case_id")
        if not named:
            return None
        found = self.store.find("cases", named) if isinstance(named, str) else None
        if found is not None and alert.id in (found.body.get("alerts") or []):
            return found.id
        listing = self.store.list("cases", {"alerts": {"contains": alert.id}}, 1).items
        return listing[0].id if listing else None

    def move_alert(self, alert_id: str, case_id: Optional[str], actor: Any = None) -> None:
        """Put an alert in the case `case_id`, or with None in no case: what a change of
        `case_id` on an alert means. One transaction: the alert names the case, the case
        lists the alert, and with None the case that held it no longer lists it.

        A case that does not exist is refused (`ValidationError`, field `case_id`), and
        so is an alert that is in another case (`CaseConflict`): unlink it first, or
        merge the two cases."""
        with self.store.transaction():
            alert = self.store.find("alerts", alert_id) if isinstance(alert_id, str) else None
            if alert is None:
                raise NotFoundError("no alert with id %r" % (alert_id,), kind="alerts",
                                    id=str(alert_id))
            if case_id is not None:
                if not isinstance(case_id, str) or not self.store.exists("cases", case_id):
                    raise ValidationError("there is no case with id %s" % (case_id,),
                                          field="case_id")
                self.link_alerts(case_id, [alert_id], actor=actor)
                return
            holder = self._case_of(alert)
            if holder is not None:
                self.unlink_alert(holder, alert_id, actor=actor)
            elif alert.body.get("case_id"):         # it named a case that does not hold it
                self._set_alert_case(alert_id, None, actor)

    def link_alerts(self, case_id: str, alert_ids: Any, actor: Any = None) -> Any:
        """Link alerts to the case. Alerts already linked here are left as they are.

        A case that was merged into another takes no alert (`CaseConflict`, which names
        the case it was merged into): its alerts went there with the merge, and one
        linked to it afterwards would be where nobody works."""
        ids = _ids(alert_ids, "alerts")
        with self.store.transaction():
            record = self.store.get("cases", case_id)
            if record.body.get("merged_into"):
                raise CaseConflict(
                    "case %s was merged into %s; link the alert there"
                    % (case_id, record.body["merged_into"]),
                    case_id=record.body["merged_into"])
            body = copy.deepcopy(record.body)
            linked = list(body.get("alerts") or [])
            added = []
            for alert_id in ids:
                alert = self.store.find("alerts", alert_id)
                if alert is None:
                    raise ValidationError("there is no alert with id %s" % alert_id,
                                          field="alerts")
                if alert_id in linked:
                    if alert.body.get("case_id") != case_id:    # the alert says so as well
                        self._set_alert_case(alert_id, case_id, actor)
                    continue
                other = self._case_of(alert)
                if other and other != case_id:
                    raise CaseConflict(
                        "alert %s is already in case %s; merge the two cases, or unlink "
                        "the alert there first" % (alert_id, other),
                        alert_id=alert_id, case_id=other)
                linked.append(alert_id)
                added.append(alert_id)
            if len(linked) > MAX_ALERTS:
                raise ValidationError("a case may hold at most %d alerts" % MAX_ALERTS,
                                      field="alerts")
            if not added:
                return record
            body["alerts"] = linked
            for alert_id in added:
                self._set_alert_case(alert_id, case_id, actor)
                self._act(body, "alert_linked", actor, {"alert_id": alert_id})
            return self.store.update("cases", case_id, body, actor=actor)

    def unlink_alert(self, case_id: str, alert_id: str, actor: Any = None) -> Any:
        with self.store.transaction():
            record = self.store.get("cases", case_id)
            body = copy.deepcopy(record.body)
            linked = list(body.get("alerts") or [])
            if alert_id not in linked:
                raise NotFoundError("alert %s is not linked to case %s" % (alert_id, case_id),
                                    kind="cases", id=case_id)
            linked.remove(alert_id)
            body["alerts"] = linked
            if self.store.exists("alerts", alert_id):
                self._set_alert_case(alert_id, None, actor)
            self._act(body, "alert_unlinked", actor, {"alert_id": alert_id})
            return self.store.update("cases", case_id, body, actor=actor)

    # -- notes --------------------------------------------------------------------------

    def _mutate(self, case_id: str, change: Callable[[Dict[str, Any]], Any],
                actor: Any) -> Any:
        """Run `change(body)` on the case inside one transaction and return its result."""
        out = []  # type: List[Any]

        def apply(body: Dict[str, Any]) -> None:
            out.append(change(body))

        self.store.mutate("cases", case_id, apply, actor=actor)
        return out[0]

    def add_note(self, case_id: str, text: Any, actor: Any = None) -> Dict[str, Any]:
        """Add a note (Markdown text). Returns the note."""
        text = _text(text, "text", MAX_NOTE_CHARS)

        def change(body: Dict[str, Any]) -> Dict[str, Any]:
            notes = body.setdefault("notes", [])
            if len(notes) >= MAX_NOTES:
                raise ValidationError("a case may hold at most %d notes" % MAX_NOTES,
                                      field="notes")
            note = {"id": new_id("note", self.now()), "text": text, "author": who(actor),
                    "created_at": self._stamp(), "history": []}
            notes.append(note)
            return note

        return self._mutate(case_id, change, actor)

    def edit_note(self, case_id: str, note_id: str, text: Any,
                  actor: Any = None) -> Dict[str, Any]:
        """Replace a note's text. The earlier text goes to the note's `history`."""
        text = _text(text, "text", MAX_NOTE_CHARS)

        def change(body: Dict[str, Any]) -> Dict[str, Any]:
            note = _find(body.get("notes") or [], note_id, "note", case_id)
            if note.get("text") == text:
                return note
            note.setdefault("history", []).append({
                "text": note.get("text"), "author": note.get("edited_by") or note.get("author"),
                "written_at": note.get("edited_at") or note.get("created_at"),
                "replaced_at": self._stamp(), "replaced_by": who(actor)})
            note["text"] = text
            note["edited_at"] = self._stamp()
            note["edited_by"] = who(actor)
            self._act(body, "note_edited", actor, {"note_id": note_id})
            return note

        return self._mutate(case_id, change, actor)

    def delete_note(self, case_id: str, note_id: str, actor: Any = None) -> None:
        def change(body: Dict[str, Any]) -> None:
            notes = body.get("notes") or []
            notes.remove(_find(notes, note_id, "note", case_id))
            self._act(body, "note_removed", actor, {"note_id": note_id})

        self._mutate(case_id, change, actor)

    # -- tasks --------------------------------------------------------------------------

    def add_task(self, case_id: str, task: Any, actor: Any = None) -> Dict[str, Any]:
        """Add a task: `{"text", "assignee"?, "done"?}` (`title` is accepted for `text`).
        Returns the stored task."""
        if not isinstance(task, dict):
            raise ValidationError("the body must be a JSON object")
        unknown = sorted(set(task) - {"text", "title", "assignee", "done"})
        if unknown:
            raise ValidationError("a task has text, assignee and done, not %s" % unknown[0],
                                  field=unknown[0])
        title = _text(task.get("text", task.get("title")), "text", 500)
        assignee = _text(task.get("assignee"), "assignee", 255, False)
        done = task.get("done", False)
        if not isinstance(done, bool):
            raise ValidationError("done must be true or false", field="done")

        def change(body: Dict[str, Any]) -> Dict[str, Any]:
            tasks = body.setdefault("tasks", [])
            if len(tasks) >= MAX_TASKS:
                raise ValidationError("a case may hold at most %d tasks" % MAX_TASKS,
                                      field="tasks")
            item = {"id": new_id("task", self.now()), "title": title, "done": done,
                    "created_at": self._stamp(), "created_by": who(actor)}
            if assignee is not None:
                item["assignee"] = assignee
            if done:
                item["done_at"] = item["created_at"]
                item["done_by"] = who(actor)
            tasks.append(item)
            return item

        return self._mutate(case_id, change, actor)

    def update_task(self, case_id: str, task_id: str, changes: Any,
                    actor: Any = None) -> Dict[str, Any]:
        """Tick or untick a task, rename it or assign it."""
        if not isinstance(changes, dict):
            raise ValidationError("the body must be a JSON object")
        unknown = sorted(set(changes) - {"text", "title", "assignee", "done"})
        if unknown:
            raise ValidationError("a task has text, assignee and done, not %s" % unknown[0],
                                  field=unknown[0])
        if "done" in changes and not isinstance(changes["done"], bool):
            raise ValidationError("done must be true or false", field="done")
        if "text" in changes:
            changes = dict(changes, title=changes["text"])

        def change(body: Dict[str, Any]) -> Dict[str, Any]:
            item = _find(body.get("tasks") or [], task_id, "task", case_id)
            if "title" in changes:
                item["title"] = _text(changes["title"], "text", 500)
            if "assignee" in changes:
                assignee = _text(changes["assignee"], "assignee", 255, False)
                if assignee != item.get("assignee"):
                    self._act(body, "task_assigned", actor,
                              {"task_id": task_id, "title": item["title"],
                               "from": item.get("assignee"), "to": assignee})
                if assignee is None:
                    item.pop("assignee", None)
                else:
                    item["assignee"] = assignee
            if "done" in changes and changes["done"] != bool(item.get("done")):
                item["done"] = changes["done"]
                if changes["done"]:
                    item["done_at"] = self._stamp()
                    item["done_by"] = who(actor)
                else:
                    item.pop("done_at", None)
                    item.pop("done_by", None)
                self._act(body, "task_done" if changes["done"] else "task_reopened", actor,
                          {"task_id": task_id, "title": item["title"]})
            return item

        return self._mutate(case_id, change, actor)

    def delete_task(self, case_id: str, task_id: str, actor: Any = None) -> None:
        def change(body: Dict[str, Any]) -> None:
            tasks = body.get("tasks") or []
            item = _find(tasks, task_id, "task", case_id)
            tasks.remove(item)
            self._act(body, "task_removed", actor, {"task_id": task_id,
                                                    "title": item.get("title")})

        self._mutate(case_id, change, actor)

    # -- pins ---------------------------------------------------------------------------

    def add_pin(self, case_id: str, pin: Any, actor: Any = None,
                saved_query: Optional[Callable[[str], Optional[Dict[str, Any]]]] = None,
                stored: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Pin evidence to the case.

        `{"kind": "event", "event": {...}, "origin": {"index", "query", "start", "end"}}`
        keeps a copy of the event, so the case still reads after retention removed it,
        where it came from, and the SHA-256 of the copy (`evidence.py`), so that a later
        reader can tell the copy is the event that was pinned.
        `{"kind": "query", "query", "start"?, "end"?, "title"?}` pins a search.
        `{"kind": "saved_query", "saved_query_id"}` pins a saved query by id and copies
        its name and text. Any kind may carry a `note`. `kind` may be left out when the
        fields give it away (`pin_kind`).

        Who may see a saved query is not for a case to decide, so the manager never
        reads one itself: `saved_query` does, a function that takes the id and answers
        the saved query as the one who pins may see it (`name`, `query`), or None when
        there is none they may see (`pins.saved_query_for`). Without it no saved query
        can be pinned.

        `stored` says that the event is a stored one that the server read from an index
        itself, and under which scope (`Visibility.read_from`): `{"index", "whole",
        "scope"}`. It is kept on the pin and is what lets a reader with a limited data
        scope see the case. It is never taken from `pin`, which is what a client sent.
        """
        kind = pin_kind(pin)
        item = {"id": new_id("pin", self.now()), "kind": kind, "pinned_at": self._stamp(),
                "pinned_by": who(actor)}  # type: Dict[str, Any]
        note = _text(pin.get("note"), "note", 2000, False)
        if note is not None:
            item["note"] = note
        title = _text(pin.get("title"), "title", 300, False)
        if kind == "event":
            event = pin.get("event")
            if not isinstance(event, dict) or not event:
                raise ValidationError("an event pin needs the event as an object",
                                      field="event")
            if len(json.dumps(event, separators=(",", ":"), default=str)) > MAX_PIN_BYTES:
                raise ValidationError("the event is larger than %d bytes; pin the query "
                                      "that finds it instead" % MAX_PIN_BYTES, field="event")
            item["event"] = copy.deepcopy(event)
            item["sha256"] = event_sha256(item["event"])
            origin = pin.get("origin") or {}
            if not isinstance(origin, dict):
                raise ValidationError("origin must be an object", field="origin")
            kept = {}
            for name in ("index", "query", "start", "end", "event_id", "file"):
                value = origin.get(name)
                if value is not None:
                    kept[name] = _text(str(value), "origin.%s" % name, 4000)
            for name, source in (("event_id", "_id"), ("file", "_file")):
                if name not in kept and isinstance(event.get(source), str):
                    kept[name] = event[source]
            if isinstance(stored, dict) and isinstance(stored.get("index"), str):
                item["stored"] = {"index": stored["index"], "whole": stored.get("whole") is True,
                                  "scope": str(stored.get("scope") or "")}
                kept["index"] = stored["index"]     # where it was read, whatever was said
            item["origin"] = kept
        elif kind == "query":
            item["query"] = _text(pin.get("query"), "query", 20000)
            for name in ("start", "end"):
                value = _text(pin.get(name), name, 64, False)
                if value is not None:
                    item[name] = value
        else:
            saved_id = _text(pin.get("saved_query_id"), "saved_query_id", 255)
            saved = saved_query(saved_id) if saved_query is not None else None
            if not isinstance(saved, dict):
                raise ValidationError("there is no saved query with id %s that you may "
                                      "see" % saved_id, field="saved_query_id")
            item["saved_query_id"] = saved_id
            item["query"] = saved.get("query")
            title = title or saved.get("name")
        if title is not None:
            item["title"] = title

        def change(body: Dict[str, Any]) -> Dict[str, Any]:
            pins = body.setdefault("pins", [])
            if len(pins) >= MAX_PINS:
                raise ValidationError("a case may hold at most %d pins" % MAX_PINS,
                                      field="pins")
            pins.append(item)
            return item

        return self._mutate(case_id, change, actor)

    def delete_pin(self, case_id: str, pin_id: str, actor: Any = None) -> None:
        def change(body: Dict[str, Any]) -> None:
            pins = body.get("pins") or []
            item = _find(pins, pin_id, "pin", case_id)
            pins.remove(item)
            self._act(body, "pin_removed", actor, {"pin_id": pin_id, "kind": item.get("kind")})

        self._mutate(case_id, change, actor)

    # -- merge --------------------------------------------------------------------------

    def merge(self, target_id: str, source_id: Any, actor: Any = None) -> Any:
        """Merge the case `source_id` into `target_id` and return the target.

        The target gains the source's alerts, notes, tasks, pins, tags and history, and
        the higher of the two severities. The source stays as a resolved pointer to the
        target, so links to it keep working.
        """
        if not isinstance(source_id, str) or not source_id:
            raise ValidationError("source is required: the id of the case to merge in",
                                  field="source")
        if source_id == target_id:
            raise ValidationError("a case cannot be merged into itself", field="source")
        with self.store.transaction():
            target = self.store.get("cases", target_id)
            source = self.store.find("cases", source_id)
            if source is None:
                raise ValidationError("there is no case with id %s" % source_id,
                                      field="source")
            for record in (source, target):
                if record.body.get("merged_into"):
                    raise CaseConflict("case %s was already merged into %s"
                                       % (record.id, record.body["merged_into"]),
                                       case_id=record.body["merged_into"])
            into = copy.deepcopy(target.body)
            gone = copy.deepcopy(source.body)
            moved = [alert_id for alert_id in gone.get("alerts") or []
                     if alert_id not in (into.get("alerts") or [])]
            into["alerts"] = list(into.get("alerts") or []) + moved
            counts = {"alerts": len(moved)}
            for name, key in (("notes", "created_at"), ("tasks", "created_at"),
                              ("pins", "pinned_at")):
                copies = []
                for item in gone.get(name) or []:
                    item = copy.deepcopy(item)
                    item.setdefault("from_case", source_id)
                    copies.append(item)
                counts[name] = len(copies)
                into[name] = sorted(list(into.get(name) or []) + copies,
                                    key=lambda item: str(item.get(key) or ""))
            for entry in gone.get("activity") or []:
                entry = copy.deepcopy(entry)
                entry.setdefault("from_case", source_id)
                into.setdefault("activity", []).append(entry)
            into.setdefault("activity", []).sort(
                key=lambda entry: str(entry.get("time") or ""))
            into["tags"] = list(dict.fromkeys(list(into.get("tags") or [])
                                              + list(gone.get("tags") or [])))[:MAX_TAGS]
            if SEVERITIES.index(gone.get("severity", "medium")) \
                    > SEVERITIES.index(into.get("severity", "medium")):
                into["severity"] = gone["severity"]
            into["merged_from"] = list(into.get("merged_from") or []) + [source_id] \
                + list(gone.get("merged_from") or [])
            for name, limit in (("alerts", MAX_ALERTS), ("notes", MAX_NOTES),
                                ("tasks", MAX_TASKS), ("pins", MAX_PINS)):
                if len(into[name]) > limit:
                    raise ValidationError("the merged case would hold more than %d %s"
                                          % (limit, name), field=name)
            self._act(into, "merged", actor, dict(counts, from_case=source_id,
                                                  title=gone.get("title")))
            for alert_id in moved:
                if self.store.exists("alerts", alert_id):
                    self._set_alert_case(alert_id, target_id, actor)
            gone["alerts"] = []
            gone["merged_into"] = target_id
            if gone.get("status") != "resolved":
                gone["resolved_at"] = self._stamp()
            gone["status"] = "resolved"
            gone["resolution"] = "Merged into %s (%s)" % (into.get("title"), target_id)
            self._act(gone, "merged_into", actor, {"into_case": target_id,
                                                   "title": into.get("title"),
                                                   "from": source.body.get("status", "open")})
            self.store.update("cases", source_id, gone, actor=actor)
            return self.store.update("cases", target_id, into, actor=actor)

    # -- reading ------------------------------------------------------------------------

    @staticmethod
    def _criteria(status: Sequence[str], severity: Sequence[str], owner: Optional[str],
                  tag: Optional[str], q: Optional[str], alert_id: Optional[str]) -> Any:
        """(filters the store applies, a test for what it cannot filter or None)."""
        filters = {}  # type: Dict[str, Any]
        if status:
            wanted = [_choice(item, "status", CASE_STATUSES) for item in status]
            # A case that was stored without a status is shown as an open one (`brief`,
            # the figures), so the open cases hold it: None asks the store for those.
            filters["status"] = wanted + [None] if "open" in wanted else wanted
        if severity:
            filters["severity"] = [_choice(item, "severity", SEVERITIES) for item in severity]
        if owner:
            filters["owner"] = owner
        needle = q.lower() if q else None
        if not (tag or needle or alert_id):
            return filters, None

        def keep(record: Any) -> bool:
            body = record.body
            if tag and tag not in (body.get("tags") or []):
                return False
            if alert_id and alert_id not in (body.get("alerts") or []):
                return False
            if needle and needle not in str(body.get("title") or "").lower() \
                    and needle not in str(body.get("description") or "").lower():
                return False
            return True
        return filters, keep

    def count(self, status: Sequence[str] = (), severity: Sequence[str] = (),
              owner: Optional[str] = None, tag: Optional[str] = None,
              q: Optional[str] = None, alert_id: Optional[str] = None) -> int:
        """How many cases match (the same criteria as `list`)."""
        filters, keep = self._criteria(status, severity, owner, tag, q, alert_id)
        if keep is None:
            return self.store.count("cases", filters)
        return sum(1 for record in self.store.list_all("cases", filters) if keep(record))

    def count_seen(self, only: Callable[[Any], bool], scan: int,
                   status: Sequence[str] = (), severity: Sequence[str] = (),
                   owner: Optional[str] = None, tag: Optional[str] = None,
                   q: Optional[str] = None, alert_id: Optional[str] = None
                   ) -> Tuple[int, bool]:
        """`(count, whole)`: how many of the matching cases pass `only`, a test the
        store cannot make (what a caller's data scope lets them see), read newest first.
        At most `scan` matching cases are read; `whole` is False when there are more,
        and the count is then of the ones read and no more than that."""
        filters, keep = self._criteria(status, severity, owner, tag, q, alert_id)
        count, cursor, read = 0, None, 0
        while True:
            page = self.store.list("cases", filters, max(1, min(1000, scan - read)), cursor,
                                   order="desc")
            count += sum(1 for record in page.items
                         if (keep is None or keep(record)) and only(record))
            read += len(page.items)
            cursor = page.next_cursor
            if cursor is None or read >= scan:
                return count, cursor is None

    def list(self, status: Sequence[str] = (), severity: Sequence[str] = (),
             owner: Optional[str] = None, tag: Optional[str] = None,
             q: Optional[str] = None, alert_id: Optional[str] = None, limit: int = 50,
             cursor: Optional[str] = None, only: Optional[Callable[[Any], bool]] = None,
             scan: Optional[int] = None) -> Tuple[List[Any], Optional[str]]:
        """Case records, newest first, and the cursor of the next page (or None).

        status, severity: any of these values. owner: exactly this owner. tag: has this
        tag. q: the title or description contains this text. alert_id: holds this alert.

        only: a further test, case by case, that the store cannot make (what a caller's
        data scope lets them see). scan: the most records one call reads to fill its
        page. When that is not enough the page is short, or empty, and its cursor goes
        on from the last record read: only a cursor of None says that the list was read
        to its end. The cursor is a position in the order of the store, so a case that
        is deleted or leaves the filter between two pages moves no other.
        """
        filters, keep = self._criteria(status, severity, owner, tag, q, alert_id)
        if keep is None and only is None:
            page = self.store.list("cases", filters, limit, cursor, order="desc")
            return page.items, page.next_cursor
        # The store cannot test these in SQL, so pages are read and filtered here. The
        # cursor handed back must point just after the last record returned.
        found = []  # type: List[Any]
        step = min(max(limit * 2, 100), 1000)
        read = 0
        while True:
            size = step if scan is None else max(1, min(step, scan - read))
            page = self.store.list("cases", filters, size, cursor, order="desc")
            for position, record in enumerate(page.items):
                if (keep is not None and not keep(record)) \
                        or (only is not None and not only(record)):
                    continue
                found.append(record)
                if len(found) == limit:
                    if position == len(page.items) - 1:
                        return found, page.next_cursor
                    exact = self.store.list("cases", filters, position + 1, cursor,
                                            order="desc")
                    return found, exact.next_cursor
            read += len(page.items)
            cursor = page.next_cursor
            if cursor is None or (scan is not None and read >= scan):
                return found, cursor

    def _alerts(self, body: Dict[str, Any]) -> Dict[str, Any]:
        found = {}
        for alert_id in body.get("alerts") or []:
            record = self.store.find("alerts", alert_id)
            if record is not None:
                found[alert_id] = record
        return found

    @staticmethod
    def _readable(body: Dict[str, Any],
                  hidden: Optional[Callable[[Dict[str, Any]], bool]]) -> Dict[str, Any]:
        """The body of a case as one reader may see it: a pin that `hidden` says they
        may not see is replaced by what may be said of it (`pins.hidden_pin`)."""
        if hidden is None or not body.get("pins"):
            return body
        return dict(body, pins=[hidden_pin(pin) if hidden(pin) else pin
                                for pin in body["pins"]])

    def timeline(self, record: Any,
                 hidden: Optional[Callable[[Dict[str, Any]], bool]] = None
                 ) -> List[Dict[str, Any]]:
        """The merged timeline of a case, oldest first. See `timeline.py`. `hidden` is
        the reader's test for pins they may not see (`pins.hidden_pins`)."""
        body = self._readable(record.body, hidden)
        return build_timeline(body, self._alerts(body))

    @staticmethod
    def brief(record: Any) -> Dict[str, Any]:
        """A case as a list shows it: no notes, pins or history, only their counts."""
        body = record.body
        tasks = body.get("tasks") or []
        return {
            "id": record.id, "title": body.get("title"), "severity": body.get("severity"),
            "status": body.get("status") or "open", "owner": body.get("owner"),
            "tags": list(body.get("tags") or []), "resolution": body.get("resolution"),
            "alert_count": len(body.get("alerts") or []),
            "note_count": len(body.get("notes") or []),
            "task_count": len(tasks),
            "tasks_done": sum(1 for task in tasks if task.get("done")),
            "pin_count": len(body.get("pins") or []),
            "opened_at": body.get("opened_at"), "opened_by": body.get("opened_by"),
            "resolved_at": body.get("resolved_at"), "merged_into": body.get("merged_into"),
            "created_at": record.created_at, "updated_at": record.updated_at,
            "version": record.version,
        }

    def view(self, record: Any,
             hidden: Optional[Callable[[Dict[str, Any]], bool]] = None) -> Dict[str, Any]:
        """A case as its page shows it: everything, with the linked alerts in short form
        (`alert_ids` has just their ids), the saved queries pinned to it, and the merged
        timeline. `hidden` is the reader's test for pins they may not see
        (`pins.hidden_pins`): such a pin is shown with `hidden` and nothing of what it
        points at, here and in the timeline."""
        body = self._readable(record.body, hidden)
        alerts = self._alerts(body)
        pins = [pin_view(pin) for pin in body.get("pins") or []]
        out = self.brief(record)
        out.update({
            "description": body.get("description"),
            "alert_ids": list(body.get("alerts") or []),
            "alerts": [alert_summary(alerts[alert_id]) if alert_id in alerts
                       else {"id": alert_id, "missing": True}
                       for alert_id in body.get("alerts") or []],
            "notes": [note_view(note) for note in body.get("notes") or []],
            "tasks": [task_view(task) for task in body.get("tasks") or []],
            "pins": pins,
            "saved_queries": [{"id": pin["saved_query_id"], "name": pin.get("title"),
                               "pin_id": pin["id"]}
                              for pin in pins
                              if pin["kind"] == "saved_query" and not pin.get("hidden")],
            "activity": list(body.get("activity") or []),
            "merged_from": list(body.get("merged_from") or []),
            "timeline": build_timeline(body, alerts),
            "created_by": record.created_by,
        })
        return out

    # -- suggestions --------------------------------------------------------------------

    def entities(self, body: Dict[str, Any],
                 alerts: Optional[Dict[str, Any]] = None) -> Set[Tuple[str, str]]:
        """The entities a case is about: those of its alerts and of its pinned events."""
        found = set()  # type: Set[Tuple[str, str]]
        for record in (self._alerts(body) if alerts is None else alerts).values():
            found |= alert_entities(record.body)
        for pin in body.get("pins") or []:
            for entity in entities_of_event(pin.get("event")):
                found.add((entity.kind, entity.value))
        return found

    def suggest_alerts(self, case_id: str, window_seconds: float = 86400.0,
                       limit: int = 20, scan: Optional[int] = None,
                       only: Optional[Callable[[Any], bool]] = None) -> Dict[str, Any]:
        """Alerts that probably belong to this case: they name an entity the case is
        about and fired within `window_seconds` of the case's own alerts and pinned
        events. Best first: most shared entities, then newest.

        The store picks the alerts by their time, so the alerts opened since, however
        many, do not push the ones around the case out of sight. `scan` (default
        `SUGGEST_SCAN`) is the most alerts of the window one call looks through, newest
        first; alerts outside the window do not count against it. When the window holds
        more, the answer has `partial: true` and a `note`, and the suggestions are
        those found among the ones read. `total` is how many were found; `items` holds
        the best `limit` of them.

        only: a further test of an alert record (whether the caller may see it). It is
        applied before `limit`, so an alert the caller may not see takes no place of
        one they may.
        """
        scan = SUGGEST_SCAN if scan is None else max(1, int(scan))
        record = self.store.get("cases", case_id)
        body = record.body
        alerts = self._alerts(body)
        wanted = self.entities(body, alerts)
        moments = [_epoch(alert_time(alert)) for alert in alerts.values()]
        moments += [_epoch((pin.get("event") or {}).get("_time"))
                    for pin in body.get("pins") or [] if isinstance(pin.get("event"), dict)]
        moments = [moment for moment in moments if moment is not None]
        if not moments:
            opened = _epoch(body.get("opened_at"))
            moments = [opened if opened is not None else self.now()]
        low, high = min(moments) - window_seconds, max(moments) + window_seconds
        found = []
        read, cut = 0, False
        if wanted:
            linked = set(body.get("alerts") or [])
            # The store picks the alerts by the text of `time`. First the texts of the
            # window as Trailgrep writes a time (UTC, with a "T"): these are what
            # `scan` bounds. A time can be written another way, with an offset or with
            # a blank or a "t" after the date, and then carries the text of up to a day
            # earlier or later. The store lists the distinct texts of those two days,
            # only the ones that are an instant of the window are read, and so the
            # alerts of the days around the window do not count against `scan`. An
            # alert whose `time` is no such text (absent, empty, a number, a list)
            # keeps its time under another name: those are read as well, when the
            # store counts any. The instant of every alert read is checked below.
            first, last = timestamp(low)[:19], timestamp(high)[:19] + "~"
            reads = [{"time": {"gte": first, "lte": last}}]
            odd = []  # type: List[str]
            for around in ({"gte": _day(low - 86400), "lt": first},
                           {"gt": last, "lte": _day(high + 86400) + "~"}):
                for text in self.store.count_by("alerts", "time", {"time": around}):
                    if not isinstance(text, str) or (text[10:11] == "T" and text[-1:] == "Z"):
                        continue    # UTC with a "T" and outside `first`..`last`: not ours
                    moment = _epoch(text)
                    if moment is not None and low <= moment <= high:
                        odd.append(text)
            reads += [{"time": odd[at:at + 500]} for at in range(0, len(odd), 500)]
            reads += [filters for filters in ({"time": None}, {"time": {"lt": "0"}},
                                              {"time": {"gte": ":"}})
                      if self.store.count("alerts", filters)]
            for filters in reads:
                cursor = None
                while not cut:
                    page = self.store.list("alerts", filters,
                                           limit=max(1, min(1000, scan - read)),
                                           cursor=cursor, order="desc")
                    for alert in page.items:
                        if alert.id in linked:
                            continue
                        shared = wanted & alert_entities(alert.body)
                        moment = _epoch(alert_time(alert))
                        if not shared or moment is None or not low <= moment <= high:
                            continue
                        if only is not None and not only(alert):
                            continue
                        found.append((len(shared), moment, alert, shared))
                    read += len(page.items)
                    cursor = page.next_cursor
                    if cursor is None:
                        break
                    cut = read >= scan
            found.sort(key=lambda item: (-item[0], -item[1], item[2].id))
        out = {
            "items": [{"alert": alert_summary(alert), "shared": sorted_entities(shared),
                       "score": score} for score, _, alert, shared in found[:limit]],
            "entities": sorted_entities(wanted),
            "window": {"start": timestamp(low)[:19] + "Z", "end": timestamp(high)[:19] + "Z"},
            "total": len(found),
            "partial": cut,
            "note": ("More than %s alerts fired around this case; the newest %s of them "
                     "were looked through, so an older alert that belongs here may be "
                     "missing. Ask for a shorter window."
                     % (format(scan, ","), format(read, ","))) if cut else None,
        }  # type: Dict[str, Any]
        return out


def _day(epoch: float) -> str:
    """The date of an instant in UTC: the ten characters a time begins with."""
    try:
        return timestamp(epoch)[:10]
    except (OverflowError, OSError, ValueError):
        return "0000-00-00" if epoch < 0 else "9999-99-99"


def _epoch(text: Any) -> Optional[float]:
    if not isinstance(text, str) or not text:
        return None
    try:
        return parse_rfc3339(text).timestamp()
    except (TimeError, ValueError):
        return None
