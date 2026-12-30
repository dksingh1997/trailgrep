"""Legal hold on an index.

While a hold is on:

- the engine is told to keep every event (its retention period is removed, and put back
  when the hold is released);
- the index cannot be deleted and no event in it can be deleted (409 `legal_hold`);
- a change of `retention_days` is saved but not applied.

A hold is placed and released by a person, with a reason, and both are audited. `until`
is a review date: it is shown, and the hold stays on after it until someone releases it,
because ending a hold lets data be removed.

The record of the index (store kind `indexes`) carries `legal_hold` (true or false) and
`hold`: `{"reason", "reference", "by", "at", "until"}`; after a release `hold` is gone
and `last_hold` keeps who held and who released.

A hold is looked at again at the moment something is removed, not only when the removal
is asked for. A deletion is asked for once and then sends delete requests for as long
as matching events are left, which can be hours; a hold placed in between has answered
200. So whatever sends a request that removes events (`deletions`, the expiry of old
events in `service`) reads the record again with the gate of the index held
(`gate`), and `place` writes the hold with the same gate held: in one process the two
cannot pass each other. A request that was already on its way comes back before the
hold answers, and none leaves after it. Another process is not kept out by the gate;
it reads the record from the store right before it sends, so what is left there is the
time of that one read.
"""

import threading
from typing import Any, Dict, Optional

from ..queryapi.errors import bad_request, conflict
from ..queryapi.timerange import resolve_time, rfc3339
from ..store.records import actor_dict
from . import retention

__all__ = ["view", "place", "release", "require_none", "held", "gate", "OFF"]

KIND = retention.KIND
_GATES = {}  # type: Dict[str, Any]
_GATES_LOCK = threading.Lock()
MAX_REASON = 500
MAX_REFERENCE = 200
OFF = {"on": False, "reason": None, "reference": None, "by": None, "at": None, "until": None}
_PLACE = ("reason", "reference", "until")
_RELEASE = ("reason",)


def view(body: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """`{"on", "reason", "reference", "by", "at", "until"}` for a record body."""
    body = body or {}
    if not body.get("legal_hold"):
        return dict(OFF)
    hold = body.get("hold") if isinstance(body.get("hold"), dict) else {}
    return {"on": True, "reason": hold.get("reason"), "reference": hold.get("reference"),
            "by": hold.get("by"), "at": hold.get("at"), "until": hold.get("until")}


def gate(engine_name: str) -> Any:
    """The lock of one index, held while its hold is written and while a request that
    removes its events is decided and sent (see the module text). One per index, so
    that a slow engine call for one index keeps no other index waiting; nothing takes
    two of them at once."""
    with _GATES_LOCK:
        lock = _GATES.get(engine_name)
        if lock is None:
            lock = _GATES[engine_name] = threading.RLock()
        return lock


def held(app: Any, engine_name: str) -> Optional[Dict[str, Any]]:
    """The record body of the index when it is under legal hold, as the store has it
    now, else None. For the second look, taken with the gate of the index held."""
    record = app.store.find(KIND, engine_name)
    body = record.body if record is not None else None
    return body if (body or {}).get("legal_hold") else None


def require_none(body: Optional[Dict[str, Any]], public: str, what: str) -> None:
    """Raise 409 `legal_hold` when the index is held. `what` ends the sentence
    "The index x is under legal hold, so ..."."""
    if (body or {}).get("legal_hold"):
        held = view(body)
        raise conflict("The index %s is under legal hold%s, so %s. Release the hold first "
                       "(DELETE /v1/indexes/%s/legal-hold) if it no longer applies."
                       % (public, " since %s" % held["at"] if held["at"] else "", what, public),
                       "legal_hold", index=public, legal_hold=held)


def _text(body: Dict[str, Any], name: str, limit: int, required: bool) -> Optional[str]:
    value = body.get(name)
    if value is None or value == "":
        if required:
            raise bad_request("`%s` is required: say in a sentence why, for the audit log."
                              % name, name)
        return None
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise bad_request("`%s` must be text of at most %d characters." % (name, limit), name)
    return value.strip()


def _fields(body: Any, accepted: Any) -> Dict[str, Any]:
    if not isinstance(body, dict):
        raise bad_request("Send a JSON object with: %s." % ", ".join(accepted))
    unknown = sorted(set(body) - set(accepted))
    if unknown:
        raise bad_request("`%s` is not a field of this endpoint, so nothing was changed. It "
                          "takes: %s." % (unknown[0], ", ".join(accepted)), unknown[0])
    return body


def _who(request: Any) -> str:
    actor = actor_dict(getattr(request, "principal", request))
    return str(actor.get("name") or actor.get("id"))


def place(app: Any, request: Any, engine_name: str, public: str, body: Any) -> Dict[str, Any]:
    """Put the index under legal hold. Returns `{"legal_hold", "retention"}`."""
    body = _fields(body, _PLACE)
    reason = _text(body, "reason", MAX_REASON, True)
    reference = _text(body, "reference", MAX_REFERENCE, False)
    now = app.now()
    until = None
    if body.get("until") not in (None, ""):
        moment = resolve_time(body["until"], now, "until")
        if moment is not None and moment <= now:
            raise bad_request("`until` must be in the future: it is the date the hold is to "
                              "be reviewed.", "until")
        until = rfc3339(moment)
    store = app.store
    # With the gate: a request that removes events and is on its way has come back by
    # the time the hold is written, and the next one finds the hold.
    with gate(engine_name):
        record = store.find(KIND, engine_name)
        stored = dict(record.body) if record is not None else {"name": engine_name}
        require_none(stored, public, "it cannot be held twice")
        if not stored.get("retention_managed"):
            # Keep what the engine holds now, so that the release can put it back.
            known, days = retention.engine_days(app, engine_name)
            if known and days is not None:
                stored["retention_days"] = days
            stored["retention_managed"] = True
        hold = {"reason": reason, "reference": reference, "by": _who(request),
                "at": rfc3339(now), "until": until}
        stored["legal_hold"] = True
        stored["hold"] = hold
        # One write of the record: the hold and what the engine answered.
        applied = retention.apply(app, engine_name, actor=request.principal, now=now,
                                  body=stored,
                                  detail=lambda result: {
                                      "legal_hold": "placed", "reason": reason,
                                      "reference": reference,
                                      "engine_keeps_everything": result["applied"]})
    detail = {"reason": reason, "reference": reference, "until": until,
              "retention_days": stored.get("retention_days"),
              "engine_keeps_everything": applied["applied"]}
    notes = []
    if not applied["applied"]:
        notes.append("The hold is recorded, and the index and its events cannot be deleted "
                     "here. But the search engine still removes events older than its "
                     "retention period: %s" % (applied["note"] or retention.CANNOT))
    waiting, with_engine = _waiting(app, engine_name, public)
    if waiting:
        detail.update(pending_deletions=waiting, engine_may_still_remove=with_engine)
        notes.append(_waiting_note(waiting, with_engine))
    app.audit(request, "index.hold", target=public, detail=detail)
    out = {"name": public, "legal_hold": view(stored),
           "retention": {"days": stored.get("retention_days"),
                         "engine_days": applied["engine_days"],
                         "applied": applied["applied"]}}
    if notes:
        out["notes"] = notes
    return out


def _waiting(app: Any, engine_name: str, public: str) -> Any:
    """`(deletions of the index that were pending when the hold was written, those of
    them the engine may still act on)`. Never raises: the hold is placed either way."""
    try:
        from . import deletions
        return deletions.waiting(app, engine_name, public)
    except Exception as err:  # noqa: BLE001 - a courtesy count must not undo a hold
        log = getattr(app, "log", None)
        if callable(log):
            log("lifecycle: the pending deletions of %s could not be read for its hold: "
                "%s: %s" % (public, type(err).__name__, err))
        return 0, 0


def _waiting_note(waiting: int, with_engine: int) -> str:
    one = waiting == 1
    note = ("%d deletion%s of this index %s waiting when the hold was placed. While the hold "
            "is on, no further delete request is sent for %s, and the matching events the "
            "index still holds stay there, hidden from queries as before. %s on when the "
            "hold is released."
            % (waiting, "" if one else "s", "was" if one else "were",
               "it" if one else "them", "It goes" if one else "They go"))
    if with_engine:
        note += (" For %d of them the search engine already has a delete task that it has "
                 "not applied to every split. A hold cannot take such a task back: the "
                 "engine removes those events when it applies it." % with_engine)
    return note


def release(app: Any, request: Any, engine_name: str, public: str, body: Any) -> Dict[str, Any]:
    """Release the hold. The retention period of the record goes back to the engine."""
    body = _fields(body if body is not None else {}, _RELEASE)
    reason = _text(body, "reason", MAX_REASON, True)
    store = app.store
    record = store.find(KIND, engine_name)
    stored = dict(record.body) if record is not None else {}
    if not stored.get("legal_hold"):
        raise conflict("The index %s is not under legal hold." % public, "no_legal_hold",
                       index=public)
    now = app.now()
    held = stored.pop("hold", None) or {}
    stored["legal_hold"] = False
    stored["last_hold"] = dict(held, released_by=_who(request), released_at=rfc3339(now),
                               release_reason=reason)
    applied = retention.apply(app, engine_name, actor=request.principal, now=now, body=stored,
                              detail=lambda result: {
                                  "legal_hold": "released", "reason": reason,
                                  "reference": held.get("reference"),
                                  "retention_applied": result["applied"]})
    app.audit(request, "index.hold_release", target=public,
              detail={"reason": reason, "held_since": held.get("at"),
                      "held_by": held.get("by"), "hold_reason": held.get("reason"),
                      "reference": held.get("reference"),
                      "retention_days": stored.get("retention_days"),
                      "retention_applied": applied["applied"]})
    out = {"name": public, "legal_hold": view(stored),
           "retention": {"days": stored.get("retention_days"),
                         "engine_days": applied["engine_days"],
                         "applied": applied["applied"]}}
    if applied["note"]:
        out["notes"] = [applied["note"]]
    return out
