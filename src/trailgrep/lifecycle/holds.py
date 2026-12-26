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
"""

from typing import Any, Dict, Optional

from ..queryapi.errors import bad_request, conflict
from ..queryapi.timerange import resolve_time, rfc3339
from ..store.records import actor_dict
from . import retention

__all__ = ["view", "place", "release", "require_none", "OFF"]

KIND = retention.KIND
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
    applied = retention.apply(app, engine_name, actor=request.principal, now=now, body=stored,
                              detail=lambda result: {
                                  "legal_hold": "placed", "reason": reason,
                                  "reference": reference,
                                  "engine_keeps_everything": result["applied"]})
    app.audit(request, "index.hold", target=public,
              detail={"reason": reason, "reference": reference, "until": until,
                      "retention_days": stored.get("retention_days"),
                      "engine_keeps_everything": applied["applied"]})
    out = {"name": public, "legal_hold": view(stored),
           "retention": {"days": stored.get("retention_days"),
                         "engine_days": applied["engine_days"],
                         "applied": applied["applied"]}}
    if not applied["applied"]:
        out["notes"] = ["The hold is recorded, and the index and its events cannot be deleted "
                        "here. But the search engine still removes events older than its "
                        "retention period: %s" % (applied["note"] or retention.CANNOT)]
    return out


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
