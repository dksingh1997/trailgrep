"""Cases.

    GET    /v1/cases?status=&severity=&owner=&assignee=&tag=&q=&alert_id=&limit=&cursor=     list, newest first
    POST   /v1/cases                                 open a case
    GET    /v1/cases/metrics?start=&end=             opened, resolved, open now, time to resolve
    GET    /v1/cases/{id}                            the case page: everything and the timeline
    PATCH  /v1/cases/{id}                            title, severity, owner, status, resolution, tags
    DELETE /v1/cases/{id}
    POST   /v1/cases/{id}/alerts                     link alerts: {"alerts": ["alr_..."]}
    DELETE /v1/cases/{id}/alerts/{alert_id}
    GET    /v1/cases/{id}/suggestions?window=24h&limit=     alerts that share an entity with the case
    POST   /v1/cases/{id}/notes                      {"text": "Markdown"}
    PATCH  /v1/cases/{id}/notes/{note_id}            edit; the old text is kept in history
    DELETE /v1/cases/{id}/notes/{note_id}
    POST   /v1/cases/{id}/tasks                      {"text", "assignee"?}
    PATCH  /v1/cases/{id}/tasks/{task_id}            {"done": true}, rename, assign
    DELETE /v1/cases/{id}/tasks/{task_id}
    POST   /v1/cases/{id}/pins                       pin an event, a query or a saved query
    DELETE /v1/cases/{id}/pins/{pin_id}
    GET    /v1/cases/{id}/timeline
    GET    /v1/cases/{id}/export?format=markdown|json&download=
    POST   /v1/cases/{id}/merge                      {"source": "case_..."} merges it into {id}

What comes back: the case routes (create, get, patch, alerts, merge) return the case as
`GET /v1/cases/{id}` shows it; adding or changing a note, task or pin returns that note,
task or pin; removing one returns `{"deleted": true, "id": ...}`. Reading needs
`cases:read`, changing `cases:write`.

A case has one owner, stored as `owner`. `assignee` is another name for it wherever
`owner` is taken (create, change, the list filter); the case always answers `owner`.

A pinned event is kept as a copy, with the SHA-256 of the copy. Send it under `event`,
or send `event_id` (and `index`) and the server looks it up as the caller and copies it.
`kind` may be left out: `event` or `event_id` means an event, `query` a query,
`saved_query_id` a saved query.

The pin records whether the server read the event from an index itself (`stored`, never
shown and never taken from the request): it did for `event_id`, and for an `event` that
is the same as the event it finds under that event's `_id`. Only such a pin is judged
as a stored event for a reader with a limited data scope; a case with any other pinned
event is not there for them (`Visibility.case`). A caller with a limited data scope is
refused an `event` that cannot be found like that.

A saved query is pinned only by someone who may see it: one that is private to somebody
else, or shared with roles the caller does not hold, answers 404 like the saved-query
routes do. Everywhere a case is read (the page, the timeline, the export) a pinned saved
query the reader may not see, or that was deleted since, is shown as
`{"id", "kind", "at", "pinned_by", "hidden": true, "hidden_note"}`: that it is there and
who pinned it, not its name, text or id. See `trailgrep.cases.pins`.

`export` answers `{"format", "filename", "content"}`; with `download=true` it answers
the file itself.

`metrics` counts only the cases the caller may see (see the data scope below).

A query parameter or a body field that a route does not know is refused: 400
`invalid_request` with the name in `field` and the names the route takes in `accepted`.
"""

import os
import re
from typing import Any, Dict

from trailgrep.api import ApiError, Response
from trailgrep.cases import canonical_json, case_metrics, export_json, export_markdown
from trailgrep.cases.manager import note_view, pin_kind, pin_view, task_view
from trailgrep.cases.pins import hidden_pins, saved_query_for
from trailgrep.core.timeutil import TimeError, parse_duration
from trailgrep.entities.manager import resolve_window
from trailgrep.entities.quoting import quote
from trailgrep.query.errors import QueryError

_INDEX = re.compile(r"\A[A-Za-z][A-Za-z0-9_.-]{0,254}\Z")

_CASE_FIELDS = ("title", "description", "severity", "owner", "assignee", "status",
                "resolution", "tags")
_TASK_FIELDS = ("text", "title", "assignee", "done")
_PIN_FIELDS = ("kind", "event", "event_id", "index", "origin", "note", "title", "query",
               "start", "end", "saved_query_id")


def register(router: Any) -> None:
    read, write = "cases:read", "cases:write"
    router.get("/v1/cases", list_cases, permission=read)
    router.post("/v1/cases", create_case, permission=write, audit="case.create")
    router.get("/v1/cases/metrics", get_metrics, permission=read)
    router.get("/v1/cases/{id}", get_case, permission=read)
    router.patch("/v1/cases/{id}", update_case, permission=write, audit="case.update")
    router.delete("/v1/cases/{id}", delete_case, permission=write, audit="case.delete")
    router.post("/v1/cases/{id}/alerts", link_alerts, permission=write,
                audit="case.link_alerts")
    router.delete("/v1/cases/{id}/alerts/{alert_id}", unlink_alert, permission=write,
                  audit="case.unlink_alert")
    router.get("/v1/cases/{id}/suggestions", suggest_alerts, permission=read)
    router.post("/v1/cases/{id}/notes", _scoped(add_note), permission=write, audit="case.add_note")
    router.patch("/v1/cases/{id}/notes/{note_id}", _scoped(edit_note), permission=write,
                 audit="case.edit_note")
    router.delete("/v1/cases/{id}/notes/{note_id}", _scoped(delete_note), permission=write,
                  audit="case.delete_note")
    router.post("/v1/cases/{id}/tasks", _scoped(add_task), permission=write, audit="case.add_task")
    router.patch("/v1/cases/{id}/tasks/{task_id}", _scoped(update_task), permission=write,
                 audit="case.update_task")
    router.delete("/v1/cases/{id}/tasks/{task_id}", _scoped(delete_task), permission=write,
                  audit="case.delete_task")
    router.post("/v1/cases/{id}/pins", _scoped(add_pin), permission=write, audit="case.add_pin")
    router.delete("/v1/cases/{id}/pins/{pin_id}", _scoped(delete_pin), permission=write,
                  audit="case.delete_pin")
    router.get("/v1/cases/{id}/timeline", get_timeline, permission=read)
    router.get("/v1/cases/{id}/export", export_case, permission=read, audit="case.export")
    router.post("/v1/cases/{id}/merge", merge_case, permission=write, audit="case.merge")


def _only_query(request: Any, *accepted: str) -> None:
    """Refuse a query parameter the route does not take, naming it and the ones it does."""
    for name in request.query:
        if name not in accepted:
            raise ApiError.bad_request(
                "%s is not a query parameter of this route; it accepts: %s."
                % (name, ", ".join(accepted) or "none"), field=name, accepted=list(accepted))


def _only_body(request: Any, *accepted: str) -> Dict[str, Any]:
    """The JSON object of the body, which the route requires, after refusing a field
    the route does not take."""
    body = request.json_object()
    for name in body:
        if name not in accepted:
            raise ApiError.bad_request(
                "%s is not a field of this request; it accepts: %s."
                % (name, ", ".join(accepted) or "no fields"), field=str(name),
                accepted=list(accepted))
    return body


def _owner(body: Dict[str, Any]) -> Dict[str, Any]:
    """`assignee` is another name for `owner`: the body with the one name the case
    manager stores. Both may be sent when they say the same."""
    if "assignee" not in body:
        return body
    out = dict(body)
    assignee = out.pop("assignee")
    if "owner" in out and out["owner"] != assignee:
        raise ApiError.bad_request("`owner` and `assignee` are two names for the same field "
                                   "and they differ; send one of them.", field="assignee",
                                   accepted=["owner", "assignee"])
    out["owner"] = assignee
    return out


# --------------------------------------------------------------------------- data scope
#
# A case keeps copies of things made from events: its linked alerts and its pinned events.
# A caller whose roles limit indexes, rows or fields sees a case only when they may see
# every one of those in full. Otherwise the case is answered as if it did not exist, and
# is left out of lists and counts. Notes and tasks are written by people; `cases:read`
# is what grants them.

#: For a caller with a limited data scope, the most cases one call of the list reads to
#: fill its page, and the most it reads to count `total`:
#: `TRAILGREP_CASES_SCOPE_SCAN`, from 100 to 1,000,000. A page that is not full after
#: that many is short and its `next` goes on; a `total` that stopped there says so.
CASE_SCAN_VARIABLE = "TRAILGREP_CASES_SCOPE_SCAN"
DEFAULT_CASE_SCAN = 5000


def _case_scan() -> int:
    """`TRAILGREP_CASES_SCOPE_SCAN`, read once when the program starts: the default when
    it is not set or is no whole number, and never outside 100 to 1,000,000."""
    text = os.environ.get(CASE_SCAN_VARIABLE, "").strip()
    try:
        found = int(text) if text else DEFAULT_CASE_SCAN
    except ValueError:
        found = DEFAULT_CASE_SCAN
    return max(100, min(found, 1000000))


CASE_SCAN = _case_scan()
#: The most cases the case figures are made of, newest first:
#: `TRAILGREP_CASES_METRICS_SCAN`, from 100 to 1,000,000. With more cases than that the
#: figures are of the newest ones only, and the answer says so (`partial` and `note`).
METRICS_SCAN_VARIABLE = "TRAILGREP_CASES_METRICS_SCAN"
DEFAULT_METRICS_SCAN = 20000


def _metrics_scan() -> int:
    """`TRAILGREP_CASES_METRICS_SCAN`, read once when the program starts: the default
    when it is not set or is no whole number, and never outside 100 to 1,000,000."""
    text = os.environ.get(METRICS_SCAN_VARIABLE, "").strip()
    try:
        found = int(text) if text else DEFAULT_METRICS_SCAN
    except ValueError:
        found = DEFAULT_METRICS_SCAN
    return max(100, min(found, 1000000))


METRICS_SCAN = _metrics_scan()


def _view(request: Any) -> Any:
    from trailgrep.server.visibility import Visibility
    return Visibility.of(request)


def _alert_in_full(app: Any, view: Any, alert_id: Any) -> bool:
    return view.alert_in_full(app.store, alert_id)


def _visible(app: Any, view: Any, record: Any) -> bool:
    return view.case(app.store, record)


def _guard(app: Any, request: Any, case_id: Any = None) -> Any:
    """The caller's view, after checking that the case of this request is theirs to see."""
    view = _view(request)
    if not view.as_stored:
        case_id = request.params["id"] if case_id is None else case_id
        if not _visible(app, view, app.service("cases").get(case_id)):
            raise ApiError.not_found("case")
    return view


def _scoped(handler: Any) -> Any:
    """A handler for one case's notes, tasks or pins, behind the same check."""
    def checked(app: Any, request: Any) -> Any:
        _guard(app, request)
        return handler(app, request)
    checked.__name__ = handler.__name__
    checked.__doc__ = handler.__doc__
    return checked


def _may_link(app: Any, view: Any, ids: Any) -> None:
    if view.as_stored:
        return
    for alert_id in ids if isinstance(ids, (list, tuple)) else [ids]:
        if isinstance(alert_id, str) and not _alert_in_full(app, view, alert_id):
            raise ApiError.not_found("alert")


def _shown(app: Any, request: Any, record: Any) -> Any:
    """The case as this caller may read it: the page, with the pins they may not see
    withheld (`trailgrep.cases.pins`). Every answer that carries a case goes through here."""
    return app.service("cases").view(record, hidden=hidden_pins(app, request))


def _page(app: Any, request: Any, case_id: str) -> Any:
    return _shown(app, request, app.service("cases").get(case_id))


def list_cases(app: Any, request: Any) -> Any:
    _only_query(request, "status", "severity", "owner", "assignee", "tag", "q", "alert_id",
                "limit", "cursor")
    cases = app.service("cases")
    owner, assignee = request.str_query("owner"), request.str_query("assignee")
    if owner is not None and assignee is not None and owner != assignee:
        raise ApiError.bad_request("`owner` and `assignee` are two names for the same filter "
                                   "and they differ; send one of them.", field="assignee",
                                   accepted=["owner", "assignee"])
    criteria = dict(
        status=request.list_query("status"), severity=request.list_query("severity"),
        owner=owner if owner is not None else assignee, tag=request.str_query("tag"),
        q=request.str_query("q"), alert_id=request.str_query("alert_id"))
    limit = request.int_query("limit", 50, minimum=1, maximum=500)
    view = _view(request)
    if view.as_stored:
        items, cursor = cases.list(limit=limit, cursor=request.str_query("cursor"),
                                   **criteria)
        return {"items": [cases.brief(record) for record in items],
                "total": cases.count(**criteria), "next": cursor}
    # A limited data scope decides case by case. The page is read on from the cursor,
    # which is the same position in the order of the store as for anyone else, until it
    # is full of cases the caller may see or `CASE_SCAN` cases were read: then it is
    # short and `next` goes on, so following `next` reaches every case. `total` counts
    # the cases they may see among the newest `CASE_SCAN` that match, and the answer
    # says when there are more than those.
    def seen(record: Any) -> bool:
        return _visible(app, view, record)

    items, cursor = cases.list(limit=limit, cursor=request.str_query("cursor"), only=seen,
                               scan=CASE_SCAN, **criteria)
    total, whole = cases.count_seen(seen, CASE_SCAN, **criteria)
    out = {"items": [cases.brief(record) for record in items], "total": total,
           "next": cursor}
    if not whole:
        out["partial"] = True
        out["note"] = ("total counts the cases you may see among the newest %s that match; "
                       "there are more cases than that. Follow next to read them all."
                       % format(CASE_SCAN, ","))
    return out


def get_metrics(app: Any, request: Any) -> Any:
    """Case figures over a period (the last 30 days unless `start` and `end` say
    otherwise; `start=all` is from the first case): opened, resolved, open now by
    severity, the median and 90th percentile time to resolve, per owner and per
    resolution. Only the cases the caller may see are counted. The figures are made of
    the newest cases, 20,000 unless the server is set otherwise; when there are more,
    `partial` is true and `note` says how many were read. See
    `trailgrep.cases.metrics`."""
    _only_query(request, "start", "end")
    first, last = resolve_window(request.str_query("start"), request.str_query("end"),
                                 app.now())
    cases = app.service("cases")
    view = _view(request)
    records, cursor, read = [], None, 0
    while read < METRICS_SCAN:
        # No more than is left of the bound, so the figures are of that many cases.
        items, cursor = cases.list(limit=max(1, min(500, METRICS_SCAN - read)),
                                   cursor=cursor)
        read += len(items)
        records.extend(record for record in items
                       if view.as_stored or _visible(app, view, record))
        if cursor is None:
            break
    found = case_metrics(records, first, last)
    found["partial"] = cursor is not None
    found["note"] = ("Only the newest %s cases were read; older cases are not in these "
                     "figures." % format(read, ",")) if cursor is not None else None
    return found


def create_case(app: Any, request: Any) -> Any:
    _only_query(request)
    cases = app.service("cases")
    body = _owner(_only_body(request, *(_CASE_FIELDS + ("alerts",))))
    _may_link(app, _view(request), body.get("alerts") or [])
    record = cases.create(body, actor=request.principal)
    return Response.created(_shown(app, request, record), "/v1/cases/%s" % record.id)


def get_case(app: Any, request: Any) -> Any:
    _only_query(request)
    _guard(app, request)
    return _page(app, request, request.params["id"])


def update_case(app: Any, request: Any) -> Any:
    _only_query(request)
    cases = app.service("cases")
    _guard(app, request)
    changes = dict(_owner(_only_body(request, *(_CASE_FIELDS + ("version",)))))
    version = changes.pop("version", None)
    if version is not None and (isinstance(version, bool) or not isinstance(version, int)):
        raise ApiError.bad_request("`version` must be a whole number.", field="version")
    record = cases.update(request.params["id"], changes, actor=request.principal,
                          version=version)
    return _shown(app, request, record)


def delete_case(app: Any, request: Any) -> Any:
    _only_query(request)
    case_id = request.params["id"]
    _guard(app, request)
    app.service("cases").delete(case_id, actor=request.principal)
    return {"deleted": True, "id": case_id}


def link_alerts(app: Any, request: Any) -> Any:
    _only_query(request)
    body = _only_body(request, "alerts", "alert_ids", "alert_id")
    ids = body.get("alerts") or body.get("alert_ids") or body.get("alert_id")
    cases = app.service("cases")
    _may_link(app, _guard(app, request), ids)
    return _shown(app, request,
                  cases.link_alerts(request.params["id"], ids, actor=request.principal))


def unlink_alert(app: Any, request: Any) -> Any:
    _only_query(request)
    cases = app.service("cases")
    _guard(app, request)
    return _shown(app, request, cases.unlink_alert(
        request.params["id"], request.params["alert_id"], actor=request.principal))


def suggest_alerts(app: Any, request: Any) -> Any:
    _only_query(request, "window", "limit")
    try:
        window = parse_duration(request.str_query("window", "24h"))
    except TimeError:
        raise ApiError.bad_request("`window` must be a duration such as 6h, 24h or 7d.",
                                   field="window")
    if not request.access.allowed("alerts:read"):
        raise ApiError.forbidden("Suggestions list alerts. Your role needs the permission "
                                 "alerts:read to see them.", needs=["alerts:read"])
    view = _guard(app, request)
    # Suggest only alerts the caller may see in full. The test is made before `limit`
    # is applied: an alert they may not see takes no place of one they may.
    return app.service("cases").suggest_alerts(
        request.params["id"], window_seconds=window,
        limit=request.int_query("limit", 20, minimum=1, maximum=100),
        only=None if view.as_stored
        else lambda alert: _alert_in_full(app, view, alert.id))


def _deleted(ident: str) -> Any:
    return {"deleted": True, "id": ident}


def add_note(app: Any, request: Any) -> Any:
    _only_query(request)
    note = app.service("cases").add_note(request.params["id"],
                                         _only_body(request, "text").get("text"),
                                         actor=request.principal)
    return 201, note_view(note)


def edit_note(app: Any, request: Any) -> Any:
    _only_query(request)
    note = app.service("cases").edit_note(
        request.params["id"], request.params["note_id"],
        _only_body(request, "text").get("text"), actor=request.principal)
    return note_view(note)


def delete_note(app: Any, request: Any) -> Any:
    _only_query(request)
    app.service("cases").delete_note(request.params["id"], request.params["note_id"],
                                     actor=request.principal)
    return _deleted(request.params["note_id"])


def add_task(app: Any, request: Any) -> Any:
    _only_query(request)
    task = app.service("cases").add_task(request.params["id"],
                                         _only_body(request, *_TASK_FIELDS),
                                         actor=request.principal)
    return 201, task_view(task)


def update_task(app: Any, request: Any) -> Any:
    _only_query(request)
    task = app.service("cases").update_task(
        request.params["id"], request.params["task_id"], _only_body(request, *_TASK_FIELDS),
        actor=request.principal)
    return task_view(task)


def delete_task(app: Any, request: Any) -> Any:
    _only_query(request)
    app.service("cases").delete_task(request.params["id"], request.params["task_id"],
                                     actor=request.principal)
    return _deleted(request.params["task_id"])


def _event_pin(app: Any, request: Any, body: Any) -> Any:
    """`(pin, stored)`: a pin as the case manager takes it, with its kind worked out
    when the body does not name it, and for an event what the server itself read of it.

    For an event the pin is the event itself and where it came from: a pin that names
    only `event_id` gets the event looked up as the caller. `stored` is None unless the
    server read the event from an index as the caller (`Visibility.read_from`): by its
    id, or, for an event that was sent in, by finding the same event under its id. A
    copy that cannot be found is pinned as it was sent, and a reader with a limited
    data scope will not see the case. From a caller with a limited data scope it is
    refused: the case would be gone for them too."""
    if not isinstance(body, dict):
        return body, None
    body = dict(body, kind=pin_kind(body))
    if body["kind"] != "event":
        return body, None
    pin = {key: value for key, value in body.items() if key not in ("event_id", "index")}
    origin = dict(body["origin"]) if isinstance(body.get("origin"), dict) else {}
    event_id, index = body.get("event_id"), body.get("index")
    if index is not None:
        if not isinstance(index, str) or not _INDEX.match(index):
            raise ApiError.bad_request("`index` is not an index name.", field="index")
        origin.setdefault("index", index)
    if event_id is not None:
        if not isinstance(event_id, str) or not event_id or len(event_id) > 512:
            raise ApiError.bad_request("`event_id` must be the `_id` of an event.",
                                       field="event_id")
        origin.setdefault("event_id", event_id)
    sent = pin.get("event") if isinstance(pin.get("event"), dict) else None
    view, found, looked_in = _view(request), [], index
    if sent is None and event_id is not None:
        found = _stored_events(app, request, event_id, index, limit=1)
        if not found:
            raise ApiError.bad_request(
                "No event with that id was found%s. It may be past its retention, or "
                "outside what your role may read. Send the event itself under `event` to "
                "pin it anyway." % (" in the index %s" % index if index else ""),
                field="event_id")
    elif sent is not None:
        claimed = [name for name in (index, origin.get("index"), sent.get("_index"))
                   if isinstance(name, str) and _INDEX.match(name)]
        looked_in = claimed[0] if claimed else None
        same = canonical_json({key: value for key, value in sent.items() if key != "_all"})
        try:
            found = _stored_events(app, request,
                                   sent.get("_id") if event_id is None else event_id, looked_in)
        except QueryError:
            found = []                  # an index that is not there holds no such event
        except ApiError as error:
            if error.status >= 500:
                raise
            found = []                  # a search that is refused found nothing
        found = [event for event in found if canonical_json(event) == same]
    stored = None
    if found:
        # The copy that is kept is the one the server read, not the one that was sent:
        # they are the same but for `_all`, which is not compared.
        pin["event"] = found[0]
        real = found[0].get("_index")
        stored = view.read_from(real if isinstance(real, str) and real else looked_in)
    if stored is None and not view.unrestricted and (sent is not None or found):
        raise ApiError.bad_request(
            "This event cannot be checked against an index: no event with its `_id` that "
            "is the same was found in an index your role reads. With a role that limits "
            "indexes, rows or fields, pin an event by `event_id` and `index`.",
            field="event")
    if origin:
        pin["origin"] = origin
    return pin, stored


def _stored_events(app: Any, request: Any, event_id: Any, index: Any, **limit: int) -> Any:
    """The stored events with this `_id` (in this index), read as the caller and without
    `_all`: one with `limit=1`, else as many as one search returns. There is none for
    something that is not an id."""
    if not isinstance(event_id, str) or not event_id or len(event_id) > 512:
        return []
    text = "_id=%s" % quote(event_id)
    if index is not None:
        text = "_index=%s %s" % (index, text)
    result = app.query(request, text, source=getattr(request, "source", "api"), **limit)
    return [{key: value for key, value in event.items() if key != "_all"}
            for event in getattr(result, "events", None) or [] if isinstance(event, dict)]


def _saved_query(app: Any, request: Any, saved_id: str) -> Any:
    """The saved query a pin names, as the caller may see it. One they may not see is
    answered as the saved-query routes answer it: as if there were none."""
    found = saved_query_for(app, request, saved_id)
    if found is None:
        raise ApiError.not_found("saved query")
    return found


def add_pin(app: Any, request: Any) -> Any:
    _only_query(request)
    body, stored = _event_pin(app, request, _only_body(request, *_PIN_FIELDS))
    pin = app.service("cases").add_pin(
        request.params["id"], body, actor=request.principal,
        saved_query=lambda saved_id: _saved_query(app, request, saved_id), stored=stored)
    return 201, pin_view(pin)


def delete_pin(app: Any, request: Any) -> Any:
    _only_query(request)
    app.service("cases").delete_pin(request.params["id"], request.params["pin_id"],
                                    actor=request.principal)
    return _deleted(request.params["pin_id"])


def get_timeline(app: Any, request: Any) -> Any:
    _only_query(request)
    cases = app.service("cases")
    _guard(app, request)
    return {"items": cases.timeline(cases.get(request.params["id"]),
                                    hidden=hidden_pins(app, request)), "next": None}


def export_case(app: Any, request: Any) -> Any:
    _only_query(request, "format", "download")
    case_id = request.params["id"]
    kind = (request.str_query("format", "markdown") or "").lower()
    if kind not in ("markdown", "md", "json"):
        raise ApiError.bad_request("`format` must be markdown or json.", field="format")
    _guard(app, request)
    view = _page(app, request, case_id)
    safe = "".join(ch for ch in case_id if ch.isalnum() or ch in "._-") or "case"
    if kind == "json":
        text, content_type, name = export_json(view), "application/json", safe + ".json"
    else:
        kind = "markdown"
        text, content_type, name = (export_markdown(view), "text/markdown; charset=utf-8",
                                    safe + ".md")
    if request.bool_query("download"):
        return Response(200, text.encode("utf-8", "backslashreplace"), content_type,
                        [("Content-Disposition", 'attachment; filename="%s"' % name)])
    return {"format": kind, "filename": name, "content": text}


def merge_case(app: Any, request: Any) -> Any:
    _only_query(request)
    body = _only_body(request, "source", "source_id")
    cases = app.service("cases")
    source = body.get("source") or body.get("source_id")
    if not _guard(app, request).as_stored and isinstance(source, str):
        _guard(app, request, source)
    record = cases.merge(request.params["id"], source, actor=request.principal)
    return _shown(app, request, record)
