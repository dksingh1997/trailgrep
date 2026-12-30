"""Entity search, pages, timelines, notes and the watchlist.

    GET    /v1/entities?kind=&q=&watched=&start=&end=&limit=&sort=&cursor=&min_risk=
                                                     the entity list, or the watchlist
    GET    /v1/entities/resolve?q=                   what kind of entity is this text
    GET    /v1/entities/{kind}/{value}?start=&end=   the entity page
    GET    /v1/entities/{kind}/{value}/timeline      its events, newest first, paged
    PATCH  /v1/entities/{kind}/{value}               set tags and the watchlist flag
    POST   /v1/entities/{kind}/{value}/notes         add an analyst note
    DELETE /v1/entities/{kind}/{value}/notes/{note_id}

Reading needs `entities:read`. The permission catalogue has no `entities:write`; it
gives notes on entities to `cases:write` (and reading them to `cases:read`), so writes
ask for `cases:write`, and a caller without `cases:read` gets the page without notes,
tags, the watch flag and related cases. Related alerts need `alerts:read`.

The list is ranked by the engine, not from a sample: one aggregation per field that
holds an entity, over the whole time range (the last seven days unless `start` and `end`
say otherwise), merged by entity (`trailgrep.entities.listing`). `q` is one or more words:
a value is listed when it holds those words one after the other, the last one as the
beginning of a word (`198.51` finds `198.51.100.7`, `ali` finds `alice`; the middle or
the end of a word, `lic`, finds nothing). `sort` is `events` (the
default), `alerts` or `risk`; `next` is the `cursor` of the following page. `partial` is
true only when something was cut short, and `capped` lists what: `{"what", "kind",
"field", "limit"}`, where `what` is `values` (a field holds more distinct values than
the engine lists), `field` (a field could not be aggregated), `alerts_7d`, `risk`,
`min_risk` or `events`. A field the caller's role masks is not read, and a kind whose fields are all
masked is not listed. `queries` says how many queries the list ran and how many requests
the engine got. The watchlist says `partial`, `capped` (`alerts_7d`, `risk`) and `notes`
in the same way when its alert figures were made from a part of the alerts; a watchlist
that is whole carries none of the three.

Every row of the list and of the watchlist, and the page, carry `risk`: `{"score":
0-100, "level": "none|low|medium|high|critical", "reasons": [{"what", "points", "text",
...}], "alerts", "window", "partial"}`, where the `points` of the reasons add up to the
score (`trailgrep.entities.risk` has the formula; the weights are the setting
`entity_risk`). It is made of the alerts the caller may see, so it is `null` without
`alerts:read`, and two callers with different data scopes can see two scores for one
entity. `sort=risk` and `min_risk` (a whole number from 0 to 100; the rows with at least
that score) need `alerts:read`. With `sort=risk`, or a `min_risk` above 0, the list holds
the entities that can score above zero and no others: those named by an alert of the
risk window, and the watched ones. The risk order (score, then number of alerts, then
kind and value) is known before any event is read, so events are read for the entities
of the page only.

Every query runs through `app.query` as the caller, so the caller's data scope applies.

The list, the page and the timeline each run several queries that nobody typed. They are
not written to the audit log one by one. Each call leaves one audit event instead:
`entity.list`, `entity.view` or `entity.timeline`, with what was asked for (kind, value
or search text, order, time range) and what it cost (`queries`, `engine_requests`,
`events_scanned`). A query the caller's data scope refuses is still recorded as
`access.denied`.
The shapes are the ones in `web/mock/GET_v1_entities*.json`; a note comes back as
`{"id", "at", "author", "text"}` and removing one as `{"deleted": true, "id": ...}`.

A query parameter or a body field that a route does not know is refused: 400
`invalid_request` with the name in `field` and the names the route takes in `accepted`.
A misspelt parameter that was silently ignored used to look like an answer.
`start` and `end` take the forms of the query API (`trailgrep.queryapi.timerange`).
"""

import inspect
import threading
from typing import Any, Callable, Dict, Optional

from trailgrep.api import ApiError, Response
from trailgrep.entities import KINDS, resolve
from trailgrep.entities.manager import note_view
from trailgrep.entities.quoting import check_kind, check_value


def register(router: Any) -> None:
    # The three reads name their audit action for the reference; the handlers write
    # the event themselves (`_audited`), because a read is not recorded automatically.
    router.get("/v1/entities", search_entities, permission="entities:read",
               audit="entity.list")
    router.get("/v1/entities/resolve", resolve_entity, permission="entities:read")
    router.get("/v1/entities/{kind}/{value}", get_entity, permission="entities:read",
               audit="entity.view")
    router.get("/v1/entities/{kind}/{value}/timeline", get_entity_timeline,
               permission="entities:read", audit="entity.timeline")
    router.patch("/v1/entities/{kind}/{value}", update_entity, permission="cases:write",
                 audit="entity.update")
    router.post("/v1/entities/{kind}/{value}/notes", add_entity_note,
                permission="cases:write", audit="entity.add_note")
    router.delete("/v1/entities/{kind}/{value}/notes/{note_id}", delete_entity_note,
                  permission="cases:write", audit="entity.delete_note")


def _only_query(request: Any, *accepted: str) -> None:
    """Refuse a query parameter the route does not take, naming it and the ones it does."""
    for name in request.query:
        if name not in accepted:
            raise ApiError.bad_request(
                "%s is not a query parameter of this route; it accepts: %s."
                % (name, ", ".join(accepted) or "none"), field=name, accepted=list(accepted))


def _only_body(request: Any, *accepted: str) -> Dict[str, Any]:
    """The JSON object of the body, after refusing a field the route does not take."""
    body = request.json_object(required=False) or {}
    for name in body:
        if name not in accepted:
            raise ApiError.bad_request(
                "%s is not a field of this request; it accepts: %s."
                % (name, ", ".join(accepted) or "no fields"), field=str(name),
                accepted=list(accepted))
    return body


class _Reads(object):
    """`app.query` bound to one request: the only way this module reads events.

    These are the reads a page makes for itself, not queries a person ran, so they are
    not recorded one by one (`record=False` where the app's `query` takes it): one list
    call used to leave twenty-two `query.run` audit events. They still run as the
    caller, a refusal is still recorded, and what they cost is added up here for the one
    audit event the handler writes (`_audited`). It is called from several threads.
    """

    def __init__(self, app: Any, request: Any):
        self.app = app
        self.request = request
        self.queries = 0
        self.engine_requests = 0
        self.events_scanned = 0
        self._lock = threading.Lock()
        try:
            self._quiet = "record" in inspect.signature(app.query).parameters
        except (TypeError, ValueError):     # not a plain function: record as before
            self._quiet = False

    def __call__(self, text: str, start: Optional[int], end: Optional[int], limit: int,
                 max_scan: Optional[int] = None) -> Any:
        more = {"record": False} if self._quiet else {}
        result = self.app.query(self.request, text, start=start, end=end, limit=limit,
                                max_scan=max_scan,
                                source=getattr(self.request, "source", "api"), **more)
        meta = getattr(result, "meta", None) or {}
        with self._lock:
            self.queries += 1
            self.engine_requests += _whole(meta.get("engine_queries"))
            self.events_scanned += _whole(meta.get("scanned"))
        return result


def _whole(value: Any) -> int:
    return int(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else 0


def _run(app: Any, request: Any) -> _Reads:
    return _Reads(app, request)


def _audited(app: Any, request: Any, action: str, target: Any, detail: Dict[str, Any],
             reads: _Reads) -> None:
    """One audit event for one list call or page view, with what it read."""
    audit = getattr(app, "audit", None)
    if not callable(audit):
        return
    shown = {key: value for key, value in detail.items() if value is not None}
    shown.update(queries=reads.queries, engine_requests=reads.engine_requests,
                 events_scanned=reads.events_scanned)
    audit(request, action, target, shown)


def _target(kind: str, value: str) -> Dict[str, Any]:
    return {"kind": "entities", "id": "%s:%s" % (kind, value)}


def _hidden(request: Any) -> Optional[Callable[[str], bool]]:
    """Says whether the caller's role masks a field. A query that names a masked field
    is refused whole, so entity queries leave such fields out."""
    scope = getattr(request.access, "scope", None)
    if scope is None:
        return None
    try:
        globs = list(scope.masked_fields)
    except Exception:  # noqa: BLE001 - an unreadable scope means nothing extra to hide
        return None
    if not globs:
        return None
    from trailgrep.auth.globs import field_masked_by
    return lambda field: field_masked_by(globs, field)


def _view(request: Any) -> Any:
    """The caller's data scope as it applies to stored alerts and cases."""
    from trailgrep.server.visibility import Visibility
    return Visibility.of(request)


def _entity(request: Any) -> Any:
    return check_kind(request.params["kind"]), check_value(request.params["value"])


def search_entities(app: Any, request: Any) -> Any:
    """List the entities of a time range, most active first, or the watchlist. `q` is
    one or more words: a value is listed when it holds them one after the other, and the
    last word may be the beginning of a word (`ali` finds `alice`; `lic` does not).
    `sort` is `events`, `alerts` or `risk`, and `min_risk` (0 to 100) keeps the rows
    with at least that risk score; both risk options need `alerts:read`. The watchlist
    (`watched=true`) reads no event: its rows have `events` and `events_7d` null, no
    sources and no first or last seen time, and the page of an entity gives them. When
    its alert figures were made from a part of the alerts it says `partial`, `capped`
    and `notes` as the list does.

    One call leaves one `entity.list` audit event, whatever number of queries it ran.
    """
    _only_query(request, "kind", "q", "watched", "start", "end", "limit", "sort", "cursor",
                "min_risk")
    service = app.service("entities")
    kind = request.str_query("kind")
    if kind is not None:
        check_kind(kind)
    may_read_notes = request.access.allowed("cases:read")
    may_read_alerts = request.access.allowed("alerts:read")
    if request.bool_query("watched"):
        if not may_read_notes:
            raise ApiError.forbidden("The watchlist is kept with entity notes. Your role "
                                     "needs the permission cases:read to see it.",
                                     needs=["cases:read"])
        return service.watchlist_page(kind, with_alerts=may_read_alerts, view=_view(request))
    min_risk = request.int_query("min_risk", 0, minimum=0, maximum=100)
    if not may_read_alerts and (min_risk or request.str_query("sort") == "risk"):
        raise ApiError.forbidden("The risk score is made of alerts. Your role needs the "
                                 "permission alerts:read to sort or filter by it.",
                                 needs=["alerts:read"])
    reads = _run(app, request)
    text = request.str_query("q", "")
    found = service.search(
        reads, kind=kind, q=text,
        start=request.str_query("start"), end=request.str_query("end"),
        limit=request.int_query("limit", 50, minimum=1, maximum=500),
        hidden=_hidden(request), with_stored=may_read_notes,
        with_alerts=may_read_alerts, view=_view(request),
        sort=request.str_query("sort"), cursor=request.str_query("cursor"),
        min_risk=min_risk)
    window = found.get("window") or {}
    _audited(app, request, "entity.list", None, {
        "kind": kind, "q": text or None, "sort": found.get("sort"),
        "min_risk": min_risk or None,
        "start": window.get("start"), "end": window.get("end"),
        "paged": request.str_query("cursor") is not None,
        "items": len(found.get("items") or []), "total": found.get("total"),
        "partial": bool(found.get("partial"))}, reads)
    return found


def resolve_entity(app: Any, request: Any) -> Any:
    """`q` is the text to classify; `value` is another name for it."""
    _only_query(request, "q", "value")
    text = request.str_query("q")
    other = request.str_query("value")
    if text is not None and other is not None and text != other:
        raise ApiError.bad_request("`q` and `value` are two names for the same text and "
                                   "they differ; send one of them.", field="value",
                                   accepted=["q", "value"])
    if text is None:
        text = other if other is not None else ""
    if len(text) > 4096:
        raise ApiError.bad_request("`q` may be at most 4,096 characters.", field="q")
    candidates = [{"kind": item.kind, "value": item.value, "reason": item.reason}
                  for item in resolve(text)]
    best = candidates[0] if candidates else None
    return {"q": text, "kind": best["kind"] if best else None,
            "value": best["value"] if best else None,
            "candidates": candidates, "kinds": list(KINDS)}


def get_entity(app: Any, request: Any) -> Any:
    _only_query(request, "start", "end")
    kind, value = _entity(request)
    reads = _run(app, request)
    page = app.service("entities").summary(
        reads, kind, value, start=request.str_query("start"),
        end=request.str_query("end"), hidden=_hidden(request),
        with_cases=request.access.allowed("cases:read"),
        with_alerts=request.access.allowed("alerts:read"), view=_view(request))
    window = page.get("window") or {}
    _audited(app, request, "entity.view", _target(kind, value), {
        "kind": kind, "value": value, "start": window.get("start"),
        "end": window.get("end"), "events": page.get("events"),
        "partial": bool(page.get("partial"))}, reads)
    return page


def get_entity_timeline(app: Any, request: Any) -> Any:
    _only_query(request, "start", "end", "limit", "cursor")
    kind, value = _entity(request)
    reads = _run(app, request)
    page = app.service("entities").timeline(
        reads, kind, value, start=request.str_query("start"),
        end=request.str_query("end"),
        limit=request.int_query("limit", 50, minimum=1, maximum=500),
        cursor=request.str_query("cursor"), hidden=_hidden(request))
    window = page.get("window") or {}
    _audited(app, request, "entity.timeline", _target(kind, value), {
        "kind": kind, "value": value, "start": window.get("start"),
        "end": window.get("end"), "paged": request.str_query("cursor") is not None,
        "items": len(page.get("items") or []), "partial": bool(page.get("partial"))},
        reads)
    return page


def update_entity(app: Any, request: Any) -> Any:
    _only_query(request)
    kind, value = _entity(request)
    request.json_object()                       # a body is required here
    stored = app.service("entities").update(kind, value, _only_body(request, "tags", "watched"),
                                            actor=request.principal)
    return dict(stored, kind=kind, value=value)


def add_entity_note(app: Any, request: Any) -> Any:
    _only_query(request)
    kind, value = _entity(request)
    request.json_object()
    body = _only_body(request, "text")
    principal = request.principal
    author = getattr(principal, "username", None) or getattr(principal, "id", None)
    note = app.service("entities").add_note(kind, value, body.get("text"),
                                            actor=principal, author=author)
    return Response.created(note_view(note))


def delete_entity_note(app: Any, request: Any) -> Any:
    _only_query(request)
    kind, value = _entity(request)
    note_id = request.params["note_id"]
    app.service("entities").delete_note(kind, value, note_id, actor=request.principal)
    return {"deleted": True, "id": note_id}
