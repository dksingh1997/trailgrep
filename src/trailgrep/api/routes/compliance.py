"""Compliance evidence packs.

    GET  /v1/compliance/packs                   the packs, with any whose file is wrong
    GET  /v1/compliance/packs/{id}              one pack: controls and their evidence items
    GET  /v1/compliance/packs/{id}/evidence     build the evidence for a period
    POST /v1/compliance/packs/{id}/evidence     the same, with the options in a JSON body
    POST /v1/compliance/packs/{id}/install      create a scheduled report from the pack

Reading packs and building evidence need `dashboards:read`; installing needs
`dashboards:write`, because it creates a report. Evidence is collected as the caller:
log queries run inside the caller's data scope, and each item taken from the product
itself needs its own permission (`indexes:read`, `users:read`, `audit:read`,
`rules:read`, `alerts:read`, `cases:read`). An item the caller may not read comes back
as `not_collected` with the permission it needs; it is never filled in from someone
else's access.

Options of `evidence`, as query parameters or body keys:

    start, end     RFC 3339 or relative (`-30d`, `now`). Default: the last 30 days.
    format         `json` (default) or `html`, a self-contained file.
    controls       only these control ids: a comma-separated list, or a JSON list.

The answer is evidence to support an audit. It never says that a control is met. The
list of packs, each pack and each evidence answer carry `statement`, the sentence that
says so (not an audit opinion, not a certification), for a page to show as it came.

A pack file that is wrong does not break the list: it is listed with `status: "invalid"`
and the `reason`, and `GET .../packs/{id}` shows the same. Building evidence from it or
installing it answers 409 `invalid_pack` with that reason. A query parameter or a body
field that a route does not read is a 400 that names it and lists what is accepted.
"""

from typing import Any, Dict, List, Optional

from trailgrep.api import ApiError, Response


def register(router: Any) -> None:
    read, write = "dashboards:read", "dashboards:write"
    router.get("/v1/compliance/packs", list_packs, permission=read)
    router.get("/v1/compliance/packs/{id}", get_pack, permission=read)
    router.get("/v1/compliance/packs/{id}/evidence", build_evidence, permission=read,
               audit="compliance.evidence")
    router.post("/v1/compliance/packs/{id}/evidence", build_evidence, permission=read,
                audit="compliance.evidence")
    router.post("/v1/compliance/packs/{id}/install", install_pack, permission=write,
                audit="compliance.install")


def _service(app: Any) -> Any:
    """The compliance service. It keeps no state, so when the server did not register
    one, a fresh one does the same job."""
    found = app.services.get("compliance")
    if found is None:
        from trailgrep.compliance.service import create
        found = create(app)
    return found


def _only_query(request: Any, *accepted: str) -> None:
    """Refuse a query parameter this route does not read. A misspelled option that is
    quietly ignored gives the wrong evidence and says nothing."""
    for name in request.query:
        if name not in accepted:
            raise ApiError.bad_request(
                "%s is not a query parameter of this route; it accepts: %s."
                % (name, ", ".join(accepted) or "none"), field=name, accepted=list(accepted))


def _only_body(request: Any, *accepted: str) -> Dict[str, Any]:
    """The JSON body, which may be absent, with every key one this route reads."""
    body = request.json_object(required=False) or {}
    for name in body:
        if name not in accepted:
            raise ApiError.bad_request(
                "%s is not a field of this request; it accepts: %s."
                % (name, ", ".join(accepted) or "no fields"), field=str(name),
                accepted=list(accepted))
    return body


def list_packs(app: Any, request: Any) -> Any:
    """List the packs. A pack whose file is wrong is listed with `status: "invalid"` and
    the `reason`; `invalid` counts them."""
    _only_query(request)
    service = _service(app)
    items = service.packs()
    return {"items": items, "total": len(items), "next": None,
            "invalid": sum(1 for item in items if item["status"] == "invalid"),
            "statement": service.statement()}


def get_pack(app: Any, request: Any) -> Any:
    _only_query(request)
    return _service(app).pack(request.params["id"])


def _controls(value: Any) -> Optional[List[str]]:
    if value is None or value == "" or value == []:
        return None
    if isinstance(value, str):
        value = [part.strip() for part in value.split(",")]
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ApiError.bad_request("`controls` must be a list of control ids.",
                                   field="controls")
    return [item for item in value if item] or None


_EVIDENCE_QUERY = ("start", "end", "format", "controls")
_EVIDENCE_BODY = ("start", "end", "range", "format", "controls")


def build_evidence(app: Any, request: Any) -> Any:
    _only_query(request, *_EVIDENCE_QUERY)
    body = _only_body(request, *_EVIDENCE_BODY) if request.method == "POST" else {}
    for name in _EVIDENCE_QUERY:
        # one option given twice with two values: say so instead of picking one
        asked = request.str_query(name)
        if name in body and asked is not None and body[name] != asked \
                and not (name == "controls" and _controls(body[name]) == _controls(asked)):
            raise ApiError.bad_request("%s is given in the query string and in the body "
                                       "with different values; send it once." % name,
                                       field=name)

    def pick(name: str) -> Any:
        return body[name] if name in body else request.str_query(name)

    period = body.get("range")  # type: Any
    if period is not None and (pick("start") or pick("end")):
        raise ApiError.bad_request("Send the period as range, or as start and end, not "
                                   "both.", field="range")
    if period is None and (pick("start") or pick("end")):
        period = {"start": pick("start") or "-30d", "end": pick("end") or "now"}
    fmt = pick("format") or "json"
    if fmt not in ("json", "html"):
        raise ApiError.bad_request("format must be json or html.", field="format")
    service = _service(app)
    evidence = service.evidence(request, request.params["id"], period,
                                _controls(pick("controls")))
    if fmt == "json":
        return evidence
    name, content_type, data = service.export(evidence, "html")
    # Sent as a file, never as a page of this site: evidence holds text from logs.
    return Response(200, data, content_type, [
        ("Content-Disposition", 'attachment; filename="%s"' % name),
        ("X-Content-Type-Options", "nosniff"),
        ("Content-Security-Policy", "sandbox; default-src 'none'; style-src 'unsafe-inline'"),
        ("Cache-Control", "private, no-store")])


def install_pack(app: Any, request: Any) -> Any:
    _only_query(request)
    body = request.json_object(required=False)  # type: Dict[str, Any]
    record = _service(app).install(request, request.params["id"], body)
    reports = app.service("reports")
    return Response.created(reports.view(record), "/v1/reports/%s" % record.id)
