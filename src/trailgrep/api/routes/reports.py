"""Scheduled reports: stored reports, running them, and the output of their runs.

    GET    /v1/reports                               list (q, enabled, limit, offset)
    POST   /v1/reports                               create
    POST   /v1/reports/preview                       run a report that is not saved
    GET    /v1/reports/{id}                          one report in full
    PUT    /v1/reports/{id}                          replace
    PATCH  /v1/reports/{id}                          change only the keys sent
    DELETE /v1/reports/{id}                          also removes its kept runs
    POST   /v1/reports/{id}/run                      run now as the caller; the body may
                                                     hold `range` (a period for this run
                                                     only) and `deliver` (false keeps the
                                                     output and sends nothing)
    POST   /v1/reports/{id}/take-ownership           run the schedule as the caller from now on
    GET    /v1/reports/{id}/runs                     the kept runs, newest first
    GET    /v1/reports/{id}/runs/{run_id}            one run
    GET    /v1/reports/{id}/runs/{run_id}/download   its output (?file=<name> for one file)

Reading needs `dashboards:read`; everything that changes or runs a report needs
`dashboards:write`. Preview also needs `query:run`, because it runs whatever queries the
caller sends. A scheduled run uses the owner's access, so only the owner can change a
report; anyone else with `dashboards:write` takes ownership first.

The output of a kept run holds what one account's data scope let through. A caller whose
own data scope is limited may download it only when their scope is the same one; every
run says so in `readable`. A caller who may not read the output is told that the run
exists, when it ran and how it ended, and nothing that was made from its data: no count,
no title of a section or a panel, no reason of a failure, no file name (`withheld` lists
the fields left out). Running a report also needs `query:run`.

A report holds a dashboard only when its owner may see that dashboard: saving one that
names a dashboard the caller may not see is a 400, a run leaves out a dashboard that the
account it runs as may no longer see (the run lists it under `skipped` with the reason),
and a run that holds a dashboard is `readable` only for callers who may see it.

`run` waits for the report and answers with the finished run. Its `status` is
`succeeded` (kept for download), `delivered` (also sent) or `failed`, with `error`
saying why.

A status is not the whole answer. A run that is `succeeded` or `delivered` can hold
less than its report asks for: parts that kept their limit of rows (`cut`) and parts
that were left out (`skipped`). Every answer that carries a status carries `complete`
beside it: a run, the list of runs, and a report (`last_complete`, with `last_cut`,
`last_incomplete` and `last_skipped`). A download says it in its headers, because the
file may be all a caller keeps. A caller who may not read the output of a report's last
run gets a report without these four: they are made from that run's data.

Nothing a caller sends is dropped without a word: a query parameter or a body field a
route does not read is a 400 that names it and lists what the route accepts.
"""

from typing import Any, Dict, Optional

from trailgrep.api import ApiError, Response


def register(router: Any) -> None:
    read, write = "dashboards:read", "dashboards:write"
    router.get("/v1/reports", list_reports, permission=read)
    router.post("/v1/reports", create_report, permission=write, audit="report.create")
    router.post("/v1/reports/preview", preview_report, permission=write)
    router.get("/v1/reports/{id}", get_report, permission=read)
    router.put("/v1/reports/{id}", replace_report, permission=write, audit="report.update")
    router.patch("/v1/reports/{id}", patch_report, permission=write, audit="report.update")
    router.delete("/v1/reports/{id}", delete_report, permission=write, audit="report.delete")
    router.post("/v1/reports/{id}/run", run_report, permission=write)
    router.post("/v1/reports/{id}/take-ownership", take_ownership, permission=write,
                audit="report.take_ownership")
    router.get("/v1/reports/{id}/runs", list_runs, permission=read)
    router.get("/v1/reports/{id}/runs/{run_id}", get_run, permission=read)
    router.get("/v1/reports/{id}/runs/{run_id}/download", download_run, permission=read,
               audit="report.download")


def _only_query(request: Any, *accepted: str) -> None:
    """Refuse a query parameter this route does not read. A misspelled filter that is
    quietly ignored returns the wrong list and says nothing."""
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


def _version(body: Dict[str, Any]) -> Optional[int]:
    version = body.get("version")
    if version is not None and (isinstance(version, bool) or not isinstance(version, int)):
        raise ApiError.bad_request("`version` must be a whole number.", field="version")
    return version


def _page(request: Any) -> Any:
    limit = request.int_query("limit", 50, minimum=1, maximum=500)
    offset = request.int_query("offset", None, minimum=0)
    if offset is None:
        offset = request.int_query("cursor", 0, minimum=0)
    return limit, offset


def _listing(items: Any, total: int, offset: int) -> Dict[str, Any]:
    following = offset + len(items)
    return {"items": items, "total": total,
            "next": str(following) if following < total else None}


def list_reports(app: Any, request: Any) -> Any:
    _only_query(request, "q", "enabled", "limit", "offset", "cursor")
    limit, offset = _page(request)
    enabled = request.bool_query("enabled") if request.str_query("enabled") else None
    service = app.service("reports")
    records, total = service.list(q=request.str_query("q", ""), enabled=enabled,
                                  limit=limit, offset=offset)
    return _listing([service.brief(record, request) for record in records], total, offset)


def create_report(app: Any, request: Any) -> Any:
    _only_query(request)
    service = app.service("reports")
    record = service.create(request.json_object(), actor=request.principal)
    return Response.created(service.view(record, request), "/v1/reports/%s" % record.id)


def get_report(app: Any, request: Any) -> Any:
    _only_query(request)
    service = app.service("reports")
    return service.view(service.get(request.params["id"]), request)


def _update(app: Any, request: Any, partial: bool) -> Any:
    _only_query(request)
    body = request.json_object()
    service = app.service("reports")
    record = service.update(request.params["id"], body, actor=request.principal,
                            version=_version(body), partial=partial)
    return service.view(record, request)


def replace_report(app: Any, request: Any) -> Any:
    return _update(app, request, False)


def patch_report(app: Any, request: Any) -> Any:
    return _update(app, request, True)


def delete_report(app: Any, request: Any) -> Any:
    _only_query(request)
    _only_body(request)
    ident = request.params["id"]
    app.service("reports").delete(ident, actor=request.principal)
    return {"deleted": True, "id": ident}


def take_ownership(app: Any, request: Any) -> Any:
    _only_query(request)
    _only_body(request)
    service = app.service("reports")
    return service.view(service.take_ownership(request.params["id"], request.principal),
                        request)


#: On a download: the status of the run the file is of, whether that run holds all of
#: what its report asks for (`true`, `false`, or `unknown` for a run recorded before
#: runs said so), and `true` when a part of it was made from part of the events.
STATUS_HEADER, COMPLETE_HEADER = "X-Trailgrep-Run-Status", "X-Trailgrep-Complete"
PARTIAL_HEADER = "X-Trailgrep-Partial"

NOT_READABLE = ("This run was made with %s's access to data, which is not the same as "
                "yours, so its output is not shown to you. Run the report yourself "
                "(POST /v1/reports/%s/run) to get it with your own access.")
NOT_SHARED = ("This run holds a dashboard that is not shared with you, so its output is "
              "not shown to you. Run the report yourself (POST /v1/reports/%s/run): a "
              "dashboard you may not see is then left out.")


def _why_not(run: Dict[str, Any], rule: str) -> str:
    if rule == "dashboard":
        return NOT_SHARED % run["report_id"]
    return NOT_READABLE % (run.get("ran_as") or "another account", run["report_id"])


#: What every caller with `dashboards:read` is told of a run: that it exists, what started
#: it, when, as which account and how it ended. None of it is made from the data the run
#: read. Everything else on a run record is: counts of rows and events, the titles of
#: sections and panels, the notes of queries, the names and sizes of files.
_WITHOUT_OUTPUT = ("id", "report_id", "report_name", "trigger", "scheduled_for",
                   "started_at", "finished_at", "status", "ran_as", "format", "period",
                   "range")
#: Kept for the server's own decisions and sent to nobody.
_NEVER_SENT = ("scope", "dashboards", "slot")


def _run_view(app: Any, request: Any, run: Dict[str, Any]) -> Dict[str, Any]:
    """A run as the caller sees it. This is the one place a run record is made ready to
    be sent, and `ReportService.not_readable` is the one place that decides whether the
    caller may read the run's output.

    A caller who may gets the record and `download`. A caller who may not gets what
    `_WITHOUT_OUTPUT` lists, `readable: false`, the reason, and under `withheld` the
    names of the fields that were left out: how many rows a part kept of how many, which
    part failed and why, what was skipped and the files are all made from data that was
    read with another account's access, or from a dashboard that is not shared with
    them. The name of the scope a run was made with and how its dashboards were shared
    are sent to nobody."""
    rule = app.service("reports").not_readable(request, run)
    if rule is not None:
        out = {key: run.get(key) for key in _WITHOUT_OUTPUT}
        out.update({"run_id": run["id"], "readable": False, "download": None,
                    "not_readable_reason": _why_not(run, rule),
                    "withheld": sorted(key for key in run if key not in _WITHOUT_OUTPUT
                                       and key not in _NEVER_SENT)})
        return out
    out = {key: value for key, value in run.items() if key not in _NEVER_SENT}
    out["skipped"] = list(run.get("skipped") or [])
    # A run recorded before runs said this has none of the three: whether it is
    # complete is then not known, which is not the same as true.
    out["complete"] = run["complete"] if isinstance(run.get("complete"), bool) else None
    out["cut"] = list(run.get("cut") or [])
    out["incomplete"] = list(run.get("incomplete") or [])
    # When a scheduled run that failed is made again; a run recorded before runs said
    # this has no such time.
    out.setdefault("next_try", None)
    out["run_id"] = run["id"]
    out["readable"] = True
    out["download"] = "/v1/reports/%s/runs/%s/download" % (run["report_id"], run["id"]) \
        if run.get("files") else None
    return out


def _needs_query(request: Any, what: str) -> None:
    if not request.access.allowed("query:run"):
        raise ApiError.forbidden("%s runs its queries with your access, which needs the "
                                 "permission query:run." % what, needs=["query:run"])


def run_report(app: Any, request: Any) -> Any:
    """Run the report now as the caller. The service writes the audit event.

    The body may hold `range`, a period for this run only in the forms a report's own
    `range` takes, and `deliver`; `?deliver=false` does the same as `"deliver": false`."""
    _only_query(request, "deliver")
    body = _only_body(request, "range", "deliver")
    _needs_query(request, "Running a report")
    send = request.bool_query("deliver", True)
    if body.get("deliver") is not None:
        if not isinstance(body["deliver"], bool):
            raise ApiError.bad_request("deliver must be true or false.", field="deliver")
        if "deliver" in request.query and body["deliver"] != send:
            raise ApiError.bad_request("deliver is %s in the query string and %s in the "
                                       "body; send it once." % (
                                           str(send).lower(), str(body["deliver"]).lower()),
                                       field="deliver")
        send = body["deliver"]
    if "range" in body and body["range"] is None:
        raise ApiError.bad_request("range must be an object with start and end; leave it "
                                   "out to run the report's own period.", field="range")
    run = app.service("reports").run_now(request, request.params["id"], send=send,
                                         period=body.get("range"))
    return _run_view(app, request, run)


def preview_report(app: Any, request: Any) -> Any:
    _only_query(request)
    _needs_query(request, "Previewing a report")
    body = request.json_object()
    report = body
    if "report" in body:
        # the wrapped form: {"report": {...}} and nothing beside it
        _only_body(request, "report")
        report = body["report"]
        if not isinstance(report, dict):
            raise ApiError.bad_request("report must be a report object.", field="report")
    return app.service("reports").preview(request, report)


def list_runs(app: Any, request: Any) -> Any:
    _only_query(request, "limit", "offset", "cursor")
    limit, offset = _page(request)
    runs, total = app.service("reports").runs(request.params["id"], limit, offset)
    return _listing([_run_view(app, request, run) for run in runs], total, offset)


def get_run(app: Any, request: Any) -> Any:
    _only_query(request)
    return _run_view(app, request, app.service("reports").run(request.params["id"],
                                                              request.params["run_id"]))


def download_run(app: Any, request: Any) -> Any:
    _only_query(request, "file")
    service = app.service("reports")
    run = service.run(request.params["id"], request.params["run_id"])
    rule = service.not_readable(request, run)
    if rule is not None:
        raise ApiError(403, "run_not_readable", _why_not(run, rule), reason=rule)
    name, content_type, data = service.download(
        request.params["id"], request.params["run_id"], request.str_query("file"))
    safe = "".join(ch for ch in name if ch.isalnum() or ch in "._-") or "report"
    # Sent as a file, never as a page of this site: a report holds text from logs.
    headers = [
        ("Content-Disposition", 'attachment; filename="%s"' % safe),
        ("X-Content-Type-Options", "nosniff"),
        ("Content-Security-Policy", "sandbox; default-src 'none'; style-src 'unsafe-inline'"),
        ("Cache-Control", "private, no-store"),
        # The file may be all that a caller keeps of the run, so what the run says of
        # itself travels with it.
        (STATUS_HEADER, str(run.get("status") or "unknown")),
        (COMPLETE_HEADER, {True: "true", False: "false"}.get(run.get("complete"), "unknown"))]
    if run.get("incomplete"):
        # Made from part of the events that match, as on an export of a search.
        headers.append((PARTIAL_HEADER, "true"))
    return Response(200, data, content_type, headers)
