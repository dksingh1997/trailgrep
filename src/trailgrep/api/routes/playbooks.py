"""Response playbooks and their runs.

    GET    /v1/playbooks                      list (q, trigger, enabled, limit, offset)
    POST   /v1/playbooks                      create
    GET    /v1/playbooks/actions              the actions a step can name, with their risk,
                                              their settings, what they give back and
                                              the action that undoes them
    GET    /v1/playbooks/templates            the playbooks that ship as starting points
    GET    /v1/playbooks/settings             the off switch and the approval expiry
    PUT    /v1/playbooks/settings             {"enabled": false, "reason": "..."} and/or
                                              {"approval_expiry_hours": 72} (1 to 720);
                                              "version" refuses a change of settings that
                                              someone else changed since they were read
    GET    /v1/playbooks/{id}                 one playbook; secrets are shown as markers
    PUT    /v1/playbooks/{id}                 replace
    PATCH  /v1/playbooks/{id}                 change only the keys sent
    DELETE /v1/playbooks/{id}                 also cancels its runs that have not finished
    POST   /v1/playbooks/{id}/run             {"alert_id", "input", "dry_run"}
    POST   /v1/playbooks/{id}/dry-run         {"alert_id", "input"}; never sends anything
    GET    /v1/playbooks/{id}/runs            its runs, newest first (status, alert_id,
                                              limit, cursor)
    GET    /v1/playbook-runs                  all runs (playbook_id, status, alert_id,
                                              limit, cursor)
    GET    /v1/playbook-runs/{id}             one run with every step and what it sent
    POST   /v1/playbook-runs/{id}/approve     {"comment"}; not by the one who asked, and
                                              once per person
    POST   /v1/playbook-runs/{id}/reject      {"reason"}
    POST   /v1/playbook-runs/{id}/cancel      {"reason"}

Permissions. Defining playbooks and the off switch: `settings:write`. Reading playbooks:
`settings:read`, or `alerts:write`, because someone who may start a playbook must be able
to see what it does. Asking for a run, a dry run, and cancelling: `alerts:write`. Reading
runs: `alerts:read`. Approving and rejecting: `settings:write`; the service also refuses
the person who asked for the run.

Data scope. A run keeps the title and group values of the alert it was started for, and
its steps are built from them. A caller whose data scope is limited sees a run only
when they may see that alert with nothing withheld (`trailgrep.server.visibility`), or,
for a run with no
alert, when they asked for it themselves. Any other run answers 404 and is left out of
the lists, and such a caller cannot start a run for an alert they may not see in full.
The run of an alert made from a built-in index (`_audit`, `_usage`) is for a caller who
holds the permission of that index, whatever index pattern their roles hold.

`run` waits for the steps that can run now and answers 201 with the run. Its `status`
is `succeeded`, `failed`, `cancelled` or, when a step waits for approval,
`pending_approval`. A run that nobody approved within the expiry (7 days unless the
setting says otherwise) becomes `expired` and can no longer be approved. A playbook with
`approvals_required` above 1 keeps waiting until that many different people approved.

Nothing a caller sends is dropped without a word: a query parameter or a body field a
route does not read is a 400 that names it and lists what the route accepts.
"""

import os
from typing import Any, Dict, Optional

from trailgrep.api import ApiError, Response
from trailgrep.respond.runs import (APPROVE_PERMISSION, RUN_PERMISSION, RUN_STATES, run_filters,
                                 same_person)

#: For a caller with a limited data scope, the most runs one call of a run list reads to
#: fill its page, and the most it reads to count `total`:
#: `TRAILGREP_PLAYBOOK_RUNS_SCOPE_SCAN`, from 100 to 1,000,000. A page that is not full
#: after that many is short and its `next` goes on; a `total` that stopped there says so.
RUN_SCAN_VARIABLE = "TRAILGREP_PLAYBOOK_RUNS_SCOPE_SCAN"
DEFAULT_RUN_SCAN = 5000


def _run_scan() -> int:
    """`TRAILGREP_PLAYBOOK_RUNS_SCOPE_SCAN`, read once when the program starts: the
    default when it is not set or is no whole number, and never outside 100 to
    1,000,000."""
    text = os.environ.get(RUN_SCAN_VARIABLE, "").strip()
    try:
        found = int(text) if text else DEFAULT_RUN_SCAN
    except ValueError:
        found = DEFAULT_RUN_SCAN
    return max(100, min(found, 1000000))


RUN_SCAN = _run_scan()

READ = ("settings:read", RUN_PERMISSION)
WRITE = "settings:write"
RUNS_READ = "alerts:read"


def register(router: Any) -> None:
    router.get("/v1/playbooks", list_playbooks, permission=READ)
    router.post("/v1/playbooks", create_playbook, permission=WRITE, audit="playbook.create")
    router.get("/v1/playbooks/actions", list_actions, permission=READ)
    router.get("/v1/playbooks/templates", list_templates, permission=READ)
    router.get("/v1/playbooks/settings", get_settings, permission=READ)
    router.put("/v1/playbooks/settings", put_settings, permission=WRITE)
    router.get("/v1/playbooks/{id}", get_playbook, permission=READ)
    router.put("/v1/playbooks/{id}", replace_playbook, permission=WRITE,
               audit="playbook.update")
    router.patch("/v1/playbooks/{id}", patch_playbook, permission=WRITE,
                 audit="playbook.update")
    router.delete("/v1/playbooks/{id}", delete_playbook, permission=WRITE,
                  audit="playbook.delete")
    router.post("/v1/playbooks/{id}/run", run_playbook, permission=RUN_PERMISSION)
    router.post("/v1/playbooks/{id}/dry-run", dry_run_playbook, permission=RUN_PERMISSION)
    router.get("/v1/playbooks/{id}/runs", list_playbook_runs, permission=RUNS_READ)
    router.get("/v1/playbook-runs", list_runs, permission=RUNS_READ)
    router.get("/v1/playbook-runs/{id}", get_run, permission=RUNS_READ)
    router.post("/v1/playbook-runs/{id}/approve", approve_run, permission=APPROVE_PERMISSION)
    router.post("/v1/playbook-runs/{id}/reject", reject_run, permission=APPROVE_PERMISSION)
    router.post("/v1/playbook-runs/{id}/cancel", cancel_run, permission=RUN_PERMISSION)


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


# ------------------------------------------------------------------- playbooks

def list_playbooks(app: Any, request: Any) -> Any:
    _only_query(request, "q", "trigger", "enabled", "limit", "offset", "cursor")
    trigger = request.str_query("trigger", "") or None
    if trigger not in (None, "manual", "alert"):
        raise ApiError.bad_request("trigger must be manual or alert.", field="trigger")
    limit = request.int_query("limit", 50, minimum=1, maximum=500)
    offset = request.int_query("offset", None, minimum=0)
    if offset is None:
        offset = request.int_query("cursor", 0, minimum=0)
    enabled = request.bool_query("enabled") if request.str_query("enabled") else None
    return app.service("respond").list(
        q=request.str_query("q", ""), trigger=trigger, enabled=enabled, limit=limit,
        offset=offset)


def create_playbook(app: Any, request: Any) -> Any:
    _only_query(request)
    service = app.service("respond")
    record = service.create(request.json_object(), actor=request.principal)
    return Response.created(service.view(record), "/v1/playbooks/%s" % record.id)


def list_actions(app: Any, request: Any) -> Any:
    _only_query(request)
    items = app.service("respond").actions()
    return {"items": items, "total": len(items), "next": None}


def list_templates(app: Any, request: Any) -> Any:
    """The playbooks that ship as starting points, such as "Contain a compromised host".
    Each has a `playbook` to send to `POST /v1/playbooks` once the settings listed in
    `fill_in` are your own. Nothing runs until you create a playbook from one."""
    _only_query(request)
    items = app.service("respond").templates()
    return {"items": items, "total": len(items), "next": None}


def get_settings(app: Any, request: Any) -> Any:
    """The off switch and the approval expiry, with the `version` of these settings to
    send back with a change: 0 while nothing was ever changed."""
    _only_query(request)
    return app.service("respond").settings()


def put_settings(app: Any, request: Any) -> Any:
    """Switch all response actions off or on (`enabled`, with an optional `reason`), or
    change how long a run may wait for approval (`approval_expiry_hours`, 1 to 720).
    A key that is not sent keeps the value that is stored when the change is written,
    so two changes of different keys at the same moment both hold. With `version` (the
    one `GET` gave, 0 while nothing was ever changed) the change is made only while
    the settings are still at that version; otherwise the answer is 409
    `version_conflict` and nothing is stored."""
    _only_query(request)
    # The service names an unknown key and lists the settings there are.
    return app.service("respond").configure(request, request.json_object())


def get_playbook(app: Any, request: Any) -> Any:
    _only_query(request)
    service = app.service("respond")
    return service.view(service.get(request.params["id"]))


def _update(app: Any, request: Any, partial: bool) -> Any:
    _only_query(request)
    body = request.json_object()
    service = app.service("respond")
    record = service.update(request.params["id"], body, actor=request.principal,
                            version=_version(body), partial=partial)
    return service.view(record)


def replace_playbook(app: Any, request: Any) -> Any:
    return _update(app, request, False)


def patch_playbook(app: Any, request: Any) -> Any:
    return _update(app, request, True)


def delete_playbook(app: Any, request: Any) -> Any:
    """Delete a playbook and cancel its runs that have not finished."""
    _only_query(request)
    ident = request.params["id"]
    app.service("respond").delete(ident, actor=request.principal)
    return {"deleted": True, "id": ident}


# ------------------------------------------------------------------------ runs

def _view(request: Any) -> Any:
    from trailgrep.server.visibility import Visibility
    return Visibility.of(request)


def _run_shown(app: Any, view: Any, request: Any, body: Dict[str, Any]) -> bool:
    """True when the caller may see this run. See "Data scope" above."""
    if view.as_stored:
        return True
    alert_id = body.get("alert_id")
    if alert_id:
        # The run keeps the alert's title and group values. Whether the caller may see
        # those is decided on the stored alert, which says where its events came from;
        # when that alert is gone, nothing can be checked and the run is not shown
        # to a caller whose roles limit indexes, rows or fields. One who reads every
        # ordinary index whole is held to the alert only for a built-in index
        # (`_audit`), and without its alert a run does not say that it came from one.
        if not isinstance(alert_id, str) or app.store.find("alerts", alert_id) is None:
            return bool(view.unrestricted)
        return view.alert_in_full(app.store, alert_id)
    return bool(view.unrestricted) or same_person(body.get("requester") or {},
                                                  request.principal)


def _run_guard(app: Any, request: Any) -> Any:
    """The record of the run this request names, or 404 when it is not the caller's to
    see."""
    record = app.service("respond").run_record(request.params["id"])
    if not _run_shown(app, _view(request), request, record.body):
        raise ApiError.not_found("playbook run")
    return record


def _alert_guard(app: Any, request: Any, alert_id: Any) -> None:
    """A caller with a limited data scope starts runs only for alerts they see in full."""
    if isinstance(alert_id, str) and not _view(request).alert_in_full(app.store, alert_id):
        raise ApiError.not_found("alert")


def _run_body(request: Any, *accepted: str) -> Dict[str, Any]:
    _only_query(request)
    body = _only_body(request, *accepted)
    if body.get("alert_id") is not None and not isinstance(body["alert_id"], str):
        raise ApiError.bad_request("alert_id must be the id of an alert.", field="alert_id")
    if body.get("dry_run") is not None and not isinstance(body["dry_run"], bool):
        raise ApiError.bad_request("dry_run must be true or false.", field="dry_run")
    return body


def run_playbook(app: Any, request: Any) -> Any:
    """Ask for a run. Low-risk steps run at once; the run waits at the first step that
    needs approval. `dry_run: true` shows what it would send and sends nothing."""
    body = _run_body(request, "alert_id", "input", "dry_run")
    _alert_guard(app, request, body.get("alert_id"))
    service = app.service("respond")
    if body.get("dry_run") is True:
        return service.dry_run(request, request.params["id"], body.get("alert_id"),
                               body.get("input"))
    run = service.run(request, request.params["id"], body.get("alert_id"), body.get("input"))
    return Response.created(run, "/v1/playbook-runs/%s" % run["id"])


def dry_run_playbook(app: Any, request: Any) -> Any:
    """Show every step as it would be sent for this alert and input. Sends nothing and
    records no run. A step that cannot be built has the status `error`."""
    # No `dry_run` here: this route never sends, whatever a body would say.
    body = _run_body(request, "alert_id", "input")
    _alert_guard(app, request, body.get("alert_id"))
    return app.service("respond").dry_run(request, request.params["id"], body.get("alert_id"),
                                          body.get("input"))


def _runs(app: Any, request: Any, playbook_id: Optional[str]) -> Any:
    service = app.service("respond")
    status = request.str_query("status", "") or None
    if status is not None and status not in RUN_STATES:
        raise ApiError.bad_request("status must be one of: %s." % ", ".join(RUN_STATES),
                                   field="status")
    criteria = dict(playbook_id=playbook_id, status=status,
                    alert_id=request.str_query("alert_id", "") or None)
    limit = request.int_query("limit", 50, minimum=1, maximum=200)
    after = request.str_query("cursor", "") or None
    view = _view(request)
    if view.as_stored:
        return service.runs(limit=limit, cursor=after, **criteria)
    # A limited data scope decides run by run. The page is read on from the cursor, which
    # is the same position in the order of the store as for anyone else, until it is full
    # of runs the caller may see or `RUN_SCAN` runs were read: then it is short and `next`
    # goes on, so following `next` reaches every run. `total` counts the runs they may see
    # among the newest `RUN_SCAN` that match, and the answer says when there are more.
    filters = run_filters(**criteria)

    def read(size: int, cursor: Optional[str]) -> Any:
        return app.store.list("playbook_runs", filters, limit=size, cursor=cursor, order="desc")

    def answer(shown: Any, following: Optional[str]) -> Any:
        total, cursor, seen = 0, None, 0
        while True:
            page = read(max(1, min(200, RUN_SCAN - seen)), cursor)
            total += sum(1 for record in page.items
                         if _run_shown(app, view, request, record.body))
            seen += len(page.items)
            cursor = page.next_cursor
            if cursor is None or seen >= RUN_SCAN:
                break
        out = {"items": [service.run_brief(record) for record in shown], "total": total,
               "next": following}
        if cursor is not None:
            out["partial"] = True
            out["note"] = ("total counts the runs you may see among the newest %s that match; "
                           "there are more runs than that. Follow next to read them all."
                           % format(RUN_SCAN, ","))
        return out

    shown, cursor, seen = [], after, 0
    while True:
        page = read(max(1, min(200, RUN_SCAN - seen)), cursor)
        for position, record in enumerate(page.items):
            if not _run_shown(app, view, request, record.body):
                continue
            shown.append(record)
            if len(shown) == limit:
                # The cursor handed back points just after the last run shown.
                if position == len(page.items) - 1:
                    return answer(shown, page.next_cursor)
                return answer(shown, read(position + 1, cursor).next_cursor)
        seen += len(page.items)
        cursor = page.next_cursor
        if cursor is None or seen >= RUN_SCAN:
            return answer(shown, cursor)


def list_playbook_runs(app: Any, request: Any) -> Any:
    """The runs of one playbook, newest first. `status` and `alert_id` narrow the list."""
    _only_query(request, "status", "alert_id", "limit", "cursor")
    service = app.service("respond")
    return _runs(app, request, service.get(request.params["id"]).id)


def list_runs(app: Any, request: Any) -> Any:
    """The runs of all playbooks, newest first. `playbook_id`, `status` and `alert_id`
    narrow the list."""
    _only_query(request, "playbook_id", "status", "alert_id", "limit", "cursor")
    return _runs(app, request, request.str_query("playbook_id", "") or None)


def get_run(app: Any, request: Any) -> Any:
    _only_query(request)
    return app.service("respond").run_view(_run_guard(app, request))


def _text(request: Any, key: str) -> Any:
    _only_query(request)
    value = _only_body(request, key).get(key)
    if value is not None and not isinstance(value, str):
        raise ApiError.bad_request("%s must be text." % key, field=key)
    return value


def approve_run(app: Any, request: Any) -> Any:
    """Approve a waiting run. Refused for the person who asked for it, for someone who
    already approved it, and for a run that has expired."""
    _run_guard(app, request)
    return app.service("respond").approve(request, request.params["id"],
                                          _text(request, "comment"))


def reject_run(app: Any, request: Any) -> Any:
    """Reject a waiting run. Its remaining steps are skipped."""
    _run_guard(app, request)
    return app.service("respond").reject(request, request.params["id"],
                                         _text(request, "reason"))


def cancel_run(app: Any, request: Any) -> Any:
    """Stop a run that has not finished. A step that is being sent is not interrupted."""
    _run_guard(app, request)
    return app.service("respond").cancel(request, request.params["id"],
                                         _text(request, "reason"))
