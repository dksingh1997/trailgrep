"""Data lifecycle endpoints: legal hold, deleting matching events, the ingest budget.
The logic is in `trailgrep.lifecycle`; retention is changed with `PATCH /v1/indexes/{name}`
(`trailgrep.api.routes.indexes`). See docs/site/admin/data-lifecycle.md.

    POST   /v1/indexes/{name}/legal-hold   {"reason", "reference", "until"}
    DELETE /v1/indexes/{name}/legal-hold   {"reason"}
    POST   /v1/indexes/{name}/deletions    {"query", "start", "end", "reason", "dry_run",
                                            "confirm"}
                                           {"again", "dry_run", "confirm", "keep", "reason"}
    GET    /v1/indexes/{name}/deletions
    GET    /v1/usage/budget
    PUT    /v1/usage/budget                {"monthly_gb", "warn_at", "on_exceed",
                                            "budget_sink_id", "connection_caps"}

Permissions. A legal hold needs `indexes:hold` and a deletion `events:delete`. Where the
permission catalogue (`trailgrep.auth.PERMISSIONS`) does not have them yet, both need the
permission that changes indexes, `settings:write`, which only `admin` holds among the
built-in roles. `needs` says which one a route asks for, so the check here and the
documentation cannot drift apart.
"""

from typing import Any

from trailgrep.api import ApiError
from trailgrep.auth import KIND_PERMISSIONS, PERMISSIONS
from trailgrep.lifecycle import get as lifecycle
from trailgrep.lifecycle import holds
from trailgrep.queryapi import service
from trailgrep.queryapi.indexes import BUILTIN

READ, WRITE = KIND_PERMISSIONS["indexes"]
HOLD = "indexes:hold"
DELETE = "events:delete"


def needs(permission: str) -> str:
    """`permission` when the catalogue has it, else the permission that changes indexes."""
    return permission if permission in PERMISSIONS else WRITE


def register(router: Any) -> None:
    router.post("/v1/indexes/{name}/legal-hold", place_hold, permission=needs(HOLD),
                audit="index.hold")
    router.delete("/v1/indexes/{name}/legal-hold", release_hold, permission=needs(HOLD),
                  audit="index.hold_release")
    router.get("/v1/indexes/{name}/deletions", list_deletions, permission=READ)
    # A preview needs the permission that changes indexes; a real deletion `events:delete`.
    router.post("/v1/indexes/{name}/deletions", delete_events,
                permission=tuple(sorted({WRITE, needs(DELETE)})), audit="events.delete")
    router.get("/v1/usage/budget", get_budget, permission="usage:read")
    router.put("/v1/usage/budget", put_budget, permission="settings:write",
               audit="budget.update")


def _index(app: Any, request: Any) -> Any:
    """`(engine name, name in queries)` of the index in the path, which the caller may
    change: 403 outside the data scope, 404 when there is none."""
    return service.get(app).indexes.engine_name(request, request.params["name"])


def place_hold(app: Any, request: Any) -> Any:
    """Put the index under legal hold: the engine keeps every event, and the index and
    its events cannot be deleted. `reason` is required; `reference` (a case or matter
    number) and `until` (a review date; the hold does not end by itself) are optional.
    Works on the built-in indexes too."""
    engine_name, public = _index(app, request)
    found = holds.place(app, request, engine_name, public, request.json_object())
    service.get(app).indexes.forget_retention(engine_name)
    return found


def release_hold(app: Any, request: Any) -> Any:
    """Release the hold. `reason` is required, in the body or as `?reason=`. The
    retention period of the index goes back to the engine, which then removes what is
    older."""
    engine_name, public = _index(app, request)
    body = request.json_object(required=False)
    if not body and request.str_query("reason"):
        body = {"reason": request.str_query("reason")}
    found = holds.release(app, request, engine_name, public, body)
    service.get(app).indexes.forget_retention(engine_name)
    return found


def list_deletions(app: Any, request: Any) -> Any:
    """The deletions of the index, newest first: `pending` while the search engine has
    not removed the events (they are hidden from every query meanwhile), then
    `applied`. A deletion carries its filter and how many events of the whole index it
    matched, so the list is for a caller who reads the whole index: one whose roles
    hide rows or fields of it is refused, as for a deletion of their own."""
    from trailgrep.server.visibility import Visibility
    api = service.get(app)
    name = request.params["name"]
    public = api.indexes.get(request, name)["name"]   # 403 or 404 as for the index itself
    if not Visibility.of(request).every_event(public, whole=True):
        raise ApiError.forbidden(
            "Your role shows you only a part of the index %s (a restriction filter or "
            "masked fields), so the deletions made in it are not listed for you. Ask "
            "someone whose role reads the whole index." % public, index=public)
    return lifecycle(app).deletions.list(public)


def delete_events(app: Any, request: Any) -> Any:
    """Delete the events of the index that match `query` (a filter, no stages) with
    `_time` in `[start, end)`. `dry_run: true` returns the count, five sample events and
    the copies kept in alerts and cases. A real deletion needs `reason` and `confirm`
    equal to that count. The events are hidden from every query at once; the search
    engine removes them later, and the deletion is `pending` until it has.

    A deletion that was pending in a backup waits after a restore of that backup and is
    answered here, with its id as `again` in place of `query`, `start` and `end`:
    `dry_run: true` returns what it would remove now, `reason` and `confirm` with that
    count send it, and `reason` and `keep: true` end it without deleting anything."""
    engine_name, public = _index(app, request)
    if public in BUILTIN:
        raise ApiError.conflict(
            "%s is a built-in index: its events are the record of what happened here and "
            "cannot be deleted." % public, "builtin_index")
    if not request.access.allowed("query:run", public):
        raise ApiError.forbidden("Your role cannot read the index %s, so it cannot delete "
                                 "from it." % public, index=public)
    body = request.json_object()
    found = lifecycle(app).deletions.request(
        request, engine_name, public, body,
        may_delete=bool(request.access.allowed(needs(DELETE))))
    if found.get("dry_run"):
        # Not a deletion: say so in the audit log instead of the route's own record.
        app.audit(request, "events.delete_preview", target=public,
                  detail={"query": found["query"], "start": found["start"],
                          "end": found["end"], "count": found["count"]})
        return found
    return 201, found


def get_budget(app: Any, request: Any) -> Any:
    """The ingest budget, GB ingested this month to date, the projection for the whole
    month and the state: `ok`, `warning` (a threshold of `warn_at` is reached) or
    `exceeded`. `version` is the version of the stored budget, to send back with `PUT`:
    0 while no budget was ever saved."""
    return lifecycle(app).budget.view()


def put_budget(app: Any, request: Any) -> Any:
    """Set the budget (the whole object is replaced). `monthly_gb`: the ceiling in GB for
    a calendar month (UTC), or null for none. `warn_at`: fractions of it that are
    announced once a month each (default 0.8 and 1.0). `on_exceed`: `notify`, or `pause`
    to pause every connection when the budget is reached. `budget_sink_id`: the alert
    destination that is told. `connection_caps`: `[{"connection_id", "daily_gb"}]`,
    each pausing one connection for the rest of the UTC day.

    Because the whole budget is replaced, send `version` as well (the one `GET` gave, 0
    while no budget was ever saved): the budget is then replaced only while it is still
    at that version, and otherwise the answer is 409 `version_conflict` and nothing is
    stored. Without `version` the budget replaces whatever is there."""
    return lifecycle(app).budget.put(request, request.json_object())
