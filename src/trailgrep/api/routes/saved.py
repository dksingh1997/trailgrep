"""Saved queries. The logic is in `trailgrep.queryapi.saved`; see docs/spec/api.md,
section 2 ("Library and admin"). Query history is in `routes/query.py`.

Permissions follow `trailgrep.auth.KIND_PERMISSIONS`: saved queries are read with
`dashboards:read` and written with `dashboards:write`.

Sharing is in `trailgrep.dashboards.savedsharing`, on the same rules as dashboards. A saved
query has an owner, a `visibility` (`private`, `workspace`, or `roles` with
`shared_with_roles`) and `editors` (roles whose holders may change it). One the caller
may not see answers 404. A caller who can see it and is neither its owner nor an editor
takes ownership before changing it:

    POST /v1/saved-queries/{id}/take-ownership    recorded in the audit log

The older `sharing` (`private` or `workspace`) and `shared` (true or false) are still
accepted and still returned.
"""

from typing import Any

from trailgrep.api import ApiError, Response
from trailgrep.auth import KIND_PERMISSIONS
from trailgrep.dashboards.savedsharing import shared_saved_queries

READ, WRITE = KIND_PERMISSIONS["saved_queries"]


def register(router: Any) -> None:
    router.get("/v1/saved-queries", list_saved, permission=READ)
    router.post("/v1/saved-queries", create_saved, permission=WRITE, audit="saved_query.create")
    router.get("/v1/saved-queries/{id}", get_saved, permission=READ)
    router.put("/v1/saved-queries/{id}", update_saved, permission=WRITE,
               audit="saved_query.update")
    router.delete("/v1/saved-queries/{id}", delete_saved, permission=WRITE,
                  audit="saved_query.delete")
    router.post("/v1/saved-queries/{id}/take-ownership", take_ownership, permission=WRITE,
                audit="saved_query.take_ownership")


def list_saved(app: Any, request: Any) -> Any:
    """`limit` and `offset` page the list (`cursor`, the `next` of the page before, may
    be sent in place of `offset`); `mine`, `q` and `sort` narrow and order it."""
    offset = request.int_query("offset", 0, 0)
    cursor = request.str_query("cursor")
    if cursor:
        if not cursor.isdigit():
            raise ApiError.bad_request("`cursor` must be the `next` of an earlier page.",
                                       field="cursor")
        offset = int(cursor)
    return shared_saved_queries(app).list(
        request, request.int_query("limit", 50, 1, 500), offset,
        mine=request.bool_query("mine"), q=request.str_query("q"),
        sort=request.str_query("sort"))


def create_saved(app: Any, request: Any) -> Any:
    """Save a query. It is private unless the body says `"visibility": "workspace"` or
    `"roles"` (with `shared_with_roles`); `editors` lists roles whose holders may change
    it."""
    saved = shared_saved_queries(app).create(request, request.json_object())
    return Response.created(saved, "/v1/saved-queries/%s" % saved["id"])


def get_saved(app: Any, request: Any) -> Any:
    return shared_saved_queries(app).get(request, request.params["id"])


def update_saved(app: Any, request: Any) -> Any:
    """Replace a saved query. The owner and holders of a role in `editors` may; only the
    owner changes who may see or change it. A body that says nothing about sharing
    leaves the sharing as it is."""
    return shared_saved_queries(app).update(request, request.params["id"],
                                            request.json_object())


def delete_saved(app: Any, request: Any) -> Any:
    return shared_saved_queries(app).delete(request, request.params["id"])


def take_ownership(app: Any, request: Any) -> Any:
    """Make the caller the owner of a saved query they can see. The audit log records
    who took it and who owned it before."""
    body = request.json_object(required=False)
    if body:
        raise ApiError.bad_request("This request takes no body.", field=sorted(body)[0])
    return shared_saved_queries(app).take_ownership(request, request.params["id"])
