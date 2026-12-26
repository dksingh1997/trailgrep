"""Index endpoints: list, create, read, change retention, delete, and the field
catalogue of an index. The logic is in `trailgrep.queryapi.indexes` and
`trailgrep.queryapi.fields`; see docs/spec/api.md, section 2.

Permissions follow `trailgrep.auth.KIND_PERMISSIONS`: reading needs `indexes:read`, and
creating, changing or deleting an index needs `settings:write` ("indexes and
retention"). The field catalogue reads events, so it needs `query:run` on that index.

`PATCH` with `retention_days` pushes the period to the search engine and answers
`applied`; a shorter period needs `confirm` with the name of the index. Legal hold and
deleting events are in `trailgrep.api.routes.lifecycle`.
"""

from typing import Any

from trailgrep.api import ApiError, Response
from trailgrep.auth import KIND_PERMISSIONS
from trailgrep.queryapi import service
from trailgrep.queryapi.fields import DEFAULT_SAMPLE, KEPT_VALUES, MAX_SAMPLE, TOP_VALUES
from trailgrep.queryapi.indexes import public_name

READ, WRITE = KIND_PERMISSIONS["indexes"]


def register(router: Any) -> None:
    router.get("/v1/indexes", list_indexes, permission=READ)
    router.post("/v1/indexes", create_index, permission=WRITE, audit="index.create")
    router.get("/v1/indexes/{name}", get_index, permission=READ)
    router.patch("/v1/indexes/{name}", update_index, permission=WRITE, audit="index.update")
    router.delete("/v1/indexes/{name}", delete_index, permission=WRITE, audit="index.delete")
    router.get("/v1/indexes/{name}/fields", index_fields, permission="query:run")


def list_indexes(app: Any, request: Any) -> Any:
    return service.get(app).indexes.list(request)


def create_index(app: Any, request: Any) -> Any:
    index = service.get(app).indexes.create(request, request.json_object())
    return Response.created(index, "/v1/indexes/%s" % index["name"])


def get_index(app: Any, request: Any) -> Any:
    return service.get(app).indexes.get(request, request.params["name"])


def update_index(app: Any, request: Any) -> Any:
    return service.get(app).indexes.update(request, request.params["name"],
                                           request.json_object())


def delete_index(app: Any, request: Any) -> Any:
    return service.get(app).indexes.delete(request, request.params["name"])


def index_fields(app: Any, request: Any) -> Any:
    """Field names with type, fill rate (`coverage`), distinct count and top values, from
    a sample of the newest events in `[start, end)`. Cached for a short time;
    `refresh=true` reads the sample again. `top` is how many values to return for each
    field (10), and `meta=true` adds `_time`, `_id`, `_file` and `_ingest_time`."""
    from trailgrep.lifecycle.guard import wrap
    app = wrap(app)  # leaves out events whose deletion is pending
    api = service.get(app)
    name = public_name(request.params["name"])
    if not request.access.allowed("query:run", name):
        raise ApiError.forbidden("The index %s is outside your data scope." % name, index=name)
    if api.indexes._engine_name(name) is None:
        raise ApiError.not_found("index")
    top = request.int_query("top", TOP_VALUES, 0, KEPT_VALUES)
    catalogue, cached = api.catalogue.lookup(
        app, request, name, request.str_query("start"), request.str_query("end"),
        request.int_query("sample", DEFAULT_SAMPLE, 1, MAX_SAMPLE),
        refresh=request.bool_query("refresh"))
    return dict(catalogue.to_dict(top, request.bool_query("meta")), cached=cached)
