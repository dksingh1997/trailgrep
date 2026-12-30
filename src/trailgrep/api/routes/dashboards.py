"""Dashboards: stored ones, the built-in ones, and running them.

    GET    /v1/dashboards                          list (q, tag, owner, mine, sort, limit, offset)
    POST   /v1/dashboards                          create
    GET    /v1/dashboards/{id}                     one dashboard in full
    PUT    /v1/dashboards/{id}                     replace
    PATCH  /v1/dashboards/{id}                     change only the keys sent
    DELETE /v1/dashboards/{id}
    POST   /v1/dashboards/{id}/run                 run every panel, chart-ready data back
    POST   /v1/dashboards/{id}/clone               a private copy, optionally with a new name
    POST   /v1/dashboards/{id}/take-ownership      become the owner (recorded in the audit log)
    GET    /v1/dashboards/{id}/export              the dashboard as a file to keep
    POST   /v1/dashboards/import                   create one from an exported file
    POST   /v1/dashboards/preview                  run a dashboard that is not saved
    GET    /v1/dashboards/builtin                  the dashboards shipped with the product
    GET    /v1/dashboards/builtin/{name}           one of them in full
    POST   /v1/dashboards/builtin/{name}/install   copy it into the store

Reading and running need `dashboards:read`; changing needs `dashboards:write`. Running a
stored dashboard does not need `query:run` (a reader runs what an author saved, inside
the reader's own data scope); previewing an unsaved one does, because it runs whatever
queries the caller sends.

On top of the permission, each dashboard says who may see it (`visibility`: `private`,
`workspace`, or `roles` with `shared_with_roles`) and who may change it (the owner and
the roles in `editors`). A dashboard the caller may not see answers 404 on every route
here, as if it did not exist. A caller who may see it and is neither the owner nor an
editor gets 403 on a change until they take ownership. Panels always run as the caller:
two people looking at the same dashboard each get the data their own roles allow.

The body of `run` (all keys optional):

    {"variables": {"account": "111122223333", "user": ["ana", "ben"], "region": {"all": true}},
     "range": {"start": "-7d", "end": "now"},
     "panels": ["pnl_01"],          # only these panels
     "refresh": true}               # skip the 30-second cache

The time range may also be sent as top-level `start` and `end`, as the query API takes
it; send one form or the other, not both.

Each panel of the answer carries `partial` (true when the result does not cover
everything, with the reasons in `notes`) and `needs` (what the panel needs that this
server lacks, for example a GeoIP database for a panel on `ecs.*.geo.*` fields).
"""

from typing import Any, Dict, List, Optional

from trailgrep.api import ApiError, Response
from trailgrep.dashboards import model
from trailgrep.dashboards.model import clean_range


def register(router: Any) -> None:
    read, write = "dashboards:read", "dashboards:write"
    router.get("/v1/dashboards", list_dashboards, permission=read)
    router.post("/v1/dashboards", create_dashboard, permission=write, audit="dashboard.create")
    router.get("/v1/dashboards/builtin", list_builtins, permission=read)
    router.get("/v1/dashboards/builtin/{name}", get_builtin, permission=read)
    router.post("/v1/dashboards/builtin/{name}/install", install_builtin, permission=write,
                audit="dashboard.install")
    router.post("/v1/dashboards/import", import_dashboard, permission=write,
                audit="dashboard.import")
    router.post("/v1/dashboards/preview", preview_dashboard, permission=read)
    router.get("/v1/dashboards/{id}", get_dashboard, permission=read)
    router.put("/v1/dashboards/{id}", replace_dashboard, permission=write,
               audit="dashboard.update")
    router.patch("/v1/dashboards/{id}", patch_dashboard, permission=write,
                 audit="dashboard.update")
    router.delete("/v1/dashboards/{id}", delete_dashboard, permission=write,
                  audit="dashboard.delete")
    router.post("/v1/dashboards/{id}/run", run_dashboard, permission=read)
    router.post("/v1/dashboards/{id}/clone", clone_dashboard, permission=write,
                audit="dashboard.clone")
    router.post("/v1/dashboards/{id}/take-ownership", take_ownership, permission=write,
                audit="dashboard.take_ownership")
    router.get("/v1/dashboards/{id}/export", export_dashboard, permission=read,
               audit="dashboard.export")


def _version(body: Dict[str, Any]) -> Optional[int]:
    version = body.get("version")
    if version is not None and (isinstance(version, bool) or not isinstance(version, int)):
        raise ApiError.bad_request("`version` must be a whole number.", field="version")
    return version


def list_dashboards(app: Any, request: Any) -> Any:
    limit = request.int_query("limit", 50, minimum=1, maximum=500)
    offset = request.int_query("offset", None, minimum=0)
    if offset is None:
        offset = request.int_query("cursor", 0, minimum=0)
    service = app.service("dashboards")
    records, total = service.list(
        q=request.str_query("q", ""), tag=request.str_query("tag"),
        owner=request.str_query("owner"), sort=request.str_query("sort", "-updated_at"),
        limit=limit, offset=offset, viewer=request, mine=bool(request.bool_query("mine")))
    following = offset + len(records)
    return {"items": [service.brief(record, request) for record in records], "total": total,
            "next": str(following) if following < total else None}


def _created(app: Any, request: Any, record: Any) -> Any:
    return Response.created(app.service("dashboards").view(record, request),
                            "/v1/dashboards/%s" % record.id)


def create_dashboard(app: Any, request: Any) -> Any:
    """Create a dashboard owned by the caller. `visibility` is `workspace` unless the
    body says `private` or `roles` (with `shared_with_roles`); `editors` lists roles
    whose holders may change it."""
    record = app.service("dashboards").create(request.json_object(), actor=request.principal)
    return _created(app, request, record)


def get_dashboard(app: Any, request: Any) -> Any:
    service = app.service("dashboards")
    return service.view(service.get(request.params["id"], request), request)


def _update(app: Any, request: Any, partial: bool) -> Any:
    body = request.json_object()
    service = app.service("dashboards")
    record = service.update(
        request.params["id"], body, actor=request.principal, version=_version(body),
        partial=partial, viewer=request)
    return service.view(record, request)


def replace_dashboard(app: Any, request: Any) -> Any:
    return _update(app, request, False)


def patch_dashboard(app: Any, request: Any) -> Any:
    return _update(app, request, True)


def delete_dashboard(app: Any, request: Any) -> Any:
    ident = request.params["id"]
    app.service("dashboards").delete(ident, actor=request.principal, viewer=request)
    return {"deleted": True, "id": ident}


def take_ownership(app: Any, request: Any) -> Any:
    """Make the caller the owner of a dashboard they can see. The owner and the roles in
    `editors` change a dashboard; anyone else with `dashboards:write` takes ownership
    first. The audit log records who took it and who owned it before."""
    service = app.service("dashboards")
    body = request.json_object(required=False)
    if body:
        raise ApiError.bad_request("This request takes no body.", field=sorted(body)[0])
    # One store transaction, so the owner before is the one it is taken from, also when
    # two people take it at the same moment.
    with app.store.transaction():
        before = service.get(request.params["id"], request)   # 404 when the caller cannot see it
        record = service.take_ownership(request.params["id"], request.principal,
                                        viewer=request)
    app.audit(request, "dashboard.take_ownership",
              {"kind": "dashboards", "id": record.id, "name": record.body.get("name")},
              {"previous_owner": before.body.get("owner"),
               "previous_owner_id": before.body.get("owner_id")})
    return service.view(record, request)


_RUN_KEYS = ("variables", "range", "start", "end", "panels", "refresh")


def _time_range(body: Dict[str, Any]) -> Optional[Dict[str, str]]:
    """The range of a run: `range: {start, end}` or top-level `start` and `end` (the
    form the query API takes). None when the body names neither."""
    flat = [key for key in ("start", "end") if key in body]
    if "range" in body and flat:
        raise ApiError.bad_request(
            "Send the time range as `range` or as top-level `start` and `end`, not both.",
            field=flat[0])
    if "range" in body:
        return clean_range(body.get("range"))
    given = {key: body[key] for key in flat if body[key] is not None}
    if not given:
        return None
    if "start" not in given:
        raise ApiError.bad_request("`start` is required when `end` is sent: an RFC 3339 "
                                   "time or a relative one such as -24h.", field="start")
    for key, value in given.items():
        try:                     # one at a time, so the message names the key that was sent
            clean_range({"start": value, "end": "now"} if key == "start"
                        else {"start": "-1m", "end": value}, "time")
        except Exception as err:  # noqa: BLE001 - the model's reason, on the caller's key
            raise ApiError.bad_request(
                "`%s` is not a time. Use RFC 3339 (2026-12-24T10:00:00Z), a relative form "
                "(-15m, -24h, -7d) or now." % key, field=key) from err
    return clean_range(given)


def _run_arguments(body: Dict[str, Any], also: Any = ()) -> Dict[str, Any]:
    allowed = _RUN_KEYS + tuple(also)
    unknown = sorted(set(body) - set(allowed))
    if unknown:
        raise ApiError.bad_request(
            "Unknown key in the request: %s. The keys are: %s."
            % (unknown[0], ", ".join(allowed)), field=unknown[0])
    variables = body.get("variables")
    if variables is not None and not isinstance(variables, dict):
        raise ApiError.bad_request("`variables` must be an object of name to value.",
                                   field="variables")
    panels = body.get("panels")  # type: Optional[List[Any]]
    if panels is not None and (not isinstance(panels, list) or not all(
            isinstance(item, str) for item in panels)):
        raise ApiError.bad_request("`panels` must be a list of panel ids.", field="panels")
    refresh = body.get("refresh", False)
    if not isinstance(refresh, bool):
        raise ApiError.bad_request("`refresh` must be true or false.", field="refresh")
    return {"variables": variables, "time_range": _time_range(body),
            "panel_ids": panels, "refresh": refresh}


def run_dashboard(app: Any, request: Any) -> Any:
    arguments = _run_arguments(request.json_object(required=False))
    return app.service("dashboards").run(request, request.params["id"], **arguments)


def preview_dashboard(app: Any, request: Any) -> Any:
    if not request.access.allowed("query:run"):
        raise ApiError.forbidden("Previewing a dashboard that is not saved runs the "
                                 "queries you send, which needs the permission query:run.",
                                 needs=["query:run"])
    body = request.json_object()
    if not isinstance(body.get("dashboard"), dict):
        raise ApiError.bad_request("Send the dashboard to preview under `dashboard`.",
                                   field="dashboard")
    arguments = _run_arguments(body, ("dashboard",))
    arguments.pop("panel_ids")
    return app.service("dashboards").preview(request, body["dashboard"], **arguments)


def clone_dashboard(app: Any, request: Any) -> Any:
    body = request.json_object(required=False)
    name = body.get("name")
    if name is not None and not isinstance(name, str):
        raise ApiError.bad_request("`name` must be text.", field="name")
    record = app.service("dashboards").clone(request.params["id"], name,
                                             actor=request.principal, viewer=request)
    return _created(app, request, record)


def export_dashboard(app: Any, request: Any) -> Any:
    """The definition of a dashboard the caller can see, as a file. It holds the panel
    queries and never any data."""
    return app.service("dashboards").export(request.params["id"], viewer=request)


def import_dashboard(app: Any, request: Any) -> Any:
    record = app.service("dashboards").import_document(request.json_object(),
                                                       actor=request.principal)
    return _created(app, request, record)


def list_builtins(app: Any, request: Any) -> Any:
    items = app.service("dashboards").builtins(request)
    return {"items": items, "total": len(items), "next": None}


def get_builtin(app: Any, request: Any) -> Any:
    name = request.params["name"]
    service = app.service("dashboards")
    found = [item for item in service.builtins(request) if item["name"] == name]
    if not found:
        raise ApiError.not_found("built-in dashboard")
    out = dict(found[0])
    out.update(model.export_document(service.builtin(name)))
    return out


def install_builtin(app: Any, request: Any) -> Any:
    name = request.params["name"]
    service = app.service("dashboards")
    if not any(item["name"] == name for item in service.builtins(request)):
        raise ApiError.not_found("built-in dashboard")
    body = request.json_object(required=False)
    replace = body.get("replace", False)
    if not isinstance(replace, bool):
        raise ApiError.bad_request("`replace` must be true or false.", field="replace")
    record = service.install(name, actor=request.principal, replace=replace, viewer=request)
    return _created(app, request, record)
