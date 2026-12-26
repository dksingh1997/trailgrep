"""Connections endpoints: the catalog, the draft checks and the connections themselves.

    GET    /v1/sources                       every source type and what connecting it takes
    GET    /v1/sources/{id}                  one source type, as the list shows it
    GET    /v1/sources/{id}/recipes          open-source collectors that bring it in
    POST   /v1/connections/test             run the checks of a draft; saves nothing
    POST   /v1/connections/discover          top prefixes of a bucket and what they hold
    POST   /v1/connections/preview           how sample files or events will parse
    POST   /v1/connections/estimate          GB and time of a backfill, before starting one
    GET    /v1/connections                   list (?source_type=&method=&state=&status=)
    POST   /v1/connections                   create
    GET    /v1/connections/{id}              read
    PUT    /v1/connections/{id}              change
    DELETE /v1/connections/{id}              delete; the body carries the name
    GET    /v1/connections/{id}/health       status, lag, volume, errors
    GET    /v1/connections/{id}/rejects      the last records it could not use (?reason=)
    DELETE /v1/connections/{id}/rejects      clear them; the body carries the name
    POST   /v1/connections/{id}/pause|resume|rotate

    GET    /v1/threat-feeds                  every threat-intelligence feed, and the presets
    POST   /v1/threat-feeds                  add a preset or a feed of your own
    POST   /v1/threat-feeds/test             fetch and parse a draft; saves nothing
    GET    /v1/threat-feeds/{id}             read
    PUT    /v1/threat-feeds/{id}             change
    DELETE /v1/threat-feeds/{id}             stop fetching it; its lookup table stays
    POST   /v1/threat-feeds/{id}/refresh     fetch it now

A connection's `status` is its health (`healthy`, `delayed`, `quiet`, `failing`,
`paused`, `waiting`) with the `reason` in words; `state` is `active` or `paused`.
`method` is also sent as `kind`, and a source type's `id` as `type`, because clients
use both names.

Reading needs `connections:read`. Everything else needs `connections:write`, the draft
checks included: they make outbound calls with credentials, sometimes saved ones.
Turning on `allow_private` or `allow_http` in a `config` needs `settings:write` as
well: the two let a connection reach addresses on the server's own network.
The logic is in `trailgrep.connections`; see docs/spec/product.md section 5 and
docs/spec/api.md section 7.

Threat feeds need `lookups:read` to read and `lookups:write` for everything else; a feed
with `allow_private` or `allow_http` needs `settings:write` too. No reply carries a
feed's password, token, header values or the query string of its URL.
"""

from typing import Any, Dict

from trailgrep.api import ApiError, Response
from trailgrep.collect.base import NETWORK_FLAGS, flag_on
from trailgrep.connections import feeds
from trailgrep.connections.drafts import saved_network_flags

READ = "connections:read"
WRITE = "connections:write"
ADMIN = "settings:write"
FEEDS_READ = "lookups:read"
FEEDS_WRITE = "lookups:write"
_FILTERS = ("source_type", "method", "kind", "state", "status")


def checked_body(app: Any, request: Any, connection_id: Any = None,
                 collect_rule_id: Any = None) -> Dict[str, Any]:
    """The JSON body of a request that carries a collector `config`.

    `allow_private` and `allow_http` open the server's own network to a connection, so
    only someone who may change the workspace's settings can turn one on, or change
    the settings (the URL among them) of a connection that has one on. Leaving them
    out, or sending false, needs nothing more.
    """
    body = request.json_object()
    config = body.get("config")
    if not isinstance(config, dict) or not config or request.access.allowed(ADMIN):
        return body
    asked = [name for name in NETWORK_FLAGS if flag_on(config, name)]
    if asked:
        raise ApiError.forbidden(
            "Setting %s on a connection lets it reach addresses on the Trailgrep server's "
            "own network, so it needs the %s permission (the admin role has it). Ask an "
            "administrator to make this change, or leave the setting out."
            % (" and ".join(asked), ADMIN), permission=ADMIN, fields=asked)
    saved = saved_network_flags(_service(app).store,
                                connection_id or body.get("connection_id"), collect_rule_id)
    if saved:
        raise ApiError.forbidden(
            "This connection has %s turned on, so it may reach addresses on the Trailgrep "
            "server's own network. Changing its settings therefore needs the %s "
            "permission (the admin role has it)." % (" and ".join(saved), ADMIN),
            permission=ADMIN, fields=saved)
    return body


def register(router: Any) -> None:
    router.get("/v1/sources", list_sources, permission=READ)
    router.get("/v1/sources/{id}", get_source, permission=READ)
    router.get("/v1/sources/{id}/recipes", source_recipes, permission=READ)
    # The three draft checks save nothing; the server does not record them as writes.
    router.post("/v1/connections/test", test_connection, permission=WRITE)
    router.post("/v1/connections/discover", discover, permission=WRITE)
    router.post("/v1/connections/preview", preview, permission=WRITE)
    router.post("/v1/connections/estimate", estimate, permission=WRITE,
                audit="connection.estimate")
    router.get("/v1/connections", list_connections, permission=READ)
    router.post("/v1/connections", create_connection, permission=WRITE,
                audit="connection.create")
    router.get("/v1/connections/{id}", get_connection, permission=READ)
    router.put("/v1/connections/{id}", update_connection, permission=WRITE,
               audit="connection.update")
    router.delete("/v1/connections/{id}", delete_connection, permission=WRITE,
                  audit="connection.delete")
    router.get("/v1/connections/{id}/health", connection_health, permission=READ)
    router.get("/v1/connections/{id}/rejects", list_rejects, permission=READ)
    router.delete("/v1/connections/{id}/rejects", clear_rejects, permission=WRITE,
                  audit="connection.clear_rejects")
    router.post("/v1/connections/{id}/pause", pause_connection, permission=WRITE,
                audit="connection.pause")
    router.post("/v1/connections/{id}/resume", resume_connection, permission=WRITE,
                audit="connection.resume")
    router.post("/v1/connections/{id}/rotate", rotate_connection, permission=WRITE,
                audit="connection.rotate")

    router.get("/v1/threat-feeds", list_feeds, permission=FEEDS_READ)
    router.post("/v1/threat-feeds", create_feed, permission=FEEDS_WRITE,
                audit="threat_feed.create")
    router.post("/v1/threat-feeds/test", test_feed, permission=FEEDS_WRITE)
    router.get("/v1/threat-feeds/{id}", get_feed, permission=FEEDS_READ)
    router.put("/v1/threat-feeds/{id}", update_feed, permission=FEEDS_WRITE,
               audit="threat_feed.update")
    router.delete("/v1/threat-feeds/{id}", delete_feed, permission=FEEDS_WRITE,
                  audit="threat_feed.delete")
    router.post("/v1/threat-feeds/{id}/refresh", refresh_feed, permission=FEEDS_WRITE,
                audit="threat_feed.refresh")


def _service(app: Any) -> Any:
    return app.service("connections")


# -- threat-intelligence feeds -------------------------------------------------------------


def list_feeds(app: Any, request: Any) -> Dict[str, Any]:
    """Every feed with its type, URL without credentials, schedule, last refresh,
    indicators by kind, what the last refresh added and removed, and its last error.
    `presets` lists the built-in feeds with their licence."""
    return feeds.list_feeds(_service(app))


def create_feed(app: Any, request: Any) -> Response:
    made = feeds.create_feed(_service(app), request.json_object(), request.principal,
                             request.access.allowed(ADMIN))
    return Response.created(made, "/v1/threat-feeds/%s" % made["id"])


def test_feed(app: Any, request: Any) -> Dict[str, Any]:
    return feeds.test_feed(_service(app), request.json_object(),
                           request.access.allowed(ADMIN))


def get_feed(app: Any, request: Any) -> Dict[str, Any]:
    return feeds.get_feed(_service(app), request.params["id"])


def update_feed(app: Any, request: Any) -> Dict[str, Any]:
    return feeds.update_feed(_service(app), request.params["id"], request.json_object(),
                             request.principal, request.access.allowed(ADMIN))


def delete_feed(app: Any, request: Any) -> Dict[str, Any]:
    return feeds.delete_feed(_service(app), request.params["id"], request.principal)


def refresh_feed(app: Any, request: Any) -> Dict[str, Any]:
    return feeds.refresh_feed(_service(app), request.params["id"])


def list_sources(app: Any, request: Any) -> Dict[str, Any]:
    """The catalog. `?category=` and `?q=` narrow it; it is not paged (under 100 types)."""
    items = _service(app).sources()
    category = request.str_query("category")
    if category:
        items = [item for item in items if item["category"] == category]
    text = (request.str_query("q") or "").strip().lower()
    if text:
        items = [item for item in items
                 if text in item["name"].lower() or text in item["id"].lower()
                 or text in item["vendor"].lower()]
    return {"items": items, "next": None, "total": len(items)}


def get_source(app: Any, request: Any) -> Dict[str, Any]:
    """One catalog entry: what the source is, what to prepare, each field with an
    example and where to find it, the permissions and the time to the first event."""
    return _service(app).source(request.params["id"])


def source_recipes(app: Any, request: Any) -> Dict[str, Any]:
    """The ways to bring one source type in, the recommended one first: the vendor's
    own delivery, open-source collectors, and the built-in collector as the fallback.
    Each has a configuration that points at this server. `?receiver_id=` fills the
    receiver of a push connection in; the token is always a placeholder."""
    from trailgrep.connections import recipes
    config = getattr(app, "config", None) or {}
    return recipes.answer(request.params["id"], config.get("public_url"),
                          request.str_query("receiver_id"))


def test_connection(app: Any, request: Any) -> Dict[str, Any]:
    return _service(app).test(checked_body(app, request))


def discover(app: Any, request: Any) -> Dict[str, Any]:
    return _service(app).discover(checked_body(app, request))


def preview(app: Any, request: Any) -> Dict[str, Any]:
    return _service(app).preview(checked_body(app, request))


def estimate(app: Any, request: Any) -> Dict[str, Any]:
    return _service(app).estimate(request.json_object())


def list_connections(app: Any, request: Any) -> Dict[str, Any]:
    filters = {name: request.str_query(name) for name in _FILTERS if request.str_query(name)}
    return _service(app).list_connections(request.int_query("limit", 50, 1, 500),
                                          request.str_query("cursor"), filters)


def create_connection(app: Any, request: Any) -> Response:
    created = _service(app).create_connection(checked_body(app, request), request.principal)
    return Response.created(created, "/v1/connections/%s" % created["id"])


def get_connection(app: Any, request: Any) -> Dict[str, Any]:
    return _service(app).get_connection(request.params["id"])


def update_connection(app: Any, request: Any) -> Dict[str, Any]:
    return _service(app).update_connection(
        request.params["id"], checked_body(app, request, request.params["id"]),
        request.principal)


def delete_connection(app: Any, request: Any) -> Dict[str, Any]:
    return _service(app).delete_connection(request.params["id"],
                                           request.json_object(required=False),
                                           request.principal)


def connection_health(app: Any, request: Any) -> Dict[str, Any]:
    return _service(app).health(request.params["id"])


def _reads_all_of(request: Any, index: Any) -> bool:
    """True when the caller may read every event of an index as it is: the index is in
    their data scope, with no row filter and no masked field. The text of a rejected
    record is raw data of that index and is shown only then."""
    if not isinstance(index, str) or not request.access.allowed("query:run", index):
        return False
    scope = getattr(request.access, "scope", None)
    if scope is None:
        return True
    found = scope.for_index(index)
    return bool(found.allowed and not found.restriction_filters and not found.mask_sets)


def list_rejects(app: Any, request: Any) -> Dict[str, Any]:
    """The last records the connection could not use, the newest first: at most 500,
    at most 4 KB of each, none older than 7 days. `?reason=` keeps one reason code;
    `?limit=` and `?cursor=` page. `text` is null with `text_status: "hidden"` for a
    caller who may not read all of the connection's index."""
    from trailgrep.connections import manager, rejects
    svc = _service(app)
    record = manager.get_record(svc, request.params["id"])
    return rejects.page(svc, record, request.int_query("limit", 50, 1, 500),
                        request.str_query("cursor"), request.str_query("reason"),
                        _reads_all_of(request, record.body.get("index")))


def clear_rejects(app: Any, request: Any) -> Dict[str, Any]:
    """Drop every kept rejected record of the connection. Like deleting the connection,
    the body carries its name: `{"name": "..."}`."""
    from trailgrep.connections import manager, rejects
    svc = _service(app)
    record = manager.get_record(svc, request.params["id"])
    return rejects.clear(svc, record, request.json_object(required=False))


def pause_connection(app: Any, request: Any) -> Dict[str, Any]:
    return _service(app).pause(request.params["id"], request.principal)


def resume_connection(app: Any, request: Any) -> Dict[str, Any]:
    return _service(app).resume(request.params["id"], request.principal)


def rotate_connection(app: Any, request: Any) -> Dict[str, Any]:
    return _service(app).rotate(request.params["id"], request.json_object(required=False),
                                request.principal)
