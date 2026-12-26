"""Liveness, status, Home, the metrics page and the API description. See
docs/spec/api.md and docs/spec/product.md section 4.

    GET /healthz            no sign-in; says only that the process answers
    GET /v1/status          engine, sources, rules, sinks and the server's own parts
    GET /v1/home            everything the Home page shows, for this caller
    GET /metrics            the server's measurements in the Prometheus text format
    GET /v1/openapi.json    this API as an OpenAPI 3 document, built from the router
    GET /v1/admin/secrets           which key each stored secret is encrypted with
    POST /v1/admin/secrets/rotate   re-encrypt the stored secrets with the current key
"""

from typing import Any

from trailgrep.api import ApiError, Request
from trailgrep.store import timestamp

METRICS_PERMISSION = "settings:read"
#: Rotating the stored secrets is for administrators: of the built-in roles only
#: `admin` may change the settings.
SECRETS_PERMISSION = "settings:write"


def register(router: Any) -> None:
    router.get("/healthz", healthz, auth=False)
    router.get("/v1/status", status, permission="health:read")
    router.get("/v1/home", home)
    # A scraper that sends the metrics token instead is let in by the server before
    # this route is reached (`App._metrics_door`); it never gets a principal.
    router.get("/metrics", metrics, permission=METRICS_PERMISSION)
    router.get("/v1/openapi.json", openapi)
    router.get("/v1/admin/secrets", secrets_status, permission=SECRETS_PERMISSION)
    router.post("/v1/admin/secrets/rotate", secrets_rotate, permission=SECRETS_PERMISSION,
                audit="secrets.rotate", max_body=4096)


def healthz(app: Any, request: Request) -> Any:
    """Liveness for load balancers and container probes. Without a sign-in it touches
    neither the engine nor the database, so it answers while they are slow. A caller
    who may read the settings also gets `process`: the role of this process (`primary`,
    `standby`, `api` or `worker`) and which process holds the worker lease."""
    answer = {"status": "ok", "time": timestamp(app.now())}
    access = getattr(request, "access", None)
    if access is not None and access.allowed(METRICS_PERMISSION):
        from trailgrep.server.home import process_state
        answer["process"] = process_state(app)
    return answer


def status(app: Any, request: Request) -> Any:
    """The state of the engine, the sources, the rules, the sinks and the server's own
    parts, for the caller's permissions."""
    from trailgrep.server.home import status as build
    return build(app, request)


def home(app: Any, request: Request) -> Any:
    """One response with every Home panel the caller may see. A panel whose service is
    not running is null and `reasons` says why."""
    from trailgrep.server.home import home as build
    return build(app, request)


def metrics(app: Any, request: Request) -> Any:
    """Requests by route and status, latency, ingest, queries, alerts, sink deliveries,
    scheduler lag and engine reachability, in the Prometheus text format. A monitoring
    system may send the metrics token (`TRAILGREP_METRICS_TOKEN`) as a bearer token instead
    of signing in."""
    registry = getattr(app, "metrics", None)
    if registry is None:
        raise ApiError.unavailable("This server keeps no metrics.", "service_unavailable")
    from trailgrep.server.metrics import page
    return page(registry)


def openapi(app: Any, request: Request) -> Any:
    """This API as an OpenAPI 3 document: every path and method the server registers,
    with its permission as `x-permission`. Any signed-in caller may read it."""
    from trailgrep.server.openapi import document_for
    return document_for(app)


def _secret_limit(request: Request) -> int:
    given = (getattr(request, "query", None) or {}).get("limit")
    if given in (None, ""):
        return 500
    try:
        limit = int(given)
    except (TypeError, ValueError):
        limit = 0
    if not 1 <= limit <= 5000:
        raise ApiError.bad_request("`limit` must be a whole number from 1 to 5000.",
                                   field="limit")
    return limit


def secrets_status(app: Any, request: Request) -> Any:
    """Which encryption key each stored secret is under: the id of the current key, the
    ids of the earlier keys the server was started with, how many stored values are
    under each, and the values that still wait for a rotation (`items`, at most
    `limit`, 500 unless given). A key id is a fingerprint of a key. No secret and no key
    is in the answer."""
    return app.store.secret_status(_secret_limit(request))


def secrets_rotate(app: Any, request: Request) -> Any:
    """Re-encrypt every stored secret with the current key (`TRAILGREP_SECRET_KEY`). Run it
    after starting the server with the new key in `TRAILGREP_SECRET_KEY` and the previous
    one in `TRAILGREP_SECRET_KEY_OLD`. The body is empty: a key is never sent to the API.
    Answers `rotated`, the number of values rewritten (0 when all were current, so the
    call is safe to repeat), and the state afterwards. It is refused, and nothing is
    changed, when no key is set (`secret_key_missing`) or when a stored value is under
    a key the server was not given (`old_key_missing`)."""
    from trailgrep.store.errors import SecretError
    store = app.store
    before = store.secret_status(1)
    if not before["key_set"]:
        app.audit(request, "secrets.rotate", None,
                  {"reason": "TRAILGREP_SECRET_KEY is not set"}, "failure")
        raise ApiError.conflict(
            "TRAILGREP_SECRET_KEY is not set, so no secret is stored encrypted and there is "
            "nothing to rotate.", "secret_key_missing")
    if before["unreadable"]:
        missing = sorted(row["key_id"] for row in before["keys"]
                         if row["state"] == "unreadable")
        app.audit(request, "secrets.rotate", None,
                  {"reason": "a stored secret is under a key the server was not given",
                   "missing_key_ids": missing, "values": before["unreadable"]}, "failure")
        raise ApiError.conflict(
            "%d stored secret%s under a key this server was not started with (key id %s). "
            "Nothing was changed. Put that key in TRAILGREP_SECRET_KEY_OLD, restart, and "
            "rotate again." % (before["unreadable"],
                               " is" if before["unreadable"] == 1 else "s are",
                               ", ".join(missing)),
            "old_key_missing", missing_key_ids=missing)
    try:
        rotated = store.rotate_secrets(actor=request.principal)
    except SecretError as err:
        app.audit(request, "secrets.rotate", None,
                  {"reason": str(getattr(err, "message", None) or err)}, "failure")
        raise ApiError.conflict(
            "A stored secret cannot be read with the keys given, so nothing was "
            "changed: %s." % (getattr(err, "message", None) or err), "secret_unreadable")
    if rotated:
        request.audited = True  # type: ignore[attr-defined]  # the store recorded it
    else:
        app.audit(request, "secrets.rotate", None,
                  {"values": 0, "key_id": before["key_id"]})
    after = store.secret_status(1)
    return {"rotated": rotated, "key_id": after["key_id"],
            "old_key_ids": after["old_key_ids"],
            "old_keys_still_needed": bool(after["old"] or after["unreadable"]),
            "status": {key: after[key] for key in (
                "values", "current", "old", "unreadable", "references", "needs_rotation")}}
