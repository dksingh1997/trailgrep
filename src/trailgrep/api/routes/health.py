"""System health: the top-bar dot and the Settings page behind it.

    GET /v1/health            overall status, the reason in words, each part in brief
    GET /v1/health/sources    one row per connection (from the connections service)
    GET /v1/health/rules      rules that fail, run slowly or never fired (from detect)
    GET /v1/health/sinks      delivery failures per alert destination, last 24 hours
    GET /v1/health/engine     the search engine, its indexes and the ingest lag
    GET /v1/health/storage    free space for the data directory and the store's size
    GET /v1/health/ingest     the ingest lag on its own
    GET /v1/health/history    when each part changed state, newest first

All need `health:read`. Every answer has `status` (`ok`, `degraded`, `down`, `unknown`:
the words the web app shows), `level` (`ok`, `warn`, `fail`, `unknown`), `summary` in
plain words, `fix`, and `since` (when the current state began). A part whose service is
not running answers `unknown`; it is never an error. `?refresh=true` runs the checks
again instead of using the reading of the last few seconds.
"""

from typing import Any, Callable, Dict

from trailgrep.api import ApiError
from trailgrep.health.service import HealthService

_PARTS = ("sources", "rules", "sinks", "engine", "storage", "ingest")


def register(router: Any) -> None:
    router.get("/v1/health", get_health, permission="health:read")
    router.get("/v1/health/history", get_history, permission="health:read")
    for part in _PARTS:
        router.get("/v1/health/%s" % part, _part(part), permission="health:read")


def _service(app: Any) -> HealthService:
    """The running health service, or one made for this app when the service was not
    loaded (health must answer even then)."""
    found = app.services.get("health")
    if found is None:
        found = getattr(app, "_health_fallback", None)
        if found is None:
            found = HealthService(app)
            try:
                setattr(app, "_health_fallback", found)
            except Exception:  # noqa: BLE001 - an app that takes no attributes
                pass
    return found


def _refresh(request: Any) -> bool:
    return bool(request.bool_query("refresh"))


def get_health(app: Any, request: Any) -> Dict[str, Any]:
    return _service(app).overall(refresh=_refresh(request), request=request)


def get_history(app: Any, request: Any) -> Dict[str, Any]:
    part = request.str_query("part") or None
    if part is not None and part not in _PARTS and part != "overall":
        raise ApiError.bad_request("`part` must be one of: overall, %s." % ", ".join(_PARTS),
                                   field="part")
    items = _service(app).history(part, limit=200, request=request)
    return {"items": items, "total": len(items), "next": None}


def _part(name: str) -> Callable[[Any, Any], Dict[str, Any]]:
    def handler(app: Any, request: Any) -> Dict[str, Any]:
        found = _service(app).check(name, refresh=_refresh(request), request=request)
        if found is None:
            raise ApiError.not_found("health check")
        wanted = request.str_query("status")
        if wanted and isinstance(found.get("items"), list):
            names = set(part.strip() for part in str(wanted).split(",") if part.strip())
            found["items"] = [item for item in found["items"] if item.get("status") in names]
            found["total"] = len(found["items"])
        if isinstance(found.get("items"), list):
            found.setdefault("next", None)
        return found
    handler.__name__ = "get_health_%s" % name
    return handler
