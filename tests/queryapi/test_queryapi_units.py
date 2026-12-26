"""Small parts: time ranges, settings, errors and how the route modules register."""

import pytest
from queryapi_testlib import NOW

from trailgrep.api import Router
from trailgrep.api.router import error_response
from trailgrep.queryapi import settings
from trailgrep.queryapi.errors import QueryApiError, bad_request, conflict, forbidden, not_found
from trailgrep.queryapi.timerange import duration_seconds, resolve_range, resolve_time, rfc3339


@pytest.mark.parametrize("value, floor, ceiling", [
    (None, None, None),
    ("", None, None),
    ("now", NOW, NOW),
    ("-15m", NOW - 900, NOW - 900),
    ("-7d", NOW - 7 * 86400, NOW - 7 * 86400),
    ("+5m", NOW + 300, NOW + 300),
    ("2026-12-24T10:00:00Z", NOW - 7200, NOW - 7200),
    ("2026-12-24T10:00:00.5Z", NOW - 7200, NOW - 7199),       # an exclusive end rounds up
    ("2026-12-24T15:30:00+05:30", NOW - 7200, NOW - 7200),
    (NOW - 60, NOW - 60, NOW - 60),
    (NOW - 60.25, NOW - 61, NOW - 60),
    (str(NOW - 60), NOW - 60, NOW - 60),
])
def test_resolve_time(value, floor, ceiling):
    assert resolve_time(value, NOW, "start") == floor
    assert resolve_time(value, NOW, "end", ceil=True) == ceiling


@pytest.mark.parametrize("value", ["yesterday", "15m", "2026-12-24", "-1d@d", True, [NOW], {"a": 1},
                                   float("nan"), float("inf")])
def test_what_is_not_a_time(value):
    with pytest.raises(QueryApiError) as caught:
        resolve_time(value, NOW, "start")
    assert caught.value.status == 400 and caught.value.details["field"] == "start"
    assert "RFC 3339" in caught.value.message


def test_resolve_range():
    assert resolve_range("-1h", "now", NOW) == (NOW - 3600, NOW)
    assert resolve_range(None, None, NOW) == (None, None)
    assert resolve_range("-1h", None, NOW) == (NOW - 3600, None)
    assert resolve_range(None, "-1h", NOW) == (None, NOW - 3600)
    for start, end in (("now", "-1h"), ("-1h", "-1h"), (NOW, NOW)):
        with pytest.raises(QueryApiError) as caught:
            resolve_range(start, end, NOW)
        assert caught.value.details["field"] == "start"
    with pytest.raises(QueryApiError) as caught:
        resolve_range("-1h", "later", NOW)
    assert caught.value.details["field"] == "end"


@pytest.mark.parametrize("value, seconds", [(None, 300), ("", 300), ("60", 60), ("2m", 120),
                                            ("0", 0), ("1h", 3600), (30, 30), (2.9, 2),
                                            (" 5m ", 300), ("7d", 604800)])
def test_duration_seconds(value, seconds):
    assert duration_seconds(value, "before", 300, 604800) == seconds


@pytest.mark.parametrize("value", ["abc", "-5", "8d", True, "nan", "inf", "1e3", -1, 10 ** 9])
def test_what_is_not_a_duration(value):
    with pytest.raises(QueryApiError) as caught:
        duration_seconds(value, "before", 300, 604800)
    assert caught.value.status == 400 and caught.value.details["field"] == "before"


def test_rfc3339():
    assert rfc3339(NOW) == "2026-12-24T12:00:00Z"
    assert rfc3339(NOW + 0.9) == "2026-12-24T12:00:00Z"
    assert rfc3339(0) == "1970-01-01T00:00:00Z"
    assert rfc3339(None) is None


def test_settings_defaults_and_overrides(app):
    assert settings.load(app) == {"export_max_rows": 100000, "job_max_rows": 100000,
                                  "job_ttl_seconds": 3600, "history_per_user": 200}
    app.store.set_setting("query", {"export_max_rows": 500, "job_ttl_seconds": 0,
                                    "job_max_rows": "many", "history_per_user": True,
                                    "unknown": 1})
    assert settings.load(app) == {"export_max_rows": 500, "job_max_rows": 100000,
                                  "job_ttl_seconds": 3600, "history_per_user": 200}
    app.store.set_setting("query", ["not", "an", "object"])
    assert settings.load(app) == settings.DEFAULTS


def test_errors_become_api_error_responses():
    cases = [(bad_request("Bad thing.", "limit"), 400, "invalid_request", {"field": "limit"}),
             (bad_request("Bad thing."), 400, "invalid_request", {}),
             (forbidden("No.", index="secret"), 403, "forbidden", {"index": "secret"}),
             (not_found("index"), 404, "not_found", {}),
             (conflict("Taken.", "index_exists"), 409, "index_exists", {}),
             (QueryApiError(429, "too_many_jobs", "Slow down."), 429, "too_many_jobs", {})]
    for err, status, code, details in cases:
        assert err.status == status and err.code == code
        body = err.to_dict()["error"]
        assert body["code"] == code and body["message"] == err.message
        for key, value in details.items():
            assert body[key] == value
        assert error_response(err).status == status
    assert not_found("index").message == "No such index."


def test_the_three_route_modules_register_without_clashing(router):
    routes = sorted((route.method, route.pattern) for route in router.routes())
    assert len(routes) == len(set(routes)) >= 22
    for expected in [("POST", "/v1/query"), ("POST", "/v1/query/validate"),
                     ("POST", "/v1/query/suggest"), ("POST", "/v1/query/histogram"),
                     ("POST", "/v1/query/export"), ("GET", "/v1/query/context"),
                     ("POST", "/v1/query/jobs"), ("GET", "/v1/query/jobs"),
                     ("GET", "/v1/query/jobs/{id}"), ("DELETE", "/v1/query/jobs/{id}"),
                     ("GET", "/v1/query/history"),
                     ("GET", "/v1/indexes"), ("POST", "/v1/indexes"),
                     ("GET", "/v1/indexes/{name}"), ("PATCH", "/v1/indexes/{name}"),
                     ("DELETE", "/v1/indexes/{name}"), ("GET", "/v1/indexes/{name}/fields"),
                     ("GET", "/v1/saved-queries"), ("POST", "/v1/saved-queries"),
                     ("GET", "/v1/saved-queries/{id}"), ("PUT", "/v1/saved-queries/{id}"),
                     ("DELETE", "/v1/saved-queries/{id}")]:
        assert expected in routes, expected


def test_every_route_names_a_permission_the_catalogue_knows(router):
    from trailgrep.auth.permissions import PERMISSIONS
    for route in router.routes():
        assert route.permission, route.pattern
        for name in route.permission:
            assert name in PERMISSIONS, (route.pattern, name)


def test_the_routes_load_with_every_other_route_module():
    from trailgrep.api.routes import load_all
    made = Router()
    load_all(made, strict=True)                    # raises on a duplicate (method, pattern)


def test_the_service_module_follows_the_contract(app):
    from trailgrep.queryapi import service
    assert service.NAME == "queryapi" and service.TICK_SECONDS == 60
    made = service.create(app)
    try:
        assert callable(made.tick) and callable(made.stop)
        made.tick(app.now())
    finally:
        made.stop()
    assert service.get(app) is service.get(app)
    assert app.services["queryapi"] is service.get(app)


def test_every_endpoint_the_web_app_calls_here_has_a_route(router):
    """`web/lib/endpoints.js` lists what the web app calls. Each of its endpoints under
    the paths this area owns must be routed (`/v1/query/translate` belongs to another
    module; legal hold, deletions and the ingest budget are in the lifecycle module)."""
    import io
    import os
    import re
    path = os.path.join(os.path.dirname(__file__), "..", "..", "web", "lib", "endpoints.js")
    if not os.path.exists(path):
        pytest.skip("no web app in this tree")
    with io.open(path, encoding="utf-8") as handle:
        listed = re.findall(r'\["([A-Z]+)",\s*"(/v1/[^"]+)"\]', handle.read())
    mine = [(method, pattern) for method, pattern in listed
            if re.match(r"/v1/(query|indexes|saved-queries|usage/budget)(/|$)", pattern)
            and pattern != "/v1/query/translate"]
    assert len(mine) >= 20
    from trailgrep.api.routes import lifecycle
    lifecycle.register(router)
    routes = {(route.method, route.pattern) for route in router.routes()}
    assert [entry for entry in mine if entry not in routes] == []
