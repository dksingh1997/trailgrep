"""`/v1/demo` through the router, without sockets."""

import time

import pytest

from trailgrep.api import Router
from trailgrep.api.routes import demo as demo_routes
from trailgrep.api.testing import FakeApp, call
from trailgrep.auth import Principal

NOW = 1797775200.0          # 2026-12-20T14:00:00Z
SMALL = {"days": 1, "events": 2000, "seed": 4}


@pytest.fixture()
def app(tmp_path):
    made = FakeApp(data_dir=str(tmp_path), now=lambda: NOW)
    router = Router()
    demo_routes.register(router)
    made.router = router
    return made


def _user(app, role):
    record = app.auth.create_user("%s-user" % role, None, roles=[role])
    return Principal("user", user_id=record.id, username="%s-user" % role)


def test_absent_then_seeded_then_removed(app):
    response = call(app, app.router, "GET", "/v1/demo")
    assert response.status == 200
    assert response.json_body() == {"present": False, "state": "absent", "summary": None,
                                    "progress": None, "error": None}

    response = call(app, app.router, "POST", "/v1/demo/seed", dict(SMALL, wait=True))
    assert response.status == 200
    body = response.json_body()
    assert body["present"] is True and body["state"] == "ready" and body["error"] is None
    assert body["summary"]["days"] == 1 and body["summary"]["seed"] == 4
    assert body["summary"]["alerts"]["total"] > 20
    assert len(body["summary"]["stories"]) == 5

    again = call(app, app.router, "POST", "/v1/demo/seed", dict(SMALL, wait=True))
    assert again.status == 200 and again.json_body()["summary"] == body["summary"]
    assert call(app, app.router, "GET", "/v1/demo").json_body()["summary"] == body["summary"]

    response = call(app, app.router, "DELETE", "/v1/demo")
    assert response.status == 200
    removed = response.json_body()["removed"]
    assert removed["connections"] == 10 and removed["alerts"] == body["summary"]["alerts"]["total"]
    assert call(app, app.router, "GET", "/v1/demo").json_body()["state"] == "absent"
    assert call(app, app.router, "DELETE", "/v1/demo").json_body() == {"removed": {}}


def test_seeding_without_wait_answers_at_once_and_can_be_polled(app):
    response = call(app, app.router, "POST", "/v1/demo/seed", SMALL)
    assert response.status == 202
    assert response.json_body()["state"] == "seeding"
    second = call(app, app.router, "POST", "/v1/demo/seed", SMALL)
    assert second.status == 202
    busy = call(app, app.router, "DELETE", "/v1/demo")
    assert busy.status == 409 and busy.json_body()["error"]["code"] == "demo_busy"
    seen = set()
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        body = call(app, app.router, "GET", "/v1/demo").json_body()
        if body["state"] != "seeding":
            break
        assert body["present"] is False and body["summary"] is None
        seen.add((body["progress"] or {}).get("stage"))
        time.sleep(0.05)
    assert body["state"] == "ready" and body["present"] is True and body["progress"] is None
    assert seen - {None, "starting"}
    assert body["summary"]["connections"] == 10


def test_roles_without_settings_write_are_refused(app):
    for role in ("reader", "analyst", "detection_engineer"):
        principal = _user(app, role)
        assert call(app, app.router, "GET", "/v1/demo", principal=principal).status == 200
        refused = call(app, app.router, "POST", "/v1/demo/seed", SMALL, principal=principal)
        assert refused.status == 403
        assert call(app, app.router, "DELETE", "/v1/demo", principal=principal).status == 403
    assert app.store.count("connections") == 0
    assert call(app, app.router, "GET", "/v1/demo").json_body()["state"] == "absent"


def test_an_admin_may_seed(app):
    admin = _user(app, "admin")
    response = call(app, app.router, "POST", "/v1/demo/seed", dict(SMALL, wait=True),
                    principal=admin)
    assert response.status == 200 and response.json_body()["present"] is True


@pytest.mark.parametrize("body, field", [
    ({"days": 0}, "days"), ({"days": 31}, "days"), ({"days": "7"}, "days"),
    ({"events": 10}, "events"), ({"events": 5000000}, "events"), ({"seed": -1}, "seed"),
    ({"wait": "yes"}, "wait"), ({"size": "200MB"}, "size"),
])
def test_bad_options_are_refused_with_the_field(app, body, field):
    response = call(app, app.router, "POST", "/v1/demo/seed", body)
    assert response.status == 400
    assert response.json_body()["error"]["field"] == field
    assert app.store.count("settings") == 0


def test_a_server_without_a_data_directory_says_so():
    app = FakeApp(now=lambda: NOW)
    router = Router()
    demo_routes.register(router)
    response = call(app, router, "POST", "/v1/demo/seed", dict(SMALL, wait=True))
    assert response.status == 503
    assert response.json_body()["error"]["code"] == "no_data_dir"


def test_routes_name_their_permission_and_audit_action(app):
    found = {(route.method, route.pattern): (route.permission, route.audit)
             for route in app.router.routes()}
    assert found == {("GET", "/v1/demo"): (("health:read",), None),
                     ("POST", "/v1/demo/seed"): (("settings:write",), "demo.seed"),
                     ("DELETE", "/v1/demo"): (("settings:write",), "demo.remove")}


def test_the_route_module_loads_with_the_others():
    from trailgrep.api.routes import load_all
    router = Router()
    report = load_all(router)
    assert report["demo"] == "ok"


def test_a_load_that_fails_is_reported_and_can_be_tried_again(app, monkeypatch):
    def broken(app, **options):
        raise RuntimeError("the disk is full")

    working = demo_routes.demo.seed
    monkeypatch.setattr(demo_routes.demo, "seed", broken)
    assert call(app, app.router, "POST", "/v1/demo/seed", SMALL).status == 202
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        body = call(app, app.router, "GET", "/v1/demo").json_body()
        if body["state"] != "seeding":
            break
        time.sleep(0.01)
    assert body["state"] == "failed" and body["present"] is False
    assert body["error"] == "RuntimeError: the disk is full"
    assert any("the disk is full" in line for line in app.logs)

    monkeypatch.setattr(demo_routes.demo, "seed", working)
    response = call(app, app.router, "POST", "/v1/demo/seed", dict(SMALL, wait=True))
    assert response.status == 200
    assert response.json_body()["state"] == "ready" and response.json_body()["error"] is None


def test_a_new_app_does_not_inherit_another_apps_run(tmp_path):
    router = Router()
    demo_routes.register(router)
    first = FakeApp(data_dir=str(tmp_path / "one"), now=lambda: NOW)
    with demo_routes._runs_lock:
        demo_routes._runs[id(first)] = {"app": lambda: object(), "running": True,
                                        "progress": {"stage": "ingest"}, "error": None}
    assert call(first, router, "GET", "/v1/demo").json_body()["state"] == "absent"
