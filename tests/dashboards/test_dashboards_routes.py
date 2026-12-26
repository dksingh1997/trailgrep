"""The dashboard routes: each one's success shape, and refusals."""

from trailgrep.api import Router
from trailgrep.api.routes import dashboards as routes
from trailgrep.api.testing import FakeApp, call
from trailgrep.auth import Principal
from trailgrep.dashboards import service as dashboard_service

NOW = 1797854400.0   # 2026-12-21T12:00:00Z
BRIEF = {"id", "name", "description", "panel_count", "owner", "tags", "builtin", "created_at",
         "updated_at", "owner_id", "visibility", "shared_with_roles", "editors", "is_owner",
         "can_edit"}
FULL = BRIEF | {"version", "range", "refresh_seconds", "variables", "panels"}
PANEL = {"id", "title", "description", "query", "chart", "range", "options", "x", "y", "w", "h"}


def make():
    app = FakeApp(now=lambda: NOW)
    app.services["dashboards"] = dashboard_service.create(app)
    router = Router()
    routes.register(router)
    app.engine.add("main", [
        {"_time": "2026-12-21T11:%02d:00.000Z" % minute, "_type": "aws:cloudtrail",
         "eventSource": "s3.amazonaws.com" if minute % 2 else "iam.amazonaws.com",
         "ecs": {"user": {"name": "u%d" % (minute % 3)},
                 "cloud": {"account": {"id": "111122223333"}}}}
        for minute in range(20)])
    return app, router


def user(app, name, roles):
    record = app.auth.create_user(name, roles=roles)
    return Principal("user", user_id=record.id, username=name)


def new_board(app, router, principal=None, **body):
    body.setdefault("name", "AWS activity")
    body.setdefault("panels", [
        {"title": "API calls per hour", "chart": "timechart",
         "query": "_type=aws:cloudtrail | timechart span=1h count()", "x": 0, "y": 0, "w": 8,
         "h": 4, "range": None},
        {"title": "Top callers", "chart": "top",
         "query": "_type=aws:cloudtrail ecs.user.name=$user | top 10 ecs.user.name"}])
    body.setdefault("variables", [{"name": "user", "type": "text"}])
    response = call(app, router, "POST", "/v1/dashboards", body, principal=principal)
    assert response.status == 201, response.json_body()
    return response.json_body()


def test_service_module_contract():
    assert dashboard_service.NAME == "dashboards"
    assert callable(dashboard_service.create)


def test_create_and_get():
    app, router = make()
    author = user(app, "priya", ["admin"])
    response = call(app, router, "POST", "/v1/dashboards",
                    {"name": "AWS activity", "description": "API calls.", "tags": ["aws"],
                     "panels": [{"title": "Calls", "chart": "stat",
                                 "query": "_type=aws:cloudtrail | count"}]},
                    principal=author)
    assert response.status == 201
    body = response.json_body()
    assert set(body) == FULL
    assert dict(response.headers)["Location"] == "/v1/dashboards/" + body["id"]
    assert body["owner"] == "priya" and body["panel_count"] == 1 and body["builtin"] is None
    assert body["range"] == {"start": "-24h", "end": "now"} and body["version"] == 1
    assert set(body["panels"][0]) == PANEL
    assert body["panels"][0]["id"] == "pnl_01" and body["panels"][0]["range"] is None
    assert (body["panels"][0]["x"], body["panels"][0]["y"]) == (0, 0)
    assert body["owner_id"] == author.user_id and body["visibility"] == "workspace"
    assert body["is_owner"] is True and body["can_edit"] is True
    assert body["shared_with_roles"] == [] and body["editors"] == []
    response = call(app, router, "GET", "/v1/dashboards/" + body["id"], principal=author)
    assert response.status == 200 and response.json_body() == body
    assert call(app, router, "GET", "/v1/dashboards/dash_missing").status == 404


def test_create_refuses_what_it_cannot_store():
    app, router = make()
    bad = [
        {"panels": []},                                                    # no name
        {"name": "x", "panels": [{"query": "*", "chart": "donut"}]},       # unknown chart
        {"name": "x", "panels": [{"chart": "stat"}]},                      # no query
        {"name": "x", "panels": [{"query": "*", "chart": "stat", "x": 8, "w": 6}]},
        {"name": "x", "panels": [{"query": "*", "chart": "stat", "range": {"start": "soon"}}]},
        {"name": "x", "variables": [{"name": "1bad"}]},
        {"name": "x", "variables": [{"name": "a"}, {"name": "a"}]},
        {"name": "x", "variables": [{"name": "a", "type": "list"}]},       # a list needs values
        {"name": "x", "variables": [{"name": "a", "type": "query"}]},      # a query is needed
        {"name": "x", "range": {"start": "-1h", "end": "-2h", "zone": "x"}},
        {"name": "x", "colour": "red"},
        {"name": "x", "refresh_seconds": 1},
    ]
    for body in bad:
        response = call(app, router, "POST", "/v1/dashboards", body)
        assert response.status == 400, body
        assert response.json_body()["error"]["code"] == "invalid_resource"
    assert call(app, router, "POST", "/v1/dashboards", [1]).status == 400


def test_list_with_filters_and_paging():
    app, router = make()
    first = new_board(app, router, name="AWS activity", tags=["aws"])
    second = new_board(app, router, name="Identity", description="Sign-ins across Okta.",
                       panels=[], variables=[])
    body = call(app, router, "GET", "/v1/dashboards?sort=name").json_body()
    assert set(body) == {"items", "total", "next"} and body["total"] == 2 and body["next"] is None
    assert [item["id"] for item in body["items"]] == [first["id"], second["id"]]
    assert all(set(item) == BRIEF for item in body["items"])
    assert body["items"][0]["panel_count"] == 2 and body["items"][1]["panel_count"] == 0
    body = call(app, router, "GET", "/v1/dashboards?sort=-name&limit=1").json_body()
    assert [item["name"] for item in body["items"]] == ["Identity"] and body["next"] == "1"
    body = call(app, router, "GET", "/v1/dashboards?sort=-name&limit=1&cursor=1").json_body()
    assert [item["name"] for item in body["items"]] == ["AWS activity"] and body["next"] is None
    assert [item["name"] for item in call(app, router, "GET", "/v1/dashboards?q=okta")
            .json_body()["items"]] == ["Identity"]
    assert [item["name"] for item in call(app, router, "GET", "/v1/dashboards?tag=aws")
            .json_body()["items"]] == ["AWS activity"]
    assert call(app, router, "GET", "/v1/dashboards?sort=colour").status == 400


def test_put_replaces_and_patch_changes():
    app, router = make()
    board = new_board(app, router, description="before", tags=["aws"])
    url = "/v1/dashboards/" + board["id"]
    response = call(app, router, "PUT", url, {
        "name": "AWS, renamed", "panels": [dict(board["panels"][0], title="Calls")]})
    assert response.status == 200
    body = response.json_body()
    assert set(body) == FULL and body["name"] == "AWS, renamed" and body["version"] == 2
    assert body["description"] == "" and body["tags"] == [] and body["variables"] == []
    assert [panel["title"] for panel in body["panels"]] == ["Calls"] and body["owner"] == "system"
    # the whole object the server returned can be sent back
    assert call(app, router, "PUT", url, body).status == 200

    response = call(app, router, "PATCH", url, {"description": "after"})
    assert response.status == 200
    patched = response.json_body()
    assert patched["description"] == "after" and patched["name"] == "AWS, renamed"
    assert len(patched["panels"]) == 1
    # a stale version is refused
    response = call(app, router, "PATCH", url, {"description": "late", "version": 1})
    assert response.status == 409
    assert call(app, router, "PATCH", url, {"version": "1"}).status == 400
    assert call(app, router, "PUT", "/v1/dashboards/dash_missing", {"name": "x"}).status == 404


def test_delete():
    app, router = make()
    board = new_board(app, router)
    response = call(app, router, "DELETE", "/v1/dashboards/" + board["id"])
    assert response.status == 200 and response.json_body() == {"deleted": True, "id": board["id"]}
    assert call(app, router, "GET", "/v1/dashboards/" + board["id"]).status == 404
    assert call(app, router, "DELETE", "/v1/dashboards/" + board["id"]).status == 404


def test_run_returns_chart_ready_panels():
    app, router = make()
    board = new_board(app, router)
    url = "/v1/dashboards/%s/run" % board["id"]
    response = call(app, router, "POST", url)                     # no body at all
    assert response.status == 200
    body = response.json_body()
    assert set(body) == {"id", "name", "version", "range", "generated_at", "variables",
                         "panels", "errors"}
    assert body["id"] == board["id"] and body["errors"] == 0
    line, bars = body["panels"]
    assert line["render"] == "line" and line["data"]["kind"] == "line"
    assert len(line["data"]["x"]) == 24 and sum(line["data"]["series"][0]["values"]) == 20
    assert bars["render"] == "bar" and bars["data"]["categories"] == ["u0", "u1", "u2"]
    assert body["variables"][0]["value"] == {"all": True}

    response = call(app, router, "POST", url, {
        "variables": {"user": "u1"}, "range": {"start": "-50m", "end": "now"},
        "panels": ["pnl_02"], "refresh": True})
    body = response.json_body()
    assert [panel["id"] for panel in body["panels"]] == ["pnl_02"]
    assert body["panels"][0]["data"]["categories"] == ["u1"]
    assert body["range"]["start"] == "2026-12-21T11:10:00Z"

    for bad in ({"variables": ["u1"]}, {"panels": "pnl_01"}, {"refresh": "yes"},
                {"range": {"start": "whenever"}}, {"colour": 1}, {"variables": {"nope": "x"}},
                {"panels": ["pnl_77"]}):
        assert call(app, router, "POST", url, bad).status == 400, bad
    assert call(app, router, "POST", "/v1/dashboards/dash_missing/run").status == 404


def test_run_isolates_a_broken_panel():
    app, router = make()
    board = new_board(app, router, variables=[], panels=[
        {"title": "ok", "chart": "stat", "query": "* | count"},
        {"title": "broken", "chart": "stat", "query": "* | nonsense"}])
    body = call(app, router, "POST", "/v1/dashboards/%s/run" % board["id"]).json_body()
    assert [panel["status"] for panel in body["panels"]] == ["ok", "error"] and body["errors"] == 1
    assert body["panels"][1]["error"]["code"] == "invalid_query"
    assert body["panels"][0]["data"]["value"] == 20


def test_clone_export_import():
    app, router = make()
    board = new_board(app, router, tags=["aws"])
    response = call(app, router, "POST", "/v1/dashboards/%s/clone" % board["id"])
    assert response.status == 201
    copy = response.json_body()
    assert copy["id"] != board["id"] and copy["name"] == "Copy of AWS activity"
    assert copy["panels"] == board["panels"] and copy["variables"] == board["variables"]
    named = call(app, router, "POST", "/v1/dashboards/%s/clone" % board["id"],
                 {"name": "Mine"}).json_body()
    assert named["name"] == "Mine"
    assert call(app, router, "POST", "/v1/dashboards/%s/clone" % board["id"],
                {"name": 5}).status == 400

    response = call(app, router, "GET", "/v1/dashboards/%s/export" % board["id"])
    assert response.status == 200
    document = response.json_body()
    assert set(document) == {"format", "dashboard"} and document["format"] == "trailgrep.dashboard/v1"
    assert set(document["dashboard"]) == {"name", "description", "tags", "range",
                                          "refresh_seconds", "variables", "panels"}
    response = call(app, router, "POST", "/v1/dashboards/import", document)
    assert response.status == 201
    imported = response.json_body()
    assert imported["id"] not in (board["id"], copy["id"]) and imported["name"] == board["name"]
    assert imported["panels"] == board["panels"] and imported["tags"] == ["aws"]
    # exporting what was imported gives the same file
    again = call(app, router, "GET", "/v1/dashboards/%s/export" % imported["id"]).json_body()
    assert again == document
    # a bare dashboard object is accepted; another format is not
    assert call(app, router, "POST", "/v1/dashboards/import",
                {"name": "Bare", "panels": []}).status == 201
    response = call(app, router, "POST", "/v1/dashboards/import",
                    {"format": "other/v9", "dashboard": document["dashboard"]})
    assert response.status == 400


def test_builtins_list_view_and_install():
    app, router = make()
    body = call(app, router, "GET", "/v1/dashboards/builtin").json_body()
    assert body["total"] == 11 and body["next"] is None
    assert [item["name"] for item in body["items"]] == [
        "aws-activity", "detections-alerts", "dns-activity", "github-activity",
        "identity-sign-ins", "ingest-usage", "kubernetes-audit", "network-flows", "overview",
        "product-audit", "web-traffic"]
    assert all(set(item) == {"name", "title", "description", "tags", "panel_count",
                             "variables", "installed"} for item in body["items"])
    assert body["items"][0]["installed"] == [] and body["items"][0]["variables"] == [
        "account", "user"]

    response = call(app, router, "GET", "/v1/dashboards/builtin/aws-activity")
    assert response.status == 200
    shown = response.json_body()
    assert shown["format"] == "trailgrep.dashboard/v1" and shown["dashboard"]["name"] == "AWS activity"
    assert call(app, router, "GET", "/v1/dashboards/builtin/nope").status == 404

    response = call(app, router, "POST", "/v1/dashboards/builtin/aws-activity/install")
    assert response.status == 201
    installed = response.json_body()
    assert set(installed) == FULL and installed["builtin"] == "aws-activity"
    assert installed["name"] == "AWS activity" and installed["panel_count"] == 10
    listed = call(app, router, "GET", "/v1/dashboards/builtin").json_body()["items"][0]
    assert listed["installed"] == [installed["id"]]

    # a second install is refused and says where the first one is
    response = call(app, router, "POST", "/v1/dashboards/builtin/aws-activity/install")
    assert response.status == 409
    assert response.json_body()["error"]["id"] == installed["id"]
    # unless asked to put the shipped version back over an edited copy
    call(app, router, "PATCH", "/v1/dashboards/" + installed["id"], {"panels": []})
    response = call(app, router, "POST", "/v1/dashboards/builtin/aws-activity/install",
                    {"replace": True})
    assert response.status == 201
    restored = response.json_body()
    assert restored["id"] == installed["id"] and restored["panel_count"] == 10
    assert call(app, router, "POST", "/v1/dashboards/builtin/nope/install").status == 404
    assert call(app, router, "POST", "/v1/dashboards/builtin/overview/install",
                {"replace": "yes"}).status == 400

    # an installed dashboard runs
    body = call(app, router, "POST", "/v1/dashboards/%s/run" % installed["id"]).json_body()
    assert body["errors"] == 0 and len(body["panels"]) == 10
    assert body["panels"][0]["data"]["kind"] == "line"


def test_preview_runs_an_unsaved_dashboard():
    app, router = make()
    response = call(app, router, "POST", "/v1/dashboards/preview", {
        "dashboard": {"name": "Draft", "panels": [{"chart": "stat", "query": "* | count"}]},
        "range": {"start": "-1h", "end": "now"}})
    assert response.status == 200
    body = response.json_body()
    assert body["panels"][0]["data"]["value"] == 20 and "id" not in body
    assert call(app, router, "POST", "/v1/dashboards/preview", {"range": {}}).status == 400
    assert app.store.count("dashboards") == 0


def test_permissions():
    app, router = make()
    board = new_board(app, router)
    url = "/v1/dashboards/" + board["id"]
    reader = user(app, "rita", ["reader"])           # dashboards:read, no write
    assert call(app, router, "GET", "/v1/dashboards", principal=reader).status == 200
    assert call(app, router, "GET", url, principal=reader).status == 200
    assert call(app, router, "POST", url + "/run", principal=reader).status == 200
    assert call(app, router, "GET", url + "/export", principal=reader).status == 200
    assert call(app, router, "GET", "/v1/dashboards/builtin", principal=reader).status == 200
    for method, path, body in (
            ("POST", "/v1/dashboards", {"name": "x"}),
            ("PUT", url, {"name": "x"}),
            ("PATCH", url, {"name": "x"}),
            ("DELETE", url, None),
            ("POST", url + "/clone", None),
            ("POST", "/v1/dashboards/import", {"name": "x"}),
            ("POST", "/v1/dashboards/builtin/overview/install", None)):
        response = call(app, router, method, path, body, principal=reader)
        assert response.status == 403, (method, path)
        assert response.json_body()["error"]["code"] == "forbidden"
    assert app.store.count("dashboards") == 1

    ingest = user(app, "shipper", ["ingest"])        # no dashboards permission at all
    for method, path in (("GET", "/v1/dashboards"), ("GET", url), ("POST", url + "/run"),
                         ("GET", url + "/export"), ("GET", "/v1/dashboards/builtin"),
                         ("POST", "/v1/dashboards/preview")):
        assert call(app, router, method, path, principal=ingest).status == 403, (method, path)


def test_preview_needs_query_run():
    app, router = make()
    app.store.create("roles", {"name": "viewer", "permissions": ["dashboards:read"],
                               "indexes": ["*"], "masked_fields": []})
    viewer = user(app, "vic", ["viewer"])
    response = call(app, router, "POST", "/v1/dashboards/preview",
                    {"dashboard": {"name": "Draft", "panels": []}}, principal=viewer)
    assert response.status == 403 and response.json_body()["error"]["needs"] == ["query:run"]
    board = new_board(app, router)
    assert call(app, router, "POST", "/v1/dashboards/%s/run" % board["id"],
                principal=viewer).status == 200


def test_every_changing_route_names_an_audit_action():
    router = Router()
    routes.register(router)
    unaudited = {"/v1/dashboards/{id}/run", "/v1/dashboards/preview"}   # they only read
    for route in router.routes():
        if route.method == "GET" or route.pattern in unaudited:
            assert route.permission == ("dashboards:read",), route
        else:
            assert route.audit and route.audit.startswith("dashboard."), route
            assert route.permission == ("dashboards:write",), route


def test_missing_service_is_503():
    app, router = make()
    del app.services["dashboards"]
    response = call(app, router, "GET", "/v1/dashboards")
    assert response.status == 503
    assert response.json_body()["error"]["code"] == "service_unavailable"
