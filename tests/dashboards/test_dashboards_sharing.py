"""Dashboard sharing through the whole server: who sees a dashboard, who changes it,
taking ownership, and panels that always run inside the viewer's own data scope."""

import dashboards_sharelib as lib
import pytest

from trailgrep.api.http import Request
from trailgrep.auth import Principal
from trailgrep.dashboards import sharing
from trailgrep.dashboards.runner import Runner, scope_key


@pytest.fixture
def world(tmp_path):
    app, admin = lib.make(tmp_path)
    yield app, admin
    app.close()


@pytest.fixture
def people(world):
    app, admin = world
    return {"admin": admin,
            "ann": lib.person(app, admin, "ann", "team-a"),
            "bob": lib.person(app, admin, "bob", "team-b"),
            "cy": lib.person(app, admin, "cy", "everything"),
            "dee": lib.person(app, admin, "dee", "looker")}


def run(client, ident, **body):
    response = client.post("/v1/dashboards/%s/run" % ident, body)
    assert response.status == 200, response.data()
    return response.json_body()


def values(ran):
    """Panel title -> the number or the categories it shows."""
    return {panel["title"]: panel["data"].get("value", panel["data"].get("categories"))
            for panel in ran["panels"]}


def statuses(client, ident, body=None):
    """What every route that touches one dashboard answers for this caller."""
    path = "/v1/dashboards/%s" % ident
    return {"get": client.get(path).status, "run": client.post(path + "/run", {}).status,
            "export": client.get(path + "/export").status,
            "clone": client.post(path + "/clone", {"name": "copy"}).status,
            "patch": client.patch(path, body or {"description": "changed"}).status,
            "put": client.put(path, {"name": "replaced", "panels": []}).status,
            "take": client.post(path + "/take-ownership").status,
            "delete": client.delete(path).status}


# --- panels run as the viewer ------------------------------------------------------------


def test_two_viewers_with_different_scopes_get_different_numbers_from_one_panel(world, people):
    made = lib.board(people["ann"])                      # shared with the workspace
    seen = {name: values(run(people[name], made["id"])) for name in ("ann", "bob", "cy")}
    # the same three panels, the same stored queries, three different answers
    assert seen["ann"] == {"Team a events": 3, "All events": 3, "By team": ["a"]}
    assert seen["bob"] == {"Team a events": 0, "All events": 3, "By team": ["b"]}
    assert seen["cy"] == {"Team a events": 4, "All events": 8, "By team": ["a", "b"]}
    # the author's wider or narrower scope plays no part: bob ran ann's dashboard
    assert people["bob"].get("/v1/dashboards/%s" % made["id"]).json_body()["owner"] \
        == "ann@example.com"


def test_results_are_never_shared_between_viewers_with_different_scopes(world, people):
    made = lib.board(people["ann"])
    first = run(people["ann"], made["id"])
    assert [panel["cached"] for panel in first["panels"]] == [False, False, False]
    # bob runs the same text over the same range straight after: nothing of ann's is his
    second = run(people["bob"], made["id"])
    assert [panel["cached"] for panel in second["panels"]] == [False, False, False]
    assert values(second)["Team a events"] == 0
    # each gets their own result back from the cache, still their own numbers
    again_ann, again_bob = run(people["ann"], made["id"]), run(people["bob"], made["id"])
    assert all(panel["cached"] for panel in again_ann["panels"] + again_bob["panels"])
    assert values(again_ann)["Team a events"] == 3 and values(again_bob)["Team a events"] == 0


def test_a_caller_whose_scope_cannot_be_told_is_never_cached():
    class Bare(object):
        principal = None
        access = None
    assert scope_key(Bare()) is None
    assert scope_key(Principal.system()) is not None        # itself, and only itself
    request = Request.build("POST", "/v1/dashboards/x/run")
    request.principal, request.access = None, None
    calls = []

    class App(object):
        def now(self):
            return 1797854400.0

        def query(self, request, text, **options):
            calls.append(text)
            return object()

    runner = Runner(App())
    for _ in range(3):
        result, cached = runner._query(request, "* | count", 0, 10, 5, False)
        assert cached is False
    assert len(calls) == 3 and len(runner.cache) == 0


def test_export_holds_queries_and_never_data(world, people):
    made = lib.board(people["ann"])
    document = people["bob"].get("/v1/dashboards/%s/export" % made["id"]).json_body()
    assert set(document) == {"format", "dashboard"}
    assert set(document["dashboard"]) == {"name", "description", "tags", "range",
                                          "refresh_seconds", "variables", "panels"}
    assert "owner_id" not in str(document) and "data" not in document["dashboard"]["panels"][0]


def test_preview_runs_as_the_caller_too(world, people):
    body = {"dashboard": {"name": "p", "panels": [
        {"title": "Team a events", "chart": "stat", "query": "team=a | count"}]}}
    for name, expected in (("ann", 3), ("bob", 0), ("cy", 4)):
        response = people[name].post("/v1/dashboards/preview", body)
        assert response.status == 200, response.data()
        assert response.json_body()["panels"][0]["data"]["value"] == expected, name


# --- who sees a dashboard ---------------------------------------------------------------


def test_new_dashboards_are_shared_with_the_workspace_and_owned_by_their_author(world, people):
    made = lib.board(people["ann"])
    assert made["visibility"] == "workspace" and made["owner"] == "ann@example.com"
    assert made["owner_id"] == people["ann"].user_id
    assert made["is_owner"] is True and made["can_edit"] is True
    seen = people["dee"].get("/v1/dashboards/%s" % made["id"]).json_body()
    assert seen["is_owner"] is False and seen["can_edit"] is False


def test_a_private_dashboard_does_not_exist_for_anyone_else(world, people):
    made = lib.board(people["ann"], visibility="private")
    for name in ("bob", "cy"):
        assert set(statuses(people[name], made["id"]).values()) == {404}, name
        listed = people[name].get("/v1/dashboards").json_body()
        assert listed["total"] == 0 and listed["items"] == []
    assert people["dee"].get("/v1/dashboards/%s" % made["id"]).status == 404
    # the 404 is the one an id that was never used gets
    hidden = people["bob"].get("/v1/dashboards/%s" % made["id"]).json_body()
    missing = people["bob"].get("/v1/dashboards/dash_never").json_body()
    assert hidden["error"]["code"] == missing["error"]["code"] == "not_found"
    assert hidden["error"]["message"].replace(made["id"], "X") \
        == missing["error"]["message"].replace("dash_never", "X")
    # the owner still has it, untouched by all those attempts
    mine = people["ann"].get("/v1/dashboards/%s" % made["id"]).json_body()
    assert mine["name"] == "Team activity" and mine["version"] == 1
    assert people["ann"].get("/v1/dashboards").json_body()["total"] == 1


def test_roles_visibility_shows_it_to_those_roles_only(world, people):
    made = lib.board(people["ann"], visibility="roles", shared_with_roles=["team-b"])
    assert made["shared_with_roles"] == ["team-b"]
    assert people["bob"].get("/v1/dashboards/%s" % made["id"]).status == 200
    assert values(run(people["bob"], made["id"]))["Team a events"] == 0     # his own scope
    assert people["bob"].get("/v1/dashboards").json_body()["total"] == 1
    for name in ("cy", "dee"):
        assert people[name].get("/v1/dashboards/%s" % made["id"]).status == 404
        assert people[name].post("/v1/dashboards/%s/run" % made["id"], {}).status == 404
        assert people[name].get("/v1/dashboards").json_body()["total"] == 0
    # seeing is not changing
    assert people["bob"].patch("/v1/dashboards/%s" % made["id"], {"name": "x"}).status == 403


def test_sharing_fields_are_checked(world, people):
    ann = people["ann"]
    for body, field in (
            ({"visibility": "public"}, "visibility"),
            ({"visibility": "roles"}, "shared_with_roles"),
            ({"visibility": "roles", "shared_with_roles": []}, "shared_with_roles"),
            ({"visibility": "roles", "shared_with_roles": ["team-z"]}, "shared_with_roles"),
            ({"editors": ["nobody-holds-this"]}, "editors"),
            ({"editors": "team-b"}, "editors")):
        refused = ann.post("/v1/dashboards", dict(body, name="x", panels=[]))
        assert refused.status == 400, body
        assert refused.json_body()["error"]["field"] == field, body
    refused = ann.post("/v1/dashboards", {"name": "x", "panels": [], "visibility": "roles",
                                          "shared_with_roles": ["team-z"]})
    assert "team-z" in lib.error_message(refused) and "team-b" in lib.error_message(refused)
    # a list of roles means nothing unless the visibility is `roles`
    made = lib.board(ann, visibility="private", shared_with_roles=["team-b"])
    assert made["visibility"] == "private" and made["shared_with_roles"] == []


def test_a_dashboard_stored_before_sharing_existed_is_shared_with_the_workspace(world, people):
    app, _ = world
    record = app.store.create("dashboards", {
        "name": "Old", "owner": "ann@example.com", "builtin": None, "description": "",
        "tags": [], "variables": [], "range": {"start": "-24h", "end": "now"},
        "refresh_seconds": None,
        "panels": [{"id": "pnl_01", "title": "Team a events", "chart": "stat",
                    "query": "team=a | count", "x": 0, "y": 0, "w": 4, "h": 3,
                    "description": "", "range": None, "options": {}}]})
    seen = people["bob"].get("/v1/dashboards/%s" % record.id).json_body()
    assert seen["visibility"] == "workspace" and seen["can_edit"] is False
    assert values(run(people["bob"], record.id)) == {"Team a events": 0}
    # its owner is the user who holds the stored owner name
    mine = people["ann"].get("/v1/dashboards/%s" % record.id).json_body()
    assert mine["is_owner"] is True and mine["can_edit"] is True
    assert people["ann"].patch("/v1/dashboards/%s" % record.id, {"name": "Older"}).status == 200
    assert people["bob"].patch("/v1/dashboards/%s" % record.id, {"name": "Mine"}).status == 403


def test_an_administrator_sees_private_dashboards_and_still_takes_ownership_to_change(world, people):
    made = lib.board(people["ann"], visibility="private")
    admin = people["admin"]
    assert admin.get("/v1/dashboards/%s" % made["id"]).status == 200
    assert admin.get("/v1/dashboards").json_body()["total"] == 1
    assert admin.patch("/v1/dashboards/%s" % made["id"], {"name": "x"}).status == 403
    assert admin.delete("/v1/dashboards/%s" % made["id"]).status == 403
    assert admin.post("/v1/dashboards/%s/take-ownership" % made["id"]).status == 200
    assert admin.patch("/v1/dashboards/%s" % made["id"], {"name": "x"}).status == 200


# --- who changes a dashboard ------------------------------------------------------------


def test_a_non_owner_takes_ownership_before_editing_and_it_is_audited(world, people):
    app, _ = world
    made = lib.board(people["ann"])
    path = "/v1/dashboards/%s" % made["id"]
    refused = people["bob"].patch(path, {"name": "Bob's"})
    assert refused.status == 403 and lib.error_code(refused) == "forbidden"
    assert "Take ownership" in lib.error_message(refused)
    assert people["bob"].put(path, {"name": "Bob's", "panels": []}).status == 403
    assert people["bob"].delete(path).status == 403
    assert people["ann"].get(path).json_body()["version"] == 1          # nothing changed

    taken = people["bob"].post(path + "/take-ownership")
    assert taken.status == 200, taken.data()
    body = taken.json_body()
    assert body["owner"] == "bob@example.com" and body["owner_id"] == people["bob"].user_id
    assert body["is_owner"] and body["can_edit"] and body["visibility"] == "workspace"
    events = [event for event in lib.audit_events(app)
              if event["action"] in ("dashboard.update", "dashboard.take_ownership")]
    change = [event for event in events if event["action"] == "dashboard.update"][-1]
    assert change["detail"]["reason"] == "ownership taken"
    assert change["detail"]["previous_owner"] == "ann@example.com"
    assert change["detail"]["previous_owner_id"] == people["ann"].user_id
    assert change["actor"]["name"] == "bob@example.com"
    # and one event of its own to search for, which says from whom it was taken
    taking = [event for event in events if event["action"] == "dashboard.take_ownership"]
    assert len(taking) == 1 and taking[0]["outcome"] == "success"
    assert taking[0]["actor"]["name"] == "bob@example.com"
    assert taking[0]["resource"]["id"] == made["id"]
    assert taking[0]["resource"]["name"] == "Team activity"
    assert taking[0]["detail"]["previous_owner"] == "ann@example.com"
    assert taking[0]["detail"]["previous_owner_id"] == people["ann"].user_id

    assert people["bob"].patch(path, {"name": "Bob's"}).status == 200
    assert people["ann"].patch(path, {"name": "Ann's again"}).status == 403   # no longer hers
    assert people["bob"].delete(path).status == 200


def test_reading_alone_cannot_take_ownership(world, people):
    made = lib.board(people["ann"])
    refused = people["dee"].post("/v1/dashboards/%s/take-ownership" % made["id"])
    assert refused.status == 403                         # no dashboards:write
    assert people["ann"].get("/v1/dashboards/%s" % made["id"]).json_body()["is_owner"]


def test_editor_roles_change_the_content_but_not_the_sharing_and_cannot_delete(world, people):
    made = lib.board(people["ann"], visibility="private", editors=["team-b"])
    path = "/v1/dashboards/%s" % made["id"]
    seen = people["bob"].get(path).json_body()                 # an editor can see it
    assert seen["can_edit"] is True and seen["is_owner"] is False
    assert people["cy"].get(path).status == 404
    changed = people["bob"].patch(path, {"description": "by bob"})
    assert changed.status == 200 and changed.json_body()["description"] == "by bob"
    assert changed.json_body()["owner"] == "ann@example.com"   # editing does not take it over
    replaced = people["bob"].put(path, {"name": "Replaced", "panels": []})
    assert replaced.status == 200
    assert replaced.json_body()["visibility"] == "private"     # a replace keeps the sharing
    assert replaced.json_body()["editors"] == ["team-b"]
    for body in ({"visibility": "workspace"}, {"editors": ["team-b", "everything"]},
                 {"editors": []}):
        refused = people["bob"].patch(path, body)
        assert refused.status == 403, body
        assert "owner" in lib.error_message(refused)
    assert people["bob"].delete(path).status == 403
    # the owner changes the sharing; a removed editor loses sight of a private dashboard
    assert people["ann"].patch(path, {"editors": []}).status == 200
    assert people["bob"].get(path).status == 404


def test_an_editor_role_without_the_write_permission_changes_nothing(world, people):
    # `looker` only holds dashboards:read. Naming it as an editor shows the dashboard to
    # its holders and gives them nothing more.
    made = lib.board(people["ann"], visibility="private", editors=["looker"])
    path = "/v1/dashboards/%s" % made["id"]
    seen = people["dee"].get(path)
    assert seen.status == 200 and seen.json_body()["can_edit"] is False
    listed = people["dee"].get("/v1/dashboards").json_body()["items"]
    assert [item["can_edit"] for item in listed if item["id"] == made["id"]] == [False]
    assert people["dee"].patch(path, {"description": "by dee"}).status == 403
    assert people["dee"].delete(path).status == 403
    assert people["ann"].get(path).json_body()["version"] == made["version"]
    assert sharing.shown({"owner_id": "usr_1", "editors": ["e"]},
                         sharing.Viewer("usr_2", ["e"], writes=False))["can_edit"] is False
    assert sharing.shown({"owner_id": "usr_1", "editors": ["e"]},
                         sharing.Viewer("usr_2", ["e"]))["can_edit"] is True


def test_a_clone_is_private_and_belongs_to_whoever_made_it(world, people):
    made = lib.board(people["ann"], visibility="roles", shared_with_roles=["team-b"])
    copy = people["bob"].post("/v1/dashboards/%s/clone" % made["id"], {"name": "Mine"})
    assert copy.status == 201
    body = copy.json_body()
    assert body["owner"] == "bob@example.com" and body["visibility"] == "private"
    assert body["shared_with_roles"] == [] and body["is_owner"] is True
    assert people["ann"].get("/v1/dashboards/%s" % body["id"]).status == 404
    assert people["cy"].get("/v1/dashboards/%s" % body["id"]).status == 404


def test_the_list_can_be_narrowed_to_my_own(world, people):
    lib.board(people["ann"], name="Ann's")
    lib.board(people["bob"], name="Bob's")
    lib.board(people["bob"], name="Bob's private", visibility="private")
    names = lambda client, query="": sorted(  # noqa: E731
        item["name"] for item in client.get("/v1/dashboards" + query).json_body()["items"])
    assert names(people["ann"]) == ["Ann's", "Bob's"]
    assert names(people["bob"]) == ["Ann's", "Bob's", "Bob's private"]
    assert names(people["ann"], "?mine=true") == ["Ann's"]
    assert names(people["bob"], "?mine=true") == ["Bob's", "Bob's private"]


def test_an_api_key_is_the_user_it_belongs_to(world, people):
    app, admin = world
    made = lib.board(people["ann"], visibility="private")
    key = people["ann"].post("/v1/api-keys", {"name": "ci", "roles": ["team-a"]})
    assert key.status == 201, key.data()
    caller = lib.Client(app, key=key.json_body()["key"])
    seen = caller.get("/v1/dashboards/%s" % made["id"])
    assert seen.status == 200 and seen.json_body()["is_owner"] is True
    other = people["bob"].post("/v1/api-keys", {"name": "ci", "roles": ["team-b"]})
    assert lib.Client(app, key=other.json_body()["key"]).get(
        "/v1/dashboards/%s" % made["id"]).status == 404


def test_the_rules_as_pure_functions():
    body = {"owner_id": "usr_1", "visibility": "roles", "shared_with_roles": ["a"],
            "editors": ["e"]}
    owner, shared = sharing.Viewer("usr_1"), sharing.Viewer("usr_2", ["a"])
    editor, other = sharing.Viewer("usr_3", ["e"]), sharing.Viewer("usr_4", ["z"])
    admin = sharing.Viewer("usr_5", [], admin=True)
    assert [sharing.can_view(body, who) for who in (owner, shared, editor, other, admin)] \
        == [True, True, True, False, True]
    assert [sharing.can_edit(body, who) for who in (owner, shared, editor, other, admin)] \
        == [True, False, True, False, False]
    assert sharing.visibility_of({}) == "workspace" and sharing.can_view({}, other)
    assert not sharing.can_view(dict(body, visibility="private"), shared)
    assert not sharing.can_view(body, sharing.Viewer(None))             # nobody in particular
    assert sharing.can_edit(body, sharing.Viewer(None, system=True))    # the server itself
