"""Saved-query sharing through the whole server: the same rules as dashboards, and the
older `sharing` and `shared` fields still work."""

import dashboards_sharelib as lib
import pytest

QUERY = {"name": "Team a logins", "query": "team=a | count", "start": "-24h", "end": "now"}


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


def save(client, **more):
    response = client.post("/v1/saved-queries", dict(QUERY, **more))
    assert response.status == 201, response.data()
    return response.json_body()


def names(client, query=""):
    return sorted(item["name"] for item in
                  client.get("/v1/saved-queries" + query).json_body()["items"])


def test_a_saved_query_is_private_until_its_owner_shares_it(world, people):
    saved = save(people["ann"])
    assert saved["visibility"] == "private" and saved["sharing"] == "private"
    assert saved["shared"] is False and saved["shared_with_roles"] == [] and saved["editors"] == []
    assert saved["owner"] == "ann@example.com" and saved["owner_id"] == people["ann"].user_id
    assert saved["is_owner"] is True and saved["can_edit"] is True
    path = "/v1/saved-queries/%s" % saved["id"]
    for name in ("bob", "cy", "admin"):                     # administrators included
        assert people[name].get(path).status == 404, name
        assert people[name].put(path, QUERY).status == 404, name
        assert people[name].delete(path).status == 404, name
        assert people[name].post(path + "/take-ownership").status == 404, name
        assert names(people[name]) == []
    assert people["ann"].get(path).json_body()["version"] == 1


def test_roles_visibility_shows_it_to_those_roles_only(world, people):
    saved = save(people["ann"], visibility="roles", shared_with_roles=["team-b"])
    assert saved["visibility"] == "roles" and saved["shared_with_roles"] == ["team-b"]
    # anything that only knows the two older states must not treat it as public
    assert saved["sharing"] == "private" and saved["shared"] is False
    path = "/v1/saved-queries/%s" % saved["id"]
    seen = people["bob"].get(path)
    assert seen.status == 200 and seen.json_body()["can_edit"] is False
    assert names(people["bob"]) == ["Team a logins"]
    for name in ("cy", "dee", "admin"):
        assert people[name].get(path).status == 404, name
        assert names(people[name]) == []
    stored = world[0].store.get("saved_queries", saved["id"]).body
    assert stored["sharing"] == "private" and stored["visibility"] == "roles"


def test_the_older_sharing_and_shared_fields_still_work(world, people):
    ann = people["ann"]
    one = save(ann, name="one", sharing="workspace")
    two = save(ann, name="two", shared=True)
    three = save(ann, name="three", shared=False)
    assert [item["visibility"] for item in (one, two, three)] == ["workspace", "workspace",
                                                                 "private"]
    assert one["shared"] is True and one["sharing"] == "workspace"
    assert names(people["bob"]) == ["one", "two"]
    # the new field wins when both are sent
    four = save(ann, name="four", visibility="private", sharing="workspace")
    assert four["visibility"] == "private" and four["sharing"] == "private"
    # a query saved before `visibility` existed reads from `sharing`
    app = world[0]
    old = app.store.create("saved_queries", {
        "name": "old", "query": "team=a | count", "start": None, "end": None,
        "sharing": "workspace", "description": None, "tags": [],
        "owner": people["ann"].user_id, "owner_name": "ann@example.com"})
    seen = people["bob"].get("/v1/saved-queries/%s" % old.id).json_body()
    assert seen["visibility"] == "workspace" and seen["shared"] is True
    hidden = app.store.create("saved_queries", {
        "name": "old private", "query": "team=a | count", "start": None, "end": None,
        "sharing": "private", "description": None, "tags": [],
        "owner": people["ann"].user_id, "owner_name": "ann@example.com"})
    assert people["bob"].get("/v1/saved-queries/%s" % hidden.id).status == 404


def test_sharing_fields_are_checked(world, people):
    for more, field in (({"visibility": "everyone"}, "visibility"),
                        ({"visibility": "roles"}, "shared_with_roles"),
                        ({"visibility": "roles", "shared_with_roles": ["team-z"]},
                         "shared_with_roles"),
                        ({"editors": ["team-z"]}, "editors")):
        refused = people["ann"].post("/v1/saved-queries", dict(QUERY, **more))
        assert refused.status == 400, more
        assert refused.json_body()["error"]["field"] == field, more


def test_a_non_owner_takes_ownership_before_editing_and_it_is_audited(world, people):
    app, _ = world
    saved = save(people["ann"], visibility="workspace")
    path = "/v1/saved-queries/%s" % saved["id"]
    refused = people["bob"].put(path, dict(QUERY, name="Bob's"))
    assert refused.status == 403 and lib.error_code(refused) == "forbidden"
    assert "Take ownership" in lib.error_message(refused)
    assert people["bob"].delete(path).status == 403
    assert people["dee"].post(path + "/take-ownership").status == 403      # reads only

    taken = people["bob"].post(path + "/take-ownership")
    assert taken.status == 200, taken.data()
    body = taken.json_body()
    assert body["owner"] == "bob@example.com" and body["owner_id"] == people["bob"].user_id
    assert body["is_owner"] and body["visibility"] == "workspace"
    change = [event for event in lib.audit_events(app)
              if event["action"] == "saved_query.update"][-1]
    assert change["detail"]["reason"] == "ownership taken"
    assert change["detail"]["previous_owner"] == "ann@example.com"
    assert change["detail"]["previous_owner_id"] == people["ann"].user_id
    assert change["actor"]["name"] == "bob@example.com"
    # and one event of its own to search for, which says from whom it was taken
    taking = [event for event in lib.audit_events(app)
              if event["action"] == "saved_query.take_ownership"]
    assert len(taking) == 1 and taking[0]["outcome"] == "success"
    assert taking[0]["actor"]["name"] == "bob@example.com"
    assert taking[0]["resource"]["id"] == saved["id"]
    assert taking[0]["detail"]["previous_owner"] == "ann@example.com"
    assert taking[0]["detail"]["previous_owner_id"] == people["ann"].user_id

    assert people["bob"].put(path, dict(QUERY, name="Bob's")).status == 200
    assert people["ann"].put(path, dict(QUERY, name="Ann's")).status == 403
    assert people["bob"].delete(path).status == 200


def test_editor_roles_change_the_query_but_not_the_sharing_and_cannot_delete(world, people):
    saved = save(people["ann"], visibility="private", editors=["team-b"])
    path = "/v1/saved-queries/%s" % saved["id"]
    assert people["bob"].get(path).json_body()["can_edit"] is True
    assert people["cy"].get(path).status == 404
    changed = people["bob"].put(path, dict(QUERY, query="team=b | count"))
    assert changed.status == 200, changed.data()
    body = changed.json_body()
    # the update said nothing about sharing: it is as it was, and the owner is unchanged
    assert body["query"] == "team=b | count" and body["visibility"] == "private"
    assert body["editors"] == ["team-b"] and body["owner"] == "ann@example.com"
    for more in ({"visibility": "workspace"}, {"sharing": "workspace"}, {"shared": True},
                 {"editors": []}, {"editors": ["team-b", "everything"]}):
        refused = people["bob"].put(path, dict(QUERY, **more))
        assert refused.status == 403, more
    assert people["bob"].delete(path).status == 403
    assert people["ann"].put(path, dict(QUERY, editors=[])).status == 200
    assert people["bob"].get(path).status == 404


def test_an_update_that_says_nothing_about_sharing_keeps_it(world, people):
    saved = save(people["ann"], visibility="roles", shared_with_roles=["team-b"])
    path = "/v1/saved-queries/%s" % saved["id"]
    body = people["ann"].put(path, dict(QUERY, name="renamed")).json_body()
    assert body["visibility"] == "roles" and body["shared_with_roles"] == ["team-b"]
    body = people["ann"].put(path, dict(QUERY, visibility="workspace")).json_body()
    assert body["visibility"] == "workspace" and body["shared_with_roles"] == []
    body = people["ann"].put(path, dict(QUERY, shared=False)).json_body()
    assert body["visibility"] == "private" and body["sharing"] == "private"


def test_a_workspace_administrator_changes_a_workspace_query_as_before(world, people):
    app, _ = world
    saved = save(people["ann"], visibility="workspace")
    path = "/v1/saved-queries/%s" % saved["id"]
    admin = people["admin"]
    changed = admin.put(path, dict(QUERY, name="tidied", sharing="workspace"))
    assert changed.status == 200 and changed.json_body()["owner"] == "ann@example.com"
    # under their own name in the audit log
    change = [event for event in lib.audit_events(app)
              if event["action"] == "saved_query.update"][-1]
    assert change["actor"]["name"] == admin.get("/v1/me").json_body()["user"]["username"]
    assert admin.put(path, dict(QUERY, visibility="private")).status == 403   # not the owner
    assert admin.delete(path).status == 200


def test_mine_narrows_the_list(world, people):
    save(people["ann"], name="ann shared", visibility="workspace")
    save(people["ann"], name="ann private")
    save(people["bob"], name="bob shared", visibility="workspace")
    assert names(people["ann"]) == ["ann private", "ann shared", "bob shared"]
    assert names(people["ann"], "?mine=true") == ["ann private", "ann shared"]
    assert names(people["bob"]) == ["ann shared", "bob shared"]


def test_a_role_deleted_after_it_was_named_does_not_block_the_owner(world, people):
    admin, ann = people["admin"], people["ann"]
    made = admin.post("/v1/roles", {"name": "temp", "permissions": ["dashboards:read"],
                                    "data_scope": {"indexes": ["*"]}})
    assert made.status == 201
    saved = save(ann, visibility="roles", shared_with_roles=["temp"], editors=["temp"])
    path = "/v1/saved-queries/%s" % saved["id"]
    assert admin.delete("/v1/roles/temp").status == 200
    renamed = ann.put(path, dict(QUERY, name="renamed"))
    assert renamed.status == 200, renamed.data()
    assert renamed.json_body()["shared_with_roles"] == ["temp"]      # kept as it was stored
    # a name that was never a role is still refused, and the stale one can be taken out
    assert ann.put(path, dict(QUERY, shared_with_roles=["temp", "nope"])).status == 400
    cleared = ann.put(path, dict(QUERY, visibility="private", editors=[]))
    assert cleared.status == 200 and cleared.json_body()["editors"] == []
    assert cleared.json_body()["shared_with_roles"] == []
    assert ann.put(path, dict(QUERY, editors=["temp"])).status == 400     # it does not exist
