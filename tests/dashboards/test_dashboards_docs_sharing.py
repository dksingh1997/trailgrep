"""The page docs/site/dashboards/sharing.md says what the server does.

The scenario of the page is replayed through the whole server (`App.handle`) and the
answers the page prints are compared with the ones the server gives. Ids differ from
run to run, so they are compared by shape.
"""

import json
import os
import re

import dashboards_sharelib as lib
import pytest
import yaml

from trailgrep.query import parse

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PAGE = os.path.join(ROOT, "docs", "site", "dashboards", "sharing.md")
_BLOCK = re.compile(r"^```([a-z]*)\n(.*?)^```$", re.M | re.S)


def page():
    with open(PAGE, encoding="utf-8") as handle:
        return handle.read()


def blocks(tag):
    return [text for lang, text in _BLOCK.findall(page()) if lang == tag]


def printed(**having):
    """The JSON block of the page whose top level (or `error`) holds these values."""
    for text in blocks("json"):
        found = json.loads(text)
        inner = found.get("error", found)
        if all(inner.get(key) == value for key, value in having.items()):
            return found
    raise AssertionError("the page prints no JSON with %r" % (having,))


def rows(first_cell):
    """The cells of the table row of the page that starts with this text."""
    for line in page().splitlines():
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if line.startswith("|") and cells[0] == first_cell:
            return cells
    raise AssertionError("the page has no table row for %r" % first_cell)


@pytest.fixture
def world(tmp_path):
    app, admin = lib.make(tmp_path)
    people = {"admin": admin,
              "ann": lib.person(app, admin, "ann", "team-a"),
              "bob": lib.person(app, admin, "bob", "team-b"),
              "dee": lib.person(app, admin, "dee", "looker")}
    yield app, people
    app.close()


def numbers(client, ident):
    ran = client.post("/v1/dashboards/%s/run" % ident, {})
    assert ran.status == 200, ran.data()
    return [panel["data"]["value"] for panel in ran.json_body()["panels"][:2]]


def test_the_page_is_a_page_of_the_site():
    text = page()
    assert text.startswith("---\n")
    front = yaml.safe_load(text.split("---\n")[1])
    assert sorted(front) == ["description", "order", "title"]
    assert len(front["description"]) > 40 and front["description"].endswith(".")
    assert isinstance(front["order"], int)
    headings = [line for line in text.splitlines() if line.startswith("# ")]
    assert headings == ["# " + front["title"]]
    sections = [line for line in _BLOCK.sub("", text).splitlines() if line.startswith("## ")]
    assert "## The shortest example" in sections and sections[-1] == "## Limits"
    assert {lang for lang, _ in _BLOCK.findall(text)} <= {"bash", "json", "query", "text"}
    for target in re.findall(r"\]\(([^)#]+\.md)\)", text):
        assert os.path.isfile(os.path.join(os.path.dirname(PAGE), target)), target
    for query in blocks("query"):
        parse(query.strip())


def test_the_shortest_example_answers_what_the_page_prints(world):
    _, people = world
    made = lib.board(people["ann"])
    sent = json.loads(re.search(r"-d '(\{.*\})'", blocks("bash")[0]).group(1))
    assert sent == {"visibility": "roles", "shared_with_roles": ["team-a", "looker"],
                    "editors": ["team-a"]}
    path = "/v1/dashboards/%s" % made["id"]
    changed = people["ann"].patch(path, sent)
    assert changed.status == 200, changed.data()
    shown = printed(visibility="roles")
    body = changed.json_body()
    for key in shown:
        if key in ("id", "owner_id"):
            assert body[key].split("_")[0] == shown[key].split("_")[0]
        else:
            assert body[key] == shown[key], key
    # someone who holds neither role
    missing = people["bob"].get(path)
    assert missing.status == 404
    shown = printed(code="not_found")["error"]
    error = missing.json_body()["error"]
    assert sorted(error) == sorted(shown) and error["kind"] == shown["kind"]
    assert error["message"] == shown["message"].replace(shown["id"], made["id"])
    # and the role that was only shared with reads it and cannot change it
    seen = people["dee"].get(path).json_body()
    assert seen["is_owner"] is False and seen["can_edit"] is False


def test_the_refusal_and_the_audit_event_are_the_ones_printed(world):
    app, people = world
    made = lib.board(people["ann"])
    path = "/v1/dashboards/%s" % made["id"]
    refused = people["bob"].patch(path, {"name": "Bob's"})
    assert refused.status == 403
    assert refused.json_body() == printed(code="forbidden")

    taken = people["bob"].post(path + "/take-ownership")
    assert taken.status == 200 and taken.json_body()["owner"] == "bob@example.com"
    assert taken.json_body()["visibility"] == made["visibility"]       # sharing stays
    event = [found for found in lib.audit_events(app)
             if found["action"] == "dashboard.take_ownership"][0]
    shown = printed(action="dashboard.take_ownership")
    assert event["outcome"] == shown["outcome"]
    for key, value in shown["actor"].items():
        assert event["actor"][key] == value, key
    assert event["resource"]["kind"] == shown["resource"]["kind"]
    assert event["resource"]["name"] == shown["resource"]["name"] == made["name"]
    assert event["resource"]["id"] == made["id"]
    assert event["detail"]["previous_owner"] == shown["detail"]["previous_owner"]
    assert event["detail"]["previous_owner_id"] == people["ann"].user_id
    # the request takes no body
    assert people["ann"].post(path + "/take-ownership", {"force": True}).status == 400


def test_the_table_of_numbers_is_what_three_people_get(world):
    _, people = world
    made = lib.board(people["ann"])
    for name in ("Ann", "Bob", "Dee"):
        cells = rows(name)
        assert numbers(people[name.lower()], made["id"]) == [int(cells[1]), int(cells[2])], name
    assert rows("Ann")[1:] != rows("Dee")[1:]                # the page shows a difference


def test_a_panel_on_an_index_outside_the_scope_fails_alone(world):
    _, people = world
    made = lib.board(people["ann"], panels=[
        {"title": "Other", "chart": "stat", "query": "_index=other | count"},
        {"title": "Mine", "chart": "stat", "query": "msg:* | count"}])
    ran = people["ann"].post("/v1/dashboards/%s/run" % made["id"], {}).json_body()
    other, mine = ran["panels"]
    assert other["status"] == "error" and other["data"] is None
    assert other["error"]["message"] == "Your role cannot read the index other."
    assert "Your role cannot\n  read the index" in page()
    assert mine["status"] == "ok" and mine["data"]["value"] == 3 and ran["errors"] == 1


def test_the_default_visibilities_are_the_ones_in_the_tables(world):
    _, people = world
    ann, admin = people["ann"], people["admin"]
    assert "| `workspace` | Everyone with `dashboards:read`. This is the default |" in page()
    made = lib.board(ann)
    assert made["visibility"] == "workspace"
    assert lib.board(ann, name="Draft", visibility="private")["visibility"] == "private"
    exported = ann.get("/v1/dashboards/%s/export" % made["id"]).json_body()
    assert "visibility" not in exported["dashboard"]          # a file says nothing of sharing
    imported = people["bob"].post("/v1/dashboards/import", exported)
    assert imported.status == 201 and imported.json_body()["visibility"] == "workspace"
    name = admin.get("/v1/dashboards/builtin").json_body()["items"][0]["name"]
    installed = admin.post("/v1/dashboards/builtin/%s/install" % name)
    assert installed.status == 201 and installed.json_body()["visibility"] == "workspace"
    copy = people["bob"].post("/v1/dashboards/%s/clone" % made["id"])
    assert copy.status == 201 and copy.json_body()["visibility"] == "private"
    assert rows("Copied with `POST /v1/dashboards/{id}/clone`")[1].startswith("`private`")
    mine = ann.get("/v1/dashboards?mine=true").json_body()["items"]
    assert sorted(item["name"] for item in mine) == ["Draft", "Team activity"]
    # saved queries start private, as the comparison table says
    saved = ann.post("/v1/saved-queries", {"name": "q", "query": "team=a | count"})
    assert saved.status == 201 and saved.json_body()["visibility"] == "private"
    assert rows("Default `visibility`")[1:] == ["`workspace`", "`private`"]


def test_what_the_page_says_about_administrators_holds(world):
    _, people = world
    ann, admin = people["ann"], people["admin"]
    board = lib.board(ann, name="Draft", visibility="private")
    path = "/v1/dashboards/%s" % board["id"]
    seen = admin.get(path)
    assert seen.status == 200 and seen.json_body()["can_edit"] is False
    assert admin.patch(path, {"name": "Changed"}).status == 403          # not without taking it
    # saved queries: a private one is its owner's only; a workspace one an administrator
    # changes without taking it over
    private = ann.post("/v1/saved-queries", {"name": "p", "query": "team=a | count"}).json_body()
    assert admin.get("/v1/saved-queries/%s" % private["id"]).status == 404
    shared = ann.post("/v1/saved-queries", {"name": "w", "query": "team=a | count",
                                            "visibility": "workspace"}).json_body()
    changed = admin.put("/v1/saved-queries/%s" % shared["id"],
                        {"name": "w2", "query": "team=a | count"})
    assert changed.status == 200 and changed.json_body()["owner"] == "ann@example.com"


def test_the_limits_about_deleted_owners_and_roles_hold(world):
    _, people = world
    ann, bob, admin = people["ann"], people["bob"], people["admin"]
    # the owner's account is deleted: an administrator takes the dashboard over
    board = lib.board(ann, name="Draft", visibility="private")
    path = "/v1/dashboards/%s" % board["id"]
    assert admin.delete("/v1/users/%s" % ann.user_id).status == 200
    left = admin.get(path).json_body()
    assert left["owner"] == "ann@example.com" and bob.get(path).status == 404
    taken = admin.post(path + "/take-ownership")
    assert taken.status == 200 and taken.json_body()["is_owner"] is True
    # a role is named and then deleted: the name stays, gives nothing, and blocks nothing
    made = admin.post("/v1/roles", {"name": "temp", "permissions": ["dashboards:read"],
                                    "data_scope": {"indexes": ["*"]}})
    assert made.status == 201
    assert admin.patch(path, {"visibility": "roles", "shared_with_roles": ["temp"],
                              "editors": ["temp"]}).status == 200
    assert admin.delete("/v1/roles/temp").status == 200
    kept = admin.patch(path, {"description": "still mine to change"})
    assert kept.status == 200, kept.data()
    assert kept.json_body()["shared_with_roles"] == ["temp"]
    assert bob.get(path).status == 404
    cleared = admin.patch(path, {"visibility": "private", "editors": []})
    assert cleared.status == 200
    assert cleared.json_body()["shared_with_roles"] == [] and cleared.json_body()["editors"] == []
    # once it is out it cannot be put back: the role does not exist
    assert admin.patch(path, {"editors": ["temp"]}).status == 400
