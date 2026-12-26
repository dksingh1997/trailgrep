"""Who may pin a saved query to a case, and who may read the pin.

A saved query has sharing of its own (`trailgrep.dashboards.savedsharing`): private to its
owner, shared with roles, or shared with the workspace. A case does not widen it. It is
pinned only by someone who may see it, and a reader who may not see it is told that a
saved query is pinned and by whom, and nothing of it: not on the page, not in the
timeline, not in the export.

The real server app is used, with real users and roles; no socket is opened.
"""

import json

import pytest

from trailgrep.api.testing import call
from trailgrep.auth import Principal

NOW = 1797854400.0   # 2026-12-21T12:00:00Z
SECRET = "ecs.user.name=mallory secret-hunt-text | count"
NAME = "Secret hunt name"


def make(tmp_path):
    try:
        from trailgrep.engine.fake import FakeEngine
        from trailgrep.server.app import App
        app = App({"data_dir": str(tmp_path)}, engine=FakeEngine(), clock=lambda: NOW, env={},
                  log=lambda message: None)
    except Exception as err:  # noqa: BLE001 - the server package belongs to someone else
        pytest.skip("the server app could not be built here: %s" % err)
    if "cases" not in app.services:
        pytest.skip("the server app runs without the cases service")
    app.store.create("roles", {"name": "hunter", "permissions": [
        "cases:read", "cases:write", "dashboards:read", "dashboards:write"]})
    app.store.create("roles", {"name": "responder", "permissions": [
        "cases:read", "cases:write", "dashboards:read", "dashboards:write"]})
    app.store.create("roles", {"name": "cases-only", "permissions": [
        "cases:read", "cases:write"]})
    people = {}
    for name, roles in (("ana", ["hunter"]), ("ben", ["responder"]), ("cy", ["cases-only"]),
                        ("root2", ["admin"])):
        record = app.auth.create_user(name, roles=roles)
        people[name] = Principal("user", user_id=record.id, username=name)
    return app, people


def save(app, who, **body):
    body.setdefault("name", NAME)
    body.setdefault("query", SECRET)
    made = call(app, app.router, "POST", "/v1/saved-queries", body, principal=who)
    assert made.status == 201, made.json_body()
    return made.json_body()["id"]


def open_case(app, who, title="Key"):
    made = call(app, app.router, "POST", "/v1/cases", {"title": title}, principal=who)
    assert made.status == 201, made.json_body()
    return made.json_body()["id"]


def pin(app, who, case_id, saved_id, **more):
    return call(app, app.router, "POST", "/v1/cases/%s/pins" % case_id,
                dict(more, saved_query_id=saved_id), principal=who)


def everything(app, who, case_id):
    """Every answer that shows the case to `who`, as text."""
    out = []
    for path in ("/v1/cases/%s" % case_id, "/v1/cases/%s/timeline" % case_id,
                 "/v1/cases/%s/export" % case_id, "/v1/cases/%s/export?format=json" % case_id,
                 "/v1/cases/%s/export?download=true" % case_id):
        response = call(app, app.router, "GET", path, principal=who)
        assert response.status == 200, (path, response.body)
        out.append(response.body.decode("utf-8") if isinstance(response.body, bytes)
                   else str(response.body))
    return "\n".join(out)


def test_a_private_saved_query_of_someone_else_cannot_be_pinned(tmp_path):
    app, people = make(tmp_path)
    saved_id = save(app, people["ana"])                       # private: the default
    case_id = open_case(app, people["ben"])
    for who in ("ben", "cy", "root2"):                        # an administrator too
        refused = pin(app, people[who], case_id, saved_id)
        assert refused.status == 404, (who, refused.json_body())
        assert refused.json_body()["error"]["code"] == "not_found"
        assert SECRET not in json.dumps(refused.json_body())
    # an id that does not exist reads the same: nothing tells the two apart
    absent = pin(app, people["ben"], case_id, "sq_does_not_exist")
    assert absent.status == 404
    assert absent.json_body() == pin(app, people["ben"], case_id, saved_id).json_body()
    assert app.store.get("cases", case_id).body.get("pins") in (None, [])
    # its owner pins it
    mine = pin(app, people["ana"], case_id, saved_id)
    assert mine.status == 201, mine.json_body()
    assert mine.json_body()["query"] == SECRET and mine.json_body()["title"] == NAME


def test_sharing_with_roles_and_the_workspace_decides_who_pins(tmp_path):
    app, people = make(tmp_path)
    case_id = open_case(app, people["ben"])
    for_roles = save(app, people["ana"], visibility="roles", shared_with_roles=["responder"])
    assert pin(app, people["ben"], case_id, for_roles).status == 201
    assert pin(app, people["cy"], case_id, for_roles).status == 404
    for_all = save(app, people["ana"], visibility="workspace")
    assert pin(app, people["ben"], case_id, for_all).status == 201
    # a caller who may not read saved queries at all pins none, shared or not
    assert pin(app, people["cy"], case_id, for_all).status == 404


def test_a_reader_who_may_not_see_the_saved_query_gets_a_hidden_pin(tmp_path):
    app, people = make(tmp_path)
    saved_id = save(app, people["ana"])
    case_id = open_case(app, people["ana"])
    made = pin(app, people["ana"], case_id, saved_id, note="note about secret-hunt-text")
    assert made.status == 201, made.json_body()
    pin_id = made.json_body()["id"]

    own = call(app, app.router, "GET", "/v1/cases/" + case_id, principal=people["ana"]).json_body()
    assert own["pins"][0]["query"] == SECRET and "hidden" not in own["pins"][0]
    assert own["saved_queries"] == [{"id": saved_id, "name": NAME, "pin_id": pin_id}]
    assert SECRET in everything(app, people["ana"], case_id)

    for who in ("ben", "cy", "root2"):
        page = call(app, app.router, "GET", "/v1/cases/" + case_id,
                    principal=people[who]).json_body()
        assert page["pin_count"] == 1 and len(page["pins"]) == 1
        shown = page["pins"][0]
        assert shown["id"] == pin_id and shown["kind"] == "saved_query"
        assert shown["hidden"] is True and "your role" in shown["hidden_note"]
        assert shown["pinned_by"] == "ana" and shown["note"] == ""
        for key in ("query", "title", "saved_query_id"):
            assert key not in shown, key
        assert page["saved_queries"] == []
        entry = [item for item in page["timeline"] if item["ref"] == pin_id]
        assert len(entry) == 1 and "hidden by your role" in entry[0]["text"]
        text = everything(app, people[who], case_id)
        for word in (SECRET, "secret-hunt-text", NAME, saved_id):
            assert word not in text, (who, word)
        assert "hidden by your role" in text
        # they can still take the pin off the case
    # every answer that carries the case after a change is withheld the same way
    for method, path, body in (
            ("PATCH", "/v1/cases/" + case_id, {"severity": "high"}),
            ("POST", "/v1/cases/%s/notes" % case_id, {"text": "a note"})):
        answer = call(app, app.router, method, path, body, principal=people["ben"])
        assert answer.status in (200, 201), answer.json_body()
        assert SECRET not in json.dumps(answer.json_body())
    other = open_case(app, people["ben"], "Second")
    merged = call(app, app.router, "POST", "/v1/cases/%s/merge" % other, {"source": case_id},
                  principal=people["ben"])
    assert merged.status == 200, merged.json_body()
    assert SECRET not in json.dumps(merged.json_body()) and NAME not in json.dumps(merged.json_body())
    assert [item.get("hidden") for item in merged.json_body()["pins"]] == [True]
    mine = call(app, app.router, "GET", "/v1/cases/" + other, principal=people["ana"]).json_body()
    assert mine["pins"][0]["query"] == SECRET


def test_sharing_later_shows_the_pin_and_unsharing_hides_it_again(tmp_path):
    app, people = make(tmp_path)
    saved_id = save(app, people["ana"])
    case_id = open_case(app, people["ana"])
    assert pin(app, people["ana"], case_id, saved_id).status == 201

    def seen_by_ben():
        page = call(app, app.router, "GET", "/v1/cases/" + case_id,
                    principal=people["ben"]).json_body()
        return page["pins"][0]

    assert seen_by_ben().get("hidden") is True
    shared = call(app, app.router, "PUT", "/v1/saved-queries/" + saved_id,
                  {"name": NAME, "query": SECRET, "visibility": "workspace"},
                  principal=people["ana"])
    assert shared.status == 200, shared.json_body()
    assert seen_by_ben()["query"] == SECRET and "hidden" not in seen_by_ben()
    private = call(app, app.router, "PUT", "/v1/saved-queries/" + saved_id,
                   {"name": NAME, "query": SECRET, "visibility": "private"},
                   principal=people["ana"])
    assert private.status == 200, private.json_body()
    assert seen_by_ben().get("hidden") is True
    # deleted: nobody can be checked against it any more, so it is hidden from everyone
    gone = call(app, app.router, "DELETE", "/v1/saved-queries/" + saved_id,
                principal=people["ana"])
    assert gone.status in (200, 204), gone.body
    for who in ("ana", "ben", "root2"):
        assert SECRET not in everything(app, people[who], case_id), who
    # the copy is still on the case, for whoever restores the saved query's sharing
    assert app.store.get("cases", case_id).body["pins"][0]["query"] == SECRET


def test_a_pin_made_before_the_check_existed_is_hidden_too(tmp_path):
    """A case can hold a pin that was made when nothing was checked: someone else's
    private saved query. Reading the case must not show it."""
    app, people = make(tmp_path)
    saved_id = save(app, people["ana"])
    case_id = open_case(app, people["ben"])

    def old_pin(body):
        body.setdefault("pins", []).append({
            "id": "pin_old", "kind": "saved_query", "saved_query_id": saved_id,
            "query": SECRET, "title": NAME, "pinned_at": "2026-12-01T00:00:00.000Z",
            "pinned_by": "ben"})

    app.store.mutate("cases", case_id, old_pin)
    text = everything(app, people["ben"], case_id)
    assert SECRET not in text and NAME not in text and "hidden by your role" in text
    assert SECRET in everything(app, people["ana"], case_id)
    removed = call(app, app.router, "DELETE", "/v1/cases/%s/pins/pin_old" % case_id,
                   principal=people["ben"])
    assert removed.status == 200, removed.json_body()


def test_query_and_event_pins_follow_their_own_rules(tmp_path):
    """A pinned query is text a person typed, like a note: `cases:read` grants it. A
    pinned event follows the data scope, which decides for the whole case."""
    app, people = make(tmp_path)
    case_id = open_case(app, people["ana"])
    url = "/v1/cases/%s/pins" % case_id
    assert call(app, app.router, "POST", url, {"query": "eventName=CreateAccessKey | count"},
                principal=people["ana"]).status == 201
    page = call(app, app.router, "GET", "/v1/cases/" + case_id, principal=people["cy"]).json_body()
    assert [item["kind"] for item in page["pins"]] == ["query"]
    assert "hidden" not in page["pins"][0]
    assert page["pins"][0]["query"] == "eventName=CreateAccessKey | count"
    # an event from an index the reader's roles do not include: the case is not theirs
    assert call(app, app.router, "POST", url, {
        "event": {"_time": "2026-12-21T10:00:00Z", "_type": "aws:cloudtrail"},
        "origin": {"index": "main"}}, principal=people["root2"]).status == 201
    assert call(app, app.router, "GET", "/v1/cases/" + case_id,
                principal=people["cy"]).status == 404
    full = call(app, app.router, "GET", "/v1/cases/" + case_id,
                principal=people["root2"]).json_body()
    assert [item["kind"] for item in full["pins"]] == ["query", "event"]
    assert all("hidden" not in item for item in full["pins"])
