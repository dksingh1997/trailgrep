"""The case routes: each one's success shape, and refusals."""

import json

from trailgrep.api import Router
from trailgrep.api.routes import cases as routes
from trailgrep.api.testing import FakeApp, call
from trailgrep.auth import Principal
from trailgrep.cases import service as case_service

NOW = 1797854400.0   # 2026-12-21T12:00:00Z
PAGE_KEYS = {
    "id", "title", "severity", "status", "owner", "tags", "resolution", "alert_count",
    "note_count", "task_count", "tasks_done", "pin_count", "opened_at", "opened_by",
    "resolved_at", "merged_into", "created_at", "updated_at", "version", "description",
    "alert_ids", "alerts", "notes", "tasks", "pins", "saved_queries", "activity",
    "merged_from", "timeline", "created_by"}
NOTE_KEYS = {"id", "at", "author", "text", "edited_at", "edited_by", "history"}
TASK_KEYS = {"id", "text", "done", "done_by", "done_at", "assignee", "at", "created_by"}
PIN_KEYS = {"id", "kind", "event_id", "index", "note", "at", "pinned_by"}
ENTRY_KEYS = {"at", "kind", "change", "actor", "text", "ref", "detail"}


def make():
    app = FakeApp(now=lambda: NOW)
    app.services["cases"] = case_service.create(app)
    router = Router()
    routes.register(router)
    return app, router


def user(app, name, roles):
    record = app.auth.create_user(name, roles=roles)
    return Principal("user", user_id=record.id, username=name)


def new_case(app, router, **body):
    body.setdefault("title", "Key created for deploy-bot")
    response = call(app, router, "POST", "/v1/cases", body)
    assert response.status == 201, response.json_body()
    return response.json_body()


def new_alert(app, **body):
    body.setdefault("rule_id", "aws.iam.key")
    body.setdefault("title", "Key created")
    body.setdefault("time", "2026-12-21T11:00:00.000Z")
    return app.store.create("alerts", body)


def test_create_returns_the_case_page():
    app, router = make()
    response = call(app, router, "POST", "/v1/cases",
                    {"title": "Key created for deploy-bot", "severity": "high",
                     "owner": "ana", "tags": ["aws"]})
    assert response.status == 201
    body = response.json_body()
    assert set(body) == PAGE_KEYS
    assert dict(response.headers)["Location"] == "/v1/cases/" + body["id"]
    assert body["status"] == "open" and body["severity"] == "high" and body["opened_by"] == "system"
    assert body["version"] == 1 and body["alert_count"] == 0
    assert body["alert_ids"] == [] and body["alerts"] == [] and body["saved_queries"] == []
    assert [set(entry) for entry in body["timeline"]] == [ENTRY_KEYS]
    assert [(entry["kind"], entry["change"]) for entry in body["timeline"]] == [
        ("status", "case_opened")]
    assert call(app, router, "POST", "/v1/cases", {"severity": "high"}).status == 400
    assert call(app, router, "POST", "/v1/cases", [1]).status == 400
    assert call(app, router, "POST", "/v1/cases").status == 400


def test_get_patch_delete():
    app, router = make()
    made = new_case(app, router)
    url = "/v1/cases/" + made["id"]
    assert call(app, router, "GET", url).json_body() == made
    changed = call(app, router, "PATCH", url, {"status": "in_progress", "owner": "ben",
                                               "version": made["version"]})
    assert changed.status == 200
    body = changed.json_body()
    assert set(body) == PAGE_KEYS and body["status"] == "in_progress" and body["owner"] == "ben"
    assert body["version"] == 2
    stale = call(app, router, "PATCH", url, {"title": "x", "version": 1})
    assert stale.status == 409 and stale.json_body()["error"]["code"] == "version_conflict"
    refused = call(app, router, "PATCH", url, {"status": "resolved"})
    assert refused.status == 400 and refused.json_body()["error"]["field"] == "resolution"
    assert call(app, router, "PATCH", url, {"version": "one"}).status == 400
    done = call(app, router, "PATCH", url, {"status": "resolved", "resolution": "Benign."})
    assert done.json_body()["resolution"] == "Benign." and done.json_body()["resolved_at"]
    removed = call(app, router, "DELETE", url)
    assert removed.status == 200
    assert removed.json_body() == {"deleted": True, "id": made["id"]}
    assert call(app, router, "GET", url).status == 404
    assert call(app, router, "PATCH", url, {"title": "x"}).status == 404
    assert call(app, router, "DELETE", url).status == 404


def test_list_shape_filters_and_paging():
    app, router = make()
    ids = [new_case(app, router, title="Case %d" % n, severity="high" if n else "low",
                    tags=["aws"] if n == 1 else [])["id"] for n in range(3)]
    call(app, router, "PATCH", "/v1/cases/" + ids[0], {"status": "in_progress"})
    body = call(app, router, "GET", "/v1/cases").json_body()
    assert set(body) == {"items", "total", "next"} and body["next"] is None
    assert body["total"] == 3
    assert [item["id"] for item in body["items"]] == list(reversed(ids))
    assert "notes" not in body["items"][0] and "timeline" not in body["items"][0]
    assert body["items"][0]["note_count"] == 0 and body["items"][0]["title"] == "Case 2"
    first = call(app, router, "GET", "/v1/cases?limit=2").json_body()
    assert len(first["items"]) == 2 and first["next"] and first["total"] == 3
    second = call(app, router, "GET", "/v1/cases?limit=2&cursor=" + first["next"]).json_body()
    assert [item["id"] for item in second["items"]] == [ids[0]] and second["next"] is None

    def found(query):
        return [item["id"] for item in
                call(app, router, "GET", "/v1/cases?" + query).json_body()["items"]]

    assert found("status=in_progress") == [ids[0]]
    assert found("status=open,in_progress&severity=high") == [ids[2], ids[1]]
    assert found("tag=aws") == [ids[1]]
    assert found("q=case%202") == [ids[2]]
    assert call(app, router, "GET", "/v1/cases?severity=high").json_body()["total"] == 2
    assert call(app, router, "GET", "/v1/cases?severity=high&limit=1").json_body()["total"] == 2
    assert call(app, router, "GET", "/v1/cases?status=closed").status == 400
    assert call(app, router, "GET", "/v1/cases?cursor=garbage").status == 400


def test_alert_routes_link_unlink_and_refuse_a_second_case():
    app, router = make()
    made = new_case(app, router)
    one, two = new_alert(app), new_alert(app, title="Second")
    url = "/v1/cases/%s/alerts" % made["id"]
    linked = call(app, router, "POST", url, {"alerts": [one.id, two.id]})
    assert linked.status == 200
    body = linked.json_body()
    assert set(body) == PAGE_KEYS and body["alert_ids"] == [one.id, two.id]
    assert body["alert_count"] == 2
    assert [item["title"] for item in body["alerts"]] == ["Key created", "Second"]
    assert set(body["alerts"][0]) == {"id", "title", "severity", "status", "rule_id", "time",
                                      "created_at", "case_id"}
    assert body["alerts"][0]["case_id"] == made["id"]
    assert app.store.get("alerts", one.id).body["case_id"] == made["id"]
    assert [(entry["kind"], entry["change"], entry["ref"])
            for entry in body["timeline"]][:2] == [("alert", "alert", one.id),
                                                   ("alert", "alert", two.id)]
    assert call(app, router, "POST", url, {"alert_id": one.id}).status == 200
    assert call(app, router, "POST", url, {}).status == 400
    assert call(app, router, "POST", url, {"alerts": ["alr_missing"]}).status == 400
    other = new_case(app, router, title="Other")
    conflict = call(app, router, "POST", "/v1/cases/%s/alerts" % other["id"], {"alerts": [one.id]})
    assert conflict.status == 409 and conflict.json_body()["error"]["case_id"] == made["id"]
    gone = call(app, router, "DELETE", url + "/" + one.id)
    assert gone.status == 200 and gone.json_body()["alert_ids"] == [two.id]
    assert [item["id"] for item in gone.json_body()["alerts"]] == [two.id]
    assert not app.store.get("alerts", one.id).body.get("case_id")
    assert call(app, router, "DELETE", url + "/" + one.id).status == 404
    assert call(app, router, "GET", "/v1/cases?alert_id=" + two.id).json_body()["items"][0][
        "id"] == made["id"]


def test_note_routes():
    app, router = make()
    made = new_case(app, router)
    url = "/v1/cases/%s/notes" % made["id"]
    added = call(app, router, "POST", url, {"text": "First **note**"})
    assert added.status == 201
    note = added.json_body()
    assert set(note) == NOTE_KEYS
    assert note["text"] == "First **note**" and note["author"] == "system"
    assert note["history"] == [] and note["at"] == "2026-12-21T12:00:00.000000Z"
    page = call(app, router, "GET", "/v1/cases/" + made["id"]).json_body()
    assert page["notes"] == [note] and page["note_count"] == 1
    edited = call(app, router, "PATCH", url + "/" + note["id"], {"text": "Better"})
    assert edited.status == 200
    body = edited.json_body()
    assert set(body) == NOTE_KEYS and body["text"] == "Better" and body["edited_by"] == "system"
    assert body["history"][0]["text"] == "First **note**"
    assert call(app, router, "POST", url, {"text": ""}).status == 400
    assert call(app, router, "PATCH", url + "/note_missing", {"text": "x"}).status == 404
    removed = call(app, router, "DELETE", url + "/" + note["id"])
    assert removed.status == 200 and removed.json_body() == {"deleted": True, "id": note["id"]}
    assert call(app, router, "GET", "/v1/cases/" + made["id"]).json_body()["notes"] == []
    assert call(app, router, "DELETE", url + "/" + note["id"]).status == 404
    assert call(app, router, "POST", "/v1/cases/case_missing/notes", {"text": "x"}).status == 404


def test_task_routes():
    app, router = make()
    made = new_case(app, router)
    url = "/v1/cases/%s/tasks" % made["id"]
    added = call(app, router, "POST", url, {"text": "Rotate the key", "assignee": "ben"})
    assert added.status == 201
    task = added.json_body()
    assert set(task) == TASK_KEYS
    assert task["text"] == "Rotate the key" and task["done"] is False
    assert task["assignee"] == "ben" and task["done_by"] is None and task["done_at"] is None
    titled = call(app, router, "POST", url, {"title": "Old name for the same field"})
    assert titled.status == 201 and titled.json_body()["text"] == "Old name for the same field"
    ticked = call(app, router, "PATCH", url + "/" + task["id"], {"done": True})
    assert ticked.status == 200
    body = ticked.json_body()
    assert set(body) == TASK_KEYS and body["done"] is True
    assert body["done_by"] == "system" and body["done_at"] == "2026-12-21T12:00:00.000000Z"
    renamed = call(app, router, "PATCH", url + "/" + task["id"], {"text": "Rotate both keys"})
    assert renamed.json_body()["text"] == "Rotate both keys"
    page = call(app, router, "GET", "/v1/cases/" + made["id"]).json_body()
    assert page["tasks_done"] == 1 and page["task_count"] == 2
    assert [item["id"] for item in page["tasks"]] == [task["id"], titled.json_body()["id"]]
    assert "task_done" in [entry["change"] for entry in page["timeline"]]
    assert {entry["kind"] for entry in page["timeline"]} == {"status", "task"}
    assert call(app, router, "POST", url, {"assignee": "ben"}).status == 400
    assert call(app, router, "PATCH", url + "/" + task["id"], {"done": "yes"}).status == 400
    assert call(app, router, "PATCH", url + "/task_missing", {"done": True}).status == 404
    removed = call(app, router, "DELETE", url + "/" + task["id"])
    assert removed.status == 200 and removed.json_body() == {"deleted": True, "id": task["id"]}
    assert call(app, router, "DELETE", url + "/" + task["id"]).status == 404


EVENT = {"_time": "2026-12-21T10:00:00.000Z", "_type": "aws:cloudtrail", "_id": "e1",
         "ecs": {"event": {"action": "CreateAccessKey"}, "user": {"name": "alice"}}}


def test_pin_routes():
    app, router = make()
    made = new_case(app, router)
    url = "/v1/cases/%s/pins" % made["id"]
    added = call(app, router, "POST", url, {"kind": "event", "event": EVENT, "note": "The key.",
                                            "origin": {"index": "main", "query": "x=1"}})
    assert added.status == 201
    pin = added.json_body()
    assert set(pin) == PIN_KEYS | {"event", "origin", "sha256"}
    assert pin["event"] == EVENT and pin["event_id"] == "e1" and pin["index"] == "main"
    assert pin["note"] == "The key." and pin["pinned_by"] == "system"
    assert pin["origin"]["query"] == "x=1" and pin["origin"]["event_id"] == "e1"
    query = call(app, router, "POST", url, {"kind": "query", "query": "x=1 | count"})
    assert query.status == 201
    assert set(query.json_body()) == PIN_KEYS | {"query"}
    assert query.json_body()["query"] == "x=1 | count" and query.json_body()["note"] == ""
    page = call(app, router, "GET", "/v1/cases/" + made["id"]).json_body()
    assert page["pin_count"] == 2 and [item["id"] for item in page["pins"]] == [
        pin["id"], query.json_body()["id"]]
    assert page["timeline"][0]["change"] == "event" and page["timeline"][0]["kind"] == "pin"
    assert call(app, router, "POST", url, {"kind": "event"}).status == 400
    missing = call(app, router, "POST", url, {"kind": "saved_query",
                                              "saved_query_id": "sq_missing"})
    assert missing.status == 404 and missing.json_body()["error"]["code"] == "not_found"
    removed = call(app, router, "DELETE", url + "/" + pin["id"])
    assert removed.status == 200 and removed.json_body() == {"deleted": True, "id": pin["id"]}
    assert call(app, router, "GET", "/v1/cases/" + made["id"]).json_body()["pin_count"] == 1
    assert call(app, router, "DELETE", url + "/" + pin["id"]).status == 404


def test_pinning_by_event_id_copies_the_event_the_caller_can_read():
    app, router = make()
    app.engine.add("main", [EVENT])
    made = new_case(app, router)
    url = "/v1/cases/%s/pins" % made["id"]
    added = call(app, router, "POST", url, {"kind": "event", "event_id": "e1", "index": "main"})
    assert added.status == 201, added.json_body()
    pin = added.json_body()
    assert pin["event_id"] == "e1" and pin["index"] == "main"
    assert pin["event"]["ecs"]["event"]["action"] == "CreateAccessKey"
    assert pin["event"]["_id"] == "e1" and "_all" not in pin["event"]
    assert pin["origin"]["index"] == "main" and pin["origin"]["event_id"] == "e1"
    no_index = call(app, router, "POST", url, {"kind": "event", "event_id": "e1"})
    assert no_index.status == 201 and no_index.json_body()["event"]["_id"] == "e1"
    missing = call(app, router, "POST", url, {"kind": "event", "event_id": "e404",
                                              "index": "main"})
    assert missing.status == 400 and missing.json_body()["error"]["field"] == "event_id"
    hostile = call(app, router, "POST", url, {"kind": "event", "event_id": 'e1" OR _id=*'})
    assert hostile.status == 400 and hostile.json_body()["error"]["field"] == "event_id"
    bad = call(app, router, "POST", url, {"kind": "event", "event_id": "e1",
                                          "index": "main | delete"})
    assert bad.status == 400 and bad.json_body()["error"]["field"] == "index"
    assert call(app, router, "POST", url, {"kind": "event", "event_id": 7}).status == 400
    assert call(app, router, "GET", "/v1/cases/" + made["id"]).json_body()["pin_count"] == 2


def test_timeline_route():
    app, router = make()
    made = new_case(app, router)
    note = call(app, router, "POST", "/v1/cases/%s/notes" % made["id"],
                {"text": "A note"}).json_body()
    body = call(app, router, "GET", "/v1/cases/%s/timeline" % made["id"]).json_body()
    assert set(body) == {"items", "next"}
    assert [set(entry) for entry in body["items"]] == [ENTRY_KEYS, ENTRY_KEYS]
    assert [(entry["kind"], entry["change"], entry["ref"]) for entry in body["items"]] == [
        ("status", "case_opened", None), ("note", "note", note["id"])]
    assert call(app, router, "GET", "/v1/cases/case_missing/timeline").status == 404


def test_export_route_gives_markdown_and_json():
    app, router = make()
    made = new_case(app, router, description="What happened.")
    url = "/v1/cases/%s/export" % made["id"]
    wrapped = call(app, router, "GET", url)
    assert wrapped.status == 200
    body = wrapped.json_body()
    assert set(body) == {"format", "filename", "content"}
    assert body["format"] == "markdown" and body["filename"] == made["id"] + ".md"
    assert body["content"].startswith("# Key created for deploy-bot\n")
    assert "## Timeline" in body["content"]
    assert call(app, router, "GET", url + "?format=md").json_body() == body
    assert call(app, router, "GET", url).json_body() == body
    markdown = call(app, router, "GET", url + "?download=true")
    assert markdown.status == 200 and markdown.content_type == "text/markdown; charset=utf-8"
    assert dict(markdown.headers)["Content-Disposition"] == (
        'attachment; filename="%s.md"' % made["id"])
    assert markdown.data().decode("utf-8") == body["content"]
    as_json = call(app, router, "GET", url + "?format=json").json_body()
    assert as_json["format"] == "json" and as_json["filename"] == made["id"] + ".json"
    document = json.loads(as_json["content"])
    assert document["format"] == "trailgrep.case/v1" and document["case"]["id"] == made["id"]
    raw = call(app, router, "GET", url + "?format=json&download=true")
    assert raw.status == 200 and raw.content_type == "application/json"
    assert raw.data().decode("utf-8") == as_json["content"]
    assert call(app, router, "GET", url + "?format=json&download=true").data() == raw.data()
    assert call(app, router, "GET", url + "?format=pdf").status == 400
    assert call(app, router, "GET", "/v1/cases/case_missing/export").status == 404


def test_merge_route():
    app, router = make()
    target, source = new_case(app, router), new_case(app, router, title="Duplicate")
    one = new_alert(app)
    call(app, router, "POST", "/v1/cases/%s/alerts" % source["id"], {"alerts": [one.id]})
    merged = call(app, router, "POST", "/v1/cases/%s/merge" % target["id"],
                  {"source": source["id"]})
    assert merged.status == 200
    body = merged.json_body()
    assert set(body) == PAGE_KEYS and body["alert_ids"] == [one.id]
    assert [item["id"] for item in body["alerts"]] == [one.id]
    assert body["merged_from"] == [source["id"]]
    assert "merged" in [entry["change"] for entry in body["timeline"]]
    pointer = call(app, router, "GET", "/v1/cases/" + source["id"]).json_body()
    assert pointer["merged_into"] == target["id"] and pointer["status"] == "resolved"
    url = "/v1/cases/%s/merge" % target["id"]
    assert call(app, router, "POST", url, {"source": source["id"]}).status == 409
    assert call(app, router, "POST", url, {"source": target["id"]}).status == 400
    assert call(app, router, "POST", url, {}).status == 400


def test_suggestions_route():
    app, router = make()
    seed = new_alert(app, group={"ecs.user.name": "alice"})
    other = new_alert(app, title="Same user", time="2026-12-21T11:30:00.000Z",
                      group={"ecs.user.name": "alice"})
    made = new_case(app, router, alerts=[seed.id])
    body = call(app, router, "GET", "/v1/cases/%s/suggestions" % made["id"]).json_body()
    assert set(body) == {"items", "entities", "window", "total", "partial", "note"}
    assert body["total"] == 1 and body["partial"] is False and body["note"] is None
    assert [item["alert"]["id"] for item in body["items"]] == [other.id]
    assert body["items"][0]["shared"] == [{"kind": "user", "value": "alice"}]
    narrow = call(app, router, "GET", "/v1/cases/%s/suggestions?window=10m" % made["id"])
    assert narrow.json_body()["items"] == []
    assert call(app, router, "GET",
                "/v1/cases/%s/suggestions?window=soon" % made["id"]).status == 400


def test_reading_is_refused_without_cases_read():
    app, router = make()
    made = new_case(app, router)
    agent = user(app, "bot", ["agent"])
    for url in ("/v1/cases", "/v1/cases/" + made["id"], "/v1/cases/%s/timeline" % made["id"],
                "/v1/cases/%s/export" % made["id"], "/v1/cases/%s/suggestions" % made["id"]):
        response = call(app, router, "GET", url, principal=agent)
        assert response.status == 403, url
        assert response.json_body()["error"]["needs"] == ["cases:read"]


def test_writing_is_refused_for_a_reader_and_allowed_for_an_analyst():
    app, router = make()
    made = new_case(app, router)
    reader = user(app, "rita", ["reader"])
    base = "/v1/cases/" + made["id"]
    assert call(app, router, "GET", base, principal=reader).status == 200
    for method, url, body in (
            ("POST", "/v1/cases", {"title": "x"}), ("PATCH", base, {"title": "x"}),
            ("DELETE", base, None), ("POST", base + "/alerts", {"alerts": ["a"]}),
            ("DELETE", base + "/alerts/a", None), ("POST", base + "/notes", {"text": "x"}),
            ("PATCH", base + "/notes/n", {"text": "x"}), ("DELETE", base + "/notes/n", None),
            ("POST", base + "/tasks", {"text": "x"}), ("PATCH", base + "/tasks/t", {"done": True}),
            ("DELETE", base + "/tasks/t", None), ("POST", base + "/pins", {"kind": "query"}),
            ("DELETE", base + "/pins/p", None), ("POST", base + "/merge", {"source": "c"})):
        response = call(app, router, method, url, body, principal=reader)
        assert response.status == 403, (method, url)
        assert response.json_body()["error"]["needs"] == ["cases:write"]
    assert call(app, router, "GET", base, principal=reader).json_body()["version"] == 1
    analyst = user(app, "ana", ["analyst"])
    note = call(app, router, "POST", base + "/notes", {"text": "mine"}, principal=analyst)
    assert note.status == 201 and note.json_body()["author"] == "ana"
    opened = call(app, router, "POST", "/v1/cases", {"title": "Mine"}, principal=analyst)
    assert opened.json_body()["opened_by"] == "ana"


def test_every_changing_route_names_an_audit_action():
    router = Router()
    routes.register(router)
    for route in router.routes():
        if route.method != "GET":
            assert route.audit and route.audit.startswith("case."), route
            assert route.permission == ("cases:write",)
        else:
            assert route.permission == ("cases:read",)


def test_missing_service_is_503():
    app, router = make()
    del app.services["cases"]
    assert call(app, router, "GET", "/v1/cases").status == 503
