"""Case rules: status and resolution, alerts, notes, tasks, pins, merge, suggestions."""

import pytest

from trailgrep.api.testing import FakeApp
from trailgrep.cases import CaseConflict, CaseManager
from trailgrep.cases import service as case_service
from trailgrep.store.errors import NotFoundError, ValidationError, VersionConflictError

START = 1797854400.0   # 2026-12-21T12:00:00Z


class Clock(object):
    def __init__(self, at=START):
        self.at = at

    def __call__(self):
        return self.at

    def tick(self, seconds=60):
        self.at += seconds


def make():
    clock = Clock()
    app = FakeApp(now=clock)
    app.services["cases"] = case_service.create(app)
    return app, app.services["cases"], clock


def alert(app, title="Key created", time="2026-12-21T11:00:00.000Z", **more):
    body = {"rule_id": "aws.iam.key", "title": title, "severity": "high", "time": time}
    body.update(more)
    return app.store.create("alerts", body)


def test_service_module_follows_the_contract():
    app, cases, _ = make()
    assert case_service.NAME == "cases" and isinstance(cases, CaseManager)


def test_create_sets_defaults_and_records_who_opened_it():
    app, cases, _ = make()
    record = cases.create({"title": "Key created for deploy-bot"}, actor="usr_ana")
    body = record.body
    assert body["status"] == "open" and body["severity"] == "medium"
    assert body["opened_at"] == "2026-12-21T12:00:00.000000Z" and body["opened_by"] == "usr_ana"
    assert body["alerts"] == [] and body["notes"] == [] and body["tasks"] == []
    assert [entry["kind"] for entry in body["activity"]] == ["created"]
    assert record.id.startswith("case_")


def test_create_refuses_bad_input():
    app, cases, _ = make()
    for bad in ({}, {"title": ""}, {"title": "x", "severity": "urgent"},
                {"title": "x", "status": "closed"}, {"title": "x", "notes": []},
                {"title": "x", "tags": ["a", "a"]}, {"title": "x", "tags": "a"},
                {"title": "x", "owner": 5}, {"title": "x" * 301},
                {"title": "x", "status": "resolved"},
                {"title": "x", "resolution": "done"},
                {"title": "x", "alerts": ["alr_missing"]}, "nope"):
        with pytest.raises(ValidationError):
            cases.create(bad)
    assert app.store.count("cases") == 0


def test_resolving_needs_a_resolution_and_reopening_clears_it():
    app, cases, clock = make()
    record = cases.create({"title": "Case"})
    with pytest.raises(ValidationError) as caught:
        cases.update(record.id, {"status": "resolved"})
    assert caught.value.field == "resolution"
    with pytest.raises(ValidationError):
        cases.update(record.id, {"resolution": "too early"})
    clock.tick()
    cases.update(record.id, {"status": "in_progress"})
    clock.tick()
    done = cases.update(record.id, {"status": "resolved", "resolution": "Key revoked."})
    assert done.body["status"] == "resolved" and done.body["resolution"] == "Key revoked."
    assert done.body["resolved_at"] == "2026-12-21T12:02:00.000000Z"
    clock.tick()
    again = cases.update(record.id, {"status": "open"})
    assert "resolution" not in again.body and "resolved_at" not in again.body
    changes = [entry for entry in again.body["activity"] if entry["kind"] == "status_changed"]
    assert [(e["detail"]["from"], e["detail"]["to"]) for e in changes] == [
        ("open", "in_progress"), ("in_progress", "resolved"), ("resolved", "open")]
    assert changes[1]["detail"]["resolution"] == "Key revoked."
    assert changes[2]["detail"]["previous_resolution"] == "Key revoked."


def test_update_tracks_owner_and_severity_and_checks_the_version():
    app, cases, _ = make()
    record = cases.create({"title": "Case", "owner": "ana"})
    changed = cases.update(record.id, {"owner": "ben", "severity": "critical", "tags": ["aws"],
                                       "description": "What happened"}, actor="usr_ana")
    assert changed.body["owner"] == "ben" and changed.body["tags"] == ["aws"]
    kinds = [entry["kind"] for entry in changed.body["activity"]]
    assert kinds == ["created", "severity_changed", "owner_changed"]
    assert changed.body["activity"][2]["detail"] == {"from": "ana", "to": "ben"}
    assert changed.body["activity"][2]["actor"] == "usr_ana"
    cleared = cases.update(record.id, {"owner": None, "description": ""})
    assert "owner" not in cleared.body and "description" not in cleared.body
    same = cases.update(record.id, {"severity": "critical"})
    assert same.version == cleared.version
    with pytest.raises(VersionConflictError):
        cases.update(record.id, {"title": "New"}, version=1)
    assert cases.update(record.id, {"title": "New"}, version=cleared.version).body["title"] == "New"
    for bad in ({"alerts": []}, {"notes": []}, {"id": "x"}, {"severity": "urgent"}, []):
        with pytest.raises(ValidationError):
            cases.update(record.id, bad)
    with pytest.raises(NotFoundError):
        cases.update("case_missing", {"title": "x"})


def test_linking_sets_the_case_on_the_alert_record():
    app, cases, _ = make()
    first, second = alert(app), alert(app, "Second")
    record = cases.create({"title": "Case", "alerts": [first.id]})
    assert record.body["alerts"] == [first.id]
    assert app.store.get("alerts", first.id).body["case_id"] == record.id
    linked = cases.link_alerts(record.id, [second.id, first.id])
    assert linked.body["alerts"] == [first.id, second.id]
    assert [e["detail"]["alert_id"] for e in linked.body["activity"]
            if e["kind"] == "alert_linked"] == [first.id, second.id]
    assert cases.link_alerts(record.id, first.id).version == linked.version
    other = cases.create({"title": "Other"})
    with pytest.raises(CaseConflict) as caught:
        cases.link_alerts(other.id, [second.id])
    assert caught.value.status == 409 and record.id in caught.value.message
    with pytest.raises(ValidationError):
        cases.link_alerts(record.id, ["alr_missing"])
    with pytest.raises(ValidationError):
        cases.link_alerts(record.id, [])
    after = cases.unlink_alert(record.id, first.id)
    assert after.body["alerts"] == [second.id]
    assert "case_id" not in app.store.get("alerts", first.id).body
    with pytest.raises(NotFoundError):
        cases.unlink_alert(record.id, first.id)
    assert cases.link_alerts(other.id, [first.id]).body["alerts"] == [first.id]


def test_linking_goes_through_the_detect_service_when_it_offers_the_call():
    app, cases, _ = make()
    calls = []

    class Detect(object):
        def set_alert_case(self, alert_id, case_id, actor=None):
            calls.append((alert_id, case_id, actor))

    app.services["detect"] = Detect()
    one = alert(app)
    record = cases.create({"title": "Case"})
    cases.link_alerts(record.id, [one.id], actor="usr_ana")
    assert calls == [(one.id, record.id, "usr_ana")]
    assert "case_id" not in app.store.get("alerts", one.id).body
    cases.unlink_alert(record.id, one.id, actor="usr_ana")
    assert calls[-1] == (one.id, None, "usr_ana")
    app.services["detect"] = object()          # a detect service without the call
    cases.link_alerts(record.id, [one.id])
    assert app.store.get("alerts", one.id).body["case_id"] == record.id


def test_deleting_a_case_unlinks_its_alerts():
    app, cases, _ = make()
    one = alert(app)
    record = cases.create({"title": "Case", "alerts": [one.id]})
    cases.delete(record.id)
    assert app.store.find("cases", record.id) is None
    assert "case_id" not in app.store.get("alerts", one.id).body
    with pytest.raises(NotFoundError):
        cases.delete(record.id)


def test_notes_keep_their_history_when_edited():
    app, cases, clock = make()
    record = cases.create({"title": "Case"})
    note = cases.add_note(record.id, "First **draft**", actor="usr_ana")
    assert note["author"] == "usr_ana" and note["history"] == []
    assert note["created_at"] == "2026-12-21T12:00:00.000000Z"
    clock.tick()
    edited = cases.edit_note(record.id, note["id"], "Second draft", actor="usr_ben")
    clock.tick()
    edited = cases.edit_note(record.id, note["id"], "Final text", actor="usr_ana")
    assert edited["text"] == "Final text" and edited["edited_by"] == "usr_ana"
    assert [(h["text"], h["author"], h["replaced_by"]) for h in edited["history"]] == [
        ("First **draft**", "usr_ana", "usr_ben"), ("Second draft", "usr_ben", "usr_ana")]
    assert edited["history"][0]["written_at"] == "2026-12-21T12:00:00.000000Z"
    assert edited["history"][1]["written_at"] == "2026-12-21T12:01:00.000000Z"
    assert cases.edit_note(record.id, note["id"], "Final text")["history"] == edited["history"]
    with pytest.raises(NotFoundError):
        cases.edit_note(record.id, "note_missing", "x")
    for bad in ("", "  ", None, 5, "x" * 50001):
        with pytest.raises(ValidationError):
            cases.add_note(record.id, bad)
    cases.delete_note(record.id, note["id"])
    assert cases.get(record.id).body["notes"] == []
    with pytest.raises(NotFoundError):
        cases.delete_note(record.id, note["id"])


def test_tasks_tick_untick_and_assign():
    app, cases, clock = make()
    record = cases.create({"title": "Case"})
    task = cases.add_task(record.id, {"title": "Rotate the key", "assignee": "ben"}, actor="ana")
    assert task["done"] is False and task["assignee"] == "ben" and task["created_by"] == "ana"
    clock.tick()
    done = cases.update_task(record.id, task["id"], {"done": True}, actor="ben")
    assert done["done"] is True and done["done_by"] == "ben"
    assert done["done_at"] == "2026-12-21T12:01:00.000000Z"
    assert cases.update_task(record.id, task["id"], {"done": True})["done_at"] == done["done_at"]
    undone = cases.update_task(record.id, task["id"], {"done": False, "assignee": None,
                                                       "title": "Rotate both keys"})
    assert undone["done"] is False and "done_at" not in undone and "assignee" not in undone
    assert undone["title"] == "Rotate both keys"
    kinds = [entry["kind"] for entry in cases.get(record.id).body["activity"]]
    assert kinds == ["created", "task_done", "task_assigned", "task_reopened"]
    for bad in ({}, {"title": ""}, {"title": "x", "done": "yes"}, {"title": "x", "due": "soon"}):
        with pytest.raises(ValidationError):
            cases.add_task(record.id, bad)
    with pytest.raises(ValidationError):
        cases.update_task(record.id, task["id"], {"done": 1})
    with pytest.raises(NotFoundError):
        cases.update_task(record.id, "task_missing", {"done": True})
    cases.delete_task(record.id, task["id"])
    assert cases.get(record.id).body["tasks"] == []


def test_pins_copy_the_event_and_say_where_it_came_from():
    app, cases, _ = make()
    record = cases.create({"title": "Case"})
    event = {"_time": "2026-12-21T10:01:00.000Z", "_type": "aws:cloudtrail", "_id": "abc123",
             "_file": "logs/2026/12/21/x.json.gz", "eventName": "CreateAccessKey",
             "ecs": {"user": {"name": "alice"}}}
    pin = cases.add_pin(record.id, {"kind": "event", "event": event, "note": "The key",
                                    "origin": {"index": "main", "query": "eventName=CreateAccessKey",
                                               "start": "-24h", "end": "now"}}, actor="ana")
    event["eventName"] = "changed later"
    assert pin["event"]["eventName"] == "CreateAccessKey"
    assert pin["origin"] == {"index": "main", "query": "eventName=CreateAccessKey",
                             "start": "-24h", "end": "now", "event_id": "abc123",
                             "file": "logs/2026/12/21/x.json.gz"}
    assert pin["pinned_by"] == "ana" and pin["note"] == "The key"
    query = cases.add_pin(record.id, {"kind": "query", "query": "ecs.user.name=alice | count",
                                      "start": "-7d", "title": "Alice this week"})
    assert query["query"] == "ecs.user.name=alice | count" and query["start"] == "-7d"
    saved = app.store.create("saved_queries", {"name": "Key creations",
                                               "query": "eventName=CreateAccessKey"})
    # the manager does not read a saved query itself: who may see one is not its to say
    with pytest.raises(ValidationError):
        cases.add_pin(record.id, {"kind": "saved_query", "saved_query_id": saved.id})
    asked = []

    def lookup(saved_id):
        asked.append(saved_id)
        found = app.store.find("saved_queries", saved_id)
        return dict(found.body) if found is not None else None

    by_id = cases.add_pin(record.id, {"kind": "saved_query", "saved_query_id": saved.id},
                          saved_query=lookup)
    assert asked == [saved.id]
    assert by_id["title"] == "Key creations" and by_id["query"] == "eventName=CreateAccessKey"
    with pytest.raises(ValidationError):
        cases.add_pin(record.id, {"kind": "saved_query", "saved_query_id": "sq_missing"},
                      saved_query=lookup)
    assert [p["kind"] for p in cases.get(record.id).body["pins"]] == ["event", "query", "saved_query"]
    for bad in ({}, {"kind": "file"}, {"kind": "event"}, {"kind": "event", "event": "x"},
                {"kind": "event", "event": {"blob": "x" * 300000}},
                {"kind": "event", "event": {"a": 1}, "origin": "main"},
                {"kind": "query"}, {"kind": "saved_query", "saved_query_id": "sq_missing"}):
        with pytest.raises(ValidationError):
            cases.add_pin(record.id, bad)
    cases.delete_pin(record.id, pin["id"])
    assert len(cases.get(record.id).body["pins"]) == 2
    with pytest.raises(NotFoundError):
        cases.delete_pin(record.id, pin["id"])


def test_merge_moves_everything_and_leaves_a_pointer():
    app, cases, clock = make()
    one, two = alert(app, "One"), alert(app, "Two")
    target = cases.create({"title": "Target", "severity": "low", "tags": ["aws"],
                           "alerts": [one.id]})
    clock.tick()
    source = cases.create({"title": "Source", "severity": "critical", "tags": ["iam", "aws"],
                           "alerts": [two.id]})
    cases.add_note(source.id, "From the source", actor="ben")
    cases.add_task(source.id, {"title": "Source task"})
    cases.add_pin(source.id, {"kind": "query", "query": "x"})
    clock.tick()
    cases.add_note(target.id, "From the target", actor="ana")
    clock.tick()
    merged = cases.merge(target.id, source.id, actor="ana")
    body = merged.body
    assert body["alerts"] == [one.id, two.id] and body["severity"] == "critical"
    assert body["tags"] == ["aws", "iam"] and body["merged_from"] == [source.id]
    assert [note["text"] for note in body["notes"]] == ["From the source", "From the target"]
    assert body["notes"][0]["from_case"] == source.id and "from_case" not in body["notes"][1]
    assert body["tasks"][0]["from_case"] == source.id and body["pins"][0]["from_case"] == source.id
    assert body["activity"][-1]["kind"] == "merged"
    assert body["activity"][-1]["detail"] == {"alerts": 1, "notes": 1, "tasks": 1, "pins": 1,
                                              "from_case": source.id, "title": "Source"}
    assert app.store.get("alerts", two.id).body["case_id"] == target.id
    gone = cases.get(source.id).body
    assert gone["status"] == "resolved" and gone["merged_into"] == target.id
    assert gone["alerts"] == [] and gone["resolution"] == "Merged into Target (%s)" % target.id
    with pytest.raises(CaseConflict):
        cases.merge(target.id, source.id)
    with pytest.raises(ValidationError):
        cases.merge(target.id, target.id)
    with pytest.raises(ValidationError):
        cases.merge(target.id, "case_missing")
    with pytest.raises(ValidationError):
        cases.merge(target.id, None)
    with pytest.raises(NotFoundError):
        cases.merge("case_missing", target.id)


def test_list_filters_and_pages():
    app, cases, clock = make()
    one = alert(app)
    made = []
    for number in range(7):
        clock.tick()
        made.append(cases.create({
            "title": "Case %d %s" % (number, "phishing" if number % 2 else "malware"),
            "severity": "high" if number < 3 else "low",
            "owner": "ana" if number % 2 else "ben",
            "tags": ["aws"] if number in (1, 2, 5) else []}))
    cases.update(made[0].id, {"status": "in_progress"})
    cases.link_alerts(made[4].id, [one.id])
    items, cursor = cases.list(limit=3)
    assert [r.id for r in items] == [made[6].id, made[5].id, made[4].id] and cursor
    items, cursor = cases.list(limit=3, cursor=cursor)
    assert [r.id for r in items] == [made[3].id, made[2].id, made[1].id]
    items, cursor = cases.list(limit=3, cursor=cursor)
    assert [r.id for r in items] == [made[0].id] and cursor is None
    assert [r.id for r in cases.list(status=["in_progress"])[0]] == [made[0].id]
    assert len(cases.list(status=["open", "in_progress"])[0]) == 7
    assert [r.id for r in cases.list(severity=["high"], owner="ana")[0]] == [made[1].id]
    assert [r.id for r in cases.list(tag="aws")[0]] == [made[5].id, made[2].id, made[1].id]
    assert [r.id for r in cases.list(q="PHISH")[0]] == [made[5].id, made[3].id, made[1].id]
    assert [r.id for r in cases.list(alert_id=one.id)[0]] == [made[4].id]
    items, cursor = cases.list(tag="aws", limit=2)
    assert [r.id for r in items] == [made[5].id, made[2].id] and cursor
    items, cursor = cases.list(tag="aws", limit=2, cursor=cursor)
    assert [r.id for r in items] == [made[1].id] and cursor is None
    with pytest.raises(ValidationError):
        cases.list(status=["closed"])


def test_suggestions_share_an_entity_inside_the_window():
    app, cases, _ = make()
    seed = alert(app, "Seed", "2026-12-21T10:00:00.000Z",
                 group={"ecs.user.name": "alice", "ecs.source.ip": "198.51.100.7"})
    both = alert(app, "Both", "2026-12-21T11:00:00.000Z",
                 group={"ecs.user.name": "alice"},
                 samples=[{"ecs": {"source": {"ip": "198.51.100.7"}}}])
    one = alert(app, "One", "2026-12-21T12:00:00.000Z", group={"ecs.source.ip": "198.51.100.7"})
    alert(app, "Too old", "2026-12-10T10:00:00.000Z", group={"ecs.user.name": "alice"})
    alert(app, "Unrelated", "2026-12-21T11:30:00.000Z", group={"ecs.user.name": "bob"})
    record = cases.create({"title": "Case", "alerts": [seed.id]})
    found = cases.suggest_alerts(record.id)
    assert [(item["alert"]["id"], item["score"]) for item in found["items"]] == [
        (both.id, 2), (one.id, 1)]
    assert found["items"][0]["shared"] == [{"kind": "user", "value": "alice"},
                                           {"kind": "ip", "value": "198.51.100.7"}]
    assert found["entities"] == [{"kind": "user", "value": "alice"},
                                 {"kind": "ip", "value": "198.51.100.7"}]
    assert found["window"] == {"start": "2026-12-20T10:00:00Z", "end": "2026-12-22T10:00:00Z"}
    wide = cases.suggest_alerts(record.id, window_seconds=30 * 86400)
    assert len(wide["items"]) == 3
    cases.link_alerts(record.id, [both.id])
    assert [item["alert"]["id"] for item in cases.suggest_alerts(record.id)["items"]] == [one.id]
    empty = cases.create({"title": "Empty"})
    assert cases.suggest_alerts(empty.id)["items"] == []
    pinned = cases.create({"title": "Pinned"})
    cases.add_pin(pinned.id, {"kind": "event", "event": {
        "_time": "2026-12-21T11:10:00.000Z", "ecs": {"user": {"name": "bob"}}}})
    assert [item["alert"]["title"] for item in cases.suggest_alerts(pinned.id)["items"]] == [
        "Unrelated"]
