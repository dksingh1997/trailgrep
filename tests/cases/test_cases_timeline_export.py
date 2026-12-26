"""The merged timeline is in time order, and the export is deterministic."""

import json

from trailgrep.api.testing import FakeApp
from trailgrep.cases import build_timeline, export_json, export_markdown
from trailgrep.cases import service as case_service

START = 1797854400.0   # 2026-12-21T12:00:00Z


class Clock(object):
    def __init__(self):
        self.at = START

    def __call__(self):
        return self.at

    def tick(self, seconds=60):
        self.at += seconds


def build():
    """A case with one of everything, made over fifteen minutes of fake time."""
    clock = Clock()
    app = FakeApp(now=clock)
    cases = app.services["cases"] = case_service.create(app)
    early = app.store.create("alerts", {
        "rule_id": "aws.iam.key", "title": "Access key | created for deploy-bot",
        "severity": "high", "time": "2026-12-21T11:05:00.000Z"})
    late = app.store.create("alerts", {
        "rule_id": "aws.s3.bulk-read", "title": "Bulk object reads", "severity": "critical",
        "window_end": "2026-12-21T11:40:00.000Z"})
    record = cases.create({"title": "Key created for deploy-bot", "severity": "high",
                           "owner": "ana", "tags": ["aws", "iam"],
                           "description": "A key was made for `deploy-bot` by alice."},
                          actor="ana")                                   # 12:00
    clock.tick()
    cases.link_alerts(record.id, [late.id, early.id], actor="ana")        # 12:01
    clock.tick()
    cases.add_note(record.id, "Checked with the owner.\nNot expected.", actor="ben")   # 12:02
    clock.tick()
    cases.add_pin(record.id, {"kind": "event", "note": "The creation itself", "event": {
        "_time": "2026-12-21T11:04:58.250Z", "_type": "aws:cloudtrail", "_id": "ab12",
        "eventName": "CreateAccessKey", "note": "has ``` fences and a | pipe",
        "ecs": {"event": {"action": "CreateAccessKey"}, "user": {"name": "alice"}}},
        "origin": {"index": "main", "query": "eventName=CreateAccessKey `x`"}}, actor="ana")  # 12:03
    clock.tick()
    cases.add_pin(record.id, {"kind": "query", "title": "Alice this week",
                              "query": "ecs.user.name=alice | count", "start": "-7d"},
                  actor="ana")                                            # 12:04
    clock.tick()
    task = cases.add_task(record.id, {"title": "Rotate the key", "assignee": "ben"},
                          actor="ana")                                    # 12:05
    cases.add_task(record.id, {"title": "Write the report"}, actor="ana")
    clock.tick()
    cases.update(record.id, {"status": "in_progress"}, actor="ana")       # 12:06
    clock.tick()
    cases.update_task(record.id, task["id"], {"done": True}, actor="ben")  # 12:07
    clock.tick()
    note = cases.get(record.id).body["notes"][0]
    cases.edit_note(record.id, note["id"], "Checked with the owner. Not expected.",
                    actor="ben")                                          # 12:08
    clock.tick()
    cases.update(record.id, {"status": "resolved",
                             "resolution": "Key revoked; no data was read."}, actor="ana")  # 12:09
    return app, cases, record.id


def test_timeline_merges_everything_in_time_order():
    app, cases, case_id = build()
    timeline = cases.timeline(cases.get(case_id))
    assert [(entry["at"], entry["change"]) for entry in timeline] == [
        ("2026-12-21T11:04:58.250Z", "event"),
        ("2026-12-21T11:05:00.000Z", "alert"),
        ("2026-12-21T11:40:00.000Z", "alert"),
        ("2026-12-21T12:00:00.000Z", "case_opened"),
        ("2026-12-21T12:01:00.000Z", "alert_linked"),
        ("2026-12-21T12:01:00.000Z", "alert_linked"),
        ("2026-12-21T12:02:00.000Z", "note"),
        ("2026-12-21T12:04:00.000Z", "pin"),
        ("2026-12-21T12:05:00.000Z", "task_added"),
        ("2026-12-21T12:05:00.000Z", "task_added"),
        ("2026-12-21T12:06:00.000Z", "status_changed"),
        ("2026-12-21T12:07:00.000Z", "task_done"),
        ("2026-12-21T12:08:00.000Z", "note_edited"),
        ("2026-12-21T12:09:00.000Z", "status_changed"),
    ]
    times = [entry["at"] for entry in timeline]
    assert times == sorted(times)
    # the broad kind the page picks an icon by
    assert [entry["kind"] for entry in timeline] == [
        "pin", "alert", "alert", "status", "alert", "alert", "note", "pin", "task", "task",
        "status", "task", "note", "status"]
    by_change = {}
    for entry in timeline:
        by_change.setdefault(entry["change"], []).append(entry)
    record = cases.get(case_id)
    assert by_change["event"][0]["text"] == (
        "Pinned event: aws:cloudtrail CreateAccessKey (The creation itself)")
    assert by_change["event"][0]["detail"]["pinned_at"] == "2026-12-21T12:03:00.000000Z"
    assert by_change["event"][0]["ref"] == record.body["pins"][0]["id"]
    assert by_change["alert"][0]["text"] == "Alert fired: Access key | created for deploy-bot (high)"
    assert by_change["alert"][1]["detail"]["rule_id"] == "aws.s3.bulk-read"
    assert sorted(entry["ref"] for entry in by_change["alert"]) == sorted(record.body["alerts"])
    assert by_change["note"][0]["text"] == "Note: Checked with the owner. Not expected."
    assert by_change["note"][0]["actor"] == "ben"
    assert by_change["note"][0]["ref"] == record.body["notes"][0]["id"]
    assert by_change["pin"][0]["text"] == "Pinned query: Alice this week"
    assert [e["text"] for e in by_change["task_added"]] == [
        "Task added: Rotate the key", "Task added: Write the report"]
    assert by_change["task_done"][0]["text"] == "Task done: Rotate the key"
    assert by_change["task_done"][0]["ref"] == record.body["tasks"][0]["id"]
    assert [e["text"] for e in by_change["status_changed"]] == [
        "Status changed from open to in_progress",
        "Status changed from in_progress to resolved: Key revoked; no data was read."]
    assert by_change["case_opened"][0]["ref"] is None
    assert all(set(entry) == {"at", "kind", "change", "actor", "text", "ref", "detail"}
               for entry in timeline)


def test_timeline_is_the_same_whatever_order_the_parts_are_stored_in():
    app, cases, case_id = build()
    record = cases.get(case_id)
    alerts = {alert_id: app.store.get("alerts", alert_id) for alert_id in record.body["alerts"]}
    first = build_timeline(record.body, alerts)
    shuffled = dict(record.body)
    for name in ("notes", "tasks", "pins", "alerts"):
        shuffled[name] = list(reversed(record.body[name]))
    again = build_timeline(shuffled, alerts)
    assert [(e["at"], e["change"]) for e in again] == [(e["at"], e["change"]) for e in first]


def test_timeline_survives_a_deleted_alert_and_bad_times():
    app, cases, case_id = build()
    record = cases.get(case_id)
    gone = record.body["alerts"][0]
    app.store.delete("alerts", gone)
    timeline = cases.timeline(cases.get(case_id))
    missing = [entry for entry in timeline if entry["ref"] == gone
               and entry["change"] == "alert"]
    assert missing[0]["text"] == "Alert %s (the alert no longer exists)" % gone
    assert missing[0]["at"] == "2026-12-21T12:01:00.000Z"
    odd = {"activity": [{"kind": "created", "time": "not a time"}],
           "notes": [{"id": "n", "text": "x", "created_at": None}],
           "pins": [{"id": "p", "kind": "event", "event": {"_time": "garbage"},
                     "pinned_at": "2026-12-21T12:00:00.000000Z"}]}
    assert [entry["change"] for entry in build_timeline(odd, {})] == ["event"]


def test_merged_cases_show_one_timeline():
    app, cases, case_id = build()
    other = cases.create({"title": "Second case"}, actor="ben")
    cases.add_note(other.id, "From the second case", actor="ben")
    merged = cases.merge(case_id, other.id, actor="ana")
    timeline = cases.timeline(merged)
    times = [entry["at"] for entry in timeline]
    assert times == sorted(times)
    assert timeline[-1]["change"] == "merged" and timeline[-1]["kind"] == "status"
    assert timeline[-1]["text"] == "Merged in case %s (Second case)" % other.id
    opened = [entry for entry in timeline if entry["change"] == "case_opened"]
    assert [entry["text"] for entry in opened] == [
        "Case opened", "Case %s opened (Second case)" % other.id]
    assert any(entry["text"] == "Note: From the second case"
               and entry["detail"]["from_case"] == other.id for entry in timeline)


def test_markdown_export_is_deterministic_and_complete():
    app, cases, case_id = build()
    view = cases.view(cases.get(case_id))
    text = export_markdown(view)
    assert text == export_markdown(cases.view(cases.get(case_id)))
    other_app, other_cases, other_id = build()
    twin = export_markdown(other_cases.view(other_cases.get(other_id)))
    strip = lambda value, ids: [line for line in value.splitlines()   # noqa: E731
                                if not any(item in line for item in ids)]
    ids = [case_id, other_id] + view["alert_ids"] \
        + other_cases.get(other_id).body["alerts"]
    assert strip(text, ids) == strip(twin, ids)
    assert text.startswith("# Key created for deploy-bot\n\n| Field | Value |\n|---|---|\n")
    assert text.endswith("\n") and not text.endswith("\n\n")
    for heading in ("## Summary", "## Resolution", "## Timeline", "## Alerts", "## Evidence",
                    "## Tasks", "## Notes"):
        assert "\n%s\n" % heading in text
    assert text.index("## Summary") < text.index("## Resolution") < text.index("## Timeline") \
        < text.index("## Alerts") < text.index("## Evidence") < text.index("## Tasks") \
        < text.index("## Notes")
    assert "| Status | resolved |" in text and "| Owner | ana |" in text
    assert "| Tags | aws, iam |" in text
    assert "| Opened | 2026-12-21T12:00:00.000Z by ana |" in text
    assert "| Resolved | 2026-12-21T12:09:00.000Z |" in text
    assert "000000Z" not in text
    assert "Key revoked; no data was read." in text
    assert "| 2026-12-21T11:05:00.000Z | Alert fired: Access key \\| created for deploy-bot (high) |  |" in text
    assert "- [x] Rotate the key (assigned to ben, done 2026-12-21T12:07:00.000Z by ben)" in text
    assert "- [ ] Write the report" in text
    assert "### ben, 2026-12-21T12:02:00.000Z (edited 2026-12-21T12:08:00.000Z by ben)" in text
    rows = [line for line in text.splitlines() if line.startswith("| 2026") and "alr_" in line]
    assert [row.split(" | ")[2] for row in rows] == [
        "Access key \\| created for deploy-bot", "Bulk object reads"]
    assert "1. Event at 2026-12-21T11:04:58.250Z, source `aws:cloudtrail`, index `main`, " \
           "file" not in text
    assert "1. Event at 2026-12-21T11:04:58.250Z, source `aws:cloudtrail`, index `main`, " \
           "found with `` eventName=CreateAccessKey `x` ``" in text
    assert "   Pinned 2026-12-21T12:03:00.000Z by ana.\n   The creation itself\n" in text
    assert "   ````json" in text and '"eventName": "CreateAccessKey"' in text
    assert "2. Alice this week" in text and "Time range: -7d to now." in text
    assert "   ecs.user.name=alice | count" in text


def test_json_export_is_deterministic_sorted_and_parses():
    app, cases, case_id = build()
    view = cases.view(cases.get(case_id))
    text = export_json(view)
    assert text == export_json(cases.view(cases.get(case_id)))
    document = json.loads(text)
    assert text == json.dumps(document, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    assert set(document) == {"format", "case", "alerts", "notes", "tasks", "pins", "timeline"}
    assert document["format"] == "trailgrep.case/v1"
    assert document["case"]["id"] == case_id and document["case"]["status"] == "resolved"
    assert document["case"]["resolution"] == "Key revoked; no data was read."
    assert "version" not in document["case"] and "updated_at" not in document["case"]
    assert [alert["title"] for alert in document["alerts"]] == [
        "Access key | created for deploy-bot", "Bulk object reads"]
    assert len(document["timeline"]) == 14 and len(document["pins"]) == 2
    assert document["notes"][0]["history"][0]["text"] == "Checked with the owner.\nNot expected."
    assert document["notes"][0]["at"] == "2026-12-21T12:02:00.000000Z"
    assert document["tasks"][0]["done"] is True and document["tasks"][0]["text"] == "Rotate the key"
    assert document["tasks"][0]["done_by"] == "ben" and document["tasks"][1]["done_by"] is None
    assert document["pins"][0]["index"] == "main" and document["pins"][0]["event_id"] == "ab12"
    assert document["pins"][0]["event"]["eventName"] == "CreateAccessKey"


def test_export_of_an_empty_case_says_so_in_words():
    clock = Clock()
    app = FakeApp(now=clock)
    cases = case_service.create(app)
    record = cases.create({"title": "Empty   case\nwith a break"})
    text = export_markdown(cases.view(record))
    assert text.startswith("# Empty case with a break\n")
    for sentence in ("No alerts are linked.", "Nothing is pinned.", "There are no tasks.",
                     "There are no notes."):
        assert sentence in text
    assert "| Owner | unassigned |" in text
    assert "## Summary" not in text and "## Resolution" not in text
