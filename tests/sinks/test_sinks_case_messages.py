"""A change to a case is not an alert: `case.created`, `case.status_changed` and
`case.assigned` travel through the alert sinks shaped like a detection
(`trailgrep.sinks.cases`). These tests build the messages from case bodies as the cases
service writes them and check what the chat, paging, ticket and webhook types send, and
that each sink's alert routing decides who gets one."""

import json

import pytest
from sinks_fakes import BASE_URL, Harness, build, sink

from trailgrep.sinks import cases, deliver, kinds, sample_detection

CASE_ID = "case_01JXA7M2Q4"
PAGE = BASE_URL + "/alerts/cases/" + CASE_ID
OPENED = "2026-12-24T10:00:00.000000Z"
ALERT_ONLY = ("rule_id", "rule_name", "group", "count", "samples", "tags", "window_start",
              "window_end", "detection_id", "status", "case_message", "case_event",
              "dedup_key", "message_kind")


def entry(number, kind, actor="root@example.com", **detail):
    return {"id": "act_%02d" % number, "time": "2026-12-24T10:%02d:00.000000Z" % number,
            "kind": kind, "actor": actor, "detail": detail}


def opened(**changes):
    """A case body as `CaseManager.create` stores it."""
    body = {"title": "Suspicious key use by alice", "severity": "high", "status": "open",
            "tags": ["aws", "persistence"], "alerts": ["alr_1", "alr_2"], "notes": [],
            "tasks": [], "pins": [], "opened_at": OPENED, "opened_by": "root@example.com",
            "description": "Two access keys were created for *deploy-bot* from 198.51.100.7.",
            "activity": [entry(0, "created", title="Suspicious key use by alice",
                               severity="high", status="open")]}
    body.update(changes)
    return body


def changed(before, *entries, **changes):
    after = json.loads(json.dumps(before))
    after.update(changes)
    after["activity"] = list(after["activity"]) + list(entries)
    return after


def message_of(before, after, position=0):
    event, found = cases.events_of(before, after)[position]
    return cases.case_message(event, CASE_ID, after, found, BASE_URL)


def created():
    return message_of(None, opened(owner="ann@example.com"))


def resolved():
    before = opened(owner="ann@example.com")
    after = changed(before, entry(7, "status_changed", "ann@example.com", **{
        "from": "open", "to": "resolved", "resolution": "The keys were rotated."}),
        status="resolved", resolution="The keys were rotated.")
    return message_of(before, after)


def assigned():
    before = opened(owner="ann@example.com")
    after = changed(before, entry(3, "owner_changed", **{"from": "ann@example.com",
                                                          "to": "raj@example.com"}),
                    owner="raj@example.com")
    return message_of(before, after)


def send(sink_type, message, config=None):
    return build(sink_type, config, record=message, rule_record=cases.case_rule(message))


def strings(value):
    if isinstance(value, dict):
        return [text for key, item in value.items() for text in [key] + strings(item)]
    if isinstance(value, list):
        return [text for item in value for text in strings(item)]
    return [value] if isinstance(value, str) else []


# -- which change is which event -------------------------------------------------------------

def test_a_new_case_is_one_created_event_even_when_it_has_an_owner():
    found = cases.events_of(None, opened(owner="ann@example.com"))
    assert [event for event, _ in found] == ["case.created"]
    assert found[0][1]["actor"] == "root@example.com"


def test_a_status_change_and_a_new_owner_are_events_and_other_changes_are_not():
    before = opened()
    after = changed(before,
                    entry(1, "title_changed", **{"from": "a", "to": "b"}),
                    entry(2, "severity_changed", **{"from": "high", "to": "critical"}),
                    entry(3, "owner_changed", **{"from": None, "to": "ann@example.com"}),
                    entry(4, "status_changed", **{"from": "open", "to": "in_progress"}),
                    entry(5, "alert_linked", alert_id="alr_3"),
                    entry(6, "note_added"))
    assert [event for event, _ in cases.events_of(before, after)] == [
        "case.assigned", "case.status_changed"]
    # The same body again: nothing new happened.
    assert cases.events_of(after, after) == []


def test_clearing_the_owner_and_deleting_a_case_tell_nobody():
    before = opened(owner="ann@example.com")
    after = changed(before, entry(3, "owner_changed", **{"from": "ann@example.com",
                                                          "to": None}))
    assert cases.events_of(before, after) == []
    assert cases.events_of(before, None) == []
    assert cases.events_of(None, {"title": "no activity"}) == []


def test_only_the_three_events_make_a_message():
    with pytest.raises(ValueError) as wrong:
        cases.case_message("case.deleted", CASE_ID, opened())
    assert "case.created, case.status_changed, case.assigned" in str(wrong.value)
    assert kinds.CASE_EVENTS == ("case.created", "case.status_changed", "case.assigned")


# -- the message ---------------------------------------------------------------------------

def test_the_message_is_recognised_as_a_case_and_carries_the_routing_facts():
    message = created()
    assert kinds.message_kind(message) == "case" and "case" in kinds.KINDS
    assert kinds.event_name(message) == "case.created"
    assert (message["rule_id"], message["severity"]) == ("trailgrep.case", "high")
    assert message["tags"] == ["trailgrep.case", "case.created", "aws", "persistence"]
    assert message["dedup_key"] == "case:" + CASE_ID
    assert message["detection_id"] == "case_%s_act_00" % CASE_ID
    assert message["url"] == PAGE and message["_time"] == OPENED
    assert message["title"] == "Case opened: Suspicious key use by alice"
    assert message["case_message"].startswith(
        "Opened by root@example.com. Assigned to ann@example.com.\n\nTwo access keys")
    assert message["case"] == {
        "id": CASE_ID, "title": "Suspicious key use by alice", "severity": "high",
        "status": "open", "owner": "ann@example.com", "tags": ["aws", "persistence"],
        "alerts": 2, "opened_at": OPENED, "opened_by": "root@example.com",
        "changed_by": "root@example.com"}


def test_every_event_of_a_case_shares_the_dedup_key_and_has_its_own_id():
    three = [created(), assigned(), resolved()]
    assert {message["dedup_key"] for message in three} == {"case:" + CASE_ID}
    assert len({message["detection_id"] for message in three}) == 3
    assert [kinds.event_name(message) for message in three] == [
        "case.created", "case.assigned", "case.status_changed"]


def test_the_words_of_each_event():
    assert assigned()["title"] == "Case assigned to raj@example.com: Suspicious key use by alice"
    assert assigned()["case_message"] == ("Assigned to raj@example.com by root@example.com. "
                                          "It was assigned to ann@example.com.")
    assert assigned()["case"]["previous"] == "ann@example.com"
    done = resolved()
    assert done["title"] == "Case resolved: Suspicious key use by alice"
    assert done["case_message"] == ("Status changed from open to resolved by ann@example.com."
                                    "\n\nResolution: The keys were rotated.")
    assert done["case"]["previous"] == "open" and done["case"]["status"] == "resolved"
    assert done["case"]["resolution"] == "The keys were rotated."
    assert {"label": "Previous status", "value": "open"} in done["fields"]
    before = opened(status="resolved", resolution="x")
    again = changed(before, entry(9, "status_changed", **{"from": "resolved", "to": "open"}),
                    status="open")
    assert message_of(before, again)["title"] == "Case reopened: Suspicious key use by alice"
    moving = changed(opened(), entry(2, "status_changed", **{"from": "open",
                                                             "to": "in_progress"}),
                     status="in_progress")
    assert message_of(opened(), moving)["title"] == \
        "Case in progress: Suspicious key use by alice"


def test_notes_tasks_and_pins_never_leave_the_case():
    body = opened(notes=[{"text": "the note says walnut"}],
                  tasks=[{"title": "the task says walnut"}],
                  pins=[{"kind": "event", "event": {"secret": "walnut"}}])
    message = message_of(None, body)
    kept = cases.outbox_body("case.created", CASE_ID, body, body["activity"][0])
    assert "walnut" not in json.dumps(message) and "walnut" not in json.dumps(kept)
    assert "activity" not in kept["case"] and kept["case"]["alert_count"] == 2
    # What waited in the outbox makes the same message as the case itself.
    again = cases.case_message(kept["event"], kept["case_id"], kept["case"], kept["entry"],
                               BASE_URL)
    assert again == message


def test_without_a_public_url_there_is_no_link():
    event, found = cases.events_of(None, opened())[0]
    message = cases.case_message(event, CASE_ID, opened(), found, None)
    assert "url" not in message
    request = build("webhook", {"url": "https://hooks.example.com/trailgrep"}, record=message,
                    rule_record=cases.case_rule(message), base_url=None)
    assert "case_url" not in request.json()["trailgrep"]
    assert not [text for text in strings(request.json()) if text.startswith("http")]


# -- chat --------------------------------------------------------------------------------------

def test_slack_shows_a_case_card_with_a_view_case_button():
    payload = send("slack", created()).json()
    assert payload["text"] == "*Case opened: Suspicious key use by alice*"
    blocks = payload["attachments"][0]["blocks"]
    assert blocks[0]["text"]["text"].startswith(
        "Opened by root@example.com. Assigned to ann@example.com.")
    context = [block for block in blocks if block["type"] == "context"][0]
    assert context["elements"][0]["text"] == \
        "Severity: High  |  Status: open  |  Owner: ann@example.com  |  2026-12-24 10:00 UTC"
    buttons = [block for block in blocks if block["type"] == "actions"][0]["elements"]
    assert [(button["text"]["text"], button["url"]) for button in buttons] == [
        ("View case", PAGE)]
    assert payload["attachments"][0]["fallback"] == \
        "[HIGH] Case opened: Suspicious key use by alice"
    said = "\n".join(strings(payload))
    for word in ("View alert", "Rule:", "Events:", "trailgrep.case"):
        assert word not in said, word
    # The description is data: its asterisks do not become bold in the channel.
    assert "*deploy-bot*" not in blocks[0]["text"]["text"]


def test_teams_shows_each_fact_once():
    card = send("teams", resolved()).json()["attachments"][0]["content"]
    assert card["body"][0]["items"][0]["text"] == "HIGH"
    assert card["body"][0]["items"][1]["text"] == "Case resolved: Suspicious key use by alice"
    facts = [(fact["title"], fact["value"]) for fact in card["body"][-1]["facts"]]
    assert facts == [("Previous status", "open"), ("Alerts", "2"),
                     ("Changed by", "ann@example.com"), ("Severity", "High"),
                     ("Status", "resolved"), ("Owner", "ann@example.com"),
                     ("Time", "2026-12-24 10:07 UTC")]
    assert [(action["title"], action["url"]) for action in card["actions"]] == [
        ("View case", PAGE)]


# -- paging ------------------------------------------------------------------------------------

def test_pagerduty_keeps_every_event_of_a_case_in_one_incident():
    first = send("pagerduty", created()).json()
    later = send("pagerduty", assigned()).json()
    assert first["event_action"] == later["event_action"] == "trigger"
    assert first["dedup_key"] == later["dedup_key"] == "case:" + CASE_ID
    assert first["payload"]["summary"] == "[HIGH] Case opened: Suspicious key use by alice"
    assert first["payload"]["severity"] == "error"
    assert first["links"] == [{"href": PAGE, "text": "View case in Trailgrep"}]
    details = first["payload"]["custom_details"]
    assert (details["kind"], details["event"], details["id"]) == ("case", "case.created", CASE_ID)
    assert (details["status"], details["owner"], details["case_url"]) == (
        "open", "ann@example.com", PAGE)
    for key in ("rule_id", "count", "window_start", "alert_url"):
        assert key not in details
    assert later["payload"]["custom_details"]["Previous owner"] == "ann@example.com"


def test_opsgenie_names_the_case_not_a_rule():
    payload = send("opsgenie", resolved()).json()
    assert payload["alias"] == "case:" + CASE_ID
    assert payload["message"] == "Case resolved: Suspicious key use by alice"
    assert payload["entity"] == "Suspicious key use by alice" and payload["priority"] == "P2"
    assert "Resolution: The keys were rotated." in payload["description"]
    assert payload["description"].endswith("Case: " + PAGE)
    assert payload["details"]["event"] == "case.status_changed"
    assert "case.status_changed" in payload["tags"] and "aws" in payload["tags"]


# -- tickets -----------------------------------------------------------------------------------

def test_jira_opens_an_issue_named_for_the_case_event():
    fields = send("jira", created()).json()["fields"]
    assert fields["summary"] == "[HIGH] Case opened: Suspicious key use by alice"
    said = "\n".join(strings(fields["description"]))
    assert "Opened by root@example.com." in said and "View case in Trailgrep" in said
    assert "View alert" not in said and "Rule" not in said
    assert "trailgrep" in fields["labels"] and "severity-high" in fields["labels"]


def test_github_opens_an_issue_with_the_case_link():
    issue = send("github", assigned()).json()
    assert issue["title"] == ("[HIGH] Case assigned to raj@example.com: "
                              "Suspicious key use by alice")
    assert issue["body"].endswith("[View case in Trailgrep](%s)" % PAGE)
    assert "| Previous owner |" in issue["body"] and "View alert" not in issue["body"]
    assert issue["body"].count("| Severity | High |") == 1


# -- machines ----------------------------------------------------------------------------------

def test_a_webhook_is_told_which_case_event_and_gets_no_alert_fields():
    message = resolved()
    request = send("webhook", message, {"url": "https://hooks.example.com/trailgrep"})
    assert request.headers["X-Trailgrep-Event"] == "case.status_changed"
    body = request.json()
    assert body == {
        "_time": "2026-12-24T10:07:00.000000Z", "kind": "case", "event": "case.status_changed",
        "id": CASE_ID, "message_id": "case_%s_act_07" % CASE_ID,
        "name": "Suspicious key use by alice",
        "title": "Case resolved: Suspicious key use by alice",
        "fields": message["fields"], "message": message["case_message"],
        "severity": "high", "case": message["case"], "url": PAGE,
        "trailgrep": {"event": "case.status_changed", "version": 1,
                   "title": "Case resolved: Suspicious key use by alice",
                   "text": message["case_message"], "case_url": PAGE}}
    for key in ALERT_ONLY:
        assert key not in body, key
    assert "alert_url" not in body["trailgrep"]


@pytest.mark.parametrize("sink_type", ["tines", "torq"])
def test_the_automation_webhooks_get_the_same_case_record(sink_type):
    request = send(sink_type, assigned())
    assert request.headers["X-Trailgrep-Event"] == "case.assigned"
    body = request.json()
    assert (body["kind"], body["event"], body["id"]) == ("case", "case.assigned", CASE_ID)
    assert body["case"]["owner"] == "raj@example.com" and "rule_id" not in body


def test_the_other_types_send_a_case_message_too():
    """Every sink type can build one: none of them needs something only an alert has."""
    from trailgrep.sinks.base import list_sink_types
    names = [kind.name for kind in list_sink_types()]
    assert len(names) >= 14
    for name in names:
        for message in (created(), assigned(), resolved()):
            request = send(name, message)
            assert request is not None, name
    mail = send("email", created())
    assert b"X-Trailgrep-Event: case.created" in mail.body
    assert b"View case: " + PAGE.encode("ascii") in mail.body
    line = send("syslog", resolved()).body
    assert b" case - CEF:0|" in line and b"cs1Label=caseTitle" in line
    assert b"cs3Label=caseUrl" in line


def test_an_alert_is_still_an_alert():
    record = sample_detection()
    assert kinds.message_kind(record) == "alert"
    assert kinds.message_kind(dict(record, rule_id="trailgrep.case")) == "alert"
    request = build("webhook", record=dict(record, rule_id="trailgrep.case"))
    assert request.headers["X-Trailgrep-Event"] == "alert.triggered"


# -- routing: the alert model ------------------------------------------------------------------

def outcome(message, **routing):
    harness = Harness()
    target = sink("webhook", {"url": "https://hooks.example.com/trailgrep"}, **routing)
    result = deliver(message, target, rule=cases.case_rule(message), **harness.args)
    return result.status, result.reason, harness


def test_a_sink_takes_case_messages_as_it_takes_alerts():
    status, _, harness = outcome(created())
    assert status == "delivered"
    sent = harness.transport.requests[0]
    assert sent.headers["X-Trailgrep-Event"] == "case.created"


@pytest.mark.parametrize("routing, reason", [
    ({"min_severity": "critical"}, "below_min_severity"),
    ({"exclude_rule_ids": ["trailgrep.case"]}, "rule_excluded"),
    ({"exclude_rule_ids": ["trailgrep.*"]}, "rule_excluded"),
    ({"rule_ids": ["aws.*"]}, "rule_not_included"),
    ({"exclude_tags": ["case.created"]}, "excluded_tag"),
    ({"include_tags": ["okta"]}, "no_included_tag"),
])
def test_the_routing_of_a_sink_keeps_case_messages_out(routing, reason):
    assert outcome(created(), **routing)[:2] == ("skipped", reason)


@pytest.mark.parametrize("routing", [
    {"min_severity": "high"},
    {"rule_ids": ["trailgrep.case"]},
    {"include_tags": ["case.*"]},
    {"include_tags": ["aws"]},
    {"exclude_tags": ["case.assigned"]},
])
def test_the_routing_of_a_sink_lets_case_messages_in(routing):
    assert outcome(created(), **routing)[0] == "delivered"


def test_one_event_is_sent_to_a_sink_once():
    harness = Harness()
    target = sink("webhook", {"url": "https://hooks.example.com/trailgrep"})
    message = created()
    first = deliver(message, target, rule=cases.case_rule(message), **harness.args)
    again = deliver(message, target, rule=cases.case_rule(message), **harness.args)
    other = assigned()
    third = deliver(other, target, rule=cases.case_rule(other), **harness.args)
    assert (first.status, again.status, third.status) == ("delivered", "duplicate", "delivered")
