"""A report's summary and a playbook's message are not alerts.

Both travel through the alert sinks shaped like a detection (`trailgrep.reports.deliver`,
`trailgrep.respond.builtin`). These tests build the same records those packages build and
check what each sink sends: the link says what it opens, a machine is told
`report.ready` or `playbook.message`, and nothing about a rule, a group or an event
count is sent. The golden tests beside this file show that an alert is sent exactly as
before.
"""

import json
from urllib.parse import parse_qsl

import pytest

from trailgrep.sinks import kinds, render_alert, sample_detection, sample_rule
from sinks_fakes import ALERT_URL, BASE_URL, build

REPORT_PAGE = BASE_URL + "/dashboards/reports/rpt_01"
DOWNLOAD = BASE_URL + "/v1/reports/rpt_01/runs/run_07/download"
RUN_PAGE = BASE_URL + "/alerts/playbooks/runs/pbr_42"
MESSAGE = ("Period: 2026-12-21T08:00:00Z to 2026-12-22T08:00:00Z (UTC)\nRun as: system\n"
           "Events: 30\nFile: sign-in-review-20261222-0800.html (4 KB)")
ALERT_ONLY = ("rule_id", "rule_name", "group", "count", "samples", "tags", "window_start",
              "window_end", "detection_id", "status", "report_message", "playbook_message")


def report_record(page=REPORT_PAGE):
    """What `trailgrep.reports.deliver._summary` hands to a sink."""
    record = {
        "_time": "2026-12-22T08:00:00Z", "detection_id": "report_run_07",
        "rule_id": "trailgrep.report", "rule_name": "Sign-in review", "severity": "info",
        "tags": ["trailgrep.report"], "group": {},
        "window_start": "2026-12-21T08:00:00Z", "window_end": "2026-12-22T08:00:00Z",
        "count": 1, "title": "Report: Sign-in review",
        "fields": [{"label": "Period", "value": "2026-12-21T08:00:00Z to "
                                                "2026-12-22T08:00:00Z (UTC)"},
                   {"label": "Run as", "value": "system"},
                   {"label": "Run", "value": "run_07"}],
        "samples": [], "report_message": MESSAGE}
    if page:
        record["url"] = page
    return record


def report_rule(download=DOWNLOAD):
    rule = {"id": "trailgrep.report", "name": "Sign-in review",
            "alert": {"body": "{{ detection.report_message }}"}}
    if download:
        rule["alert"]["actions"] = [{"label": "Download the output", "url": download}]
    return rule


def playbook_record(link=ALERT_URL):
    """What the `notify` step of `trailgrep.respond.builtin` hands to a sink."""
    record = {
        "_time": "2026-12-20T10:06:00Z", "detection_id": "pb_run42_step2",
        "rule_id": "trailgrep.playbook", "rule_name": "Contain a leaked key", "severity": "high",
        "tags": ["trailgrep.playbook"], "group": {}, "window_start": "2026-12-20T10:06:00Z",
        "window_end": "2026-12-20T10:06:00Z", "count": 1, "title": "Contain alice",
        "fields": [{"label": "Playbook", "value": "Contain a leaked key"},
                   {"label": "Run", "value": "pbr_42"},
                   {"label": "Requested by", "value": "system"}],
        "samples": [], "playbook_message": "Key AKIAEXAMPLE0000000000 was disabled."}
    if link:
        record["url"] = link
    return record


PLAYBOOK_RULE = {"id": "trailgrep.playbook", "name": "Contain a leaked key",
                 "alert": {"body": "{{ detection.playbook_message }}"}}


def send(sink_type, record, rule, config=None):
    return build(sink_type, config, record=record, rule_record=rule)


def report(sink_type, config=None, **changes):
    return send(sink_type, report_record(**changes), report_rule(), config)


def playbook(sink_type, config=None, link=ALERT_URL):
    return send(sink_type, playbook_record(link), PLAYBOOK_RULE, config)


def strings(value):
    """Every string inside a JSON value, keys included."""
    if isinstance(value, dict):
        return [text for key, item in value.items() for text in [key] + strings(item)]
    if isinstance(value, list):
        return [text for item in value for text in strings(item)]
    return [value] if isinstance(value, str) else []


# --- telling them apart ----------------------------------------------------------------

def test_the_three_kinds_are_recognised():
    assert kinds.message_kind(sample_detection()) == "alert"
    assert kinds.message_kind(report_record()) == "report"
    assert kinds.message_kind(playbook_record()) == "playbook"
    assert kinds.message_kind({"message_kind": "report", "title": "Monthly"}) == "report"
    assert kinds.message_kind({"message_kind": "nonsense"}) == "alert"
    assert kinds.message_kind(None) == "alert" and kinds.message_kind({}) == "alert"


def test_a_rule_that_borrows_the_reserved_id_still_sends_alerts():
    """Only the reports package writes `report_message`; a detection never carries it."""
    borrowed = dict(sample_detection(), rule_id="trailgrep.report")
    assert kinds.message_kind(borrowed) == "alert"
    assert kinds.message_kind(dict(sample_detection(), rule_id="trailgrep.playbook")) == "alert"
    request = build("webhook", record=borrowed)
    assert request.headers["X-Trailgrep-Event"] == "alert.triggered"
    assert request.json()["rule_id"] == "trailgrep.report" and "alert_url" in request.json()["trailgrep"]


def test_an_alert_is_untouched_by_every_helper():
    record = sample_detection()
    assert kinds.record_view(record) is None
    assert kinds.facts(record, "high", "2026-12-20 10:05 UTC") is None
    assert kinds.facts(report_record(), "info", None) == ["Kind: Report"]   # never empty
    assert kinds.facts(playbook_record(), "low", None) == ["Severity: Low"]
    assert kinds.details(record, "high", "text", ALERT_URL, None) is None
    assert kinds.headline(record, "high", "Title") == "[HIGH] Title"
    assert kinds.badge(record, "critical") == "CRITICAL"
    assert (kinds.link_label(record), kinds.link_text(record), kinds.link_noun(record),
            kinds.link_key(record)) == ("View alert", "View alert in Trailgrep", "Alert",
                                        "alert_url")
    assert kinds.name_label(record) == "ruleName"
    assert kinds.syslog_id(record) == "alert" and kinds.syslog_id(record, "resolve") == "resolve"
    rendered = render_alert(record, "slack", rule=sample_rule(), base_url=BASE_URL)
    assert rendered.kind == "alert" and rendered.link_label == "View alert"


@pytest.mark.parametrize("record, action, expected", [
    (sample_detection(), "trigger", "alert.triggered"),
    (sample_detection(), "resolve", "alert.resolved"),
    (dict(sample_detection(), test=True), "trigger", "alert.test"),
    (dict(sample_detection(), test=True), "resolve", "alert.test"),
    (dict(sample_detection(), digest=True), "trigger", "alert.digest"),
    (dict(sample_detection(), digest=True, rate_limit_summary=True), "trigger",
     "alert.rate_limit_summary"),
    (report_record(), "trigger", "report.ready"),
    (playbook_record(), "trigger", "playbook.message"),
])
def test_event_names(record, action, expected):
    assert kinds.event_name(record, action) == expected


# --- a report --------------------------------------------------------------------------

def test_slack_calls_a_report_a_report():
    payload = report("slack").json()
    blocks = payload["attachments"][0]["blocks"]
    assert blocks[0]["text"]["text"].startswith("Period: 2026-12-21T08:00:00Z")
    context = [block for block in blocks if block["type"] == "context"][0]
    assert context["elements"][0]["text"] == "2026-12-22 08:00 UTC"
    buttons = [block for block in blocks if block["type"] == "actions"][0]["elements"]
    assert [(button["text"]["text"], button["url"]) for button in buttons] == [
        ("View report", REPORT_PAGE), ("Download the output", DOWNLOAD)]
    assert payload["attachments"][0]["fallback"] == "Report: Sign-in review"
    said = "\n".join(strings(payload))
    for word in ("View alert", "Rule:", "trailgrep.report", "Severity", "INFO"):
        assert word not in said, word
    assert "Events: 30" in said                   # the report's own line, from its message


def test_teams_calls_a_report_a_report():
    card = report("teams").json()["attachments"][0]["content"]
    assert card["body"][0]["items"][0]["text"] == "REPORT"
    facts = card["body"][-1]["facts"]
    assert [(fact["title"], fact["value"]) for fact in facts] == [
        ("Period", "2026-12-21T08:00:00Z to 2026-12-22T08:00:00Z (UTC)"),
        ("Run as", "system"), ("Run", "run\\_07"), ("Time", "2026-12-22 08:00 UTC")]
    assert [(action["title"], action["url"]) for action in card["actions"]] == [
        ("View report", REPORT_PAGE), ("Download the output", DOWNLOAD)]


def test_a_webhook_is_told_report_ready_and_gets_no_alert_fields():
    request = report("webhook", {"url": "https://hooks.example.com/trailgrep"})
    assert request.headers["X-Trailgrep-Event"] == "report.ready"
    assert request.json() == {
        "_time": "2026-12-22T08:00:00Z", "kind": "report", "id": "report_run_07",
        "name": "Sign-in review", "title": "Report: Sign-in review",
        "fields": report_record()["fields"], "message": MESSAGE,
        "period": {"start": "2026-12-21T08:00:00Z", "end": "2026-12-22T08:00:00Z"},
        "url": REPORT_PAGE,
        "trailgrep": {"event": "report.ready", "version": 1, "title": "Report: Sign-in review",
                   "text": MESSAGE, "report_url": REPORT_PAGE}}
    for key in ALERT_ONLY + ("severity",):
        assert key not in request.json(), key
    assert "alert_url" not in request.json()["trailgrep"]


def test_a_report_without_a_page_has_no_link_at_all():
    """Without a public URL the reports package sends no `url`; the sink must not make
    one up from the id."""
    request = build("webhook", {"url": "https://hooks.example.com/trailgrep"},
                    record=report_record(page=None), rule_record=report_rule(download=None),
                    base_url=None)
    body = request.json()
    assert "url" not in body and "report_url" not in body["trailgrep"]
    assert not [text for text in strings(body) if text.startswith("http")]


@pytest.mark.parametrize("sink_type", ["tines", "torq"])
def test_the_automation_webhooks_get_the_same_report_record(sink_type):
    request = report(sink_type)
    assert request.headers["X-Trailgrep-Event"] == "report.ready"
    assert request.json()["kind"] == "report" and "rule_id" not in request.json()
    assert request.json()["trailgrep"]["report_url"] == REPORT_PAGE


def test_splunk_gets_the_report_record_as_its_event():
    event = report("splunk_hec").json()["event"]
    assert event["kind"] == "report" and event["trailgrep"]["event"] == "report.ready"
    assert "rule_id" not in event and "severity" not in event


def test_pagerduty_links_the_report_and_lists_no_rule():
    event = report("pagerduty").json()
    assert event["payload"]["summary"] == "Report: Sign-in review"
    assert event["links"] == [{"href": REPORT_PAGE, "text": "View report in Trailgrep"},
                              {"href": DOWNLOAD, "text": "Download the output"}]
    details = event["payload"]["custom_details"]
    assert details == {
        "kind": "report", "name": "Sign-in review", "id": "report_run_07",
        "description": MESSAGE, "report_url": REPORT_PAGE,
        "period_start": "2026-12-21T08:00:00Z", "period_end": "2026-12-22T08:00:00Z",
        "Period": "2026-12-21T08:00:00Z to 2026-12-22T08:00:00Z (UTC)", "Run as": "system",
        "Run": "run_07"}


def test_opsgenie_links_the_report_and_names_it_as_the_entity():
    payload = report("opsgenie").json()
    assert payload["message"] == "Report: Sign-in review"
    assert payload["description"].endswith(
        "\nReport: %s\nDownload the output: %s" % (REPORT_PAGE, DOWNLOAD))
    assert "\nAlert: " not in payload["description"]
    assert payload["entity"] == "Sign-in review"
    assert "rule_id" not in payload["details"] and payload["details"]["kind"] == "report"


def test_jira_files_a_report_without_a_severity():
    fields = report("jira").json()["fields"]
    assert fields["summary"] == "Report: Sign-in review"
    assert fields["labels"] == ["trailgrep", "report"]
    text = json.dumps(fields["description"])
    assert "View report in Trailgrep" in text and "View alert" not in text
    assert "trailgrep.report" not in text and '"Rule: "' not in text
    labels = [item["content"][0]["content"][0]["text"]
              for item in fields["description"]["content"][1]["content"]]
    assert labels == ["Time: ", "Period: ", "Run as: ", "Run: "]


def test_github_files_a_report_without_a_severity():
    payload = report("github").json()
    assert payload["title"] == "Report: Sign-in review"
    assert "[View report in Trailgrep](%s)" % REPORT_PAGE in payload["body"]
    table = [line for line in payload["body"].split("\n") if line.startswith("| ")]
    assert [line.split(" | ")[0] for line in table] == [
        "| Field", "| ---", "| Time", "| Period", "| Run as", "| Run"]
    assert "View alert" not in payload["body"]


def test_sns_tags_a_report_with_its_event_only():
    form = dict(parse_qsl(report("sns").body.decode("utf-8")))
    names = [value for key, value in sorted(form.items()) if key.endswith(".Name")]
    assert names == ["event"]
    assert form["MessageAttributes.entry.1.Value.StringValue"] == "report.ready"
    assert json.loads(form["Message"])["kind"] == "report"
    config = dict(__import__("trailgrep.sinks", fromlist=["x"]).get_sink_type("sns")
                  .example_config(), message_format="text")
    text = dict(parse_qsl(report("sns", config).body.decode("utf-8")))["Message"]
    assert "\nReport: %s" % REPORT_PAGE in text and "\nAlert: " not in text


def test_syslog_marks_a_report_line():
    line = report("syslog", {"host": "syslog.example.com"}).body.decode("utf-8")
    assert " - report - CEF:0|Trailgrep|Trailgrep|1|trailgrep.report|Report: Sign-in review|1|" in line
    assert "cs1Label=reportName cs1=Sign-in review" in line
    assert "Label=reportUrl" in line and "alertUrl" not in line and "ruleName" not in line
    as_json = report("syslog", {"host": "syslog.example.com", "format": "json"})
    record = json.loads(as_json.body.decode("utf-8").split(" - report - ", 1)[1])
    assert record["kind"] == "report" and record["trailgrep"]["event"] == "report.ready"


# --- a playbook's message --------------------------------------------------------------

def test_a_playbook_message_links_the_alert_that_started_the_run():
    payload = playbook("slack").json()
    blocks = payload["attachments"][0]["blocks"]
    context = [block for block in blocks if block["type"] == "context"][0]
    assert context["elements"][0]["text"] == "Severity: High  |  2026-12-20 10:06 UTC"
    buttons = [block for block in blocks if block["type"] == "actions"][0]["elements"]
    assert [(button["text"]["text"], button["url"]) for button in buttons] == [
        ("View alert", ALERT_URL)]
    assert payload["attachments"][0]["fallback"] == "[HIGH] Contain alice"
    assert "trailgrep.playbook" not in "\n".join(strings(payload))


def test_a_playbook_message_without_an_alert_links_the_run():
    payload = playbook("slack", link=RUN_PAGE).json()
    buttons = [block for block in payload["attachments"][0]["blocks"]
               if block["type"] == "actions"][0]["elements"]
    assert [(button["text"]["text"], button["url"]) for button in buttons] == [
        ("View run", RUN_PAGE)]
    event = playbook("pagerduty", link=RUN_PAGE).json()
    assert event["links"] == [{"href": RUN_PAGE, "text": "View run in Trailgrep"}]
    assert event["payload"]["custom_details"]["run_url"] == RUN_PAGE
    assert event["payload"]["summary"] == "[HIGH] Contain alice"


def test_a_webhook_is_told_playbook_message():
    request = playbook("webhook", {"url": "https://hooks.example.com/trailgrep"})
    assert request.headers["X-Trailgrep-Event"] == "playbook.message"
    assert request.json() == {
        "_time": "2026-12-20T10:06:00Z", "kind": "playbook", "id": "pb_run42_step2",
        "name": "Contain a leaked key", "title": "Contain alice", "severity": "high",
        "fields": playbook_record()["fields"],
        "message": "Key AKIAEXAMPLE0000000000 was disabled.", "url": ALERT_URL,
        "trailgrep": {"event": "playbook.message", "version": 1, "title": "Contain alice",
                   "text": "Key AKIAEXAMPLE0000000000 was disabled.",
                   "alert_url": ALERT_URL}}
    run = playbook("webhook", {"url": "https://hooks.example.com/trailgrep"}, link=RUN_PAGE)
    assert run.json()["trailgrep"]["run_url"] == RUN_PAGE
    assert "alert_url" not in run.json()["trailgrep"]


def test_a_playbook_message_keeps_its_severity_where_a_destination_needs_one():
    assert playbook("jira").json()["fields"]["summary"] == "[HIGH] Contain alice"
    assert "severity-high" in playbook("jira").json()["fields"]["labels"]
    form = dict(parse_qsl(playbook("sns").body.decode("utf-8")))
    pairs = sorted((form[key], form[key.replace("Name", "Value.StringValue")])
                   for key in form if key.endswith(".Name"))
    assert pairs == [("event", "playbook.message"), ("severity", "high")]
    line = playbook("syslog", {"host": "syslog.example.com"}).body.decode("utf-8")
    assert " - playbook - CEF:0|" in line and "cs1Label=playbookName" in line
    assert "Label=alertUrl" in line                 # the link is the alert's page
    mail = playbook("email").body.decode("utf-8")
    assert "Subject: [Trailgrep] [HIGH] Contain alice" in mail
    assert "View alert: %s" % ALERT_URL in mail and "Rule: " not in mail


def test_the_kind_reaches_a_sink_through_deliver():
    from trailgrep.sinks import DeliveryState, deliver
    from sinks_fakes import NOW, FakeTransport
    wire = FakeTransport()
    sink = {"id": "snk_hook", "name": "soc-hook", "type": "webhook", "max_retries": 0,
            "config": {"url": "https://hooks.example.com/trailgrep"}}
    result = deliver(report_record(), sink, wire, lambda seconds: None, NOW,
                     rule=report_rule(), state=DeliveryState(), force=True)
    assert result.ok, result.error
    sent = wire.requests[0]
    assert sent.headers["X-Trailgrep-Event"] == "report.ready"
    assert json.loads(sent.body)["trailgrep"]["event"] == "report.ready"
