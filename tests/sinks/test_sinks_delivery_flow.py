"""Delivery: routing, digests, rate limits, test alerts and URL checks at send time."""

from urllib.parse import unquote

import pytest

from trailgrep.sinks import deliver, flush_due, list_sink_types, send_test, validate_sink
from trailgrep.sinks import SinkConfigError
from trailgrep.sinks.delivery import deliver_all
from sinks_fakes import BASE_URL, Harness, detection, sink

WEBHOOK = {"url": "https://hooks.example.com/trailgrep"}
SLACK = {"webhook_url": "https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXX"}


def run(harness, sink_record, record=None, **options):
    return deliver(record if record is not None else detection(), sink_record,
                   **dict(harness.args, **options))


def alert(index, severity="high", **changes):
    return detection(detection_id="d_%03d" % index, severity=severity,
                     title="Alert number %d" % index, **changes)


# ------------------------------------------------------------------------- routing


@pytest.mark.parametrize("options, reason", [
    ({"min_severity": "critical"}, "below_min_severity"),
    ({"min_severity": "high"}, None),
    ({"min_severity": "low"}, None),
    ({"include_tags": ["attack.t1098*"]}, None),
    ({"include_tags": ["attack.exfiltration", "pci"]}, "no_included_tag"),
    ({"exclude_tags": ["attack.persistence"]}, "excluded_tag"),
    ({"exclude_tags": ["attack.t10*"]}, "excluded_tag"),
    ({"exclude_tags": ["noise"]}, None),
    ({"rule_ids": ["aws.*"]}, None),
    ({"rule_ids": ["aws.iam.*", "okta.*"]}, None),
    ({"rule_ids": ["okta.*", "github.*"]}, "rule_not_included"),
    ({"exclude_rule_ids": ["aws.iam.access-key-*"]}, "rule_excluded"),
    ({"exclude_rule_ids": ["aws.s3.*"]}, None),
    ({"rule_ids": ["aws.*"], "exclude_rule_ids": ["aws.iam.*"]}, "rule_excluded"),
    ({"min_severity": "medium", "include_tags": ["attack.*"], "rule_ids": ["aws.*"]}, None),
    ({"enabled": False}, "sink_disabled"),
])
def test_routing_rules(options, reason):
    harness = Harness()
    result = run(harness, sink("webhook", WEBHOOK, **options))
    if reason is None:
        assert result.status == "delivered" and len(harness.transport.requests) == 1
    else:
        assert (result.status, result.reason) == ("skipped", reason)
        assert harness.transport.requests == []
        assert harness.log == [dict(harness.log[0], status="skipped", reason=reason, attempt=0)]


@pytest.mark.parametrize("changes, reason", [
    ({"suppressed": True}, "suppressed"),
    ({"status": "staging"}, "staging_rule"),
])
def test_suppressed_and_staging_detections_are_not_delivered(changes, reason):
    harness = Harness()
    result = run(harness, sink("webhook", WEBHOOK), detection(**changes))
    assert (result.status, result.reason) == ("skipped", reason)
    assert harness.transport.requests == []


def test_deliver_all_keeps_going_when_one_sink_fails():
    harness = Harness(500, 200)
    sinks = [sink("webhook", WEBHOOK, max_retries=0), sink("slack", SLACK),
             {"id": "bad", "type": "carrier-pigeon", "config": {}},
             sink("webhook", WEBHOOK, id="quiet", min_severity="critical")]
    results = deliver_all(detection(), sinks, **harness.args)
    assert [result.status for result in results] == ["failed", "delivered", "failed", "skipped"]
    assert results[2].reason == "unknown_sink_type"


# ------------------------------------------------------------------------- digest


def digest_sink(**options):
    return sink("slack", SLACK, digest_seconds=300, **options)


def test_digest_groups_alerts_into_one_message():
    harness = Harness()
    target = digest_sink()
    statuses = []
    for index, severity in enumerate(["high", "critical", "low"]):
        result = run(harness, target, alert(index, severity))
        statuses.append((result.status, result.reason))
        harness.clock.advance(60)
    assert statuses == [("queued", "digest")] * 3
    assert harness.transport.requests == []                       # nothing sent yet
    assert flush_due([target], **harness.args) == []              # 180 s in: not due
    harness.clock.advance(120)
    flushed = flush_due([target], **harness.args)
    assert [item.status for item in flushed] == ["delivered"]
    assert flushed[0].detection_id.startswith("digest_")
    assert len(harness.transport.requests) == 1
    payload = harness.transport.requests[0].json()
    assert payload["text"] == "*3 Trailgrep alerts, highest severity critical*"
    assert payload["attachments"][0]["color"] == "#C92A2A"
    blocks = payload["attachments"][0]["blocks"]
    assert blocks[0]["text"]["text"] == (
        "\u2022 *HIGH* Alert number 0 (`aws.iam.access-key-created-for-another-user`)\n"
        "\u2022 *CRITICAL* Alert number 1 (`aws.iam.access-key-created-for-another-user`)\n"
        "\u2022 *LOW* Alert number 2 (`aws.iam.access-key-created-for-another-user`)")
    assert blocks[1]["fields"] == [
        {"type": "mrkdwn", "text": "*By severity*\ncritical 1, high 1, low 1"},
        {"type": "mrkdwn", "text": "*Rules*\naws.iam.access-key-created-for-another-user (3)"}]
    assert flush_due([target], **harness.args) == []              # the buffer is empty again


def test_the_next_alert_after_the_window_sends_the_old_digest_and_starts_a_new_one():
    harness = Harness()
    target = digest_sink()
    run(harness, target, alert(1))
    run(harness, target, alert(2))
    harness.clock.advance(301)
    result = run(harness, target, alert(3))
    assert result.status == "queued"
    assert [item.status for item in result.flushed] == ["delivered"]
    assert harness.transport.requests[0].json()["text"].startswith("*2 Trailgrep alerts")
    harness.clock.advance(301)
    flush_due(target, **harness.args)                             # a single sink is accepted
    assert harness.transport.requests[1].json()["text"] == "*Alert number 3*"


def test_a_digest_of_one_is_sent_as_the_alert_itself():
    harness = Harness()
    target = digest_sink()
    run(harness, target, alert(7))
    harness.clock.advance(300)
    flushed = flush_due([target], **harness.args)
    assert flushed[0].detection_id == "d_007"
    assert harness.transport.requests[0].json()["text"] == "*Alert number 7*"


def test_digest_bypass_severity_sends_urgent_alerts_at_once():
    harness = Harness()
    target = digest_sink(digest_bypass_severity="critical")
    assert run(harness, target, alert(1, "high")).status == "queued"
    assert run(harness, target, alert(2, "critical")).status == "delivered"
    assert harness.transport.requests[0].json()["text"] == "*Alert number 2*"


def test_digest_is_sent_early_when_it_is_full():
    harness = Harness()
    target = digest_sink(digest_max=3)
    results = [run(harness, target, alert(index)) for index in range(3)]
    assert [len(result.flushed) for result in results] == [0, 0, 1]
    assert harness.transport.requests[0].json()["text"].startswith("*3 Trailgrep alerts")


def test_force_flush_sends_everything_pending():
    harness = Harness()
    target = digest_sink()
    run(harness, target, alert(1))
    run(harness, target, alert(2))
    assert [item.status for item in flush_due([target], force=True, **harness.args)] == \
        ["delivered"]


def test_alerts_delivered_in_a_digest_count_as_delivered():
    harness = Harness()
    target = digest_sink()
    run(harness, target, alert(1))
    run(harness, target, alert(2))
    flush_due([target], force=True, **harness.args)
    assert run(harness, target, alert(1)).status == "duplicate"


def test_digest_for_a_machine_sink_carries_the_full_records():
    harness = Harness()
    target = sink("webhook", WEBHOOK, digest_seconds=60)
    run(harness, target, alert(1))
    run(harness, target, alert(2, "critical"))
    flush_due([target], force=True, **harness.args)
    request = harness.transport.requests[0]
    payload = request.json()
    assert request.headers["X-Trailgrep-Event"] == "alert.digest"
    assert payload["trailgrep"]["event"] == "alert.digest" and payload["digest"] is True
    assert (payload["count"], payload["severity"], payload["rule_id"]) == \
        (2, "critical", "trailgrep.digest")
    assert [item["detection_id"] for item in payload["detections"]] == ["d_001", "d_002"]
    assert payload["alerts"][0] == {
        "detection_id": "d_001", "rule_id": "aws.iam.access-key-created-for-another-user",
        "rule_name": "IAM access key created for another user", "severity": "high",
        "title": "Alert number 1", "count": 1, "time": "2026-12-20T10:05:00.000Z",
        "url": BASE_URL + "/alerts/d_001"}


def test_a_failed_digest_is_reported():
    harness = Harness(default=500)
    target = digest_sink(max_retries=0)
    run(harness, target, alert(1))
    run(harness, target, alert(2))
    flushed = flush_due([target], force=True, **harness.args)
    assert [item.status for item in flushed] == ["failed"]


def test_resolves_are_not_held_for_a_digest():
    harness = Harness()
    target = sink("pagerduty", digest_seconds=300)
    assert run(harness, target, action="resolve").status == "delivered"


# ------------------------------------------------------------------------- rate limit


def test_rate_limit_holds_back_the_excess_and_then_sends_a_summary():
    harness = Harness()
    target = sink("slack", SLACK, rate_limit_per_minute=2)
    statuses = [run(harness, target, alert(index, "critical" if index == 3 else "high")).status
                for index in range(5)]
    assert statuses == ["delivered", "delivered", "rate_limited", "rate_limited", "rate_limited"]
    assert len(harness.transport.requests) == 2
    assert harness.log[-1]["status"] == "rate_limited" and harness.log[-1]["attempt"] == 0
    assert flush_due([target], **harness.args) == []              # the minute is not over
    harness.clock.advance(60)
    summary = flush_due([target], **harness.args)
    assert [item.status for item in summary] == ["delivered"]
    payload = harness.transport.requests[2].json()
    assert payload["text"] == "*3 Trailgrep alerts were held back by the rate limit*"
    assert payload["attachments"][0]["color"] == "#C92A2A"         # the highest held severity
    text = payload["attachments"][0]["blocks"][0]["text"]["text"]
    assert text.startswith("This sink allows a limited number of messages per minute.")
    assert "\u2022 *HIGH* Alert number 2" in text and "\u2022 *CRITICAL* Alert number 3" in text
    assert flush_due([target], **harness.args) == []              # sent once


def test_the_next_alert_after_the_minute_sends_the_summary_first():
    harness = Harness()
    target = sink("webhook", WEBHOOK, rate_limit_per_minute=1)
    run(harness, target, alert(1))
    assert run(harness, target, alert(2)).status == "rate_limited"
    harness.clock.advance(61)
    result = run(harness, target, alert(3))
    # The summary used this minute's one slot, so the new alert waits for the next summary.
    assert [item.status for item in result.flushed] == ["delivered"]
    events = [request.headers["X-Trailgrep-Event"] for request in harness.transport.requests]
    assert events == ["alert.triggered", "alert.rate_limit_summary"]
    summary = harness.transport.requests[1].json()
    assert summary["suppressed_count"] == 1 and summary["rate_limit_summary"] is True
    assert [item["detection_id"] for item in summary["alerts"]] == ["d_002"]
    assert result.status == "rate_limited"


def test_the_window_resets_after_a_quiet_minute():
    harness = Harness()
    target = sink("webhook", WEBHOOK, rate_limit_per_minute=2)
    assert [run(harness, target, alert(index)).status for index in range(2)] == \
        ["delivered"] * 2
    harness.clock.advance(60)
    assert [run(harness, target, alert(index)).status for index in range(2, 4)] == \
        ["delivered"] * 2


def test_the_summary_count_is_exact_even_when_the_list_is_capped():
    harness = Harness()
    target = sink("webhook", WEBHOOK, rate_limit_per_minute=1)
    for index in range(260):
        run(harness, target, alert(index))
    harness.clock.advance(60)
    flush_due([target], **harness.args)
    summary = harness.transport.requests[-1].json()
    assert summary["suppressed_count"] == 259 and summary["count"] == 259
    assert len(summary["alerts"]) == 200


def test_rate_limits_are_per_sink():
    harness = Harness()
    first = sink("webhook", WEBHOOK, rate_limit_per_minute=1)
    second = sink("webhook", WEBHOOK, id="snk_b", name="b", rate_limit_per_minute=1)
    assert run(harness, first, alert(1)).status == "delivered"
    assert run(harness, second, alert(1)).status == "delivered"
    assert run(harness, first, alert(2)).status == "rate_limited"


# ------------------------------------------------------------------------- test alerts


@pytest.mark.parametrize("sink_type", [kind.name for kind in list_sink_types()])
def test_send_test_works_for_every_sink_type_and_is_clearly_marked(sink_type):
    harness = Harness(default=202)
    target = sink(sink_type, enabled=False, min_severity="critical", digest_seconds=600,
                  rate_limit_per_minute=1)
    for _ in range(2):                                # routing, digest, limit: all ignored
        result = send_test(target, **harness.args)
        assert result.status == "delivered", result.error
        harness.clock.advance(1)
    request = harness.transport.requests[0]
    # Undo form encoding (SNS) and Markdown escaping (GitHub, Teams) before looking.
    text = unquote(request.body.decode("utf-8", "replace")).replace("\\", "")
    assert "[TEST]" in text or '"test":true' in text
    assert "trailgrep.test" in text
    assert result.attempts[0]["event"] == "alert.test"
    assert result.detection_id.startswith("d_test_")


def test_send_test_content():
    harness = Harness()
    send_test(sink("slack", SLACK), **harness.args)
    payload = harness.transport.requests[0].json()
    assert payload["text"] == "*[TEST] Test alert from Trailgrep*"
    assert payload["attachments"][0]["blocks"][0]["text"]["text"].startswith(
        "This is a test alert sent from the sink settings in Trailgrep. No action is needed.")
    assert payload["attachments"][0]["blocks"][1]["fields"] == [
        {"type": "mrkdwn", "text": "*Sink*\nsecops-slack"}]


def test_send_test_retries_once_at_most_and_reports_failure():
    harness = Harness(default=500)
    result = send_test(sink("webhook", WEBHOOK), **harness.args)
    assert result.status == "failed" and len(harness.transport.requests) == 2
    bad = send_test({"id": "x", "type": "slack", "config": {}}, **harness.args)
    assert (bad.status, bad.reason) == ("failed", "invalid_sink_config")


# ------------------------------------------------------------------------- URL checks at send time


def test_a_private_url_is_refused_before_anything_is_sent():
    harness = Harness()
    result = run(harness, sink("webhook", {"url": "https://10.0.0.5/hook"}))
    assert (result.status, result.reason) == ("failed", "url_not_allowed")
    assert harness.transport.requests == []
    assert "10.0.0.5" not in (result.error or "")


def test_allow_private_and_allow_http_are_set_on_the_sink():
    harness = Harness()
    target = sink("webhook", {"url": "http://10.0.0.5:8080/hook"}, allow_private=True,
                  allow_http=True)
    assert run(harness, target).status == "delivered"
    assert harness.transport.requests[0].meta["allow_private"] is True
    half = sink("webhook", {"url": "http://10.0.0.5:8080/hook"}, allow_private=True)
    assert run(Harness(), half).reason == "url_not_allowed"


@pytest.mark.parametrize("addresses, delivered", [
    (["203.0.113.10"], True),
    (["10.1.2.3"], False),                               # a public name with a private record
    (["203.0.113.10", "127.0.0.1"], False),              # any private record refuses the name
    (["169.254.169.254"], False),                        # cloud metadata
    (["::1"], False),
    (["fd00::1"], False),
    (["::ffff:192.168.0.1"], False),
    ([], False),
])
def test_dns_answers_are_checked(addresses, delivered):
    harness = Harness()
    asked = []

    def resolver(host, port):
        asked.append((host, port))
        return addresses

    result = run(harness, sink("webhook", WEBHOOK), resolver=resolver)
    assert asked == [("hooks.example.com", 443)]
    assert (result.status == "delivered") is delivered
    if not delivered:
        assert result.reason == "url_not_allowed" and harness.transport.requests == []


def test_a_resolver_failure_is_a_refusal_not_a_crash():
    def resolver(host, port):
        raise OSError("no such host")

    result = run(Harness(), sink("webhook", WEBHOOK), resolver=resolver)
    assert (result.status, result.reason) == ("failed", "url_not_allowed")


# ------------------------------------------------------------------------- sink validation


def test_validate_sink_accepts_a_full_sink_and_fills_defaults():
    config = validate_sink({
        "id": "snk_1", "name": "secops-slack", "type": "slack", "config": SLACK,
        "min_severity": "medium", "include_tags": ["attack.*"], "exclude_rule_ids": ["test.*"],
        "digest_seconds": 120, "digest_bypass_severity": "critical",
        "rate_limit_per_minute": 30, "max_retries": 3, "timeout_seconds": 10,
        "allow_private": False, "send_resolved": True, "app_url": "https://trailgrep.example.com"})
    assert config["mention_min_severity"] == "critical"


@pytest.mark.parametrize("change, field", [
    ({"type": "fax"}, "type"),
    ({"min_severity": "urgent"}, "min_severity"),
    ({"digest_bypass_severity": 3}, "digest_bypass_severity"),
    ({"include_tags": "attack.*"}, "include_tags"),
    ({"rule_ids": [1, 2]}, "rule_ids"),
    ({"digest_seconds": -5}, "digest_seconds"),
    ({"rate_limit_per_minute": "ten"}, "rate_limit_per_minute"),
    ({"allow_private": "yes"}, "allow_private"),
    ({"app_url": "trailgrep.example.com"}, "app_url"),
    ({"colour": "red"}, "colour"),
    ({"config": {"webhook_url": "https://10.0.0.1/x"}}, "webhook_url"),
])
def test_validate_sink_errors(change, field):
    with pytest.raises(SinkConfigError) as caught:
        validate_sink(dict({"id": "s", "name": "s", "type": "slack", "config": SLACK}, **change))
    assert caught.value.field == field


def test_an_invalid_sink_fails_the_delivery_without_raising():
    harness = Harness()
    result = run(harness, {"id": "s", "name": "s", "type": "slack",
                           "config": {"webhook_url": "not a url"}})
    assert (result.status, result.reason) == ("failed", "url_not_allowed")
    unknown = run(harness, {"id": "s", "type": "fax", "config": {}})
    assert (unknown.status, unknown.reason) == ("failed", "unknown_sink_type")
    assert harness.transport.requests == [] and len(harness.log) == 2


@pytest.mark.parametrize("record, sink_record, reason", [
    (None, "not a sink", "invalid_sink_config"),
    (None, 7, "invalid_sink_config"),
    ("not a detection", None, "invalid_detection"),
    (["a", "list"], None, "invalid_detection"),
])
def test_a_value_that_is_not_a_record_fails_the_delivery_without_raising(record, sink_record,
                                                                         reason):
    harness = Harness()
    result = deliver(record if record is not None else detection(),
                     sink_record if sink_record is not None else sink("webhook", WEBHOOK),
                     **harness.args)
    assert (result.status, result.reason) == ("failed", reason)
    assert harness.transport.requests == []
    assert [entry["reason"] for entry in harness.log] == [reason]


def test_send_test_and_flush_due_tolerate_a_value_that_is_not_a_sink():
    harness = Harness()
    assert send_test("not a sink", **harness.args).reason == "invalid_sink_config"
    assert flush_due(["not a sink", 3, None], **harness.args) == []
    assert harness.transport.requests == []


def test_a_malformed_detection_is_reported_not_raised():
    harness = Harness()
    broken = {"detection_id": "d_broken", "severity": 5, "tags": "x", "group": 7,
              "samples": "no", "count": "many", "_time": "never", "fields": "none"}
    for kind in list_sink_types():
        result = deliver(broken, sink(kind.name), **harness.args)
        assert result.status in ("delivered", "failed"), kind.name
        if result.status == "failed":
            assert result.reason in ("build_error", "internal_error"), kind.name


def test_a_digest_a_summary_and_a_test_alert_carry_no_link_to_a_single_alert():
    harness = Harness()
    digest_sink = sink("slack", SLACK, digest_seconds=300)
    for index in range(3):
        run(harness, digest_sink, alert(index))
    harness.clock.advance(301)
    assert [item.status for item in flush_due([digest_sink], **harness.args)] == ["delivered"]
    digest = harness.transport.requests[-1].text
    assert "/alerts/digest_" not in digest and "View alert" not in digest
    assert "Alerts: 3" in digest and "Events:" not in digest and "trailgrep.digest" not in digest

    limited = sink("slack", SLACK, id="snk_limited", rate_limit_per_minute=1)
    for index in range(3):
        run(harness, limited, alert(10 + index))
    harness.clock.advance(61)
    flush_due([limited], **harness.args)
    summary = harness.transport.requests[-1].text
    assert "/alerts/summary_" not in summary and "Alerts: 2" in summary

    send_test(sink("slack", SLACK, id="snk_test"), **harness.args)
    test = harness.transport.requests[-1].text
    assert "[TEST]" in test and "/alerts/d_test_" not in test and "View alert" not in test


def test_an_ordinary_alert_still_links_to_itself():
    harness = Harness()
    run(harness, sink("slack", SLACK))
    assert BASE_URL + "/alerts/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C" in harness.transport.requests[0].text


def test_a_metadata_address_is_refused_for_a_sink_that_allows_private_addresses():
    harness = Harness()
    target = sink("webhook", {"url": "http://169.254.169.254/latest/meta-data/"},
                  allow_private=True, allow_http=True)
    with pytest.raises(SinkConfigError):
        validate_sink(target)
    result = run(harness, target)
    assert (result.status, result.reason) == ("failed", "url_not_allowed")
    named = sink("webhook", {"url": "https://alerts.example.com/hook"}, allow_private=True)
    result = run(harness, named, resolver=lambda host, port: ["169.254.169.254"])
    assert (result.status, result.reason) == ("failed", "url_not_allowed")
    assert harness.transport.requests == []
