"""Golden request tests for the webhook family: webhook, Tines, Torq and Splunk HEC."""

import hashlib
import hmac

import pytest

from trailgrep.sinks import SinkConfigError, get_sink_type, sample_detection, sign_body
from trailgrep.sinks import verify_signature
from trailgrep.sinks.model import compact_json
from sinks_fakes import ALERT_URL, BODY_PLAIN, NOW, RUNBOOK, TITLE, build, detection, rule

SECRET = "example-signing-secret"
META = {"event": "alert.triggered", "version": 1, "title": TITLE, "text": BODY_PLAIN,
        "alert_url": ALERT_URL, "runbook": RUNBOOK}
PAYLOAD = dict(sample_detection(), trailgrep=META)
BASE_HEADERS = {"Content-Type": "application/json", "User-Agent": "trailgrep-sinks/1",
                "X-Trailgrep-Event": "alert.triggered"}


def test_webhook_golden_unsigned():
    request = build("webhook", {"url": "https://hooks.example.com/trailgrep"})
    assert request.method == "POST"
    assert request.url == "https://hooks.example.com/trailgrep"
    assert request.headers == BASE_HEADERS
    assert request.json() == PAYLOAD
    assert request.body == compact_json(PAYLOAD)          # exact bytes: sorted keys, no spaces


def test_webhook_golden_signed_with_custom_headers_and_put():
    config = {"url": "https://hooks.example.com/trailgrep?env=prod", "method": "PUT",
              "headers": {"Authorization": "Bearer example-token", "X-Team": "secops"},
              "hmac_secret": SECRET}
    request = build("webhook", config)
    expected = hmac.new(SECRET.encode(), b"1797761100." + request.body,
                        hashlib.sha256).hexdigest()
    assert request.method == "PUT"
    assert request.url == "https://hooks.example.com/trailgrep?env=prod"
    assert request.headers == dict(BASE_HEADERS, **{
        "Authorization": "Bearer example-token", "X-Team": "secops",
        "X-Trailgrep-Timestamp": "1797761100", "X-Trailgrep-Signature": "v1=" + expected})
    assert request.json() == PAYLOAD


def test_webhook_signature_header_name_can_be_changed():
    request = build("webhook", {"url": "https://hooks.example.com/trailgrep", "hmac_secret": SECRET,
                                "signature_header": "X-Signature-256"})
    assert request.headers["X-Signature-256"] == sign_body(SECRET, int(NOW), request.body)
    assert "X-Trailgrep-Signature" not in request.headers


def test_webhook_signature_verification():
    request = build("webhook", {"url": "https://hooks.example.com/trailgrep", "hmac_secret": SECRET})
    stamp, signature = request.headers["X-Trailgrep-Timestamp"], request.headers["X-Trailgrep-Signature"]
    assert verify_signature(SECRET, request.body, stamp, signature, now=NOW)
    assert verify_signature(SECRET, request.body, stamp, signature, now=NOW + 299)
    assert verify_signature(SECRET, request.body, stamp, signature, now=NOW - 299)


@pytest.mark.parametrize("change", [
    "body", "secret", "stale", "future", "timestamp", "no_prefix", "missing", "not_a_number"])
def test_webhook_signature_rejections(change):
    request = build("webhook", {"url": "https://hooks.example.com/trailgrep", "hmac_secret": SECRET})
    body, secret, now = request.body, SECRET, NOW
    stamp, signature = request.headers["X-Trailgrep-Timestamp"], request.headers["X-Trailgrep-Signature"]
    if change == "body":
        body = body.replace(b"deploy-bot", b"deploy-bat")
    elif change == "secret":
        secret = "another-secret"
    elif change == "stale":
        now = NOW + 301            # a recorded request replayed after the tolerance
    elif change == "future":
        now = NOW - 301
    elif change == "timestamp":
        stamp = str(int(stamp) + 60)   # replay with a fresh timestamp but the old signature
    elif change == "no_prefix":
        signature = signature[3:]
    elif change == "missing":
        signature = None
    else:
        stamp = "yesterday"
    assert verify_signature(secret, body, stamp, signature, now=now) is False


def test_webhook_signing_is_fresh_for_each_send_time():
    kind = get_sink_type("webhook")
    config = kind.validate({"url": "https://hooks.example.com/trailgrep", "hmac_secret": SECRET})
    unsigned = build("webhook", {"url": "https://hooks.example.com/trailgrep"})
    first = kind.sign(unsigned, config, NOW)
    later = kind.sign(unsigned, config, NOW + 30)
    assert first.headers["X-Trailgrep-Timestamp"] == "1797761100"
    assert later.headers["X-Trailgrep-Timestamp"] == "1797761130"
    assert first.headers["X-Trailgrep-Signature"] != later.headers["X-Trailgrep-Signature"]
    assert "X-Trailgrep-Signature" not in unsigned.headers    # sign does not change its input


def test_webhook_events():
    url = {"url": "https://hooks.example.com/trailgrep"}
    resolved = build("webhook", url, action="resolve")
    assert resolved.headers["X-Trailgrep-Event"] == "alert.resolved"
    assert resolved.json()["trailgrep"]["event"] == "alert.resolved"
    assert resolved.json()["trailgrep"]["title"] == "Resolved: " + TITLE
    test = build("webhook", url, detection(test=True))
    assert test.headers["X-Trailgrep-Event"] == "alert.test"
    assert test.json()["trailgrep"]["title"] == "[TEST] " + TITLE and test.json()["test"] is True


def test_webhook_templated_json_body_from_the_sink():
    config = {"url": "https://hooks.example.com/trailgrep", "body_template": (
        '{"summary": "{{ title }}", "severity": "{{ severity | upper }}", "count": {{ count }},\n'
        ' "actor": "{{ userIdentity.arn }}", "tags": {{ tags }}, "first": {{ rows[0] | json }},\n'
        ' "link": "{{ link }}"{% if severity == "high" %}, "page": true{% endif %}}')}
    request = build("webhook", config)
    assert request.json() == {
        "summary": TITLE, "severity": "HIGH", "count": 1,
        "actor": "arn:aws:iam::111122223333:user/alice",
        "tags": ["attack.persistence", "attack.t1098.001"],
        "first": sample_detection()["samples"][0], "link": ALERT_URL, "page": True}


def test_webhook_templated_json_body_from_the_rule_wins():
    config = {"url": "https://hooks.example.com/trailgrep", "body_template": '{"from": "sink"}'}
    alert = rule(sinks={"webhook": {"payload": '{"from": "rule", "id": "{{ rule.id }}"}'}})
    assert build("webhook", config, rule_record=alert).json() == {
        "from": "rule", "id": "aws.iam.access-key-created-for-another-user"}


def test_webhook_broken_body_template_falls_back_to_the_detection():
    alert = rule(sinks={"webhook": {"payload": '{"count": {{ count }'}})
    assert build("webhook", {"url": "https://hooks.example.com/trailgrep"},
                 rule_record=alert).json() == PAYLOAD


@pytest.mark.parametrize("config, field", [
    ({}, "url"),
    ({"url": "http://hooks.example.com/x"}, "url"),
    ({"url": "https://192.168.1.10/x"}, "url"),
    ({"url": "https://hooks.example.com/x", "method": "DELETE"}, "method"),
    ({"url": "https://hooks.example.com/x", "headers": ["a"]}, "headers"),
    ({"url": "https://hooks.example.com/x", "headers": {"Bad Name": "v"}}, "headers"),
    ({"url": "https://hooks.example.com/x", "headers": {"X-A": "v\r\nX-B: w"}}, "headers"),
    ({"url": "https://hooks.example.com/x", "headers": {"Host": "evil.example.com"}}, "headers"),
    ({"url": "https://hooks.example.com/x", "headers": {"Content-Length": "0"}}, "headers"),
    ({"url": "https://hooks.example.com/x", "signature_header": "X Sig"}, "signature_header"),
    ({"url": "https://hooks.example.com/x", "body_template": "{{ oops"}, "body_template"),
    ({"url": "https://hooks.example.com/x", "hmac_secret": 5}, "hmac_secret"),
])
def test_webhook_validation_errors(config, field):
    with pytest.raises(SinkConfigError) as caught:
        get_sink_type("webhook").validate(config)
    assert caught.value.field == field


def test_webhook_secrets_include_every_custom_header_value():
    kind = get_sink_type("webhook")
    config = {"url": "https://hooks.example.com/x", "hmac_secret": SECRET,
              "headers": {"X-Custom": "opaque-credential", "Authorization": "Bearer abc12345"}}
    assert set(kind.secrets(config)) == {SECRET, "opaque-credential", "Bearer abc12345"}
    assert kind.public_config(config)["hmac_secret"] == "[redacted]"


# ------------------------------------------------------------------------- Tines and Torq

TINES_URL = ("https://example-tenant.tines.com/webhook/0123456789abcdef0123456789abcdef/"
             "fedcba9876543210fedcba9876543210")
TORQ_URL = "https://hooks.torq.io/v1/webhooks/00000000-0000-0000-0000-000000000000"


def test_tines_golden():
    request = build("tines", {"webhook_url": TINES_URL})
    assert (request.method, request.url) == ("POST", TINES_URL)
    assert request.headers == BASE_HEADERS
    assert request.json() == PAYLOAD


def test_tines_can_sign():
    request = build("tines", {"webhook_url": TINES_URL, "hmac_secret": SECRET})
    assert verify_signature(SECRET, request.body, request.headers["X-Trailgrep-Timestamp"],
                            request.headers["X-Trailgrep-Signature"], now=NOW)


def test_torq_golden_with_auth_header():
    request = build("torq", {"webhook_url": TORQ_URL,
                             "headers": {"X-Torq-Auth": "example-torq-secret"}})
    assert (request.method, request.url) == ("POST", TORQ_URL)
    assert request.headers == dict(BASE_HEADERS, **{"X-Torq-Auth": "example-torq-secret"})
    assert request.json() == PAYLOAD


@pytest.mark.parametrize("sink_type, config, field", [
    ("tines", {}, "webhook_url"),
    ("tines", {"webhook_url": "https://169.254.169.254/latest"}, "webhook_url"),
    ("tines", {"webhook_url": TINES_URL, "headers": {"A": "b"}}, "headers"),
    ("torq", {}, "webhook_url"),
    ("torq", {"webhook_url": TORQ_URL, "headers": {"A": "b\nc"}}, "headers"),
    ("torq", {"webhook_url": TORQ_URL, "body_template": "{}"}, "body_template"),
])
def test_preset_validation_errors(sink_type, config, field):
    with pytest.raises(SinkConfigError) as caught:
        get_sink_type(sink_type).validate(config)
    assert caught.value.field == field


def test_presets_treat_their_url_as_a_secret():
    for name in ("tines", "torq", "slack", "teams"):
        assert get_sink_type(name).secret_url is True
    assert get_sink_type("webhook").secret_url is False
    assert "webhook_url" in get_sink_type("tines").secret_fields()


# ------------------------------------------------------------------------- Splunk HEC

HEC_TOKEN = "00000000-0000-0000-0000-000000000000"
HEC_EVENT = {"time": 1797761100.0, "host": "trailgrep", "source": "trailgrep",
             "sourcetype": "trailgrep:detection", "event": PAYLOAD}


def test_splunk_hec_golden():
    request = build("splunk_hec", {"url": "https://splunk.example.com:8088", "token": HEC_TOKEN})
    assert request.method == "POST"
    assert request.url == "https://splunk.example.com:8088/services/collector/event"
    assert request.headers == {"Content-Type": "application/json",
                               "User-Agent": "trailgrep-sinks/1",
                               "Authorization": "Splunk %s" % HEC_TOKEN}
    assert request.json() == HEC_EVENT


def test_splunk_hec_options_and_url_forms():
    config = {"url": "https://splunk.example.com:8088/services/collector/event/",
              "token": HEC_TOKEN, "index": "security", "source": "trailgrep-prod",
              "sourcetype": "_json", "host": "siem-1"}
    request = build("splunk_hec", config)
    event = request.json()
    assert request.url == "https://splunk.example.com:8088/services/collector/event"
    assert (event["index"], event["source"], event["sourcetype"], event["host"]) == \
        ("security", "trailgrep-prod", "_json", "siem-1")
    short = build("splunk_hec", {"url": "https://splunk.example.com:8088/services/collector",
                                 "token": HEC_TOKEN})
    assert short.url == "https://splunk.example.com:8088/services/collector/event"


def test_splunk_hec_event_time_has_milliseconds_and_survives_a_bad_time():
    event = build("splunk_hec", {"url": "https://splunk.example.com:8088", "token": HEC_TOKEN},
                  detection(_time="2026-12-20T10:05:00.250Z")).json()
    assert event["time"] == 1797761100.25
    undated = build("splunk_hec", {"url": "https://splunk.example.com:8088", "token": HEC_TOKEN},
                    detection(_time="garbage")).json()
    assert "time" not in undated


@pytest.mark.parametrize("config, field", [
    ({"token": HEC_TOKEN}, "url"),
    ({"url": "https://splunk.example.com:8088"}, "token"),
    ({"url": "http://splunk.example.com:8088", "token": HEC_TOKEN}, "url"),
    ({"url": "https://splunk.internal:8088", "token": HEC_TOKEN}, "url"),
    ({"url": "https://splunk.example.com:8088", "token": HEC_TOKEN, "index": 7}, "index"),
])
def test_splunk_hec_validation_errors(config, field):
    with pytest.raises(SinkConfigError) as caught:
        get_sink_type("splunk_hec").validate(config)
    assert caught.value.field == field
    assert HEC_TOKEN not in str(caught.value)


def test_private_addresses_are_accepted_only_with_allow_private():
    kind = get_sink_type("splunk_hec")
    config = {"url": "http://10.20.30.40:8088", "token": HEC_TOKEN}
    with pytest.raises(SinkConfigError):
        kind.validate(config, allow_private=True)            # still plain http
    with pytest.raises(SinkConfigError):
        kind.validate(config, allow_http=True)               # still private
    assert kind.validate(config, allow_private=True, allow_http=True)["url"] == config["url"]
