"""Golden request tests for the sinks that do not use HTTP: email, object storage, syslog."""

import json
from email import message_from_bytes

import pytest

from trailgrep.sinks import SinkConfigError, get_sink_type, sample_detection
from trailgrep.sinks.model import compact_json
from sinks_fakes import ALERT_URL, BODY_PLAIN, RUNBOOK, TITLE, build, detection, rule

EMAIL_CONFIG = {"smtp_host": "smtp.example.com", "smtp_port": 587,
                "from": "Trailgrep <alerts@example.com>", "to": ["secops@example.com"],
                "username": "alerts@example.com", "password": "example-password"}
SUBJECT = "[Trailgrep] [HIGH] %s" % TITLE
EMAIL_TEXT = (
    "%s\n\n%s\n\n"
    "Severity: High\n"
    "Rule: aws.iam.access-key-created-for-another-user\n"
    "Events: 1\n"
    "Time: 2026-12-20 10:05 UTC\n"
    "Source IP: 198.51.100.7\n\n"
    "View alert: %s\n"
    "Runbook: %s\n" % (TITLE, BODY_PLAIN, ALERT_URL, RUNBOOK))
CELL = ('<tr><td style="padding:4px 12px 4px 0;color:#5B6B7B;vertical-align:top">%s</td>'
        '<td style="padding:4px 0;white-space:pre-wrap">%s</td></tr>')
EMAIL_HTML = (
    '<!DOCTYPE html><html><body style="margin:0;font-family:Helvetica,Arial,sans-serif;'
    'font-size:14px;color:#1F2933">'
    '<div style="border-left:6px solid #E8590C;padding:12px 16px">'
    '<div style="font-size:12px;font-weight:bold;color:#E8590C">HIGH</div>'
    '<h2 style="margin:4px 0 12px 0;font-size:18px">' + TITLE + '</h2>'
    '<p>A principal created an access key for a different IAM user, a common persistence '
    'step.</p>\n'
    '<p>1 matching event in 5m for <code>userIdentity.arn</code> = '
    '<code>arn:aws:iam::111122223333:user/alice</code>.</p>'
    '<table style="border-collapse:collapse;margin:12px 0">'
    + CELL % ("Severity", "High")
    + CELL % ("Rule", "aws.iam.access-key-created-for-another-user")
    + CELL % ("Events", "1")
    + CELL % ("Time", "2026-12-20 10:05 UTC")
    + CELL % ("Source IP", "198.51.100.7")
    + '</table><p style="margin:12px 0 0 0">'
    '<a href="' + ALERT_URL + '" style="color:#1C64F2">View alert</a> &nbsp; '
    '<a href="' + RUNBOOK + '" style="color:#1C64F2">Runbook</a></p></div></body></html>\n')


def parts(request):
    message = message_from_bytes(request.body)
    text, html = message.get_payload()
    decode = lambda part: part.get_payload(decode=True).decode("utf-8").replace("\r\n", "\n")
    return message, decode(text), decode(html)


def test_email_golden():
    request = build("email", EMAIL_CONFIG)
    assert request.method == "SMTP"
    assert request.kind == "smtp"
    assert request.url == "smtp://smtp.example.com:587"
    assert request.headers == {"Subject": SUBJECT, "From": "Trailgrep <alerts@example.com>",
                               "To": "secops@example.com"}
    assert request.meta == {
        "host": "smtp.example.com", "port": 587, "security": "starttls",
        "username": "alerts@example.com", "password": "example-password",
        "envelope_from": "alerts@example.com", "recipients": ["secops@example.com"]}
    message, text, html = parts(request)
    assert [(name, " ".join(str(value).split())) for name, value in message.items()] == [
        ("Date", "Sun, 20 Dec 2026 10:05:00 GMT"),
        ("Subject", SUBJECT),
        ("From", "Trailgrep <alerts@example.com>"),
        ("To", "secops@example.com"),
        ("Message-ID", "<fd46fc03d1989ed91b1a4a59e26fa075@example.com>"),
        ("X-Trailgrep-Event", "alert.triggered"),
        ("Auto-Submitted", "auto-generated"),
        ("MIME-Version", "1.0"),
        ("Content-Type", 'multipart/alternative; boundary="trailgrep-85c78ca2aa05ebd20a16979f"'),
    ]
    assert [part.get_content_type() for part in message.get_payload()] == \
        ["text/plain", "text/html"]
    assert text == EMAIL_TEXT
    assert html == EMAIL_HTML


def test_email_bytes_are_deterministic_and_use_crlf():
    first, second = build("email", EMAIL_CONFIG).body, build("email", EMAIL_CONFIG).body
    assert first == second
    assert b"\r\n" in first and b"\n" not in first.replace(b"\r\n", b"")


def test_email_recipients_security_and_overrides():
    config = dict(EMAIL_CONFIG, smtp_port=465, security="tls", cc=["lead@example.com"],
                  to=["a@example.com", "B <b@example.com>"], reply_to="soc@example.com",
                  subject_prefix="[SOC]")
    alert = rule(sinks={"email": {"subject": "Key for {{ requestParameters.userName }}",
                                  "body": "Check **{{ userIdentity.userName }}**."}})
    request = build("email", config, rule_record=alert)
    message, text, html = parts(request)
    assert request.url == "smtps://smtp.example.com:465"
    assert request.meta["security"] == "tls"
    assert request.meta["recipients"] == ["a@example.com", "b@example.com", "lead@example.com"]
    assert message["Subject"] == "[SOC] [HIGH] Key for deploy-bot"
    assert message["To"] == "a@example.com, b@example.com"
    assert message["Cc"] == "lead@example.com" and message["Reply-To"] == "soc@example.com"
    assert "Check alice." in text and "<p>Check <strong>alice</strong>.</p>" in html


def test_email_resolve_and_test_subjects():
    assert build("email", EMAIL_CONFIG, action="resolve").headers["Subject"] == \
        "[Trailgrep] [HIGH] Resolved: %s" % TITLE
    assert build("email", EMAIL_CONFIG, detection(test=True)).headers["Subject"] == \
        "[Trailgrep] [HIGH] [TEST] %s" % TITLE


@pytest.mark.parametrize("config, field", [
    ({k: v for k, v in EMAIL_CONFIG.items() if k != "smtp_host"}, "smtp_host"),
    ({k: v for k, v in EMAIL_CONFIG.items() if k != "from"}, "from"),
    ({k: v for k, v in EMAIL_CONFIG.items() if k != "to"}, "to"),
    (dict(EMAIL_CONFIG, smtp_host="127.0.0.1"), "smtp_host"),
    (dict(EMAIL_CONFIG, smtp_host="mailhost"), "smtp_host"),
    (dict(EMAIL_CONFIG, smtp_port=0), "smtp_port"),
    (dict(EMAIL_CONFIG, smtp_port="587"), "smtp_port"),
    (dict(EMAIL_CONFIG, **{"from": "nobody"}), "from"),
    (dict(EMAIL_CONFIG, to=["ok@example.com", "bad address"]), "to"),
    (dict(EMAIL_CONFIG, to=["a@example.com\r\nBcc: x@example.com"]), "to"),
    (dict(EMAIL_CONFIG, cc=["nope"]), "cc"),
    (dict(EMAIL_CONFIG, to=["u%d@example.com" % n for n in range(51)]), "to"),
    (dict(EMAIL_CONFIG, password=None), "username"),
    (dict(EMAIL_CONFIG, security="ssl3"), "security"),
    (dict(EMAIL_CONFIG, security="none"), "security"),
    (dict(EMAIL_CONFIG, reply_to="x"), "reply_to"),
])
def test_email_validation_errors(config, field):
    with pytest.raises(SinkConfigError) as caught:
        get_sink_type("email").validate(config)
    assert caught.value.field == field
    assert "example-password" not in str(caught.value)


def test_email_unencrypted_needs_allow_http_and_never_carries_a_login():
    kind = get_sink_type("email")
    open_relay = {"smtp_host": "smtp.example.com", "smtp_port": 25,
                  "from": "alerts@example.com", "to": ["secops@example.com"],
                  "security": "none"}
    assert kind.validate(open_relay, allow_http=True)["security"] == "none"
    with pytest.raises(SinkConfigError) as caught:
        kind.validate(dict(open_relay, username="u", password="p"), allow_http=True)
    assert caught.value.field == "security"
    assert kind.validate(dict(EMAIL_CONFIG, smtp_host="10.0.0.25"),
                         allow_private=True)["smtp_host"] == "10.0.0.25"


# ------------------------------------------------------------------------- object storage

META = {"event": "alert.triggered", "version": 1, "title": TITLE, "text": BODY_PLAIN,
        "alert_url": ALERT_URL, "runbook": RUNBOOK}
LINE = compact_json(dict(sample_detection(), trailgrep=META))


def test_objstore_golden():
    request = build("objstore", {"url": "s3://example-security-archive/trailgrep"})
    assert request.method == "PUT"
    assert request.kind == "objstore"
    assert request.url == \
        "objstore://alerts/2026/12/20/10/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C-trigger.ndjson"
    assert request.headers == {"Content-Type": "application/x-ndjson"}
    assert request.body == LINE + b"\n"
    assert request.meta == {
        "store_url": "s3://example-security-archive/trailgrep", "append": False,
        "key": "alerts/2026/12/20/10/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C-trigger.ndjson"}


def test_objstore_default_store_hourly_layout_and_resolve():
    hourly = build("objstore", {"prefix": "siem/alerts/", "layout": "hourly"})
    assert (hourly.method, hourly.meta["append"]) == ("APPEND", True)
    assert hourly.meta["key"] == "siem/alerts/2026/12/20/10.ndjson"
    assert hourly.meta["store_url"] is None                 # the server's own object store
    resolved = build("objstore", {}, action="resolve")
    assert resolved.meta["key"].endswith("/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C-resolve.ndjson")
    assert json.loads(resolved.body)["trailgrep"]["event"] == "alert.resolved"


def test_objstore_key_is_safe_whatever_the_detection_id():
    request = build("objstore", {}, detection(detection_id="../../etc/passwd", _time="never"))
    assert request.meta["key"] == "alerts/undated/.._.._etc_passwd-trigger.ndjson"
    assert ".." not in request.meta["key"].split("/")


def test_objstore_digest_writes_one_line_per_alert():
    first, second = detection(detection_id="d_1"), detection(detection_id="d_2", title="Two")
    bundle = detection(detection_id="digest_x", digest=True, count=2, rule_id="trailgrep.digest",
                       alerts=[{"detection_id": "d_1"}, {"detection_id": "d_2"}],
                       detections=[first, second])
    lines = build("objstore", {}, bundle).body.decode("utf-8").splitlines()
    assert [json.loads(line)["detection_id"] for line in lines] == ["d_1", "d_2"]
    assert json.loads(lines[1])["trailgrep"]["event"] == "alert.digest"
    assert json.loads(lines[1])["trailgrep"]["title"] == "Two"


@pytest.mark.parametrize("config, field", [
    ({"url": "file:///etc/cron.d"}, "url"),
    ({"url": "/var/data"}, "url"),
    ({"url": "s3://UPPER/prefix"}, "url"),
    ({"url": "s3://example-bucket/alerts?endpoint=http://169.254.169.254/"}, "url"),
    ({"url": "s3://example-bucket/alerts?role_arn=arn:aws:iam::111122223333:role/x"}, "url"),
    ({"url": "s3://example-bucket/alerts#fragment"}, "url"),
    ({"url": "https://example.com/bucket"}, "url"),
    ({"prefix": "/absolute"}, "prefix"),
    ({"prefix": "a/../../b"}, "prefix"),
    ({"layout": "daily"}, "layout"),
    ({"bucket": "x"}, "bucket"),
])
def test_objstore_validation_errors(config, field):
    with pytest.raises(SinkConfigError) as caught:
        get_sink_type("objstore").validate(config)
    assert caught.value.field == field


@pytest.mark.parametrize("url", [
    "s3://example-security-archive", "s3://example-security-archive/trailgrep/alerts",
    "gs://example_bucket/alerts", "az://alerts/trailgrep",
])
def test_objstore_accepts_a_bucket_url_of_each_supported_store(url):
    assert get_sink_type("objstore").validate({"url": url})["url"] == url
    assert build("objstore", {"url": url}).meta["store_url"] == url


# ------------------------------------------------------------------------- syslog

CEF = (
    "CEF:0|Trailgrep|Trailgrep|1|aws.iam.access-key-created-for-another-user|" + TITLE + "|8|"
    "externalId=d_01JFM3Z8Q4X7T2V9B6KDNRHW5C act=trigger cnt=1 "
    "cat=attack.persistence,attack.t1098.001 "
    "msg=A principal created an access key for a different IAM user, a common persistence "
    "step.\\n\\n1 matching event in 5m for userIdentity.arn \\= "
    "arn:aws:iam::111122223333:user/alice. "
    "rt=1797761100000 "
    "cs1Label=ruleName cs1=IAM access key created for another user "
    "cs2Label=group cs2=userIdentity.arn\\=arn:aws:iam::111122223333:user/alice "
    "cs3Label=alertUrl cs3=" + ALERT_URL + " "
    "cs4Label=runbook cs4=" + RUNBOOK + " "
    "cs5Label=fields cs5=Source IP: 198.51.100.7")
SYSLOG_LINE = "<35>1 2026-12-20T10:05:00.000Z trailgrep trailgrep - alert - " + CEF


def test_syslog_udp_cef_golden():
    request = build("syslog", {"host": "syslog.example.com"})
    assert request.method == "UDP"
    assert request.kind == "socket"
    assert request.url == "udp://syslog.example.com:514"
    assert request.headers == {}
    assert request.body == SYSLOG_LINE.encode("utf-8")       # one datagram, no framing
    assert request.meta == {"host": "syslog.example.com", "port": 514, "protocol": "udp"}


def test_syslog_tcp_octet_counting_and_newline_framing():
    line = SYSLOG_LINE.encode("utf-8")
    octet = build("syslog", {"host": "syslog.example.com", "protocol": "tcp", "port": 601})
    assert octet.method == "TCP" and octet.url == "tcp://syslog.example.com:601"
    assert octet.body == b"%d " % len(line) + line
    newline = build("syslog", {"host": "syslog.example.com", "protocol": "tcp",
                               "framing": "newline"})
    assert newline.body == line + b"\n"


def test_syslog_tls_json_golden():
    request = build("syslog", {"host": "syslog.example.com", "port": 6514, "protocol": "tls",
                               "format": "json", "facility": 16, "app_name": "trailgrep-prod",
                               "hostname": "siem gw"})
    line = b"<131>1 2026-12-20T10:05:00.000Z siem_gw trailgrep-prod - alert - " + LINE
    assert request.method == "TLS" and request.url == "syslog+tls://syslog.example.com:6514"
    assert request.body == b"%d " % len(line) + line


@pytest.mark.parametrize("severity, priority, cef", [
    ("critical", 34, "10"), ("high", 35, "8"), ("medium", 36, "5"), ("low", 37, "3"),
    ("info", 38, "1")])
def test_syslog_severity_mapping(severity, priority, cef):
    text = build("syslog", {"host": "syslog.example.com"},
                 detection(severity=severity)).body.decode("utf-8")
    assert text.startswith("<%d>1 " % priority)
    assert "|%s|externalId=" % cef in text


def test_syslog_resolve_and_oversized_json():
    resolved = build("syslog", {"host": "syslog.example.com"}, action="resolve").body.decode()
    assert " - resolve - CEF:0|" in resolved and " act=resolve " in resolved
    big = build("syslog", {"host": "syslog.example.com", "format": "json"},
                detection(samples=[{"blob": "q" * 100000}])).body.decode()
    payload = json.loads(big[big.index("{"):])
    assert payload["samples"] == [] and payload["truncated"] is True


@pytest.mark.parametrize("config, field", [
    ({}, "host"),
    ({"host": "localhost"}, "host"),
    ({"host": "10.0.0.5"}, "host"),
    ({"host": "syslog.example.com", "port": 70000}, "port"),
    ({"host": "syslog.example.com", "protocol": "sctp"}, "protocol"),
    ({"host": "syslog.example.com", "format": "leef"}, "format"),
    ({"host": "syslog.example.com", "facility": 24}, "facility"),
    ({"host": "syslog.example.com", "framing": "none"}, "framing"),
    ({"host": "syslog.example.com\n514"}, "host"),
])
def test_syslog_validation_errors(config, field):
    with pytest.raises(SinkConfigError) as caught:
        get_sink_type("syslog").validate(config)
    assert caught.value.field == field


def test_syslog_private_collector_needs_allow_private():
    kind = get_sink_type("syslog")
    assert kind.validate({"host": "10.0.0.5"}, allow_private=True)["host"] == "10.0.0.5"
