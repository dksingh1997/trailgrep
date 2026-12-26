"""Amazon SNS golden requests, and Signature Version 4 against AWS's published vectors."""

import hashlib
import hmac
import json
from urllib.parse import parse_qsl

import pytest

from trailgrep.sinks import SinkConfigError, get_sink_type, sample_detection
from trailgrep.sinks.model import Response, compact_json
from trailgrep.sinks.types_aws import (canonical_request, form_encode, signing_key,
                                    sigv4_authorization)
from sinks_fakes import ALERT_URL, BODY_PLAIN, NOW, RUNBOOK, TITLE, build, detection, rule

# The example credentials AWS uses throughout its Signature Version 4 documentation.
ACCESS_KEY = "AKIDEXAMPLE"
SECRET_KEY = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
AMZ_DATE = "20150830T123600Z"
TOPIC = "arn:aws:sns:us-east-1:111122223333:trailgrep-alerts"
SNS_CONFIG = {"topic_arn": TOPIC, "access_key_id": ACCESS_KEY, "secret_access_key": SECRET_KEY}
PAYLOAD = dict(sample_detection(), trailgrep={
    "event": "alert.triggered", "version": 1, "title": TITLE, "text": BODY_PLAIN,
    "alert_url": ALERT_URL, "runbook": RUNBOOK})


# ------------------------------------------------------------------------- SigV4 vectors


def test_sigv4_signing_key_matches_the_aws_documentation_example():
    """"Examples of how to derive a signing key for Signature Version 4" in the AWS
    General Reference: secret key above, 20150830, us-east-1, iam."""
    assert signing_key(SECRET_KEY, "20150830", "us-east-1", "iam").hex() == \
        "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9"


def test_sigv4_matches_the_aws_documentation_worked_example():
    """The worked example in the AWS General Reference (IAM ListUsers): the canonical
    request hash, then the final signature."""
    url = "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08"
    headers = {"Content-Type": "application/x-www-form-urlencoded; charset=utf-8",
               "Host": "iam.amazonaws.com", "X-Amz-Date": AMZ_DATE}
    request, signed = canonical_request("GET", url, headers, b"")
    assert request == (
        "GET\n"
        "/\n"
        "Action=ListUsers&Version=2010-05-08\n"
        "content-type:application/x-www-form-urlencoded; charset=utf-8\n"
        "host:iam.amazonaws.com\n"
        "x-amz-date:20150830T123600Z\n"
        "\n"
        "content-type;host;x-amz-date\n"
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    assert signed == "content-type;host;x-amz-date"
    assert hashlib.sha256(request.encode()).hexdigest() == \
        "f536975d06c0309214f805bb90ccff089219ecd68b2577efef23edd43b7e1a59"
    assert sigv4_authorization("GET", url, headers, b"", ACCESS_KEY, SECRET_KEY, "us-east-1",
                               "iam", AMZ_DATE) == (
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, "
        "SignedHeaders=content-type;host;x-amz-date, "
        "Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7")


SUITE_HOST = {"Host": "example.amazonaws.com", "X-Amz-Date": AMZ_DATE}


@pytest.mark.parametrize("name, method, url, headers, body, signature", [
    ("get-vanilla", "GET", "https://example.amazonaws.com/", SUITE_HOST, b"",
     "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"),
    ("post-vanilla", "POST", "https://example.amazonaws.com/", SUITE_HOST, b"",
     "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b"),
    ("get-vanilla-query-order-key-case", "GET",
     "https://example.amazonaws.com/?Param2=value2&Param1=value1", SUITE_HOST, b"",
     "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500"),
    ("post-x-www-form-urlencoded", "POST", "https://example.amazonaws.com/",
     dict(SUITE_HOST, **{"Content-Type": "application/x-www-form-urlencoded"}),
     b"Param1=value1", "ff11897932ad3f4e8b18135d722051e5ac45fc38421b1da7b9d196a0fe09473a"),
])
def test_sigv4_matches_the_aws_signature_test_suite(name, method, url, headers, body, signature):
    """Cases from the `aws-sig-v4-test-suite` that AWS publishes for implementers
    (service name `service`, region us-east-1)."""
    authorization = sigv4_authorization(method, url, headers, body, ACCESS_KEY, SECRET_KEY,
                                        "us-east-1", "service", AMZ_DATE)
    assert authorization.endswith("Signature=" + signature), name


def test_sigv4_header_values_are_trimmed_and_names_lowercased():
    request, signed = canonical_request(
        "GET", "https://example.amazonaws.com/",
        {"Host": "example.amazonaws.com", "My-Header1": "  a   b   c  ", "X-Amz-Date": AMZ_DATE},
        b"")
    assert "my-header1:a b c\n" in request
    assert signed == "host;my-header1;x-amz-date"


def reference_signature(request, region, service, secret):
    """An independent, straight-line SigV4 for the fixed shape of an SNS request."""
    date = request.headers["X-Amz-Date"]
    names = ["content-type", "host", "x-amz-date"]
    values = {"content-type": request.headers["Content-Type"],
              "host": request.url.split("/")[2], "x-amz-date": date}
    if "X-Amz-Security-Token" in request.headers:
        names.append("x-amz-security-token")
        values["x-amz-security-token"] = request.headers["X-Amz-Security-Token"]
    canonical = "POST\n/\n\n%s\n%s\n%s" % (
        "".join("%s:%s\n" % (name, values[name]) for name in names), ";".join(names),
        hashlib.sha256(request.body).hexdigest())
    scope = "%s/%s/%s/aws4_request" % (date[:8], region, service)
    to_sign = "AWS4-HMAC-SHA256\n%s\n%s\n%s" % (
        date, scope, hashlib.sha256(canonical.encode()).hexdigest())
    key = ("AWS4" + secret).encode()
    for part in (date[:8], region, service, "aws4_request"):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    return ";".join(names), scope, hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()


# ------------------------------------------------------------------------- SNS


def test_sns_publish_golden():
    request = build("sns", SNS_CONFIG)
    assert request.method == "POST"
    assert request.url == "https://sns.us-east-1.amazonaws.com/"
    assert parse_qsl(request.body.decode("ascii"), strict_parsing=True) == [
        ("Action", "Publish"),
        ("Version", "2010-03-31"),
        ("TopicArn", TOPIC),
        ("Subject", TITLE),
        ("Message", compact_json(PAYLOAD).decode("utf-8")),
        ("MessageAttributes.entry.1.Name", "event"),
        ("MessageAttributes.entry.1.Value.DataType", "String"),
        ("MessageAttributes.entry.1.Value.StringValue", "alert.triggered"),
        ("MessageAttributes.entry.2.Name", "severity"),
        ("MessageAttributes.entry.2.Value.DataType", "String"),
        ("MessageAttributes.entry.2.Value.StringValue", "high"),
        ("MessageAttributes.entry.3.Name", "rule_id"),
        ("MessageAttributes.entry.3.Value.DataType", "String"),
        ("MessageAttributes.entry.3.Value.StringValue",
         "aws.iam.access-key-created-for-another-user"),
    ]
    assert request.body.startswith(
        b"Action=Publish&Version=2010-03-31&TopicArn=arn%3Aaws%3Asns%3Aus-east-1%3A"
        b"111122223333%3Atrailgrep-alerts&Subject=Access%20key%20created%20for%20deploy-bot")
    signed, scope, signature = reference_signature(request, "us-east-1", "sns", SECRET_KEY)
    assert request.headers == {
        "Content-Type": "application/x-www-form-urlencoded; charset=utf-8",
        "User-Agent": "trailgrep-sinks/1",
        "X-Amz-Date": "20261220T100500Z",
        "Authorization": "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/%s, SignedHeaders=%s, "
                         "Signature=%s" % (scope, signed, signature)}
    assert scope == "20261220/us-east-1/sns/aws4_request"


def test_sns_session_token_is_sent_and_signed():
    request = build("sns", dict(SNS_CONFIG, session_token="EXAMPLE-SESSION-TOKEN"))
    signed, _scope, signature = reference_signature(request, "us-east-1", "sns", SECRET_KEY)
    assert request.headers["X-Amz-Security-Token"] == "EXAMPLE-SESSION-TOKEN"
    assert signed == "content-type;host;x-amz-date;x-amz-security-token"
    assert request.headers["Authorization"].endswith(
        "SignedHeaders=%s, Signature=%s" % (signed, signature))


def test_sns_signature_changes_with_the_send_time():
    first = build("sns", SNS_CONFIG, now=NOW)
    later = build("sns", SNS_CONFIG, now=NOW + 86400)
    assert later.headers["X-Amz-Date"] == "20261221T100500Z"
    assert "20261221/us-east-1/sns/aws4_request" in later.headers["Authorization"]
    assert first.headers["Authorization"] != later.headers["Authorization"]


def test_sns_region_and_partition_come_from_the_topic_arn():
    eu = build("sns", dict(SNS_CONFIG, topic_arn="arn:aws:sns:eu-west-1:111122223333:alerts"))
    assert eu.url == "https://sns.eu-west-1.amazonaws.com/"
    assert "/eu-west-1/sns/aws4_request" in eu.headers["Authorization"]
    china = build("sns", dict(SNS_CONFIG,
                              topic_arn="arn:aws-cn:sns:cn-north-1:111122223333:alerts"))
    assert china.url == "https://sns.cn-north-1.amazonaws.com.cn/"
    custom = build("sns", dict(SNS_CONFIG,
                               endpoint_url="https://sns-fips.us-east-1.amazonaws.com/"))
    assert custom.url == "https://sns-fips.us-east-1.amazonaws.com/"


def test_sns_fifo_topic_gets_group_and_deduplication_ids():
    request = build("sns", dict(SNS_CONFIG, topic_arn=TOPIC + ".fifo"))
    form = dict(parse_qsl(request.body.decode("ascii")))
    assert form["MessageGroupId"] == "aws.iam.access-key-created-for-another-user"
    assert form["MessageDeduplicationId"] == hashlib.sha256(
        b"d_01JFM3Z8Q4X7T2V9B6KDNRHW5C/trigger").hexdigest()
    resolved = dict(parse_qsl(build("sns", dict(SNS_CONFIG, topic_arn=TOPIC + ".fifo"),
                                    action="resolve").body.decode("ascii")))
    assert resolved["MessageDeduplicationId"] != form["MessageDeduplicationId"]


def test_sns_text_format_and_subject_rules():
    record = detection(title="Caf\u00e9 login \u2014 " + "x" * 200)
    form = dict(parse_qsl(build("sns", dict(SNS_CONFIG, message_format="text"),
                                record).body.decode("ascii")))
    assert form["Subject"].isascii() and len(form["Subject"]) == 100
    assert form["Message"].split("\n")[0] == record["title"]
    assert form["Message"].endswith("Source IP: 198.51.100.7\nAlert: %s\nRunbook: %s"
                                    % (ALERT_URL, RUNBOOK))


def test_sns_text_format_lists_the_action_links_of_the_rule():
    alert = rule(actions=[{"label": "IAM console",
                           "url": "https://example.com/iam/{{ requestParameters.userName }}"}])
    form = dict(parse_qsl(build("sns", dict(SNS_CONFIG, message_format="text"),
                                rule_record=alert).body.decode("ascii")))
    assert form["Message"].endswith("Alert: %s\nRunbook: %s\nIAM console: "
                                    "https://example.com/iam/deploy-bot" % (ALERT_URL, RUNBOOK))


def test_sns_oversized_message_drops_samples():
    record = detection(samples=[{"blob": "z" * 300000}])
    message = json.loads(dict(parse_qsl(build("sns", SNS_CONFIG, record).body.decode("ascii")))
                         ["Message"])
    assert message["samples"] == [] and message["truncated"] is True


def test_form_encode_uses_rfc_3986_escaping():
    assert form_encode([("a b", "c+d/e~f*g")]) == b"a%20b=c%2Bd%2Fe~f%2Ag"


@pytest.mark.parametrize("config, field", [
    ({k: v for k, v in SNS_CONFIG.items() if k != "topic_arn"}, "topic_arn"),
    ({k: v for k, v in SNS_CONFIG.items() if k != "access_key_id"}, "access_key_id"),
    ({k: v for k, v in SNS_CONFIG.items() if k != "secret_access_key"}, "secret_access_key"),
    (dict(SNS_CONFIG, topic_arn="arn:aws:sqs:us-east-1:111122223333:queue"), "topic_arn"),
    (dict(SNS_CONFIG, topic_arn="trailgrep-alerts"), "topic_arn"),
    (dict(SNS_CONFIG, access_key_id="AKID EXAMPLE"), "access_key_id"),
    (dict(SNS_CONFIG, message_format="xml"), "message_format"),
    (dict(SNS_CONFIG, endpoint_url="https://169.254.169.254/"), "endpoint_url"),
])
def test_sns_validation_errors(config, field):
    with pytest.raises(SinkConfigError) as caught:
        get_sink_type("sns").validate(config)
    assert caught.value.field == field
    assert SECRET_KEY not in str(caught.value)


@pytest.mark.parametrize("status, body, ok, retryable", [
    (200, b"<PublishResponse><MessageId>x</MessageId></PublishResponse>", True, False),
    (400, b"<ErrorResponse><Error><Code>Throttling</Code></Error></ErrorResponse>", False, True),
    (400, b"<ErrorResponse><Error><Code>InvalidParameter</Code></Error></ErrorResponse>",
     False, False),
    (403, b"<ErrorResponse><Error><Code>SignatureDoesNotMatch</Code></Error></ErrorResponse>",
     False, False),
    (404, b"<ErrorResponse><Error><Code>NotFound</Code></Error></ErrorResponse>", False, False),
    (500, b"", False, True),
    (503, b"", False, True),
])
def test_sns_interprets_responses(status, body, ok, retryable):
    outcome = get_sink_type("sns").interpret(Response(status, {}, body))
    assert (outcome.ok, outcome.retryable) == (ok, retryable)


def test_sns_secrets_cover_the_key_pair():
    secrets = get_sink_type("sns").secrets(dict(SNS_CONFIG, session_token="EXAMPLE-SESSION"))
    assert set(secrets) == {SECRET_KEY, "EXAMPLE-SESSION"}   # the key ID is an identifier
