"""Secrets never reach a log record, an error message or a delivery result."""

import json

import pytest

from trailgrep.sinks import deliver, get_sink_type, list_sink_types, render_preview, send_test
from trailgrep.sinks.errors import TransportError
from trailgrep.sinks.model import Response
from trailgrep.sinks.redact import MASK, Redactor, collect_secrets
from sinks_fakes import Harness, detection, sink

SINK_TYPES = [kind.name for kind in list_sink_types()]


def everything(request):
    """All the text of a request, as a hostile or careless server might echo it."""
    parts = [request.url, request.method]
    parts.extend("%s: %s" % pair for pair in request.headers.items())
    parts.extend("%s=%s" % pair for pair in request.meta.items())
    parts.append(request.body.decode("utf-8", "replace"))
    return "\n".join(parts)


def secrets_of(sink_type):
    kind = get_sink_type(sink_type)
    config = kind.example_config()
    found = [value for value in kind.secrets(config) if value]
    assert found or sink_type in ("objstore", "syslog"), "no secrets declared for %s" % sink_type
    return config, found


@pytest.mark.parametrize("sink_type", SINK_TYPES)
def test_an_echoing_server_cannot_put_secrets_in_the_delivery_log(sink_type):
    config, secrets = secrets_of(sink_type)
    harness = Harness()
    # A temporary failure in each protocol's own terms: SMTP 451, HTTP 500 elsewhere.
    status = 451 if sink_type == "email" else 500
    harness.transport = lambda request: Response(status, {}, everything(request).encode("utf-8"))
    result = deliver(detection(), sink(sink_type, config, max_retries=1), **harness.args)
    assert result.status == "failed" and len(result.attempts) == 2
    written = json.dumps([result.to_dict(), harness.log])
    for secret in secrets:
        assert secret not in written, "%s leaked a secret" % sink_type


@pytest.mark.parametrize("sink_type", SINK_TYPES)
def test_a_transport_error_that_quotes_the_request_is_redacted(sink_type):
    config, secrets = secrets_of(sink_type)
    harness = Harness()

    def transport(request):
        raise TransportError("could not send: " + everything(request))

    harness.transport = transport
    result = send_test(sink(sink_type, config), **harness.args)
    assert result.status == "failed" and result.reason == "transport_error"
    written = json.dumps([result.to_dict(), harness.log])
    for secret in secrets:
        assert secret not in written, "%s leaked a secret" % sink_type


@pytest.mark.parametrize("sink_type", SINK_TYPES)
def test_previews_and_public_configs_hide_secrets(sink_type):
    config, secrets = secrets_of(sink_type)
    kind = get_sink_type(sink_type)
    shown = json.dumps([render_preview(None, None, sink_type), kind.public_config(config)])
    for secret in secrets:
        assert secret not in shown, "%s leaked a secret" % sink_type


@pytest.mark.parametrize("sink_type", SINK_TYPES)
def test_validation_errors_never_quote_the_config(sink_type):
    kind = get_sink_type(sink_type)
    config, secrets = secrets_of(sink_type)
    config["unexpected_setting"] = "some-secret-looking-value-123"
    result = deliver(detection(), sink(sink_type, config), **Harness().args)
    assert result.status == "failed" and result.reason == "invalid_sink_config"
    for secret in secrets + ["some-secret-looking-value-123"]:
        assert secret not in json.dumps(result.to_dict())
    assert kind.name in result.error


def test_secret_urls_are_logged_as_scheme_and_host_only():
    harness = Harness()
    deliver(detection(), sink("slack"), **harness.args)
    assert harness.log[0]["request"]["url"] == "https://hooks.slack.com/[redacted]"
    harness = Harness()
    deliver(detection(), sink("webhook", {"url": "https://api.example.com/v1/hook?token=abc123"}),
            **harness.args)
    assert harness.log[0]["request"]["url"] == "https://api.example.com/v1/hook?[redacted]"


def test_response_snippet_is_short_one_line_and_redacted():
    body = ("error:\n  Authorization: Bearer abcdefghijklmnop was rejected\n" + "x" * 5000)
    harness = Harness((400, {}, body))
    result = deliver(detection(), sink("webhook", {"url": "https://hooks.example.com/x"}),
                     **harness.args)
    snippet = result.attempts[0]["response_snippet"]
    assert snippet.startswith("error: Authorization: Bearer [redacted] was rejected xxxx")
    assert "\n" not in snippet and len(snippet) == 503 and snippet.endswith("...")


# ------------------------------------------------------------------------- the redactor


@pytest.mark.parametrize("text, expected", [
    ("Authorization: Bearer abcdefghijklmnop", "Authorization: Bearer [redacted]"),
    ("auth Basic dXNlcjpwYXNzd29yZA== sent", "auth Basic [redacted] sent"),
    ("Splunk 00000000-0000-0000-0000-000000000000", "Splunk [redacted]"),
    ("GenieKey 00000000-0000-0000-0000-000000000000", "GenieKey [redacted]"),
    ("token xoxb-123456789012-abcdefghij", "token [redacted]"),
    ("saw xoxp-123456789012-abcdefghij here", "saw [redacted] here"),
    ("ghp_" + "a" * 36, "[redacted]"),
    ("key AKIAIOSFODNN7EXAMPLE used", "key [redacted] used"),
    ("Signature=" + "a" * 64, "Signature=[redacted]"),
    ("https://hooks.slack.com/services/T000/B000/abcDEF123", "https://hooks.slack.com/[redacted]"),
    ("?api_key=abcd1234&x=1", "?api_key=[redacted]&x=1"),
    ('{"api_key":"abcd1234","key":"SEC-24"}', '{"api_key":"[redacted]","key":"SEC-24"}'),
    ("password: hunter2-long", "password: [redacted]"),
    ('"routing_key": "0123456789abcdef"', '"routing_key": "[redacted]"'),
    ("nothing secret here, issue SEC-24 created", "nothing secret here, issue SEC-24 created"),
])
def test_patterns(text, expected):
    assert Redactor().text(text) == expected


def test_known_secrets_are_removed_in_every_encoding():
    redactor = Redactor(["p@ss word/1", "ab"])                # "ab" is too short to be a secret
    assert redactor.text("x p@ss word/1 y") == "x [redacted] y"
    assert redactor.text("x p%40ss%20word%2F1 y") == "x [redacted] y"       # percent-encoded
    assert redactor.text("x cEBzcyB3b3JkLzE= y") == "x [redacted] y"        # base64
    assert redactor.text("cab") == "cab"


def test_the_longest_secret_wins():
    redactor = Redactor(["secret", "secret-with-suffix"])
    assert redactor.text("a secret-with-suffix b") == "a [redacted] b"


def test_headers_and_nested_values():
    redactor = Redactor(["opaque-value-1"])
    assert redactor.headers({"Authorization": "Bearer x", "X-Api-Key": "k", "Cookie": "c",
                             "Content-Type": "application/json", "X-Team": "opaque-value-1",
                             "X-Custom-Token": "t"}) == {
        "Authorization": MASK, "X-Api-Key": MASK, "Cookie": MASK,
        "Content-Type": "application/json", "X-Team": MASK, "X-Custom-Token": MASK}
    assert redactor.value({"routing_key": "abc", "payload": {"note": "see opaque-value-1"},
                           "list": ["opaque-value-1", 3]}) == {
        "routing_key": MASK, "payload": {"note": "see [redacted]"}, "list": [MASK, 3]}


def test_url_redaction():
    redactor = Redactor()
    assert redactor.url("https://user:pw@api.example.com:8443/a/b?token=1#frag") == \
        "https://api.example.com:8443/a/b?[redacted]"
    assert redactor.url("https://api.example.com/a", secret=True) == \
        "https://api.example.com/[redacted]"
    assert redactor.url("smtp://smtp.example.com:587") == "smtp://smtp.example.com:587"


def test_collect_secrets_finds_declared_and_credential_looking_values():
    config = {"url": "https://x.example.com", "hmac_secret": "declared",
              "headers": {"Authorization": "Bearer nested", "X-Env": "prod"},
              "custom_password": "by-name", "retries": 3}
    assert sorted(collect_secrets(config, ["hmac_secret"])) == \
        ["Bearer nested", "by-name", "declared"]


def test_the_name_of_the_signature_header_is_not_treated_as_a_secret():
    kind = get_sink_type("webhook")
    settings = kind.validate({"url": "https://hooks.example.com/trailgrep",
                              "hmac_secret": "example-signing-secret",
                              "signature_header": "X-Example-Signature",
                              "headers": {"Authorization": "Bearer example-token"}})
    assert sorted(set(kind.secrets(settings))) == ["Bearer example-token", "example-signing-secret"]
    assert sorted(kind.secrets(kind.validate(kind.example_config()))) == ["example-signing-secret"]
