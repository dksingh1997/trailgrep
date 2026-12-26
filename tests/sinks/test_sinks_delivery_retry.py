"""Delivery: every retry branch, the circuit breaker, idempotency and the delivery log.

A fake transport answers from a queue and a fake clock only moves when something sleeps,
so nothing here waits or touches a network.
"""

import json

import pytest

from trailgrep.sinks import deliver, resolve, send_test, verify_signature
from trailgrep.sinks.errors import PermanentTransportError, TransportError
from sinks_fakes import NOW, Harness, detection, rule, sink, timeout

WEBHOOK = {"url": "https://hooks.example.com/trailgrep", "hmac_secret": "example-signing-secret"}


def run(harness, sink_record=None, record=None, **options):
    arguments = dict(harness.args, **options)
    return deliver(record if record is not None else detection(),
                   sink_record if sink_record is not None else sink("webhook", WEBHOOK),
                   **arguments)


# ------------------------------------------------------------------------- the happy path


def test_delivered_on_the_first_attempt():
    harness = Harness(200, latency=0.25)
    result = run(harness)
    assert result.ok and result.status == "delivered"
    assert (result.sink_id, result.sink_name, result.sink_type) == \
        ("snk_webhook", "secops-webhook", "webhook")
    assert result.detection_id == "d_01JFM3Z8Q4X7T2V9B6KDNRHW5C"
    assert result.http_status == 200 and result.error is None and result.reason is None
    assert len(harness.transport.requests) == 1 and harness.clock.sleeps == []
    assert harness.log == result.attempts == [{
        "sink_id": "snk_webhook", "sink_name": "secops-webhook", "sink_type": "webhook",
        "delivery_id": result.idempotency_key,
        "time": "2026-12-20T10:05:00.000Z",
        "attempt": 1, "max_attempts": 4, "action": "trigger", "event": "alert.triggered",
        "detection_id": "d_01JFM3Z8Q4X7T2V9B6KDNRHW5C",
        "rule_id": "aws.iam.access-key-created-for-another-user",
        "status": "delivered", "will_retry": False,
        "http_status": 200, "latency_ms": 250, "error": None,
        "response_snippet": "ok",
        "request": {"method": "POST", "url": "https://hooks.example.com/trailgrep",
                    "bytes": len(harness.transport.requests[0].body)},
    }]
    json.dumps(result.to_dict())                             # the result is JSON-ready


def test_the_request_carries_the_sink_timeout_and_private_flag():
    harness = Harness(200)
    run(harness, sink("webhook", WEBHOOK, timeout_seconds=3))
    request = harness.transport.requests[0]
    assert request.timeout == 3 and request.meta["allow_private"] is False


# ------------------------------------------------------------------------- retries


def test_retries_a_server_error_then_succeeds():
    harness = Harness(500, 502, 200)
    result = run(harness)
    assert result.ok
    assert [item["status"] for item in result.attempts] == ["failed", "failed", "delivered"]
    assert [item["will_retry"] for item in result.attempts] == [True, True, False]
    assert [item["http_status"] for item in result.attempts] == [500, 502, 200]
    assert [item["attempt"] for item in harness.log] == [1, 2, 3]
    assert harness.clock.sleeps == [1.0, 2.0]                # exponential, jitter factor 1.0
    assert result.attempts[0]["retry_in_seconds"] == 1.0
    assert result.attempts[1]["time"] == "2026-12-20T10:05:01.000Z"


def test_gives_up_after_three_retries():
    harness = Harness(default=503)
    result = run(harness)
    assert result.status == "failed" and not result.ok
    assert (result.reason, result.error, result.http_status) == ("http_503", "HTTP 503", 503)
    assert len(harness.transport.requests) == 4              # one try plus three retries
    assert harness.clock.sleeps == [1.0, 2.0, 4.0]
    assert [item["status"] for item in result.attempts] == \
        ["failed", "failed", "failed", "failed"]
    assert [item["will_retry"] for item in result.attempts] == [True, True, True, False]


def test_backoff_has_jitter_and_a_ceiling():
    harness = Harness(default=500)
    run(harness, sink("webhook", WEBHOOK, max_retries=6, backoff_seconds=2,
                      backoff_max_seconds=10), rng=lambda: 0.0)
    assert harness.clock.sleeps == [1.0, 2.0, 4.0, 5.0, 5.0, 5.0]   # half of min(10, 2 * 2^n)
    harness = Harness(default=500)
    run(harness, sink("webhook", WEBHOOK, backoff_seconds=2), rng=lambda: 0.5)
    assert harness.clock.sleeps == [1.5, 3.0, 6.0]                  # 75% of 2, 4, 8


def test_default_jitter_stays_between_half_and_full_backoff():
    harness = Harness(default=500)
    arguments = dict(harness.args)
    arguments.pop("rng")
    deliver(detection(), sink("webhook", WEBHOOK), **arguments)
    for delay, full in zip(harness.clock.sleeps, [1.0, 2.0, 4.0]):
        assert full / 2 <= delay <= full


def test_max_retries_zero_means_one_attempt():
    harness = Harness(default=500)
    result = run(harness, sink("webhook", WEBHOOK, max_retries=0))
    assert result.status == "failed" and len(harness.transport.requests) == 1
    assert result.attempts[0]["max_attempts"] == 1


@pytest.mark.parametrize("status", [400, 401, 403, 404, 405, 410, 413, 415, 422, 451])
def test_client_errors_are_not_retried(status):
    harness = Harness(status, 200)
    result = run(harness)
    assert result.status == "failed" and result.reason == "http_%d" % status
    assert len(harness.transport.requests) == 1 and harness.clock.sleeps == []
    assert result.attempts[0]["status"] == "failed"


@pytest.mark.parametrize("status", [408, 425, 429, 500, 502, 503, 504])
def test_these_statuses_are_retried(status):
    harness = Harness(status, 200)
    assert run(harness).ok
    assert len(harness.transport.requests) == 2


@pytest.mark.parametrize("status", [301, 302, 307, 308])
def test_redirects_are_failures_and_are_never_followed(status):
    harness = Harness((status, {"Location": "https://169.254.169.254/latest/meta-data"}, b""))
    result = run(harness)
    assert result.status == "failed" and len(harness.transport.requests) == 1


def test_retry_after_seconds_is_honoured_on_429():
    harness = Harness((429, {"Retry-After": "7"}, b"slow down"), 200)
    result = run(harness)
    assert result.ok and harness.clock.sleeps == [7.0]        # not the 1 second backoff
    assert result.attempts[0]["retry_in_seconds"] == 7.0
    assert result.retry_after is None                         # delivered in the end


def test_retry_after_http_date_is_honoured():
    harness = Harness((429, {"retry-after": "Sun, 20 Dec 2026 10:05:42 GMT"}, b""), 200)
    assert run(harness).ok
    assert harness.clock.sleeps == [42.0]


def test_retry_after_is_honoured_on_503_and_ignored_on_500():
    harness = Harness((503, {"Retry-After": "3"}, b""), (500, {"Retry-After": "99"}, b""), 200)
    assert run(harness).ok
    assert harness.clock.sleeps == [3.0, 2.0]


def test_retry_after_is_honoured_on_a_403_that_the_sink_calls_a_rate_limit():
    limited = (403, {"Retry-After": "5"}, b'{"message":"secondary rate limit"}')
    harness = Harness(limited, 201)
    result = deliver(detection(), sink("github"), **harness.args)
    assert result.ok and harness.clock.sleeps == [5.0]
    refused = Harness((403, {}, b'{"message":"Resource not accessible"}'), 201)
    result = deliver(detection(), sink("github"), **refused.args)
    assert result.status == "failed" and len(refused.transport.requests) == 1
    plain = Harness((403, {"Retry-After": "5"}, b""), 200)   # another sink: 403 is final
    assert deliver(detection(), sink("pagerduty"), **plain.args).status == "failed"
    assert plain.clock.sleeps == []


def test_retry_after_longer_than_the_sink_allows_stops_the_delivery():
    harness = Harness((429, {"Retry-After": "600"}, b""), 200)
    result = run(harness)                                     # default limit: 120 seconds
    assert result.status == "failed" and result.reason == "retry_after_too_long"
    assert result.retry_after == 600.0                        # the caller can reschedule
    assert harness.clock.sleeps == [] and len(harness.transport.requests) == 1


def test_an_unreadable_retry_after_falls_back_to_backoff():
    harness = Harness((429, {"Retry-After": "soon"}, b""), 200)
    assert run(harness).ok and harness.clock.sleeps == [1.0]


def test_timeouts_and_connection_errors_are_retried():
    harness = Harness(timeout(), ConnectionResetError("reset"), 200)
    result = run(harness)
    assert result.ok and len(harness.transport.requests) == 3
    assert [item["error"] for item in result.attempts] == \
        ["timed out", "ConnectionResetError", None]
    assert [item["http_status"] for item in result.attempts] == [None, None, 200]


def test_a_timeout_on_every_attempt_fails_with_transport_error():
    harness = Harness(default=timeout())
    result = run(harness)
    assert (result.status, result.reason, result.error) == \
        ("failed", "transport_error", "timed out")
    assert result.http_status is None and len(harness.transport.requests) == 4


def test_a_permanent_transport_error_is_not_retried():
    harness = Harness(PermanentTransportError("the server does not offer STARTTLS"), 200)
    result = run(harness)
    assert (result.status, result.reason) == ("failed", "transport_refused")
    assert len(harness.transport.requests) == 1


def test_a_bug_in_the_transport_never_escapes_and_is_not_retried():
    harness = Harness(KeyError("boom"), 200)
    result = run(harness)
    assert (result.status, result.reason, result.error) == \
        ("failed", "internal_error", "KeyError")
    assert len(harness.transport.requests) == 1


def test_each_attempt_is_signed_with_its_own_timestamp():
    harness = Harness(500, 500, 200)
    run(harness)
    stamps = [request.headers["X-Trailgrep-Timestamp"] for request in harness.transport.requests]
    assert stamps == ["1797761100", "1797761101", "1797761103"]
    for request, stamp in zip(harness.transport.requests, stamps):
        assert verify_signature("example-signing-secret", request.body, stamp,
                                request.headers["X-Trailgrep-Signature"], now=int(stamp))


def test_a_fixed_now_needs_no_real_sleep():
    harness = Harness(500, 200)
    result = deliver(detection(), sink("webhook", WEBHOOK), harness.transport, now=NOW,
                     state=harness.state, rng=lambda: 1.0)
    assert result.ok
    assert [item["time"] for item in result.attempts] == \
        ["2026-12-20T10:05:00.000Z", "2026-12-20T10:05:01.000Z"]


# ------------------------------------------------------------------------- idempotency


def test_idempotency_key_is_stable_and_sent_on_every_attempt():
    harness = Harness(500, 200)
    result = run(harness)
    keys = [request.headers["Idempotency-Key"] for request in harness.transport.requests]
    assert keys == [result.idempotency_key] * 2 and len(result.idempotency_key) == 32
    other = Harness(200)
    assert run(other).idempotency_key == result.idempotency_key           # same alert and sink
    assert run(Harness(200), sink("webhook", WEBHOOK, id="snk_other")).idempotency_key != \
        result.idempotency_key
    assert run(Harness(200), record=detection(detection_id="d_2")).idempotency_key != \
        result.idempotency_key


def test_a_delivered_alert_is_not_sent_twice():
    harness = Harness()
    assert run(harness).status == "delivered"
    again = run(harness)
    assert (again.status, again.reason) == ("duplicate", "already_delivered")
    assert len(harness.transport.requests) == 1
    assert harness.log[-1]["status"] == "duplicate" and harness.log[-1]["attempt"] == 0


def test_a_failed_alert_can_be_sent_again():
    harness = Harness(400, 200)
    assert run(harness).status == "failed"
    assert run(harness).status == "delivered"


def test_the_duplicate_window_ends_after_a_day():
    harness = Harness()
    run(harness)
    harness.clock.advance(24 * 3600 + 1)
    assert run(harness).status == "delivered"


def test_force_skips_the_duplicate_check():
    harness = Harness()
    run(harness)
    assert run(harness, force=True).status == "delivered"
    assert len(harness.transport.requests) == 2


# ------------------------------------------------------------------------- circuit breaker


def failing_sink(**options):
    return sink("webhook", WEBHOOK, max_retries=0, **options)


def fail_times(harness, count, sink_record):
    return [run(harness, sink_record, detection(detection_id="d_fail_%d" % index)).status
            for index in range(count)]


def test_breaker_opens_after_five_failed_deliveries_and_stops_sending():
    harness = Harness(default=500)
    target = failing_sink()
    assert fail_times(harness, 5, target) == ["failed"] * 5
    assert harness.state.breaker_status("snk_webhook") == "open"
    blocked = run(harness, target, detection(detection_id="d_blocked"))
    assert (blocked.status, blocked.reason) == ("circuit_open", "circuit_open")
    assert len(harness.transport.requests) == 5               # nothing was sent
    assert harness.log[-1]["status"] == "circuit_open"


def test_breaker_lets_one_trial_through_after_the_cool_down_and_closes_on_success():
    harness = Harness(500, 500, 500, 500, 500, 200)
    target = sink("webhook", WEBHOOK, max_retries=0)
    fail_times(harness, 5, target)
    harness.clock.advance(59)
    assert run(harness, target, detection(detection_id="d_early")).status == "circuit_open"
    harness.clock.advance(1)
    assert run(harness, target, detection(detection_id="d_trial")).status == "delivered"
    assert harness.state.breaker_status("snk_webhook") == "closed"
    assert run(harness, target, detection(detection_id="d_after")).status == "delivered"


def test_a_failed_trial_reopens_the_breaker_without_retrying():
    harness = Harness(default=500)
    target = sink("webhook", WEBHOOK, max_retries=3, breaker_threshold=2,
                  breaker_cooldown_seconds=30)
    fail_times(harness, 2, target)
    sent = len(harness.transport.requests)
    harness.clock.advance(30)
    trial = run(harness, target, detection(detection_id="d_trial"))
    assert trial.status == "failed" and trial.attempts[0]["max_attempts"] == 1
    assert len(harness.transport.requests) == sent + 1        # one probe, no retries
    assert run(harness, target, detection(detection_id="d_next")).status == "circuit_open"


def test_a_success_resets_the_failure_count():
    harness = Harness(500, 500, 500, 500, 200, 500, 500, 500, 500, 200)
    target = failing_sink()
    statuses = fail_times(harness, 10, target)
    assert statuses.count("circuit_open") == 0 and statuses.count("delivered") == 2


def test_refused_payloads_do_not_open_the_breaker():
    harness = Harness(default=400)
    assert fail_times(harness, 8, failing_sink()) == ["failed"] * 8
    assert harness.state.breaker_status("snk_webhook") == "closed"


def test_breakers_are_per_sink():
    harness = Harness(default=500)
    fail_times(harness, 5, failing_sink())
    harness.transport.default = 200
    other = sink("webhook", WEBHOOK, id="snk_second", name="second")
    assert run(harness, other).status == "delivered"


def test_send_test_goes_through_an_open_breaker_and_closes_it():
    harness = Harness(500, 500, 500, 500, 500, 200)
    target = failing_sink()
    fail_times(harness, 5, target)
    assert send_test(target, **harness.args).status == "delivered"
    assert harness.state.breaker_status("snk_webhook") == "closed"


# ------------------------------------------------------------------------- resolve


def test_resolve_is_sent_where_the_destination_supports_it():
    harness = Harness(202, 202)
    target = sink("pagerduty")
    assert run(harness, target).ok
    result = resolve(detection(), target, **harness.args)
    assert result.ok and result.action == "resolve"
    trigger, closing = [request.json() for request in harness.transport.requests]
    assert closing == {"routing_key": trigger["routing_key"], "event_action": "resolve",
                       "dedup_key": trigger["dedup_key"]}
    assert result.attempts[0]["event"] == "alert.resolved"


@pytest.mark.parametrize("sink_type", ["slack", "teams", "jira", "github", "email"])
def test_resolve_is_skipped_where_it_is_not_supported(sink_type):
    harness = Harness()
    result = resolve(detection(), sink(sink_type), **harness.args)
    assert (result.status, result.reason) == ("skipped", "resolve_not_supported")
    assert harness.transport.requests == []


def test_resolve_can_be_turned_off_per_sink_and_rejects_other_actions():
    harness = Harness()
    off = resolve(detection(), sink("pagerduty", send_resolved=False), **harness.args)
    assert (off.status, off.reason) == ("skipped", "resolve_not_supported")
    odd = run(harness, action="acknowledge")
    assert (odd.status, odd.reason) == ("failed", "invalid_action")


# ------------------------------------------------------------------------- templates at delivery time


def test_a_broken_rule_template_does_not_lose_the_alert():
    harness = Harness()
    broken = rule(sinks={"slack": {"title": "{{ title | nope }}", "body": "{% if %}"}})
    result = run(harness, sink("slack"), rule=broken)
    assert result.ok
    assert len(result.template_errors) == 2 and "unknown filter" in result.template_errors[0]
    assert harness.log[0]["template_errors"] == result.template_errors
    payload = harness.transport.requests[0].json()
    assert payload["text"].startswith("*Access key created for deploy-bot")   # the default


def test_the_rule_can_travel_inside_the_detection():
    harness = Harness()
    record = detection(alert={"sinks": {"slack": {"title": "From the detection"}}})
    run(harness, sink("slack"), record)
    assert harness.transport.requests[0].json()["text"] == "*From the detection*"


def test_transport_error_class():
    assert TransportError("x").code == "transport_error"
    assert isinstance(PermanentTransportError("x"), TransportError)
