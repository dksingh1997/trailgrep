"""What the page of an alert destination says about its deliveries is made of all of
them, not of the newest 200.

`GET /v1/sinks` and `GET /v1/sinks/{id}` answer `status`, `last_delivery_at`,
`failures_24h`, `last_error` and `last_error_at`. They were worked out from the newest
200 delivery records of the destination. A destination that failed more than 200 times
in a day showed 200 failures; one that had failed 200 times in a row had "never"
delivered; and a failure followed by 200 good deliveries had never happened.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from test_detect_routes import Env, _sink  # noqa: E402

from trailgrep.detect.alerting import iso  # noqa: E402
from trailgrep.detect.store import DetectionStore, StoreDetectionStore  # noqa: E402


def _deliver(detections, sink_id, count, status, start, error=None):
    for number in range(count):
        record = {"sink_id": sink_id, "alert_id": "alr_%d" % number, "status": status,
                  "time": iso(start + number)}
        if error:
            record["error"] = "%s %d" % (error, number)
        detections.record_delivery(record)


def _made(tmp_path):
    env = Env(tmp_path)
    made = env.ok("POST", "/v1/sinks", _sink(), status=201)
    return env, made["id"], env.clock()


def test_a_busy_day_of_failures_is_counted_whole(tmp_path):
    env, sink_id, now = _made(tmp_path)
    _deliver(env.service.detections, sink_id, 450, "failed", now - 3600, error="HTTP 500")
    seen = env.ok("GET", "/v1/sinks/" + sink_id)
    assert seen["failures_24h"] == 450, "450 deliveries failed in the last hour"
    assert seen["status"] == "failing" and seen["last_error"] == "HTTP 500 449"
    assert [item["failures_24h"] for item in env.ok("GET", "/v1/sinks")["items"]] == [450]


def test_a_destination_that_fails_for_long_still_says_when_it_last_delivered(tmp_path):
    env, sink_id, now = _made(tmp_path)
    detections = env.service.detections
    _deliver(detections, sink_id, 3, "delivered", now - 3 * 86400)
    _deliver(detections, sink_id, 250, "failed", now - 2 * 86400, error="timeout")
    seen = env.ok("GET", "/v1/sinks/" + sink_id)
    assert seen["last_delivery_at"] == iso(now - 3 * 86400 + 2), "it delivered three days ago"
    assert seen["status"] == "failing" and seen["failures_24h"] == 0
    assert seen["last_error_at"] == iso(now - 2 * 86400 + 249)


def test_a_failure_before_many_good_deliveries_is_still_the_last_error(tmp_path):
    env, sink_id, now = _made(tmp_path)
    detections = env.service.detections
    _deliver(detections, sink_id, 1, "failed", now - 7200, error="HTTP 502")
    _deliver(detections, sink_id, 250, "delivered", now - 3600)
    seen = env.ok("GET", "/v1/sinks/" + sink_id)
    assert seen["status"] == "healthy" and seen["last_error"] is None
    assert seen["last_error_at"] == iso(now - 7200) and seen["failures_24h"] == 1
    assert seen["last_delivery_at"] == iso(now - 3600 + 249)


def test_another_destination_and_an_empty_one_are_not_mixed_in(tmp_path):
    env, sink_id, now = _made(tmp_path)
    other = env.ok("POST", "/v1/sinks", _sink(name="other"), status=201)["id"]
    _deliver(env.service.detections, sink_id, 5, "failed", now - 60, error="HTTP 500")
    quiet = env.ok("GET", "/v1/sinks/" + other)
    assert (quiet["status"], quiet["failures_24h"], quiet["last_delivery_at"],
            quiet["last_error_at"]) == ("healthy", 0, None, None)
    assert env.ok("GET", "/v1/sinks/" + sink_id)["failures_24h"] == 5


@pytest.fixture(params=["memory", "sqlite"])
def detections(request, tmp_path):
    if request.param == "memory":
        return DetectionStore()
    from trailgrep.store import Store
    return StoreDetectionStore(Store(str(tmp_path / "meta.db")))


def test_both_stores_count_the_deliveries_of_a_destination_over_everything(detections):
    now = 1797854400.0
    assert detections.delivery_counts("snk_1", since=now - 86400) == {
        "last_delivered_at": None, "last_failed_at": None, "last_error": None,
        "failures": 0, "newest": None}
    _deliver(detections, "snk_1", 300, "failed", now - 2 * 86400, error="old")
    _deliver(detections, "snk_1", 300, "failed", now - 600, error="new")
    _deliver(detections, "snk_1", 2, "delivered", now - 200)
    _deliver(detections, "snk_2", 7, "failed", now - 100, error="other")
    detections.record_delivery({"sink_id": "snk_1", "status": "skipped", "time": iso(now)})
    assert detections.delivery_counts("snk_1", since=now - 86400) == {
        "last_delivered_at": iso(now - 199), "last_failed_at": iso(now - 301),
        "last_error": "new 299", "failures": 300, "newest": "delivered"}
    assert detections.delivery_counts("snk_1")["failures"] == 600
    assert detections.delivery_counts("snk_2", since=now - 86400)["newest"] == "failed"
