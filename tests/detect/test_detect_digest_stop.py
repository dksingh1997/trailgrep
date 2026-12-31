"""An alert that is held for a digest is sent before the deliverer stops.

The open digest of a destination is kept in memory. A stop that only emptied the queue
left it there, and the restart began with no digest: the alerts in it had the delivery
record `queued` and were never sent.
"""

import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from detect_fixtures import T0, Transport, slack_sink  # noqa: E402
from trailgrep.detect import DetectionStore, Deliverer  # noqa: E402
from trailgrep.sinks import DeliveryState  # noqa: E402


def _detection(number, severity="medium"):
    return {"detection_id": "det_%04d" % number, "rule_id": "rule-one", "rule_name": "Rule one",
            "severity": severity, "title": "Rule one matched", "_time": "2026-01-01T00:00:00.000Z",
            "tags": ["test"], "count": 1}


def _held(deliverer, store, count, transport):
    """Start the worker, hand it `count` alerts and wait until all are held for the digest."""
    deliverer.start()
    for number in range(count):
        assert deliverer.submit(_detection(number), None, "alert_%d" % number)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if len([r for r in store.list_deliveries() if r["status"] == "queued"]) == count:
            break
        time.sleep(0.02)
    statuses = [r["status"] for r in store.list_deliveries()]
    assert statuses == ["queued"] * count, statuses
    assert transport.requests == []          # nothing has gone out: the window is open


def _deliverer(store, transport, state, **sink):
    return Deliverer(store, [slack_sink(digest_seconds=3600, **sink)], transport=transport,
                     sleep=lambda seconds: None, now=lambda: T0, state=state)


def test_a_stop_sends_the_digest_that_is_open():
    store, transport, state = DetectionStore(), Transport(), DeliveryState()
    deliverer = _deliverer(store, transport, state)
    _held(deliverer, store, 3, transport)
    deliverer.stop()
    assert len(transport.requests) == 1      # one message with the three alerts
    assert state.digests == {}
    statuses = sorted(r["status"] for r in store.list_deliveries())
    assert statuses == ["delivered", "queued", "queued", "queued"], statuses
    assert deliverer.dropped == 0


def test_a_restart_has_nothing_left_to_lose():
    """After the stop, a new deliverer (a new process has a new state) owes nothing."""
    store, transport, state = DetectionStore(), Transport(), DeliveryState()
    deliverer = _deliverer(store, transport, state)
    _held(deliverer, store, 2, transport)
    deliverer.stop()
    sent = len(transport.requests)
    after = _deliverer(store, transport, DeliveryState())
    assert after.flush(force=True) == [] and len(transport.requests) == sent == 1


def test_a_digest_the_stop_could_not_send_is_recorded_as_failed():
    """The destination is down at the stop: the digest is recorded as failed, not lost."""
    store, state = DetectionStore(), DeliveryState()
    transport = Transport(*([500] * 50))
    deliverer = _deliverer(store, transport, state, max_retries=0)
    _held(deliverer, store, 2, transport)
    deliverer.stop()
    failed = [r for r in store.list_deliveries() if r["status"] == "failed"]
    assert failed, [r["status"] for r in store.list_deliveries()]
    assert state.digests == {}


def test_a_digest_left_when_the_time_of_the_stop_is_over_is_recorded():
    """No time to send at all (`timeout` 0): each held alert is recorded as not sent."""
    store, transport, state = DetectionStore(), Transport(), DeliveryState()
    deliverer = _deliverer(store, transport, state)
    _held(deliverer, store, 2, transport)
    deliverer.stop(timeout=0)
    time.sleep(0.2)
    if transport.requests:                   # the worker was quicker than the stop
        assert len(transport.requests) == 1
        return
    lost = [r for r in store.list_deliveries() if r.get("reason") == "shutdown"]
    assert sorted(r["detection_id"] for r in lost) == ["det_0000", "det_0001"]
    assert all(r["status"] == "failed" and r["sink_name"] == "secops-slack" for r in lost)
    assert sorted(r["alert_id"] for r in lost if r["alert_id"]) in ([], ["alert_0", "alert_1"])
    assert deliverer.dropped == 2 and state.digests == {}
