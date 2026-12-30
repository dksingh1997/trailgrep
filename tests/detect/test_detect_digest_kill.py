"""A process that is killed loses no alert that waited to be sent.

An open digest, the queue of the deliverer and the alerts a rate limit held back for its
summary were in the memory of the process. `kill -9` took them with it: the alerts had
the delivery record `queued` and were never sent. They are rows of a journal in the
metadata store now (`trailgrep.detect.held`), and the process that starts next takes
them up.

Each test starts a real second process (digest_kill_child.py), waits until it has
reached the moment the test is about, kills it with SIGKILL and then starts a deliverer
on what that process left on disk.
"""

import os
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))

from journal_fixtures import (ALL, T0, WINDOW, accepted, killed, restart, sink)  # noqa: E402,F401


# -- the reported shape: an open digest and a kill --------------------------------------


def test_a_digest_that_was_open_at_the_kill_is_sent_when_its_window_ends(tmp_path, restart):
    killed(tmp_path, "hold")
    assert accepted(tmp_path) == []                  # the window was open: nothing went out
    after = restart([sink("one", digest_seconds=WINDOW)])
    assert after.waiting("digest") == 3
    assert after.deliverer.flush() == [] and after.destination.requests == [], \
        "the window the digest had is still open ten seconds after it began"
    after.clock[0] = T0 + WINDOW + 1
    records = after.deliverer.flush()
    assert [record["status"] for record in records] == ["delivered"]
    assert len(after.destination.requests) == 1 and after.destination.alerts() == ALL
    assert after.destination.requests[0]["body"]["count"] == 3
    # It is sent once: nothing is left to send, in this process or in the next one.
    assert after.deliverer.flush(force=True) == [] and after.waiting() == 0
    assert after.statuses() == ["delivered", "queued", "queued", "queued"]
    again = restart([sink("one", digest_seconds=WINDOW)])
    again.clock[0] = T0 + 10 * WINDOW
    assert again.deliverer.flush(force=True) == [] and again.destination.requests == []


def test_a_window_that_ended_while_no_process_ran_is_sent_at_the_start(tmp_path, restart):
    killed(tmp_path, "hold")
    after = restart([sink("one", digest_seconds=WINDOW)])
    after.clock[0] = T0 + 3600                       # an hour of downtime
    after.deliverer.start()                          # the worker, as the server runs it
    deadline = time.monotonic() + 20
    while not after.destination.requests and time.monotonic() < deadline:
        time.sleep(0.02)
    assert len(after.destination.requests) == 1 and after.destination.alerts() == ALL
    after.deliverer.stop()
    assert after.waiting() == 0 and after.deliverer.dropped == 0


def test_an_alert_that_arrives_after_the_restart_joins_the_digest(tmp_path, restart):
    killed(tmp_path, "hold")
    after = restart([sink("one", digest_seconds=WINDOW)])
    late = {"detection_id": "det_0003", "rule_id": "rule-one", "rule_name": "Rule one",
            "severity": "medium", "title": "Rule one matched", "count": 1,
            "_time": "2026-12-20T10:00:20.000Z"}
    assert after.deliverer.submit(late, None, "alert_3")
    assert [record["status"] for record in after.deliverer.drain()] == ["queued"]
    after.clock[0] = T0 + WINDOW + 1                 # the window the first alert opened
    after.deliverer.flush()
    assert after.destination.alerts() == ALL + ["det_0003"]
    assert after.waiting() == 0


def test_two_destinations_each_get_their_digest(tmp_path, restart):
    killed(tmp_path, "hold-two")
    sinks = [sink("one", digest_seconds=WINDOW), sink("two", digest_seconds=2 * WINDOW)]
    after = restart(sinks)
    after.clock[0] = T0 + WINDOW + 1                 # the window of the first is over
    after.deliverer.flush()
    assert [request["url"] for request in after.destination.requests] == \
        ["https://hooks.example.test/one"]
    assert after.destination.alerts() == ALL and after.waiting("digest") == 3
    after.clock[0] = T0 + 2 * WINDOW + 1             # and now that of the second
    after.deliverer.flush()
    assert [request["url"] for request in after.destination.requests] == \
        ["https://hooks.example.test/one", "https://hooks.example.test/two"]
    assert after.destination.alerts(1) == ALL and after.waiting() == 0


# -- a kill at each step of the send -----------------------------------------------------


def test_a_kill_while_the_digest_is_sent_sends_it_again_at_once(tmp_path, restart):
    killed(tmp_path, "sending")
    assert accepted(tmp_path) == []                  # the destination never had it
    after = restart([sink("one", digest_seconds=3600)])
    # Even with a window that is open now: the send had begun, it is finished.
    records = after.deliverer.flush()
    assert [record["status"] for record in records] == ["delivered"]
    assert len(after.destination.requests) == 1 and after.destination.alerts() == ALL
    assert after.deliverer.flush(force=True) == [] and after.waiting() == 0


def test_a_kill_after_the_destination_accepted_sends_the_same_message(tmp_path, restart):
    """Between "accepted" and the record nothing says that it arrived, so it is sent
    again: with the alerts it had and the idempotency key it had."""
    killed(tmp_path, "accepted")
    first, = accepted(tmp_path)
    after = restart([sink("one", digest_seconds=WINDOW)])
    after.deliverer.flush()
    second, = after.destination.requests
    assert second["headers"]["Idempotency-Key"] == first["headers"]["Idempotency-Key"]
    assert second["body"]["detection_id"] == first["body"]["detection_id"]
    assert after.destination.alerts() == ALL == [item["detection_id"]
                                                 for item in first["body"]["alerts"]]
    assert after.deliverer.flush(force=True) == [] and after.waiting() == 0


def test_a_digest_that_was_recorded_before_the_kill_is_not_sent_again(tmp_path, restart):
    killed(tmp_path, "recorded")
    assert len(accepted(tmp_path)) == 1
    after = restart([sink("one", digest_seconds=WINDOW)])
    assert after.waiting() == 0
    after.clock[0] = T0 + 10 * WINDOW
    assert after.deliverer.flush(force=True) == [] and after.destination.requests == []
    assert after.statuses() == ["delivered", "queued", "queued", "queued"]


def test_a_destination_that_fails_after_the_restart_is_recorded_as_before(tmp_path, restart):
    """The retry rules are what they were: the digest fails once its attempts are used
    up, the failure is a record, and nothing is sent over and over."""
    killed(tmp_path, "hold")
    after = restart([sink("one", digest_seconds=WINDOW, max_retries=1)], 500, 500, 500)
    after.clock[0] = T0 + WINDOW + 1
    records = after.deliverer.flush()
    assert [record["status"] for record in records] == ["failed"]
    assert len(records[0]["attempts"]) == 2 and len(after.destination.requests) == 2
    assert after.deliverer.flush(force=True) == [] and after.waiting() == 0
    assert len(after.destination.requests) == 2


# -- what waits elsewhere than in a digest -----------------------------------------------


def test_alerts_the_worker_never_got_to_are_delivered_after_the_kill(tmp_path, restart):
    killed(tmp_path, "queued")
    assert accepted(tmp_path) == []
    after = restart([sink("one")])
    assert after.waiting("queued") == 3
    records = after.deliverer.drain()
    assert [record["status"] for record in records] == ["delivered"] * 3
    assert [after.destination.alerts(number) for number in range(3)] == [[one] for one in ALL]
    assert sorted(record["alert_id"] for record in records) == ["alert_0", "alert_1", "alert_2"]
    assert after.deliverer.drain() == [] and after.waiting() == 0
    again = restart([sink("one")])
    assert again.deliverer.drain() == [] and again.destination.requests == []


def test_the_rule_of_a_waiting_alert_still_chooses_its_destination(tmp_path, restart):
    killed(tmp_path, "queued-rule")
    after = restart([sink("one"), sink("two")])
    assert after.waiting("queued") == 3
    records = after.deliverer.drain()
    assert [record["status"] for record in records] == ["delivered"] * 3
    assert [request["url"] for request in after.destination.requests] == [
        "https://hooks.example.test/two"] * 3
    assert after.waiting() == 0


def test_a_kill_between_two_destinations_sends_neither_twice_without_need(tmp_path, restart):
    """Two alerts, a direct destination and one with a digest. The first alert reached
    both. The kill came while the second was sent to the direct one."""
    killed(tmp_path, "between-sinks")
    before = accepted(tmp_path)
    assert [line["body"]["detection_id"] for line in before] == ["det_0000", "det_0001"]
    sinks = [sink("one"), sink("two", digest_seconds=WINDOW)]
    after = restart(sinks)
    after.deliverer.drain()
    # The first alert has its records and is not sent again. The second has none for
    # the direct destination, which may or may not have it: it is sent, with its key.
    again, = after.destination.requests
    assert again["body"]["detection_id"] == "det_0001"
    assert again["headers"]["Idempotency-Key"] == before[1]["headers"]["Idempotency-Key"]
    after.clock[0] = T0 + WINDOW + 1
    after.deliverer.flush()
    assert after.destination.requests[1]["url"] == "https://hooks.example.test/two"
    assert after.destination.alerts(1) == ["det_0000", "det_0001"]
    assert after.waiting() == 0
    by_alert = {}
    for record in after.detections.list_deliveries():
        by_alert.setdefault(record["detection_id"], []).append(
            (record["sink_name"], record["status"]))
    assert sorted(by_alert["det_0000"]) == [("one", "delivered"), ("two", "queued")]
    assert sorted(by_alert["det_0001"]) == [("one", "delivered"), ("two", "queued")]


def test_a_rate_limit_summary_survives_the_kill(tmp_path, restart):
    killed(tmp_path, "summary")
    assert len(accepted(tmp_path)) == 1              # the one the limit let through
    after = restart([sink("one", rate_limit_per_minute=1)])
    assert after.waiting("summary") == 2
    assert after.deliverer.flush() == []             # its minute is not over
    after.clock[0] = T0 + 61
    after.deliverer.flush()
    summary, = after.destination.requests
    assert summary["body"]["rate_limit_summary"] is True
    assert summary["body"]["suppressed_count"] == 2
    assert after.destination.alerts() == ["det_0001", "det_0002"]
    assert after.deliverer.flush(force=True) == [] and after.waiting() == 0


# -- the same journal without a kill -----------------------------------------------------


def test_a_stop_with_no_time_left_leaves_the_digest_for_the_next_start(tmp_path, restart):
    first = restart([sink("one", digest_seconds=WINDOW)])
    first.deliverer.start()
    for number in range(2):
        assert first.deliverer.submit({"detection_id": "det_%04d" % number, "severity": "low",
                                       "rule_id": "rule-one", "title": "Rule one matched",
                                       "_time": "2026-12-20T10:00:10.000Z"}, None, None)
    deadline = time.monotonic() + 20
    while first.statuses() != ["queued", "queued"] and time.monotonic() < deadline:
        time.sleep(0.02)
    first.deliverer.stop(timeout=0)
    time.sleep(0.2)
    if first.destination.requests:                   # the worker was quicker than the stop
        return
    assert first.deliverer.dropped == 0 and first.deliverer.waiting == 2
    assert "failed" not in first.statuses()
    after = restart([sink("one", digest_seconds=WINDOW)])
    after.clock[0] = T0 + 10 + WINDOW + 1
    after.deliverer.flush()
    assert after.destination.alerts() == ["det_0000", "det_0001"]
    assert first.destination.requests == [] and after.waiting() == 0


def test_alerts_held_for_a_sink_that_was_removed_are_recorded_not_kept_for_ever(tmp_path,
                                                                               restart):
    killed(tmp_path, "hold")
    after = restart([sink("another")])               # "one" was deleted while nothing ran
    after.clock[0] = T0 + WINDOW + 1
    after.deliverer.flush()
    assert after.destination.requests == [] and after.waiting() == 0
    lost = [record for record in after.detections.list_deliveries()
            if record["status"] == "failed"]
    assert sorted(record["detection_id"] for record in lost) == ALL
    assert {record["reason"] for record in lost} == {"unknown_sink"}
    assert sorted(record["alert_id"] for record in lost) == ["alert_0", "alert_1", "alert_2"]


def test_a_journal_that_cannot_be_written_sends_the_alert_instead_of_holding_it(tmp_path,
                                                                               restart):
    """Held in memory only, a kill would lose it. It goes out at once, on its own."""
    after = restart([sink("one", digest_seconds=WINDOW)])

    def broken(*args, **kwargs):
        raise OSError("the disk is full")

    after.deliverer._options()["state"].journal.hold = broken
    alert = {"detection_id": "det_0009", "rule_id": "rule-one", "severity": "low",
             "title": "Rule one matched", "_time": "2026-12-20T10:00:10.000Z"}
    assert after.deliverer.submit(alert, None, "alert_9")
    assert [record["status"] for record in after.deliverer.drain()] == ["delivered"]
    assert after.destination.alerts() == ["det_0009"]
