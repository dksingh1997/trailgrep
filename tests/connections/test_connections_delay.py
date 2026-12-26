"""Delay is how long after data became available it was indexed, for live-tailed data
only. Old events, a backfill, a replay of old files or the first read of what was
already there never make a source look late."""

import json
import os
import time

from connections_conftest import trail_records, write_trail

from trailgrep.connections import delay
from trailgrep.connections.state import DELAY_WINDOW

from test_connections_pull import DRAFT as OKTA, okta_event

PUSH = {"source_type": "custom:json", "method": "push", "name": "App logs"}
WINDOW = DELAY_WINDOW


def health_of(api, connection_id):
    return api("GET", "/v1/connections/%s/health" % connection_id).json_body()


def old(key_path, seconds):
    """Make a file look as if it was written `seconds` ago."""
    then = time.time() - seconds
    os.utime(key_path, (then, then))


def test_a_backfill_and_the_first_read_of_old_files_are_not_a_delay(
        app, api, svc, clock, bucket, trail_draft):
    # A file of events that are hours old, written two hours before the connection.
    first = write_trail(bucket, "20261220T0900Z_a", trail_records(3, start_minute=1))
    old(os.path.join(str(bucket), first), 2 * 3600)
    made = api("POST", "/v1/connections", dict(trail_draft, name="Trail")).json_body()
    cid = made["id"]
    svc.tick(clock.advance(10))                       # the newest existing file is read
    assert len(app.engine.events(made["index"])) == 3
    found = health_of(api, cid)
    assert found["delay"] is None and found["lag_p95_seconds"] is None
    assert found["status"] == "healthy"

    # A backfill of a file that is a day old: still nothing measured.
    second = write_trail(bucket, "20261219T0900Z_b", trail_records(4, start_minute=2))
    old(os.path.join(str(bucket), second), 26 * 3600)
    api("POST", "/v1/backfills", {"connection_id": cid, "last": "7d"})
    svc.tick(clock.advance(10))
    assert len(app.engine.events(made["index"])) == 7
    found = health_of(api, cid)
    assert found["delay"] is None and found["status"] == "healthy"
    assert svc.delays() == [{
        "connection_id": cid, "name": "Trail", "source_type": "aws:cloudtrail",
        "method": "s3", "paused": False, "delayed": False, "delay": None}]

    # A file that arrives now, full of old events (a replay), is on time: what counts
    # is when the file was written.
    write_trail(bucket, "20261220T1200Z_c", trail_records(5, start_minute=3))
    svc.tick(clock.advance(60))
    assert len(app.engine.events(made["index"])) == 12
    found = health_of(api, cid)
    assert found["status"] == "healthy" and found["reason"] == "Events arriving as expected"
    assert found["delay"]["basis"] == "object_modified"
    assert found["delay"]["measured_events"] == 5 and found["delay"]["window"] == "15m"
    assert 0 <= found["delay"]["p50"] <= found["delay"]["p95"] < 60
    assert found["delay"]["sustained"] is False and found["delay"]["expected_seconds"] == 900.0
    row = svc.delays()[0]
    assert row["delay"] == found["delay"] and row["delayed"] is False
    # The connection view carries the same figure.
    assert api("GET", "/v1/connections/%s" % cid).json_body()["health"]["delay"] == found["delay"]


def test_a_file_that_waited_is_late_only_when_it_lasts(app, api, svc, clock, bucket,
                                                       trail_draft):
    made = api("POST", "/v1/connections", dict(trail_draft, name="Trail",
                                               start="now")).json_body()
    cid = made["id"]
    # The connection was created a day ago, so the files below arrived after it.
    svc.state.update(cid, live_since=time.time() - 86400)

    def late_file(name, minute):
        key = write_trail(bucket, name, trail_records(2, start_minute=minute))
        old(os.path.join(str(bucket), key), 2 * 3600)       # written two hours ago

    late_file("20261220T1201Z_a", 1)
    svc.tick(clock.advance(60))
    found = health_of(api, cid)
    assert 7190 < found["delay"]["p95"] < 7300 and found["delay"]["sustained"] is False
    assert found["status"] == "healthy"                       # one late window: no alarm

    late_file("20261220T1217Z_b", 2)
    # (A listing that is this far behind: without this the file would count as seen.)
    svc.state.update(cid, list_floor=None)
    svc.tick(clock.advance(WINDOW))                           # the next window, late again
    found = health_of(api, cid)
    assert found["delay"]["sustained"] is True and found["status"] == "delayed"
    assert found["reason"].startswith("New data is indexed about 2 hours after it became "
                                      "available")
    assert svc.delays()[0]["delayed"] is True

    # A paused connection is never reported as delayed, and a window on time ends it.
    api("POST", "/v1/connections/%s/pause" % cid, {})
    assert svc.delays()[0]["delayed"] is False and svc.delays()[0]["paused"] is True
    api("POST", "/v1/connections/%s/resume" % cid, {})
    write_trail(bucket, "20261220T1233Z_c", trail_records(2, start_minute=3))
    svc.tick(clock.advance(WINDOW))
    found = health_of(api, cid)
    assert found["delay"]["sustained"] is False and found["status"] == "healthy"


def test_pushed_events_are_measured_from_when_they_were_received(app, api, svc, clock):
    made = api("POST", "/v1/connections", PUSH).json_body()
    path = "/v1/collect/http/%s" % made["receiver"]["id"]
    lines = "\n".join(json.dumps({"timestamp": "2026-12-20T07:00:0%dZ" % n, "n": n})
                      for n in range(3))                       # five hours old
    sent = api("POST", path, body=lines.encode("utf-8"),
               headers={"Authorization": "Bearer %s" % made["receiver"]["token"]})
    assert sent.status == 200, sent.json_body()
    svc.tick(clock.advance(10))
    found = health_of(api, made["id"])
    assert found["events_24h"] == 3 and found["status"] == "healthy"
    assert found["delay"]["basis"] == "received" and found["delay"]["measured_events"] == 3
    assert found["delay"]["p95"] < 60


def test_polled_events_are_measured_less_the_vendors_own_delay(app, api, svc, transport,
                                                              clock):
    transport.add(200, [okta_event(1, 50)])                    # the checks of create
    made = api("POST", "/v1/connections", OKTA).json_body()
    cid = made["id"]
    # The first poll looks back: an event from before the connection is history.
    transport.add(200, [okta_event(1, 10), okta_event(2, 20)])
    svc.tick(clock.advance(10))
    assert len(app.engine.events(made["index"])) == 2
    assert health_of(api, cid)["delay"] is None

    def event_at(number, epoch):
        event = okta_event(number, 0)
        event["published"] = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(epoch))
        return event

    # An event that happened a minute ago is on time: the vendor needs that long.
    transport.add(200, [event_at(3, clock.now)])
    svc.tick(clock.advance(60))
    found = health_of(api, cid)
    assert found["delay"]["basis"] == "event_time" and found["delay"]["p95"] == 0.0
    assert found["delay"]["measured_events"] == 1 and found["status"] == "healthy"

    # Events that reach Trailgrep an hour after the vendor had them, twice in a row.
    transport.quiet()
    svc.tick(clock.advance(2 * 3600))
    for number in (4, 5):
        transport.add(200, [event_at(number, clock.now - 3600)])
        svc.tick(clock.advance(WINDOW))
    found = health_of(api, cid)
    assert found["status"] == "delayed" and found["delay"]["sustained"] is True
    assert 4000 < found["delay"]["p95"] < 4300              # an hour and the wait, less 5 min


def test_the_figure_and_what_counts_as_sustained():
    now = 1797768000.0
    window = int(now // WINDOW)

    def row(index, value, events=10):
        return {"window": index, "events": events, "basis": "received",
                "samples": [value] * 20}

    assert delay.figure([], now, 900.0) is None
    assert delay.figure([row(window - 200, 5000.0)], now, 900.0) is None     # two days old
    one = delay.figure([row(window, 5000.0)], now, 900.0)
    assert one["sustained"] is False and one["p95"] == 5000.0
    both = delay.figure([row(window - 1, 5000.0), row(window, 5000.0)], now, 900.0)
    assert both["sustained"] is True
    # The newest window decides: back on time, or the earlier one was fine.
    assert delay.figure([row(window - 1, 5000.0), row(window, 20.0)], now, 900.0)[
        "sustained"] is False
    assert delay.figure([row(window - 1, 20.0), row(window, 5000.0)], now, 900.0)[
        "sustained"] is False
    # Two late windows that are hours apart are not one lasting delay.
    assert delay.figure([row(window - 20, 5000.0), row(window, 5000.0)], now, 900.0)[
        "sustained"] is False
    # A source that delivers hourly and is late every time is.
    assert delay.figure([row(window - 4, 5000.0), row(window, 5000.0)], now, 900.0)[
        "sustained"] is True
    # What is normal for the source is not late.
    assert delay.figure([row(window - 1, 5000.0), row(window, 5000.0)], now,
                        delay.expected_seconds("snowflake:access", "pull"))[
        "sustained"] is False


def test_expected_delay_and_the_vendors_publish_time():
    assert delay.expected_seconds("aws:cloudtrail", "s3") == 900.0
    assert delay.expected_seconds("okta:system", "pull") == 900.0
    assert delay.expected_seconds("snowflake:access", "pull") == 3 * 3600.0
    assert delay.published_reader("okta:system") is None
    read = delay.published_reader("sophos:events")
    assert read({"when": "2026-12-20T11:00:00Z", "created_at": "2026-12-20T11:58:00Z"}) == \
        1797767880.0
    assert read({"when": "2026-12-20T11:00:00Z"}) is None

    now = 1797768000.0
    # With a publish time the event's own age does not count; without one it does,
    # less the vendor's normal delay. Data from before the connection is left out.
    samples, basis, looked_at = delay.pull_samples(
        [(now - 7200, now - 30), (now - 7200, now - 90000)], now, "sophos:events",
        now - 86400)
    assert (samples, basis, looked_at) == ([30.0], "vendor_publish", 2)
    samples, basis, looked_at = delay.pull_samples(
        [(now - 1000, None), (now - 100, None), (None, None)], now, "okta:system", None)
    assert (samples, basis, looked_at) == ([700.0, 0.0], "event_time", 3)
