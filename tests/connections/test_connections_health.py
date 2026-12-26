"""Health, quiet-source detection and the system detections that follow from them."""

from connections_conftest import NOW, Detect
from trailgrep.connections import health
from trailgrep.sysindex.service import SysIndexService

HOUR = 3600
DAY = 24 * HOUR
MONDAY = NOW - 13 * DAY - 12 * HOUR      # 2026-12-07T00:00:00Z
PUSH = {"source_type": "custom:json", "method": "push", "name": "App logs"}
PULL = {"source_type": "okta:system", "method": "pull", "name": "Okta", "skip_checks": True,
        "config": {"domain": "example.okta.com", "api_token": "old-token-0001"}}
QUIET, AUTH, EXPIRING = (health.QUIET, health.AUTH_FAILED, health.CREDENTIAL_EXPIRING)


def arrive(svc, connection_id, when, events=1):
    """What the runner records when a run brought events at `when`."""
    svc.state.add_hour(connection_id, when, events=events, bytes=400 * events, arrivals=1)

    def change(state):
        state.setdefault("first_arrival_at", when)
        state["last_arrival_at"] = when
        state["last_event_time"] = when - 20
        state["events_total"] = state.get("events_total", 0) + events
    svc.state.mutate(connection_id, change)


def office_hours(when):
    """Monday to Friday, 08:00 to 18:00 UTC."""
    weekday = int((when - MONDAY) // DAY) % 7
    return weekday < 5 and 8 <= int(when % DAY) // HOUR < 18


def walk(svc, clock, connection_id, start, end, sends=office_hours):
    """Move the clock from `start` to `end` in ten-minute steps. The source sends an
    event at every step for which `sends` is true; health is checked on the hour.
    Returns ({time: status}, [(time, rule, change)])."""
    statuses, changes = {}, []
    when = start
    while when < end:
        clock.now = when
        if sends(when):
            arrive(svc, connection_id, when)
        if when % HOUR == 0:
            for change in svc.check_health(when):
                changes.append((when, change["rule_id"], change["change"]))
            statuses[when] = svc.health(connection_id)["status"]
        when += 600
    clock.now = end
    return statuses, changes


def at(day, hour, minute=0):
    return MONDAY + day * DAY + hour * HOUR + minute * 60


def test_two_weeks_of_office_hours_teach_nights_and_weekends(app, api, svc, clock):
    clock.now = MONDAY
    detect = app.services["detect"] = Detect()
    made = api("POST", "/v1/connections", PUSH).json_body()
    statuses, changes = walk(svc, clock, made["id"], MONDAY, MONDAY + 14 * DAY)

    assert statuses[at(0, 7)] == "waiting" and statuses[at(0, 8)] == "healthy"
    # Nights are never called quiet: the first has nothing to compare with, the later
    # ones look like the night before.
    for day in range(0, 5):
        for hour in (19, 23):
            assert statuses[at(day, hour)] == "healthy", (day, hour)
        assert statuses[at(day + 1, 7)] == "healthy", day
    # The first weekend is not known yet. It is called quiet once, an hour after the
    # usual start, and that ends with the first event on Monday.
    assert statuses[at(5, 8)] == "healthy" and statuses[at(5, 9)] == "quiet"
    assert statuses[at(6, 12)] == "quiet" and statuses[at(7, 7)] == "quiet"
    assert statuses[at(7, 8)] == "healthy"
    assert changes == [(at(5, 9), QUIET, "raised"), (at(7, 8), QUIET, "cleared")]
    # From the second week on the weekly cycle is known: nights and the weekend pass.
    assert [when for when, status in sorted(statuses.items())
            if when >= at(7, 8) and status != "healthy"] == []
    assert len(detect.raised) == 1 and len(detect.cleared) == 1

    found = api("GET", "/v1/connections/%s/health" % made["id"]).json_body()
    assert found["status"] == "healthy" and found["reason"] == "Events arriving as expected"
    assert found["expected_cadence_source"] == "learned"
    assert found["expected_cadence_seconds"] == 600
    assert found["silence_seconds"] == 54 * HOUR + 600      # since Friday 17:50
    assert found["quiet_after_seconds"] > found["silence_seconds"]
    assert found["detections"] == []


def test_a_source_that_stops_is_reported_once_and_cleared_on_recovery(app, api, svc, clock):
    clock.now = MONDAY
    detect = app.services["detect"] = Detect()
    made = api("POST", "/v1/connections", PUSH).json_body()
    cid, token = made["id"], made["receiver"]["token"]
    walk(svc, clock, cid, MONDAY, MONDAY + 14 * DAY)
    detect.raised[:], detect.cleared[:] = [], []

    # The third Monday: events from 08:00, the last one at 09:50, then nothing.
    walk(svc, clock, cid, at(14, 0), at(14, 11), sends=lambda when: at(14, 8) <= when < at(14, 10))
    assert svc.health(cid)["status"] == "healthy"            # 70 minutes of silence
    assert svc.check_health(at(14, 11)) == [] and detect.raised == []
    clock.now = at(14, 11, 10)
    raised = svc.check_health(clock.now)
    assert [(item["rule_id"], item["change"], item["delivered_to"]) for item in raised] == [
        (QUIET, "raised", "detect")]
    detection = detect.raised[0]
    assert detection["rule_id"] == "system.source.quiet" and detection["severity"] == "medium"
    assert detection["group"] == {"connection_id": cid} and detection["status"] == "active"
    assert detection["title"] == ("App logs: No events for 1 hour 20 minutes; this source "
                                  "usually sends one every 10 minutes")
    found = api("GET", "/v1/connections/%s/health" % cid).json_body()
    assert found["status"] == "quiet" and found["quiet_after_seconds"] == 75 * 60
    assert found["detections"] == [{"rule_id": QUIET, "since": "2026-12-21T11:10:00Z",
                                    "detection_id": detection["detection_id"]}]
    listed = api("GET", "/v1/connections").json_body()["items"][0]
    assert listed["health"]["status"] == "quiet"

    # One detection per episode, however long it lasts and whoever looks.
    for hour in (12, 13, 19, 31):
        clock.now = at(14, hour)
        assert svc.tick(clock.now)["detections"] == 0
        assert svc.health(cid)["status"] == "quiet"
    assert len(detect.raised) == 1 and detect.cleared == []

    # The next event ends the episode.
    sent = api("POST", "/v1/collect/http/%s" % made["receiver"]["id"], {"message": "back"},
               headers={"Authorization": "Bearer " + token})
    assert sent.status == 200
    clock.advance(60)
    assert svc.tick(clock.now)["detections"] == 1
    assert detect.cleared == [(QUIET, {"connection_id": cid})] and len(detect.raised) == 1
    found = api("GET", "/v1/connections/%s/health" % cid).json_body()
    assert found["status"] == "healthy" and found["detections"] == []
    assert found["last_arrival_at"] == "2026-12-22T07:01:00Z"


def test_an_override_replaces_the_learned_cadence(api, svc, clock):
    made = api("POST", "/v1/connections", dict(PUSH, expected_cadence="30m")).json_body()
    url = "/v1/connections/%s" % made["id"]
    arrive(svc, made["id"], clock.now)
    clock.advance(29 * 60)
    found = api("GET", url + "/health").json_body()
    assert found["status"] == "healthy" and found["expected_cadence_source"] == "override"
    assert found["quiet_after_seconds"] == 1800 and found["expected_cadence"] == "30m"
    clock.advance(2 * 60)
    found = api("GET", url + "/health").json_body()
    assert found["status"] == "quiet"
    assert found["reason"] == ("No events for 31 minutes; this source usually sends one "
                               "every 30 minutes")
    assert api("PUT", url, {"expected_cadence": "2h"}).json_body()["health"][
        "status"] == "healthy"
    # Without the override a source on its first day is still being learned.
    api("PUT", url, {"expected_cadence": None})
    found = api("GET", url + "/health").json_body()
    assert found["status"] == "healthy" and found["expected_cadence_source"] == "learning"
    assert found["quiet_after_seconds"] is None


def _rows(start, end, sends, per_hour=1):
    return [{"hour": hour, "arrivals": per_hour}
            for hour in range(int(start // HOUR), int(end // HOUR)) if sends(hour * HOUR)]


def test_the_learned_rule_for_other_rhythms():
    start = MONDAY
    # A daily export at 02:00: quiet when a day and the margin have gone by.
    now = start + 10 * DAY + 5 * HOUR
    daily = _rows(start, now, lambda when: int(when % DAY) // HOUR == 2)
    rule = health.quiet_rule(None, daily, start + 2 * HOUR, now)
    assert rule == {"source": "learned", "cadence_seconds": 24 * HOUR,
                    "quiet_after_seconds": 30 * HOUR}
    # A weekly report: nothing is expected for seven days.
    now = start + 24 * DAY
    weekly = _rows(start, now, lambda when: int((when - start) // HOUR) % 168 == 0)
    rule = health.quiet_rule(None, weekly, start, now)
    assert rule["cadence_seconds"] == 7 * DAY and rule["quiet_after_seconds"] == 7 * DAY + 6 * HOUR
    # A steady source that had an outage at this hour last week: with three earlier
    # weeks to compare, the odd one does not make this hour look normally silent.
    now = start + 27 * DAY + 12 * HOUR
    outage = (now - 7 * DAY - 6 * HOUR, now - 7 * DAY + 2 * HOUR)
    steady = _rows(start, now, lambda when: not outage[0] <= when < outage[1], per_hour=6)
    rule = health.quiet_rule(None, steady, start, now)
    assert rule["cadence_seconds"] == 600 and rule["quiet_after_seconds"] == 75 * 60
    # Fewer than two arrivals, or no earlier cycle: still learning, never quiet.
    assert health.quiet_rule(None, [], None, now)["source"] == "learning"
    one = [{"hour": int(now // HOUR) - 2, "arrivals": 4}]
    assert health.quiet_rule(None, one, now - 2 * HOUR, now)["quiet_after_seconds"] is None
    assert health.quiet_rule("45m", one, now - 2 * HOUR, now)["quiet_after_seconds"] == 2700
    assert health.parse_cadence("soon") is None and health.parse_cadence("0m") is None
    assert health.human_duration(13200) == "3 hours 40 minutes"
    assert health.human_duration(1) == "1 second" and health.human_duration(90000) == "1 day 1 hour"


def test_rejected_credentials_raise_one_detection_until_rotated(app, api, svc, transport, clock):
    detect = app.services["detect"] = Detect()
    made = api("POST", "/v1/connections", PULL).json_body()
    for wait in (10, 10):
        transport.add(401, {"errorCode": "E0000011", "errorSummary": "Invalid token provided"})
        svc.tick(clock.advance(wait))
    assert svc.check_health() == []                # two failures are not an episode yet
    for wait in (20, 40, 80):
        transport.add(401, {"errorCode": "E0000011", "errorSummary": "Invalid token provided"})
        svc.tick(clock.advance(wait))
        svc.check_health()
    assert [item["rule_id"] for item in detect.raised] == [AUTH]
    detection = detect.raised[0]
    assert detection["severity"] == "high" and "rejected 3 times in a row" in detection["title"]
    found = api("GET", "/v1/connections/%s/health" % made["id"]).json_body()
    assert found["status"] == "failing" and found["errors"]["auth_failures"] == 5
    assert found["errors"]["last_error"]["kind"] == "auth" and found["api_errors_24h"] == 5
    assert "rejected 5 times in a row" in found["reason"]

    # Pausing ends the episode at once: a paused connection is not failing. Resuming
    # with the same bad credentials starts a new one.
    api("POST", "/v1/connections/%s/pause" % made["id"])
    assert detect.cleared == [(AUTH, {"connection_id": made["id"]})]
    assert svc.check_health() == []
    api("POST", "/v1/connections/%s/resume" % made["id"])
    assert len(detect.raised) == 2 and svc.check_health() == []

    # New credentials that pass the check clear it at once.
    transport.add(200, [])
    rotated = api("POST", "/v1/connections/%s/rotate" % made["id"],
                  {"config": {"api_token": "new-token-0002"}})
    assert rotated.status == 200 and rotated.json_body()["health"]["status"] == "waiting"
    assert detect.cleared == [(AUTH, {"connection_id": made["id"]})] * 2
    assert len(detect.raised) == 2 and svc.check_health() == []


def test_a_credential_about_to_expire_is_reported_through_sysindex(app, api, svc, transport,
                                                                   clock):
    # The detect service has no entry point for system detections, so they are written
    # to the detections index.
    sysindex = app.services["sysindex"] = SysIndexService(app.store, app.engine, now=clock)
    made = api("POST", "/v1/connections",
               dict(PULL, credential_expires_at="2027-01-09T12:00:00Z")).json_body()
    url = "/v1/connections/%s" % made["id"]
    assert svc.check_health() == []                # twenty days left
    assert api("GET", url + "/health").json_body()["credential"] == {
        "expires_at": "2027-01-09T12:00:00Z", "days_left": 20, "expiring": False}

    clock.advance(6 * DAY + HOUR)
    changes = svc.check_health()
    assert [(item["rule_id"], item["change"], item["delivered_to"]) for item in changes] == [
        (EXPIRING, "raised", "sysindex")]
    assert svc.check_health() == []
    found = api("GET", url + "/health").json_body()
    assert found["credential"]["days_left"] == 13 and found["credential"]["expiring"] is True
    assert found["warnings"] == ["The credential expires in 13 days 23 hours (on "
                                 "2027-01-09T12:00:00Z). Rotate it before then."]
    assert found["status"] == "waiting"            # a warning, not a failure

    clock.advance(14 * DAY)
    assert "expired on 2027-01-09" in api("GET", url + "/health").json_body()["warnings"][0]
    assert svc.check_health() == []                # still the same episode

    transport.add(200, [])
    api("POST", url + "/rotate", {"config": {"api_token": "new-token-0002"},
                                  "credential_expires_at": "2027-12-31T00:00:00Z"})
    assert api("GET", url + "/health").json_body()["warnings"] == []
    sysindex.flush()
    written = app.engine.events("detections")
    assert [(event["rule_id"], event["status"], event["severity"]) for event in written] == [
        (EXPIRING, "active", "low"), (EXPIRING, "resolved", "info")]
    assert written[0]["group"] == {"connection_id": made["id"]}
    assert "Okta: The credential expires in 13 days 23 hours" in written[0]["title"]
    assert written[1]["title"].startswith("Okta: recovered.")


def test_a_detection_nobody_took_is_offered_again(app, api, svc, clock):
    made = api("POST", "/v1/connections", dict(PUSH, expected_cadence="30m")).json_body()
    arrive(svc, made["id"], clock.now)
    clock.advance(HOUR)
    first = svc.check_health()                     # no detect service, no sysindex
    assert [(item["change"], item["delivered_to"]) for item in first] == [("raised", None)]

    class Broken(Detect):
        def raise_system(self, detection):
            raise RuntimeError("alert store is locked")
    app.services["detect"] = Broken()
    clock.advance(60)
    assert svc.check_health() == []
    assert any("could not be recorded: RuntimeError" in line for line in app.logs)

    detect = app.services["detect"] = Detect()
    clock.advance(60)
    assert svc.check_health() == []                # delivered late, not raised again
    assert len(detect.raised) == 1
    assert detect.raised[0]["window_start"] == "2026-12-20T13:00:00Z"
    clock.advance(60)
    svc.check_health()
    assert len(detect.raised) == 1

    # Deleting the connection closes what is open.
    api("DELETE", "/v1/connections/%s" % made["id"], {"name": "App logs"})
    assert detect.cleared == [(QUIET, {"connection_id": made["id"]})]


def test_health_reports_volume_lag_and_errors(api, svc, clock):
    made = api("POST", "/v1/connections", PUSH).json_body()
    cid = made["id"]
    for hours_ago, events, size, lags in ((30, 50, 20000, [5.0]), (3, 100, 40000, [2.0, 4.0]),
                                          (0, 10, 4000, [1.0, 3.0, 30.0])):
        when = clock.now - hours_ago * HOUR
        svc.state.add_hour(cid, when, events=events, bytes=size, arrivals=1)
        svc.state.add_delay(cid, when, lags, events, "received")
        svc.state.update(cid, last_arrival_at=when, last_event_time=when - 2,
                         events_total=160, bytes_total=64000)
    svc.state.update(cid, first_arrival_at=clock.now - 30 * HOUR, rejected_total=4)
    svc.state.add_hour(cid, clock.now - 2 * HOUR, bad_records=7, api_errors=2, throttled=1)
    found = api("GET", "/v1/connections/%s/health" % cid).json_body()
    assert found["status"] == "healthy" and found["waiting_for_first_event"] is False
    assert (found["events_1h"], found["events_24h"], found["events_7d"]) == (10, 110, 160)
    assert found["bytes_24h"] == 44000 and found["gb_7d"] == 0.000064
    assert (found["lag_p50_seconds"], found["lag_p95_seconds"]) == (3.0, 30.0)
    assert (found["bad_records_24h"], found["api_errors_24h"], found["throttled_24h"]) == (
        7, 2, 1)
    assert found["rejected_events"] == 4 and found["events_total"] == 160
    assert found["lag"] == {"p50_seconds": 3.0, "p95_seconds": 30.0}
    assert found["quiet_for_seconds"] == found["silence_seconds"] == 0
    assert found["api"] is None and found["queue_depth"] is None    # a push connection
    assert found["last_event_at"] == "2026-12-20T11:59:58Z"
    hourly = found["hourly"]
    assert len(hourly) == 7 * 24 and hourly[-1] == {
        "hour": "2026-12-20T12:00:00Z", "t": "2026-12-20T12:00:00Z",
        "events": 10, "bytes": 4000, "gb": 0.000004,
        "bad_records": 0, "api_errors": 0, "throttled": 0}
    assert hourly[-3]["bad_records"] == 7 and hourly[-4]["events"] == 100
    assert sum(1 for item in hourly if item["events"]) == 3

    assert found["delay"] == {
        "p50": 3.0, "p95": 30.0, "measured_events": 10, "window": "15m",
        "window_start": "2026-12-20T12:00:00Z", "basis": "received",
        "expected_seconds": 900.0, "sustained": False}

    # Old events say nothing: lag samples of the hourly history are not a delay.
    svc.state.add_hour(cid, clock.now, lags=[7200.0] * 40)
    assert api("GET", "/v1/connections/%s/health" % cid).json_body()["status"] == "healthy"
    # One window that was indexed two hours late is not an alarm either ...
    svc.state.add_delay(cid, clock.now - 900, [7200.0] * 40, 40, "received")
    assert api("GET", "/v1/connections/%s/health" % cid).json_body()["status"] == "healthy"
    # ... two in a row are: delayed, with the delay in words.
    svc.state.add_delay(cid, clock.now, [7200.0] * 400, 400, "received")
    late = api("GET", "/v1/connections/%s/health" % cid).json_body()
    assert late["status"] == "delayed" and late["delay"]["sustained"] is True
    assert late["reason"] == (
        "New data is indexed about 2 hours after it became available (95th percentile of "
        "the newest 15 minutes with data, and of the 15 minutes measured before them). "
        "Up to 15 minutes is normal for this source.")

    rows = svc.health_all()
    assert rows == svc.health_summaries() and rows[0]["connection_id"] == cid
    assert rows[0]["status"] == "delayed" and rows[0]["name"] == "App logs"
