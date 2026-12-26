"""A connection that delivers wrong data is `warning`, not `healthy`: events without a
readable time, events that could not be normalized, JSON wrapped as text, and files
that were given up on. Each with the case just below its threshold."""

import copy
import json
import os

from connections_conftest import trail_records, write_trail
from trailgrep.connections import quality
from trailgrep.health.checks import check_sources
from trailgrep.sources import get_source

HOUR = 3600
GITHUB = get_source("github:audit").samples[0]
SECRET = "hunter2-secret-value"
LONG_NAME = "session_token_0123456789abcdef0123"


def connect(api, source_type, **more):
    """A push connection: `(connection, send)`. `send(events)` posts them as NDJSON."""
    body = dict({"source_type": source_type, "method": "push", "name": "Pushed"}, **more)
    created = api("POST", "/v1/connections", body)
    assert created.status == 201, created.json_body()
    made = created.json_body()
    path = "/v1/collect/http/%s" % made["receiver"]["id"]
    headers = {"Authorization": "Bearer %s" % made["receiver"]["token"]}

    def send(events):
        data = "\n".join(json.dumps(event) for event in events).encode("utf-8")
        sent = api("POST", path, body=data, headers=headers)
        assert sent.status == 200 and sent.json_body()["accepted"] == len(events)
    return made, send


def health(api, made):
    return api("GET", "/v1/connections/%s/health" % made["id"]).json_body()


def timed(number):
    return {"timestamp": "2026-12-20T12:00:%02dZ" % (number % 60), "user": "alice",
            "message": "request %d served" % number}


def untimed(number):
    """An event without a time, with things in it that no message may repeat."""
    return {"user": "bob", "message": "request %d served" % number, "password": SECRET,
            LONG_NAME: "x", "bob@example.com": 1}


def github(number):
    record = copy.deepcopy(GITHUB)
    record["_document_id"] = "doc-%d" % number
    return record


def kinds(found):
    return [item["kind"] for item in found["quality"]["problems"]]


# -- events without a readable time ---------------------------------------------------------


def test_time_fallbacks_above_five_percent_are_a_warning(app, api, svc, clock):
    made, send = connect(api, "custom:json")
    send([timed(number) for number in range(95)] + [untimed(number) for number in range(5)])
    svc.tick(clock.advance(10))

    # Five of a hundred is the threshold, not above it: healthy.
    found = health(api, made)
    assert found["status"] == "healthy" and found["reason"] == "Events arriving as expected"
    assert found["warnings"] == [] and found["quality"]["problems"] == []
    assert found["quality"] == {
        "checked_1h": 100, "time_fallbacks_1h": 5, "empty_ecs_1h": 0, "wrapped_json_1h": 0,
        "failed_objects_24h": 0, "problems": [], "share_threshold": 0.05, "min_events": 20}

    # One more makes it six of 101.
    send([untimed(100)])
    svc.tick(clock.advance(10))
    found = health(api, made)
    assert found["status"] == "warning"
    assert found["reason"].startswith(
        "6 of the 101 events read in the last hour (5.9%) have no time that could be read")
    # The newest example: field names, and only the plain ones.
    assert "The newest one has the fields message, password, user." in found["reason"]
    assert "extract_timestamp" in found["reason"]
    problem = found["quality"]["problems"][0]
    assert (problem["kind"], problem["count"], problem["of"], problem["window"]) == (
        "time_fallbacks", 6, 101, "1h")
    assert problem["share"] == round(6 / 101.0, 4) and problem["text"] == found["reason"]
    assert problem["example"] == {"at": "2026-12-20T12:00:20Z", "file": None,
                                  "fields": ["message", "password", "user"]}
    assert found["warnings"] == []          # the reason is not said twice
    # Nowhere a value, a whole event, or a field name that could itself be data.
    listed = api("GET", "/v1/connections").data().decode("utf-8")
    shown = api("GET", "/v1/connections/%s" % made["id"]).data().decode("utf-8")
    for text in (json.dumps(found), listed, shown):
        assert SECRET not in text and LONG_NAME not in text and "bob@example.com" not in text
        assert "request 100 served" not in text
    assert json.loads(shown)["health"]["status"] == "warning"
    assert json.loads(listed)["items"][0]["status"] == "warning"
    assert api("GET", "/v1/connections?status=warning").json_body()["total"] == 1
    assert api("GET", "/v1/connections?status=healthy").json_body()["total"] == 0

    # The events are indexed all the same, with the time of the event before them.
    assert len(app.engine.events("custom-json")) == 101

    # Two hours later the bad hour is out of the window.
    clock.advance(2 * HOUR)
    send([timed(number) for number in range(30)])
    svc.tick(clock.advance(10))
    assert health(api, made)["status"] == "healthy"


def test_fewer_than_twenty_events_are_not_judged(api, svc, clock):
    made, send = connect(api, "custom:json")
    send([untimed(number) for number in range(19)])
    svc.tick(clock.advance(10))
    found = health(api, made)
    assert found["status"] == "healthy" and found["quality"]["time_fallbacks_1h"] == 19
    send([untimed(19)])
    svc.tick(clock.advance(10))
    found = health(api, made)
    assert found["status"] == "warning"
    assert found["reason"].startswith("20 of the 20 events read in the last hour (100%)")


# -- events that could not be normalized ------------------------------------------------------


def stranger(number):
    """Not a GitHub audit record, with a time GitHub's reader finds."""
    return {"@timestamp": 1797768000000 + number, "level": "info", "service": "billing",
            "detail": SECRET}


def test_events_that_cannot_be_normalized_are_a_warning(app, api, svc, clock):
    made, send = connect(api, "github:audit")
    send([github(number) for number in range(95)] + [stranger(number) for number in range(5)])
    svc.tick(clock.advance(10))
    found = health(api, made)
    assert found["status"] == "healthy" and found["quality"]["empty_ecs_1h"] == 5

    send([stranger(5)])
    svc.tick(clock.advance(10))
    found = health(api, made)
    assert found["status"] == "warning" and kinds(found) == ["empty_ecs"]
    assert found["reason"].startswith(
        "6 of the 101 events read in the last hour (5.9%) could not be normalized: none of "
        "the fields that github:audit events have was found in them.")
    assert "The newest one has the fields @timestamp, detail, level, service." in found["reason"]
    assert SECRET not in json.dumps(found)
    # They were indexed, with nothing but what is true of every GitHub event.
    odd = [event for event in app.engine.events(made["index"]) if event.get("service")]
    assert len(odd) == 6 and odd[0]["ecs"] == {"event": {"provider": "github"}}


# -- JSON wrapped as text ---------------------------------------------------------------------


def wrapped(number):
    """A GitHub record the way a container log forwarder hands it on."""
    return {"log": json.dumps(github(number)) + "\n", "stream": "stdout",
            "time": "2026-12-20T12:00:00.000000000Z"}


def test_json_wrapped_as_text_is_a_warning(api, svc, clock):
    made, send = connect(api, "github:audit")
    send([github(number) for number in range(95)] + [wrapped(number) for number in range(5)])
    svc.tick(clock.advance(10))
    found = health(api, made)
    assert found["status"] == "healthy" and found["quality"]["wrapped_json_1h"] == 5

    send([wrapped(5)])
    svc.tick(clock.advance(10))
    found = health(api, made)
    assert found["status"] == "warning"
    # Counted as wrapped, not a second time as not normalized. The wrapper has no
    # time GitHub's reader knows, which is said as well, after the reason.
    assert kinds(found) == ["wrapped_json", "time_fallbacks"]
    assert found["quality"]["empty_ecs_1h"] == 0
    assert found["reason"].startswith(
        "6 of the 101 events read in the last hour (5.9%) carry their JSON document as "
        "text inside the field log")
    assert "parse_json_fields" in found["reason"]
    assert found["quality"]["problems"][0]["example"]["fields"] == ["log"]
    assert len(found["warnings"]) == 1 and "have no time that could be read" in found[
        "warnings"][0]
    assert "alice-example" not in json.dumps(found)       # nothing of the document itself


def test_a_step_that_parses_the_wrapped_field_ends_the_warning(api, svc, clock):
    made, send = connect(api, "custom:json")
    events = [{"timestamp": "2026-12-20T12:00:00Z",
               "log": json.dumps({"user": "alice", "action": "login", "n": number})}
              for number in range(30)]
    send(events)
    svc.tick(clock.advance(10))
    found = health(api, made)
    assert found["status"] == "warning" and kinds(found) == ["wrapped_json"]
    assert found["reason"].startswith("30 of the 30 events read in the last hour (100%)")

    changed = api("PUT", "/v1/connections/%s" % made["id"],
                  {"transforms": [{"type": "parse_json_fields", "fields": ["log"]}]})
    assert changed.status == 200, changed.json_body()
    clock.advance(2 * HOUR)
    send(events)
    svc.tick(clock.advance(10))
    found = health(api, made)
    assert found["status"] == "healthy" and found["quality"]["wrapped_json_1h"] == 0


# -- files that were given up on ----------------------------------------------------------------


def test_a_file_that_is_given_up_on_is_a_warning(app, api, svc, bucket, trail_draft, clock):
    made = api("POST", "/v1/connections", dict(trail_draft, name="Trail")).json_body()
    good = write_trail(bucket, "20261220T1200Z_good", trail_records(2, start_minute=58))
    broken = write_trail(bucket, "20261220T1205Z_broken", trail_records(2, start_minute=59))
    with open(os.path.join(str(bucket), broken), "wb") as handle:
        handle.write(b"\x1f\x8b\x08\x00 this is not gzip: " + SECRET.encode("utf-8"))

    # Two attempts: the file is still retried, and that alone is not a warning.
    for _ in range(2):
        svc.tick(clock.advance(60))
    found = health(api, made)
    assert found["status"] == "healthy" and found["quality"]["failed_objects_24h"] == 0
    assert len(app.engine.events("aws-cloudtrail")) == 2

    # The third attempt is the last.
    svc.tick(clock.advance(60))
    found = health(api, made)
    assert found["status"] == "warning" and kinds(found) == ["failed_objects"]
    assert found["reason"] == (
        "1 file could not be read and was given up on after 3 attempts in the last 24 "
        "hours. The newest is %s. The rejected records of this connection say why. A file "
        "that was given up on is not read again by itself." % broken)
    problem = found["quality"]["problems"][0]
    assert (problem["count"], problem["window"], problem["example"]["file"]) == (1, "24h", broken)
    # The file name, not what the reader said about its bytes.
    assert SECRET not in json.dumps(found) and "not gzip" not in json.dumps(found)
    assert good not in found["reason"]

    # Later ticks do not count it again, and a day later it is no longer said.
    for _ in range(3):
        svc.tick(clock.advance(60))
    assert health(api, made)["quality"]["failed_objects_24h"] == 1
    clock.advance(26 * HOUR)
    found = health(api, made)
    assert found["status"] == "healthy" and found["quality"]["problems"] == []


def test_a_connection_whose_only_file_failed_is_not_left_waiting(api, svc, bucket,
                                                                 trail_draft, clock):
    made = api("POST", "/v1/connections", dict(trail_draft, name="Trail")).json_body()
    assert health(api, made)["status"] == "waiting"
    broken = write_trail(bucket, "20261220T1205Z_broken", trail_records(2, start_minute=59))
    with open(os.path.join(str(bucket), broken), "wb") as handle:
        handle.write(b"\x1f\x8b\x08\x00 not gzip")
    for _ in range(3):
        svc.tick(clock.advance(60))
    found = health(api, made)
    assert found["status"] == "warning" and found["waiting_for_first_event"] is True
    assert "1 file could not be read" in found["reason"]


# -- beside the other states --------------------------------------------------------------------


def test_paused_and_failing_come_first_and_the_data_is_still_said(api, svc, clock):
    made, send = connect(api, "custom:json")
    send([untimed(number) for number in range(40)])
    svc.tick(clock.advance(10))
    assert health(api, made)["status"] == "warning"

    assert api("POST", "/v1/connections/%s/pause" % made["id"]).status == 200
    found = health(api, made)
    assert found["status"] == "paused" and found["reason"].startswith("Paused.")
    assert len(found["warnings"]) == 1 and found["warnings"][0].startswith(
        "40 of the 40 events read in the last hour (100%) have no time")
    assert api("POST", "/v1/connections/%s/resume" % made["id"]).status == 200

    # Three failed runs in a row: failing, which is worse than wrong data.
    svc.state.update(made["id"], consecutive_errors=3,
                     last_error={"kind": "engine", "message": "The search engine is down",
                                 "fix": "Start it."})
    found = health(api, made)
    assert found["status"] == "failing" and len(found["warnings"]) == 1
    svc.state.update(made["id"], consecutive_errors=None, last_error=None)
    assert health(api, made)["status"] == "warning"


def test_the_credential_detection_does_not_repeat_the_data_warning(app, api, svc, clock):
    from connections_conftest import Detect
    detect = app.services["detect"] = Detect()
    made, send = connect(api, "custom:json", credential_expires_at="2026-12-25T12:00:00Z")
    send([untimed(number) for number in range(40)])
    svc.tick(clock.advance(10))
    found = health(api, made)
    assert found["status"] == "warning" and len(found["warnings"]) == 1
    assert found["warnings"][0].startswith("The credential expires in")
    assert "credential_warning" not in found
    svc.check_health()
    titles = [item["title"] for item in detect.raised]
    assert len(titles) == 1 and "The credential expires in" in titles[0]
    assert "events read in the last hour" not in titles[0]


def test_the_health_check_counts_a_warning_as_trouble(app, api, svc, clock):
    made, send = connect(api, "custom:json")
    good, send_good = connect(api, "custom:json", name="Fine")
    send([untimed(number) for number in range(40)])
    send_good([timed(number) for number in range(40)])
    svc.tick(clock.advance(10))
    found = check_sources(app, clock.now)
    assert found["level"] == "warn" and found["summary"] == "1 healthy, 1 warning"
    assert found["headline"] == "1 source delivers data that is wrong"
    assert found["counts"] == {"healthy": 1, "warning": 1}
    first = found["items"][0]
    assert (first["connection_id"], first["status"], first["level"]) == (
        made["id"], "warning", "warn")
    assert "have no time that could be read" in first["reason"]
    assert "Pushed" in found["fix"] and "have no time" in found["fix"]


def test_backfilled_events_are_not_judged(app, api, svc, bucket, clock):
    """A backfill reports on itself; the health of the connection is about live data."""
    old = [{"user": "bob", "message": "no time %d" % number} for number in range(40)]
    path = os.path.join(str(bucket), "old.json")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(json.dumps(item) for item in old))
    os.utime(path, (clock.now - 9 * 86400, clock.now - 9 * 86400))
    made = api("POST", "/v1/connections", {
        "source_type": "custom:json", "method": "s3", "name": "Files", "backfill": True,
        "storage_account": {"type": "local", "path": str(bucket)}}).json_body()
    svc.tick(clock.advance(10))
    assert len(app.engine.events(made["index"])) == 40
    found = health(api, made)
    assert found["quality"]["checked_1h"] == 0 and found["status"] != "warning"


def test_the_thresholds_are_the_documented_ones():
    assert (quality.SHARE, quality.MIN_EVENTS) == (0.05, 20)
    assert (quality.WINDOW_SECONDS, quality.FAILED_WINDOW_SECONDS) == (3600, 86400)
