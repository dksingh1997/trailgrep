"""The whole flow for an S3 CloudTrail connection, against a folder as the bucket and
FakeEngine: test, discover, preview, create (with a backfill), tick, events searchable,
usage recorded exactly, health healthy."""

import json
import os
import time

from connections_conftest import Detect, trail_records, write_trail
from trailgrep.connections import source_bytes

INDEX = "aws-cloudtrail"


def _ingested(app, metric="bytes_ingested"):
    return sum(row["amount"] for row in app.usage_log if row["metric"] == metric)


def test_cloudtrail_flow_from_test_to_healthy(app, api, svc, bucket, trail_draft, clock):
    old = trail_records(3, start_minute=10)
    write_trail(bucket, "20261220T1115Z_old", old)

    # Test: every step passes, in plain words.
    tested = api("POST", "/v1/connections/test", trail_draft)
    assert tested.status == 200
    body = tested.json_body()
    assert body["ok"] is True
    assert [check["id"] for check in body["checks"]] == [
        "assume_role", "list_prefix", "read_object", "read_queue"]
    assert all(check["detail"] for check in body["checks"])
    assert "Found 1 object" in body["checks"][1]["detail"]

    # Discover: the prefix is recognised as CloudTrail by its key pattern.
    found = api("POST", "/v1/connections/discover",
                {"storage_account": trail_draft["storage_account"]}).json_body()
    assert [item["prefix"] for item in found["prefixes"]] == ["AWSLogs/"]
    recognised = found["prefixes"][0]["source_types"][0]
    assert recognised["source_type"] == "aws:cloudtrail"
    assert recognised["confidence"] == "pattern"
    assert recognised["prefix"].startswith("AWSLogs/")

    # Preview: raw, parsed, normalised, the timestamp and how it was chosen.
    shown = api("POST", "/v1/connections/preview", trail_draft).json_body()
    assert shown["origin"] == "files" and shown["format"] == "cloudtrail"
    assert len(shown["events"]) == 3
    first = shown["events"][0]
    assert json.loads(first["raw"])["eventID"] == "event-10-0"      # raw is always text
    assert first["parsed"]["eventName"] == old[0]["eventName"]
    assert first["normalised"]
    assert first["timestamp"]["source"] == "field"
    assert first["timestamp"]["field"] == "eventTime"
    assert first["timestamp"]["value"].startswith("2026-12-20T11:10:00")
    assert first["warnings"] == []
    # A changed transform is applied by the same call, so the page can update live.
    changed = api("POST", "/v1/connections/preview", dict(
        trail_draft, transforms=[{"type": "drop_fields", "fields": ["userAgent"]}])).json_body()
    assert "userAgent" in first["parsed"]
    assert "userAgent" not in changed["events"][0]["parsed"]
    assert changed["events"][0]["normalised"]
    assert app.engine.list_indexes() == [] and svc.store.count("connections") == 0

    # Create, with a backfill of what is already in the bucket.
    created = api("POST", "/v1/connections", dict(
        trail_draft, name="Production CloudTrail", retention_days=365, backfill=True))
    assert created.status == 201, created.json_body()
    made = created.json_body()
    connection_id = made["id"]
    assert made["index"] == INDEX and made["state"] == "active"
    assert (made["status"], made["method"], made["kind"]) == ("waiting", "s3", "s3")
    assert made["waiting_for_first_event"] is True
    assert made["health"]["status"] == "waiting"
    assert made["backfill"]["status"] == "pending"
    estimate = made["backfill"]["estimate"]
    assert estimate["objects"] == 1 and estimate["sampled_objects"] == 1
    assert estimate["estimated_bytes"] == sum(source_bytes(record) for record in old)
    assert estimate["estimated_events"] == 3 and estimate["assumptions"]
    assert svc.store.get("indexes", INDEX).body["retention_days"] == 365
    assert svc.store.count("storage_accounts") == 1 and svc.store.count("index_rules") == 1

    # A file that arrives after the connection exists is read by the live path.
    new = trail_records(2, start_minute=58)
    write_trail(bucket, "20261220T1200Z_new", new)
    detect = Detect()
    app.services["detect"] = detect
    clock.advance(10)
    svc.tick(clock.now)

    # Events are searchable.
    events = app.engine.events(INDEX)
    assert sorted(event["eventID"] for event in events) == sorted(
        record["eventID"] for record in old + new)
    assert all(event["_type"] == "aws:cloudtrail" and event["ecs"] for event in events)
    result = app.query(None, "_index=%s eventID=event-58-1" % INDEX)
    assert [event["eventID"] for event in result.events] == ["event-58-1"]
    # The detect service saw every event before it was indexed.
    assert sorted(event["eventID"] for event in detect.seen) == sorted(
        event["eventID"] for event in events)

    # Usage: bytes_ingested is exactly the uncompressed bytes of the source fields.
    expected = sum(len(json.dumps(record, separators=(",", ":"), ensure_ascii=False)
                       .encode("utf-8")) for record in old + new)
    assert _ingested(app) == expected
    assert _ingested(app) == sum(source_bytes(event) for event in events)
    assert _ingested(app, "events_ingested") == 5
    rows = [row for row in app.usage_log if row["metric"] == "bytes_ingested"]
    assert all(row["connection_id"] == connection_id and row["index"] == INDEX
               and row["source_type"] == "aws:cloudtrail" for row in rows)

    # A second tick reads nothing twice.
    clock.advance(10)
    svc.tick(clock.now)
    assert len(app.engine.events(INDEX)) == 5 and _ingested(app) == expected

    # The backfill finished and says what it did.
    done = api("GET", "/v1/backfills/%s" % made["backfill"]["id"]).json_body()
    assert done["status"] == "done"
    assert done["progress"]["objects_done"] == 1 and done["progress"]["events"] == 3
    assert done["progress"]["percent"] == 100

    # Health: healthy, with the reason in words, lag and volume.
    health = api("GET", "/v1/connections/%s/health" % connection_id).json_body()
    assert health["status"] == "healthy"
    assert health["reason"] == "Events arriving as expected"
    assert health["waiting_for_first_event"] is False
    assert health["events_24h"] == 5 and health["bytes_24h"] == expected
    assert health["last_event_at"] == "2026-12-20T11:58:01Z"
    # Delay is counted from the moment the file was written, not from the events'
    # own time (11:58), and only for the live file: the backfill is not in it.
    assert 0 <= health["lag_p50_seconds"] <= health["lag_p95_seconds"] < 60
    assert health["delay"]["basis"] == "object_modified"
    assert health["delay"]["measured_events"] == 2 and health["delay"]["sustained"] is False
    assert len(health["hourly"]) == 7 * 24
    assert health["hourly"][-1]["events"] == 5 and health["events_7d"] == 5
    assert health["bad_records_24h"] == 0 and health["api_errors_24h"] == 0

    # The connection and the catalog agree.
    got = api("GET", "/v1/connections/%s" % connection_id).json_body()
    assert got["waiting_for_first_event"] is False and got["health"]["status"] == "healthy"
    assert got["prefix"] == "AWSLogs/" and got["storage_account"]["type"] == "local"
    catalog = api("GET", "/v1/sources?q=cloudtrail").json_body()["items"]
    entry = [item for item in catalog if item["id"] == "aws:cloudtrail"][0]
    assert entry["connected"] is True
    assert entry["connections"] == [{"id": connection_id, "name": "Production CloudTrail",
                                     "state": "active", "status": "healthy"}]
    assert (entry["connection_id"], entry["status"]) == (connection_id, "healthy")
    # The connection itself carries its health, its volume and what guards it.
    assert (got["status"], got["reason"]) == ("healthy", "Events arriving as expected")
    assert got["events_24h"] == 5 and got["gb_24h"] == round(expected / 1e9, 6)
    assert got["last_event_at"] == "2026-12-20T11:58:01Z"
    assert got["credential"] == {"kind": "folder", "expires_at": None,
                                 "last_rotated_at": None}
    assert got["rules"]["available"] >= 0 and got["rules"]["active"] is None
    assert (got["backfill"]["id"], got["backfill"]["status"]) == (
        made["backfill"]["id"], "done")
    # After a backfill the connection says that the rules did not see those events and
    # how to check that past data.
    assert got["backfill"]["alerts"] == "not evaluated"
    assert "POST /v1/rules/backtest" in got["backfill"]["follow_up"]["text"]
    assert got["backfill"]["follow_up"]["all_rules"]["path"] == "/v1/rules/backtest"
    listed = api("GET", "/v1/connections?status=healthy").json_body()
    assert [item["id"] for item in listed["items"]] == [connection_id] and listed["total"] == 1
    assert api("GET", "/v1/connections?status=quiet").json_body()["items"] == []
    assert api("GET", "/v1/connections?kind=pull").json_body()["items"] == []
    assert api("GET", "/v1/connections?status=fine").status == 400


def test_a_connection_can_make_a_slim_index_at_the_one_list_rate(app, api, svc, bucket,
                                                                trail_draft):
    write_trail(bucket, "20261220T1115Z_a", trail_records(3, start_minute=10))
    draft = dict(trail_draft, profile="slim")
    found = api("POST", "/v1/connections/estimate", draft)
    assert found.status == 200, found.json_body()
    cost = found.json_body()["cost"]
    # The list price has one rate per GB whatever the profile of the index.
    assert (cost["profile"], cost["rate_per_gb"], cost["basis"]) == ("slim", "0.10",
                                                                    "list price")
    assert "the same for every index profile" in cost["note"]
    # The base fee of the month is not an amount of the backfill, and the note says so.
    assert "base fee of the month is not part of this amount" in cost["note"]
    assert "free" not in cost["note"]
    refused = api("POST", "/v1/connections/estimate", dict(trail_draft, profile="tiny"))
    assert refused.status == 400
    error = refused.json_body()["error"]
    assert error["field"] == "profile"
    assert error["message"].startswith("`profile` must be one of full, lean, compact, slim. ")
    assert "lean, compact and slim store less" in error["message"]
    assert app.engine.list_indexes() == []

    made = api("POST", "/v1/connections", dict(draft, name="Trail"))
    assert made.status == 201, made.json_body()
    assert app.engine.index_caps(INDEX).profile == "slim"
    # The index now exists: its own profile is what a later estimate is priced at.
    again = api("POST", "/v1/connections/estimate",
                {"connection_id": made.json_body()["id"]}).json_body()
    assert (again["cost"]["profile"], again["cost"]["rate_per_gb"]) == ("slim", "0.10")


def test_a_new_connection_reads_the_newest_file_already_there(app, api, svc, bucket,
                                                              trail_draft, clock):
    """First events within a minute: the newest file written in the last day is read on
    the first run; everything older waits for a backfill."""
    stale = write_trail(bucket, "20261218T0900Z_stale", trail_records(2, start_minute=1))
    older = write_trail(bucket, "20261220T1100Z_older", trail_records(4, start_minute=20))
    newest = write_trail(bucket, "20261220T1115Z_newest", trail_records(3, start_minute=40))
    now = time.time()
    for key, age in ((stale, 3 * 86400), (older, 7200), (newest, 600)):
        os.utime(os.path.join(str(bucket), key), (now - age, now - age))
    made = api("POST", "/v1/connections", dict(trail_draft, name="Trail")).json_body()
    assert made["first_event"]["seconds"] <= 60
    assert "newest file" in made["first_event"]["text"]
    svc.tick(clock.advance(10))
    events = app.engine.events(INDEX)
    assert len(events) == 3 and {event["_file"].rsplit("/", 1)[-1] for event in events} == {
        newest.rsplit("/", 1)[-1]}
    health = api("GET", "/v1/connections/%s/health" % made["id"]).json_body()
    assert health["status"] == "healthy"
    # Running again reads nothing twice, and the older files still wait for a backfill.
    svc.tick(clock.advance(400))
    assert len(app.engine.events(INDEX)) == 3
    api("POST", "/v1/backfills", {"connection_id": made["id"], "last": "24h"})
    svc.tick(clock.advance(10))
    assert len(app.engine.events(INDEX)) == 7      # the two-hour-old file, not the stale one
    wrong = api("POST", "/v1/connections", dict(trail_draft, name="Other", start="soon"))
    assert wrong.status == 400 and wrong.json_body()["error"]["field"] == "start"
    assert "newest" in wrong.json_body()["error"]["message"]


def test_files_older_than_the_connection_wait_for_a_backfill(app, api, svc, bucket,
                                                             trail_draft, clock):
    write_trail(bucket, "20261220T1115Z_old", trail_records(3, start_minute=10))
    made = api("POST", "/v1/connections",
               dict(trail_draft, name="Trail", start="now")).json_body()
    assert made["backfill"] is None
    # The reply says how to read what is already there, so nobody has to look it up.
    older = made["first_event"]["read_older_files"]
    assert older["method"] == "POST" and older["path"] == "/v1/backfills"
    assert older["body"] == {"connection_id": made["id"], "last": "24h"}
    svc.tick(clock.advance(10))
    assert app.engine.events(INDEX) == []
    health = api("GET", "/v1/connections/%s/health" % made["id"]).json_body()
    assert health["status"] == "waiting"
    assert "backfill" in health["reason"]

    # The estimate first, then the backfill itself.
    estimate = api("POST", "/v1/connections/estimate", {"connection_id": made["id"]})
    assert estimate.json_body()["objects"] == 1
    started = api("POST", "/v1/backfills", {"connection_id": made["id"]})
    assert started.status == 201
    again = api("POST", "/v1/backfills", {"connection_id": made["id"]})
    assert again.status == 409 and "already pending" in again.json_body()["error"]["message"]
    svc.tick(clock.advance(10))
    assert len(app.engine.events(INDEX)) == 3
    # Loaded history is billed, and is not mistaken for the source sending.
    assert _ingested(app, "events_ingested") == 3
    health = api("GET", "/v1/connections/%s/health" % made["id"]).json_body()
    assert health["status"] == "waiting" and health["waiting_for_first_event"] is False
    assert "3 events were loaded by a backfill" in health["reason"]
    # Running it again finds nothing left to do.
    api("POST", "/v1/backfills", {"connection_id": made["id"]})
    svc.tick(clock.advance(10))
    assert len(app.engine.events(INDEX)) == 3


def test_a_backfill_that_reads_nothing_says_so_and_can_be_run_again(app, api, svc, bucket,
                                                                    trail_draft, clock):
    import gzip
    import os
    key = write_trail(bucket, "20261220T1115Z_old", [])
    with gzip.open(os.path.join(str(bucket), key), "wb") as handle:
        handle.write(b"[1, 2, 3]")                       # no event in it
    made = api("POST", "/v1/connections", dict(trail_draft, name="Trail")).json_body()
    started = api("POST", "/v1/backfills", {"connection_id": made["id"]}).json_body()
    svc.tick(clock.advance(10))
    done = api("GET", "/v1/backfills/%s" % started["id"]).json_body()
    assert done["status"] == "done" and done["progress"]["events"] == 0
    assert done["progress"]["bad_records"] == 3
    assert "no event came out of them" in done["progress"]["warning"]
    # Nothing of that file is in the index, so a second backfill reads it again.
    again = api("POST", "/v1/backfills", {"connection_id": made["id"]}).json_body()
    assert again["estimate"]["objects"] == 1
    svc.tick(clock.advance(10))
    assert api("GET", "/v1/backfills/%s" % again["id"]).json_body()["progress"]["objects_done"] == 1


def test_backfill_can_be_cancelled_before_it_runs(app, api, svc, bucket, trail_draft, clock):
    write_trail(bucket, "20261220T1115Z_old", trail_records(2, start_minute=10))
    made = api("POST", "/v1/connections", dict(trail_draft, name="Trail",
                                               backfill=True)).json_body()
    backfill_id = made["backfill"]["id"]
    cancelled = api("DELETE", "/v1/backfills/%s" % backfill_id)
    assert cancelled.status == 200 and cancelled.json_body()["status"] == "cancelled"
    svc.tick(clock.advance(10))
    assert app.engine.events(INDEX) == []
    twice = api("DELETE", "/v1/backfills/%s" % backfill_id)
    assert twice.status == 409 and "already cancelled" in twice.json_body()["error"]["message"]


def test_engine_failure_resumes_without_duplicates_or_double_billing(
        app, api, svc, bucket, trail_draft, clock, engine):
    made = api("POST", "/v1/connections", dict(trail_draft, name="Trail")).json_body()
    write_trail(bucket, "20261220T1200Z_new", trail_records(4, start_minute=50))
    engine.down = True
    svc.tick(clock.advance(10))
    assert app.engine.events(INDEX) == [] and _ingested(app) == 0
    health = api("GET", "/v1/connections/%s/health" % made["id"]).json_body()
    assert health["errors"]["consecutive"] == 1
    assert "search engine did not accept" in health["errors"]["last_error"]["message"]
    assert health["api_errors_24h"] == 1
    engine.down = False
    svc.tick(clock.advance(10))
    events = app.engine.events(INDEX)
    assert len(events) == 4
    assert _ingested(app) == sum(source_bytes(event) for event in events)
    health = api("GET", "/v1/connections/%s/health" % made["id"]).json_body()
    assert health["status"] == "healthy" and health["errors"]["consecutive"] == 0


def test_the_estimate_is_shown_before_anything_is_saved(app, api, svc, bucket, trail_draft):
    first = trail_records(3, start_minute=10)
    second = trail_records(2, start_minute=20)
    write_trail(bucket, "20261220T1115Z_a", first)
    write_trail(bucket, "20261220T1125Z_b", second)
    answer = api("POST", "/v1/connections/estimate", trail_draft)
    assert answer.status == 200, answer.json_body()
    found = answer.json_body()
    size = sum(source_bytes(record) for record in first + second)
    assert found["objects"] == 2 and found["sampled_objects"] == 2
    assert found["estimated_events"] == 5 and found["estimated_bytes"] == size
    assert found["estimated_gb"] == round(size / 1e9, 3)
    assert found["estimated_seconds"] >= 0 and found["estimated_duration"]
    assert found["index"] == INDEX and found["index_rule_id"] is None
    assert found["oldest"] and found["newest"] and found["truncated"] is False
    assert [line.split(":")[0] for line in found["assumptions"]] == ["Size", "Time",
                                                                     "Workers"]
    # Shown before the backfill starts: bytes, events, time, and the cost at list price.
    assert found["cost"]["currency"] == "USD" and found["cost"]["basis"] == "list price"
    assert found["cost"]["profile"] == "lean" and found["cost"]["rate_per_gb"] == "0.10"
    assert found["cost"]["amount"] == "0.00" and found["workers"] == 1
    assert found["alerts"] == "not evaluated" and "raises no alerts" in found["alerts_reason"]
    assert "at list price" in found["summary"]
    # Nothing was read into the engine and nothing was saved.
    assert app.engine.list_indexes() == [] and app.usage_log == []
    for kind in ("connections", "index_rules", "storage_accounts", "backfills", "indexes"):
        assert svc.store.count(kind) == 0, kind
    assert api("POST", "/v1/connections/estimate",
               dict(trail_draft, since="2099-01-01T00:00:00Z")).json_body()["objects"] == 0

    made = api("POST", "/v1/connections", dict(trail_draft, name="Trail")).json_body()
    saved = api("POST", "/v1/connections/estimate", {"connection_id": made["id"]}).json_body()
    assert saved["estimated_bytes"] == size and saved["index_rule_id"] == made["index_rule_id"]
    for body, status, words in (
            ({}, 400, "Say what to estimate"),
            ({"source_type": "custom:json", "method": "push"}, 400,
             "Only an S3 connection can backfill"),
            ({"connection_id": "con_missing"}, 404, "There is no connection"),
            ({"index_rule_id": "ir_missing"}, 404, "There is no index rule"),
            (dict(trail_draft, until="soon"), 400, "`until` must be a time")):
        refused = api("POST", "/v1/connections/estimate", body)
        assert refused.status == status, body
        assert words in refused.json_body()["error"]["message"], refused.json_body()
