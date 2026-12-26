"""The lower-level routes (storage accounts, index rules, collect rules, backfills), a
stream connection, the S3 path with a notification queue, and the service on threads."""

import gzip
import json
import time

import pytest

from connections_conftest import (ACCOUNT, AWS_ENVIRON, FakeAws, trail_records, write_trail)
from trailgrep.connections import NAME, TICK_SECONDS, Clients, ConnectionsService, create
from trailgrep.connections import source_bytes
from trailgrep.streams.state import StreamBatch

ROLE = "arn:aws:iam::111122223333:role/trailgrep-log-access"
EXTERNAL_ID = "0123456789abcdef0123456789abcdef"
QUEUE = "https://sqs.us-east-1.amazonaws.com/111122223333/trailgrep-log-access-events"
PREFIX = "AWSLogs/%s/CloudTrail/us-east-1/2026/12/20/" % ACCOUNT


def _usage(app, metric="bytes_ingested"):
    return sum(row["amount"] for row in app.usage_log if row["metric"] == metric)


def test_storage_accounts_keep_their_secrets(api, svc, bucket):
    made = api("POST", "/v1/storage-accounts", {
        "name": "Log archive", "bucket": "logs-example", "region": "us-east-1",
        "access_key_id": "AKIAIOSFODNN7EXAMPLE",
        "secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"})
    assert made.status == 201, made.json_body()
    account = made.json_body()
    assert dict(made.headers)["Location"] == "/v1/storage-accounts/%s" % account["id"]
    assert account["bucket"] == "logs-example" and account["checks"] == []
    for answer in (made, api("GET", "/v1/storage-accounts/%s" % account["id"]),
                   api("GET", "/v1/storage-accounts")):
        assert "wJalrXUtnFEMI" not in answer.data().decode("utf-8")
    marker = api("GET", "/v1/storage-accounts/%s" % account["id"]).json_body()[
        "secret_access_key"]
    assert marker["has_secret"] is True

    # A change that sends the marker back keeps the secret; a new value replaces it.
    changed = api("PUT", "/v1/storage-accounts/%s" % account["id"],
                  {"region": "eu-west-1", "secret_access_key": marker})
    assert changed.status == 200 and changed.json_body()["region"] == "eu-west-1"
    kept = svc.store.reveal("storage_accounts", account["id"]).body
    assert kept["secret_access_key"] == "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    assert kept["name"] == "Log archive"
    api("PUT", "/v1/storage-accounts/%s" % account["id"],
        {"secret_access_key": "another-secret-key-EXAMPLE"})
    assert svc.store.reveal("storage_accounts", account["id"]).body[
        "secret_access_key"] == "another-secret-key-EXAMPLE"

    for body, words in (
            ({"bucket": "logs-example"}, "`name`"),
            ({"name": "x", "bucket": "Not A Bucket"}, "bucket"),
            ({"name": "x", "bucket": "logs-example", "role_arn": "role/trailgrep"}, "role"),
            ({"name": "x", "bucket": "logs-example", "role_arn": ROLE}, "external ID"),
            ({"name": "x", "bucket": "logs-example", "queue_url": "sqs"}, "QueueUrl output"),
            ({"name": "x", "bucket": "logs-example", "access_key_id": "AKIAIOSFODNN7EXAMPLE"},
             "together"),
            ({"name": "x", "type": "ftp", "bucket": "logs-example"}, "s3 or local")):
        refused = api("POST", "/v1/storage-accounts", body)
        assert refused.status == 400, body
        assert words in refused.json_body()["error"]["message"], refused.json_body()
    twice = api("POST", "/v1/storage-accounts", {"name": "Log archive", "bucket": "other-example"})
    assert twice.status == 409 and "already exists" in twice.json_body()["error"]["message"]

    # With "test": true a failing account is not saved; a passing one carries its checks.
    nowhere = api("POST", "/v1/storage-accounts", {
        "name": "Nowhere", "type": "local", "path": str(bucket) + "-gone", "test": True})
    assert nowhere.status == 422 and nowhere.json_body()["error"]["checks"][0]["ok"] is False
    local = api("POST", "/v1/storage-accounts", {
        "name": "Local", "type": "local", "path": str(bucket), "test": True}).json_body()
    assert [check["ok"] for check in local["checks"]] == [True] * 4
    tested = api("POST", "/v1/storage-accounts/%s/test" % local["id"]).json_body()
    assert tested["ok"] is True and tested["checks"][0]["detail"].startswith("The folder")
    assert [item["name"] for item in api("GET", "/v1/storage-accounts").json_body()["items"]] \
        == ["Log archive", "Local"]


def test_an_index_rule_and_a_backfill_load_a_bucket_once(app, api, svc, bucket, clock):
    old = trail_records(3, start_minute=5)
    older = trail_records(2, start_minute=1)
    write_trail(bucket, "20261220T1105Z_a", old)
    write_trail(bucket, "20261220T1101Z_b", older)
    account = api("POST", "/v1/storage-accounts", {
        "name": "Local", "type": "local", "path": str(bucket)}).json_body()
    draft = {"name": "Old trail", "source_type": "aws:cloudtrail", "index": "trail-archive",
             "storage_account_id": account["id"], "prefix": "AWSLogs/"}

    # Preview of a drafted rule, and of pasted samples through the same rule.
    shown = api("POST", "/v1/index-rules/preview", draft).json_body()
    assert shown["format"] == "cloudtrail" and len(shown["events"]) == 5
    assert shown["events"][0]["timestamp"]["field"] == "eventTime"
    pasted = api("POST", "/v1/index-rules/preview", {
        "source_type": "aws:cloudtrail", "samples": [old[0]]}).json_body()
    assert json.loads(pasted["events"][0]["raw"])["eventID"] == "event-5-0"
    assert pasted["events"][0]["normalised"]

    created = api("POST", "/v1/index-rules", draft)
    assert created.status == 201, created.json_body()
    rule = created.json_body()
    assert rule["index"] == "trail-archive" and svc.store.exists("indexes", "trail-archive")
    assert "trail-archive" in app.engine.list_indexes()
    assert api("GET", "/v1/index-rules?storage_account_id=%s" % account["id"]).json_body()[
        "items"][0]["id"] == rule["id"]
    assert api("POST", "/v1/index-rules/preview", {"index_rule_id": rule["id"], "limit": 2}
               ).json_body()["summary"]["events"] == 2

    # A rule without a connection is never read live.
    svc.tick(clock.advance(10))
    assert app.engine.events("trail-archive") == []

    # Estimate first, then the backfill; it runs on the next tick and bills exactly.
    estimate = api("POST", "/v1/backfills/estimate", {"index_rule_id": rule["id"]}).json_body()
    expected = sum(source_bytes(record) for record in old + older)
    assert estimate["objects"] == 2 and estimate["estimated_bytes"] == expected
    assert estimate["estimated_events"] == 5 and estimate["estimated_gb"] == round(
        expected / 1e9, 3)
    assert estimate["estimated_duration"] and len(estimate["assumptions"]) == 3
    assert estimate["cost"]["basis"] == "list price" and estimate["workers"] == 1
    assert app.engine.events("trail-archive") == []
    started = api("POST", "/v1/backfills", {"index_rule_id": rule["id"]})
    assert started.status == 201, started.json_body()
    backfill = started.json_body()
    assert backfill["status"] == "pending" and backfill["estimate"]["objects"] == 2
    busy = api("POST", "/v1/backfills", {"index_rule_id": rule["id"]})
    assert busy.status == 409 and "DELETE /v1/backfills/%s" % backfill["id"] in busy.json_body()[
        "error"]["message"]
    svc.tick(clock.advance(10))
    done = api("GET", "/v1/backfills/%s" % backfill["id"]).json_body()
    assert done["status"] == "done" and done["progress"]["percent"] == 100
    assert done["progress"]["objects_done"] == 2 and done["progress"]["events"] == 5
    assert done["progress"]["bytes"] == expected and _usage(app) == expected
    rows = [row for row in app.usage_log if row["metric"] == "bytes_ingested"]
    assert all(row["index"] == "trail-archive" and row["source_type"] == "aws:cloudtrail"
               and "connection_id" not in row for row in rows)
    assert len(app.engine.events("trail-archive")) == 5

    # A second backfill finds nothing left to do, and a window narrows what is read.
    again = api("POST", "/v1/backfills", {"index_rule_id": rule["id"]}).json_body()
    assert again["estimate"]["objects"] == 0
    svc.tick(clock.advance(10))
    assert len(app.engine.events("trail-archive")) == 5 and _usage(app) == expected
    refused = api("POST", "/v1/backfills", {"index_rule_id": rule["id"], "since": "yesterday"})
    assert refused.status == 400 and "2026-12-01T00:00:00Z" in refused.json_body()["error"][
        "message"]
    assert api("POST", "/v1/backfills", {"index_rule_id": "ir_missing"}).status == 404
    assert len(api("GET", "/v1/backfills").json_body()["items"]) == 2

    # Changing and deleting: what is in use says so.
    changed = api("PUT", "/v1/index-rules/%s" % rule["id"], {"prefix": "AWSLogs/111122223333/"})
    assert changed.status == 200 and changed.json_body()["prefix"] == "AWSLogs/111122223333/"
    refused = api("PUT", "/v1/index-rules/%s" % rule["id"], {"index": "other"})
    assert refused.status == 400 and "cannot be changed" in refused.json_body()["error"]["message"]
    in_use = api("DELETE", "/v1/storage-accounts/%s" % account["id"])
    assert in_use.status == 409 and "Old trail" in in_use.json_body()["error"]["message"]
    assert api("DELETE", "/v1/index-rules/%s" % rule["id"]).status == 204
    assert svc.store.count("backfills") == 0 and svc.store.count("index_rules") == 0
    assert api("DELETE", "/v1/storage-accounts/%s" % account["id"]).status == 204
    assert svc.store.count("storage_accounts") == 0
    assert len(app.engine.events("trail-archive")) == 5       # indexed events stay


def test_collect_rules_are_created_with_their_connection(api, svc, transport):
    transport.add(200, [])
    made = api("POST", "/v1/collect-rules", {
        "name": "Okta", "source_type": "okta:system", "mode": "pull", "interval": "5m",
        "config": {"domain": "example.okta.com", "api_token": "okta-secret-token-0001"}})
    assert made.status == 201, made.json_body()
    rule = made.json_body()
    assert "okta-secret-token-0001" not in made.data().decode("utf-8")
    assert rule["mode"] == "pull" and rule["interval"] == "5m"
    assert rule["config"]["domain"] == "example.okta.com"
    assert [check["ok"] for check in rule["checks"]] == [True, True]
    connection = api("GET", "/v1/connections/%s" % rule["connection_id"]).json_body()
    assert connection["collect_rule_id"] == rule["id"] and connection["name"] == "Okta"
    listed = api("GET", "/v1/collect-rules?mode=pull").json_body()["items"]
    assert [item["id"] for item in listed] == [rule["id"]]
    assert api("GET", "/v1/collect-rules?mode=push").json_body()["items"] == []
    assert "token_hash" not in json.dumps(listed) and "okta-secret" not in json.dumps(listed)

    changed = api("PUT", "/v1/collect-rules/%s" % rule["id"],
                  {"interval": "10m", "config": {"lookback_hours": 2}})
    assert changed.status == 200 and changed.json_body()["interval"] == "10m"
    assert changed.json_body()["config"]["lookback_hours"] == 2
    kept = svc.store.reveal("collect_rules", rule["id"]).body["config"]
    assert kept["credentials"] == {"api_token": "okta-secret-token-0001"}
    for body, words in (({"config": {"api_token": "sneaky-token-0002"}},
                         "/v1/connections/%s/rotate" % rule["connection_id"]),
                        ({"interval": "1s"}, "at least 10 seconds"),
                        ({"config": "x"}, "`config` must be an object")):
        refused = api("PUT", "/v1/collect-rules/%s" % rule["id"], body)
        assert refused.status == 400 and words in refused.json_body()["error"]["message"]
    owned = api("DELETE", "/v1/collect-rules/%s" % rule["id"])
    assert owned.status == 409
    assert "DELETE /v1/connections/%s" % rule["connection_id"] in owned.json_body()["error"][
        "message"]
    owned = api("DELETE", "/v1/index-rules/%s" % rule["index_rule_id"])
    assert owned.status == 409

    push = api("POST", "/v1/collect-rules", {"name": "App", "source_type": "custom:json",
                                             "mode": "push"}).json_body()
    assert push["receiver"]["token"].startswith("trailgrep_push_") and push["mode"] == "push"
    assert api("POST", "/v1/collect-rules", {"name": "x", "source_type": "custom:json",
                                             "mode": "poll"}).status == 400
    api("DELETE", "/v1/connections/%s" % rule["connection_id"], {"name": "Okta"})
    assert api("GET", "/v1/collect-rules/%s" % rule["id"]).status == 404


class FakeStream(object):
    """A stream source: hands out the queued batches, one poll each."""

    def __init__(self):
        self.batches = []
        self.committed = []
        self.closed = False

    def poll(self):
        return [self.batches.pop(0)] if self.batches else []

    def commit(self, positions):
        self.committed.append(dict(positions))

    def close(self):
        self.closed = True


def test_a_stream_connection_stores_then_indexes_then_commits(app, api, svc, engine, clock):
    stream = FakeStream()
    seen = {}

    def factory(config, state):
        seen.update(config=config, state=state)
        return stream
    svc.clients.stream_factory = factory
    svc.clients.stream_lister = lambda config: [{"kind": "shard", "name": "shardId-0",
                                                 "open": True}]
    created = api("POST", "/v1/connections", {
        "source_type": "custom:json", "method": "stream", "name": "App stream",
        "config": {"kind": "kinesis", "stream": "app-logs", "region": "us-east-1",
                   "access_key_id": "AKIAIOSFODNN7EXAMPLE",
                   "secret_access_key": "stream-secret-key-EXAMPLE"}})
    assert created.status == 201, created.json_body()
    made = created.json_body()
    assert "stream-secret-key-EXAMPLE" not in created.data().decode("utf-8")
    assert made["method"] == "stream" and made["checks"][0]["detail"] == (
        "Found 1 shard (1 open) in app-logs.")
    assert made["health"]["reason"] == "Waiting for the first record on the stream."

    events = [{"time": "2026-12-20T11:59:%02dZ" % number, "user": "alice", "n": number}
              for number in range(3)]
    stream.batches.append(StreamBatch(events[:2], {"shardId-0": "100"}))
    stream.batches.append(StreamBatch(events[2:], {"shardId-0": "101"}))
    engine.down = True
    svc.tick(clock.advance(10))
    # Read and stored, so the positions are committed; not indexed, so nothing is billed.
    assert stream.committed[-1] == {"shardId-0": "101"} and _usage(app) == 0
    assert seen["config"]["secret_access_key"] == "stream-secret-key-EXAMPLE"
    health = api("GET", "/v1/connections/%s/health" % made["id"]).json_body()
    assert health["pending_objects"] == 2 and health["errors"]["last_error"]["kind"] == "engine"

    engine.down = False
    svc.tick(clock.advance(20))
    indexed = app.engine.events("custom-json")
    assert sorted(event["n"] for event in indexed) == [0, 1, 2]
    assert _usage(app) == sum(source_bytes(event) for event in events)
    assert _usage(app, "events_ingested") == 3
    health = api("GET", "/v1/connections/%s/health" % made["id"]).json_body()
    assert health["status"] == "healthy" and health["pending_objects"] == 0

    svc.tick(clock.advance(10))                     # nothing new: nothing twice
    assert len(app.engine.events("custom-json")) == 3
    api("DELETE", "/v1/connections/%s" % made["id"], {"name": "App stream"})
    svc.tick(clock.advance(10))
    assert stream.closed is True


@pytest.fixture
def aws():
    return FakeAws()


@pytest.fixture
def aws_svc(app, clock, aws, tmp_path):
    clients = Clients(app.config, aws_transport=aws, clock=clock, sleep=lambda seconds: None,
                      environ=dict(AWS_ENVIRON, HOME=str(tmp_path)))
    service = ConnectionsService(app, clients=clients)
    app.services["connections"] = service
    return service


def _trail_object(aws, name, records):
    key = "%s%s_CloudTrail_us-east-1_%s.json.gz" % (PREFIX, ACCOUNT, name)
    aws.objects[key] = gzip.compress(json.dumps({"Records": records}).encode("utf-8"))
    return key


def test_s3_with_a_queue_reads_what_is_announced(app, api, aws_svc, aws, engine, clock):
    svc = aws_svc
    _trail_object(aws, "20261220T1100Z_old", trail_records(2, start_minute=1))
    created = api("POST", "/v1/connections", {
        "source_type": "aws:cloudtrail", "method": "s3", "name": "Production CloudTrail",
        "prefix": "AWSLogs/", "storage_account": {
            "bucket": "logs-example", "region": "us-east-1", "role_arn": ROLE,
            "external_id": EXTERNAL_ID, "queue_url": QUEUE}})
    assert created.status == 201, created.json_body()
    made = created.json_body()
    assert [check["status"] for check in made["checks"]] == ["pass"] * 4
    assert made["storage_account"]["role_arn"] == ROLE
    assert made["storage_account"]["external_id"] == EXTERNAL_ID
    svc.tick(clock.advance(10))
    assert app.engine.events("aws-cloudtrail") == []      # nothing was announced yet
    waiting = api("GET", "/v1/connections/%s/health" % made["id"]).json_body()
    assert waiting["queue_depth"] == 0 and waiting["api"] == {
        "errors_24h": 0, "throttled_24h": 0, "last_error": None}
    assert made["credential"]["kind"] == "role"

    new = trail_records(3, start_minute=58)
    key = _trail_object(aws, "20261220T1200Z_new", new)
    aws.notify(key, "receipt-1")
    aws.messages.append({"MessageId": "id-test", "ReceiptHandle": "receipt-test",
                         "Body": json.dumps({"Service": "Amazon S3", "Event": "s3:TestEvent"})})
    svc.tick(clock.advance(10))
    assert sorted(event["eventID"] for event in app.engine.events("aws-cloudtrail")) == sorted(
        record["eventID"] for record in new)
    assert _usage(app) == sum(source_bytes(record) for record in new)
    svc.tick(clock.advance(10))                           # deletes are sent with the next poll
    assert sorted(aws.deleted) == ["receipt-1", "receipt-test"] and aws.messages == []
    health = api("GET", "/v1/connections/%s/health" % made["id"]).json_body()
    assert health["status"] == "healthy" and health["events_24h"] == 3

    # The engine is down: the message stays on the queue and is read again later.
    later = trail_records(2, start_minute=59)
    aws.notify(_trail_object(aws, "20261220T1201Z_later", later), "receipt-2")
    engine.down = True
    svc.tick(clock.advance(70))
    assert "receipt-2" not in aws.deleted and ("receipt-2", 60) in aws.released
    assert len(app.engine.events("aws-cloudtrail")) == 3
    failing = api("GET", "/v1/connections/%s/health" % made["id"]).json_body()
    assert failing["status"] == "delayed" and "Trailgrep is retrying" in failing["reason"]
    assert failing["queue_depth"] == 1 and failing["api"]["errors_24h"] == 1
    engine.down = False
    svc.tick(clock.advance(30))
    svc.tick(clock.advance(10))
    assert len(app.engine.events("aws-cloudtrail")) == 5 and "receipt-2" in aws.deleted
    assert _usage(app) == sum(source_bytes(record) for record in new + later)

    # The queue stops answering: said in words, with what to change.
    from connections_conftest import json_error
    aws.fail["sqs"] = json_error(403, "com.amazon.coral.service#AccessDeniedException",
                                 "not authorized to perform: sqs:receivemessage")
    svc.tick(clock.advance(70))
    broken = api("GET", "/v1/connections/%s/health" % made["id"]).json_body()
    error = broken["errors"]["last_error"]
    assert "may not read the queue" in error["message"] and "sqs:ReceiveMessage" in error["fix"]
    assert broken["queue_depth"] is None and broken["api"]["last_error"] == error


def test_the_service_module_and_threaded_ticks(app, bucket, trail_draft, router, clock):
    assert NAME == "connections" and TICK_SECONDS == 10
    svc = create(app)
    app.services[NAME] = svc
    from trailgrep.api.testing import call
    made = call(app, router, "POST", "/v1/connections",
                dict(trail_draft, name="Trail")).json_body()
    write_trail(bucket, "20261220T1200Z_new", trail_records(4))

    # A run that is still going is not started a second time.
    live = svc.worker.live(made["id"])
    assert live.lock.acquire(False)
    assert svc.tick(clock.advance(10)) == {"ran": 0, "skipped": 1, "backfills": 0,
                                           "detections": 0}
    live.lock.release()

    svc.start()
    try:
        assert svc.tick(clock.advance(10))["ran"] == 1
        deadline = time.time() + 20
        while len(app.engine.events("aws-cloudtrail")) < 4 and time.time() < deadline:
            time.sleep(0.02)
    finally:
        svc.stop()
    assert len(app.engine.events("aws-cloudtrail")) == 4
    assert sum(row["amount"] for row in app.usage_log
               if row["metric"] == "events_ingested") == 4
    assert svc.threaded is False and svc.tick(clock.advance(10))["ran"] == 1
