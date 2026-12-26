"""What the tick starts from the server's configuration: stream readers and the refresh
of threat-intelligence feeds."""

import json

from trailgrep.enrich.threatintel import FEEDS, Response
from trailgrep.streams.runner import StreamBatch

FEODO_CSV = (
    "# Feodo Tracker\n"
    "\"first_seen_utc\",\"dst_ip\",\"dst_port\",\"c2_status\",\"last_online\",\"malware\"\n"
    "\"2026-11-02 08:15:42\",\"198.51.100.23\",\"443\",\"online\",\"2026-12-20\",\"Emotet\"\n")


class FakeStream(object):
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


def tick(svc, now):
    """One tick: its own counts, and what the configuration started on it."""
    counts = dict(svc.tick(now))
    assert sorted(counts) == ["backfills", "detections", "ran", "skipped"]
    counts.update(svc.configured.last)
    return counts


def _streams(svc):
    made = {}

    def factory(config, state):
        made[config.get("stream") or config.get("topics")] = (FakeStream(), dict(config))
        return made[config.get("stream") or config.get("topics")][0]
    svc.clients.stream_factory = factory
    return made


def test_a_stream_entry_becomes_a_running_connection(app, api, svc, clock, monkeypatch):
    made = _streams(svc)
    monkeypatch.setenv("KAFKA_PASSWORD", "kafka-secret-EXAMPLE")
    app.config["streams"] = [
        {"name": "Firewall stream", "index": "firewall", "kind": "kinesis",
         "stream": "firewall-logs", "region": "us-east-1"},
        {"name": "Audit topic", "kind": "kafka", "bootstrap": "kafka-1.example.com:9092",
         "topics": "audit-logs", "mechanism": "SCRAM-SHA-512", "username": "trailgrep",
         "password_env": "KAFKA_PASSWORD"},
    ]
    counts = tick(svc, clock.advance(10))
    assert counts["streams"] == 2 and counts["ran"] == 2      # created and run on one tick
    listed = api("GET", "/v1/connections?method=stream").json_body()
    assert listed["total"] == 2
    by_name = {item["name"]: item for item in listed["items"]}
    assert by_name["Firewall stream"]["index"] == "firewall"
    assert all(item["managed_by"] == "configuration" for item in listed["items"])
    assert "kafka-secret-EXAMPLE" not in json.dumps(listed)   # a secret is never returned
    assert by_name["Audit topic"]["config"]["secret_fields"] == ["password"]
    assert made["audit-logs"][1]["password"] == "kafka-secret-EXAMPLE"

    # The reader's events are indexed like those of a connection made through the API.
    made["firewall-logs"][0].batches.append(StreamBatch(
        [{"time": "2026-12-20T11:59:00Z", "action": "deny"}], {"shardId-0": "7"}))
    svc.tick(clock.advance(10))
    assert [event["action"] for event in app.engine.events("firewall")] == ["deny"]
    assert made["firewall-logs"][0].committed[-1] == {"shardId-0": "7"}

    # Nothing changes while the configuration stays the same.
    assert tick(svc, clock.advance(60))["streams"] == 0
    # A changed entry (here: a rotated password) is applied to the same connection.
    monkeypatch.setenv("KAFKA_PASSWORD", "kafka-secret-TWO")
    assert tick(svc, clock.advance(60))["streams"] == 1
    assert api("GET", "/v1/connections").json_body()["total"] == 2
    svc.tick(clock.advance(10))
    assert made["audit-logs"][1]["password"] == "kafka-secret-TWO"
    assert [row["status"] for row in svc.configured.status()["streams"]] == [
        "running", "running"]


def test_bad_stream_entries_say_what_is_wrong_and_do_not_stop_the_others(app, api, svc,
                                                                         clock):
    _streams(svc)
    api("POST", "/v1/connections", {"source_type": "custom:json", "method": "push",
                                    "name": "Taken"})
    app.config["streams"] = [
        {"kind": "kinesis", "stream": "x"},                                   # no name
        {"name": "No kind", "stream": "x"},
        {"name": "Secret", "kind": "kafka", "bootstrap": "b:9092", "topics": "t",
         "password_env": "TRAILGREP_TEST_UNSET_VARIABLE"},
        {"name": "Wrong way", "source_type": "aws:cloudtrail", "kind": "kinesis",
         "stream": "x"},
        {"name": "Taken", "kind": "kinesis", "stream": "x"},
        {"name": "Good", "kind": "kinesis", "stream": "good", "region": "us-east-1"},
    ]
    assert tick(svc, clock.advance(10))["streams"] == 1
    rows = {row["name"]: row for row in svc.configured.status()["streams"]}
    assert rows["Good"]["status"] == "running"
    assert "needs `name`" in rows["entry 1"]["error"]
    assert "config.kind" in rows["No kind"]["error"]
    assert "TRAILGREP_TEST_UNSET_VARIABLE" in rows["Secret"]["error"]
    assert "cannot be connected by `stream`" in rows["Wrong way"]["error"]
    assert rows["Taken"]["status"] == "conflict" and "Rename" in rows["Taken"]["error"]
    # Each problem is logged once, however many ticks pass.
    svc.tick(clock.advance(60))
    assert len([line for line in app.logs if "configured stream Secret" in line]) == 1


def test_stream_entries_can_come_from_a_yaml_file(app, svc, clock, tmp_path, monkeypatch):
    _streams(svc)
    path = tmp_path / "streams.yaml"
    path.write_text("streams:\n  - name: From file\n    kind: kinesis\n"
                    "    stream: file-logs\n    region: us-east-1\n")
    monkeypatch.setenv("TRAILGREP_STREAMS_FILE", str(path))
    assert tick(svc, clock.advance(10))["streams"] == 1
    path.write_text("streams: nonsense\n")
    svc.tick(clock.advance(60))
    assert "must be a list" in svc.configured.status()["problem"]
    assert svc.store.count("connections") == 1               # the reader is kept


def test_due_threat_feeds_are_refreshed_by_the_tick(app, svc, clock, tmp_path):
    asked = []

    def transport(request):
        asked.append(request.url)
        return Response(200, FEODO_CSV.encode("utf-8"))
    svc.clients.feed_transport = transport
    assert tick(svc, clock.advance(10))["feeds"] == 0 and asked == []   # nothing configured

    app.config["threat_feeds"] = ["feodo_tracker", "no_such_feed"]
    svc.configured._next_feeds = 0.0
    assert tick(svc, clock.advance(10))["feeds"] == 1
    assert asked == [FEEDS["feodo_tracker"].url]
    store = svc.configured.lookup_store()
    assert store.exists("feodo_tracker") and store.info("feodo_tracker").rows == 1
    rows = {row["name"]: row for row in svc.configured.status()["feeds"]}
    assert rows["feodo_tracker"]["status"] == "fresh"
    assert rows["feodo_tracker"]["indicators"] == 1
    assert "no built-in feed named no_such_feed" in rows["no_such_feed"]["error"]

    # Not fetched again until the feed's own interval (an hour) has passed.
    assert tick(svc, clock.advance(600))["feeds"] == 0 and len(asked) == 1
    assert tick(svc, clock.advance(3600))["feeds"] == 1 and len(asked) == 2

    # A failing feed is reported and does not stop the tick.
    def broken(request):
        raise OSError("connection refused")
    svc.clients.feed_transport = broken
    counts = tick(svc, clock.advance(3700))
    assert counts["feeds"] == 0
    assert svc.configured.status()["feeds"][0]["status"] == "failed"
