"""The first day of a deployment: six different sources in one process.

Two arrive as files in a bucket, one is pulled from a vendor API, one is pushed through
the Splunk HEC door, one through the Elasticsearch bulk door and one over syslog. Every
source has its own connection and its own index, and one search per index, run through
the query layer, finds exactly what was sent. Nothing opens a port: the bucket is a
folder, the vendor is a list of answers, and the syslog sender is a scripted socket.
"""

import base64
import gzip
import json
import os

from intake_testlib import FakeSocket, indexed, make_push
from trailgrep.collect.transport import Response
from trailgrep.query import execute, parse
from trailgrep.sources import get_source

ACCOUNT = "111122223333"
TRAIL_KEY = ("AWSLogs/%s/CloudTrail/us-east-1/2026/12/20/%s_CloudTrail_us-east-1_a.json.gz"
             % (ACCOUNT, ACCOUNT))
ZEEK_KEY = "zeek/2026-12-20/dns.11:00:00-12:00:00.log.gz"


class Vendor(object):
    """A vendor API that answers from a list and then has nothing new."""

    def __init__(self):
        self.answers = []
        self.requests = []

    def add(self, body):
        self.answers.append(body)

    def __call__(self, request):
        self.requests.append(request)
        body = self.answers.pop(0) if self.answers else []
        return Response(200, {}, json.dumps(body).encode("utf-8"))


def samples(source_id):
    return list(get_source(source_id).samples)


def put(folder, key, text):
    path = os.path.join(str(folder), key)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with gzip.open(path, "wb") as handle:
        handle.write(text.encode("utf-8"))


def create(api, body):
    created = api("POST", "/v1/connections", body)
    assert created.status == 201, created.json_body()
    return created.json_body()


def accept(layer, live, conn, peer="10.0.0.9", port=5514):
    layer.bound[("tcp", port)].incoming.append((conn, (peer, 50000)))
    return live.accept_step()


def drain(session):
    for _ in range(1000):
        if not session.step():
            session.close()
            return
    raise AssertionError("the session did not finish")


def test_six_sources_arrive_in_their_own_indexes_and_one_search_each_finds_them(
        app, api, svc, intake, layer, clock, engine, tmp_path):
    bucket = tmp_path / "bucket"
    bucket.mkdir()
    local = {"type": "local", "path": str(bucket)}
    vendor = Vendor()
    svc.clients.collector_transport = vendor

    made = {
        "aws:cloudtrail": create(api, {"source_type": "aws:cloudtrail", "method": "s3",
                                       "name": "CloudTrail", "storage_account": local,
                                       "prefix": "AWSLogs/"}),
        "zeek:dns": create(api, {"source_type": "zeek:dns", "method": "s3",
                                 "name": "Zeek DNS", "storage_account": local,
                                 "prefix": "zeek/"}),
        "okta:system": create(api, {"source_type": "okta:system", "method": "pull",
                                    "name": "Okta",
                                    "config": {"domain": "example.okta.com",
                                               "api_token": "00-example-token-value"}}),
        "k8s:audit": make_push(api, "Kubernetes audit", "k8s:audit")[0],
        "windows:security": make_push(api, "Windows", "windows:security")[0],
        "syslog:rfc5424": make_push(api, "Network devices", "syslog:rfc5424")[0],
    }
    assert len({connection["index"] for connection in made.values()}) == 6
    intake.start()
    listener = api("POST", "/v1/intake/listeners",
                   {"name": "edge", "protocol": "tcp", "port": 5514,
                    "receiver_id": made["syslog:rfc5424"]["receiver"]["id"]})
    assert listener.status == 201, listener.json_body()

    # What every source sends: the reference samples of its source type.
    put(bucket, TRAIL_KEY, json.dumps({"Records": samples("aws:cloudtrail")}))
    put(bucket, ZEEK_KEY, "\n".join(sample["message"] for sample in samples("zeek:dns")) + "\n")
    vendor.add(samples("okta:system"))
    for sample in samples("k8s:audit"):
        sent = api("POST", "/services/collector/event",
                   body=json.dumps({"event": sample}).encode("utf-8"),
                   headers={"Authorization": "Splunk %s"
                            % made["k8s:audit"]["receiver"]["token"]})
        assert sent.status == 200, sent.json_body()
    windows = made["windows:security"]["receiver"]
    bulk = "".join(json.dumps({"create": {"_index": "winlogbeat"}}) + "\n"
                   + json.dumps(sample) + "\n" for sample in samples("windows:security"))
    key = base64.b64encode(("id:%s" % windows["token"]).encode("ascii")).decode("ascii")
    sent = api("POST", "/v1/collect/elastic/%s/_bulk" % windows["id"],
               body=bulk.encode("utf-8"), headers={"Authorization": "ApiKey %s" % key})
    assert sent.status == 200 and sent.json_body()["errors"] is False, sent.json_body()
    lines = [sample["message"].encode("utf-8") for sample in samples("syslog:rfc5424")]
    (live,) = intake.listeners.running()
    drain(accept(layer, live, FakeSocket(
        b"".join(b"%d %s" % (len(line), line) for line in lines), b"")))
    intake.tick()

    svc.tick(clock.advance(70))
    svc.tick(clock.advance(70))

    for source_id, connection in made.items():
        found = execute(parse("_index=%s | stats count() as events, dc(_id) as ids by _type"
                              % connection["index"]), engine, None, None, now=clock.now)
        expected = len(samples(source_id))
        assert found.columns == ["_type", "events", "ids"], source_id
        assert found.rows == [[source_id, expected, expected]], source_id
        normalized = execute(parse("_index=%s ecs.event.provider=*" % connection["index"]),
                             engine, None, None, now=clock.now)
        assert len(normalized.events) == expected, source_id
        health = api("GET", "/v1/connections/%s/health" % connection["id"]).json_body()
        assert health["status"] == "healthy", (source_id, health["reason"])
        metered = sum(entry["amount"] for entry in app.usage_log
                      if entry["metric"] == "bytes_ingested"
                      and entry.get("connection_id") == connection["id"])
        assert metered > 0, source_id
    listed = api("GET", "/v1/connections").json_body()["items"]
    assert sorted(item["source_type"] for item in listed) == sorted(made)
    assert all(item["events_24h"] == len(samples(item["source_type"])) for item in listed)
    # The credential of the pulled source is in no log line and no answer of the API.
    assert "00-example-token-value" not in json.dumps([app.logs, listed])


def test_json_lines_over_syslog_reach_a_json_source_type_as_fields(app, api, svc, intake,
                                                                  layer, clock):
    connection, _token, receiver = make_push(api, "Suricata", "suricata:eve")
    intake.start()
    listener = api("POST", "/v1/intake/listeners",
                   {"name": "eve", "protocol": "tcp", "port": 5514, "receiver_id": receiver})
    assert listener.status == 201, listener.json_body()
    sent = samples("suricata:eve")
    (live,) = intake.listeners.running()
    drain(accept(layer, live, FakeSocket(
        b"".join(json.dumps(sample).encode("utf-8") + b"\n" for sample in sent), b"")))
    intake.tick()
    events = indexed(app, svc, clock, connection["index"])
    assert len(events) == len(sent)
    for event in events:
        assert "message" not in event
        assert event["event_type"] in {sample["event_type"] for sample in sent}
        assert event["ecs"]["event"]["provider"]
        assert event["syslog"]["peer"] == "10.0.0.9"       # what the listener adds stays
    # The time is the event's own, not the time the line arrived.
    assert sorted(event["_time"][:10] for event in events) == sorted(
        sample["timestamp"][:10] for sample in sent)
