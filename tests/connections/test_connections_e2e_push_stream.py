"""End to end, through the public API handlers only: HTTP push (the audit log Notion
sends to a webhook) and a stream (Kubernetes audit events on Kinesis). See
connections_flows.py for what "end to end" covers."""

import json
from urllib.parse import urlsplit

import pytest

from connections_conftest import AWS_ENVIRON, FakeAws, json_error
from connections_flows import Recorder, aws_service, error_of, failing, guided, lifecycle, \
    stream_readers
from trailgrep.sources import get_source
from trailgrep.streams.runner import StreamBatch

NOTION_INDEX = "notion-audit"
K8S_INDEX = "k8s-audit"
STREAM_ROLE = "arn:aws:iam::111122223333:role/trailgrep-read-eks-audit"
STREAM_EXTERNAL_ID = "0f1e2d3c4b5a69788796a5b4c3d2e1f0"


def notion_event(number):
    """One audit event as Notion sends it to a SIEM webhook."""
    event = json.loads(json.dumps(get_source("notion:audit").samples[0]))
    event["event"]["id"] = "notion-%d" % number
    event["event"]["timestamp"] = "2026-12-20T11:59:%02d.000Z" % number
    return event


def test_notion_webhook_push_from_the_catalogue_to_delete(app, api, svc, clock):
    api = Recorder(api)
    count = lambda: len(app.engine.events(NOTION_INDEX))      # noqa: E731

    # 1. The catalogue entry. Nothing to enter: Trailgrep makes the endpoint and the token.
    assert error_of(api("GET", "/v1/sources/notion"), 404)["suggestions"] == ["notion:audit"]
    push = guided(api("GET", "/v1/sources/notion:audit").json_body(), "push")
    assert push["fields"] == [] and push["first_event"]["seconds"] <= 60
    assert any("HEC URL" in step for step in push["prepare"])

    # 2. A way this source cannot be connected says which ways it can.
    wrong_way = error_of(api("POST", "/v1/connections/test",
                             {"source_type": "notion:audit", "method": "pull"}))
    assert wrong_way["field"] == "method" and "push" in wrong_way["allowed"]
    assert wrong_way["use"]["method"] == "push"

    # 3. Test and preview before anything exists: a pasted event shows how it will parse.
    tested = api("POST", "/v1/connections/test", push["request"]).json_body()
    assert tested["ok"] is True and "creates the endpoint" in tested["checks"][0]["detail"]
    nothing = error_of(api("POST", "/v1/connections/preview", push["request"]))
    assert nothing["field"] == "samples" and "Paste one or more events" in nothing["message"]
    shown = api("POST", "/v1/connections/preview", dict(
        push["request"], samples=[json.dumps(notion_event(1))])).json_body()
    assert len(shown["events"]) == 1 and shown["events"][0]["normalised"]
    assert shown["events"][0]["timestamp"]["value"].startswith("2026-12-20T11:59:01")
    # The same event without its wrapper, as an HEC sender delivers it, is not reported
    # as a set of fields Trailgrep does not know.
    bare = api("POST", "/v1/connections/preview", dict(
        push["request"], samples=[notion_event(2)["event"]])).json_body()
    assert bare["warnings"] == [] and bare["summary"]["unknown_fields"] == []
    assert bare["events"][0]["normalised"] == shown["events"][0]["normalised"]

    # 4. Create with the catalogue's request as it is. The answer is all a sender needs.
    created = api("POST", "/v1/connections", push["request"])
    assert created.status == 201, created.json_body()
    made = created.json_body()
    receiver = made["receiver"]
    token = receiver["token"]
    assert made["index"] == NOTION_INDEX and made["status"] == "waiting"
    assert receiver["token_included"] is True and "shown once" in receiver["token_note"]
    assert receiver["hec_url"] == "https://trailgrep.example.com/services/collector/event"
    assert "receiver.senders.curl.text" in made["first_event"]["text"]
    assert made["first_event"]["seconds"] <= 60
    webhook = receiver["senders"]["webhook"]
    path = urlsplit(webhook["url"]).path
    assert webhook["method"] == "POST" and token in webhook["headers"]["Authorization"]
    after_create = len(api.replies)

    # 5. A sender set up wrongly is told what to change.
    no_token = error_of(api("POST", path + "?token=" + token, notion_event(2)), 401)
    assert "Authorization: Bearer" in no_token["message"]
    assert "Tokens in the URL are not accepted" in no_token["message"]
    bad_token = error_of(api("POST", path, notion_event(2),
                             headers={"Authorization": "Bearer trailgrep_push_wrong"}), 403)
    assert bad_token["code"] == "invalid_token" and "token of this connection" in bad_token[
        "message"]
    assert api("GET", "/v1/connections/%s" % made["id"]).json_body()[
        "waiting_for_first_event"] is True

    # 6. First events: one through the webhook settings of the answer, then two the way
    # Notion delivers them, to the HEC-compatible address.
    sent = api(webhook["method"], path, notion_event(2), headers=webhook["headers"])
    assert sent.status == 200 and sent.json_body()["accepted"] == 1
    assert api("GET", "/v1/connections/%s" % made["id"]).json_body()[
        "waiting_for_first_event"] is False            # seen at once, before it is indexed
    hec = api("POST", urlsplit(receiver["hec_url"]).path,
              body=(json.dumps(notion_event(3)) + json.dumps(notion_event(4))).encode("utf-8"),
              headers={"Authorization": "Splunk %s" % token})
    assert hec.status == 200 and hec.json_body() == {"text": "Success", "code": 0}
    svc.tick(clock.advance(10))
    events = app.engine.events(NOTION_INDEX)
    # The HEC address unwraps its `event` envelope; the plain webhook keeps what was
    # sent. The normalised fields are the same either way.
    assert sorted((event.get("event") or event)["id"] for event in events) == [
        "notion-2", "notion-3", "notion-4"]
    assert all(event["_type"] == "notion:audit" for event in events)
    assert {event["ecs"]["event"]["action"] for event in events} == {
        "page.permissions.shared_to_web"}
    assert {event["ecs"]["user"]["email"] for event in events} == {"alice@example.com"}
    assert all(event["_time"].startswith("2026-12-20T11:59:0") for event in events)

    # 7. Health. After the create answer the token is in no reply.
    health = api("GET", "/v1/connections/%s/health" % made["id"]).json_body()
    assert health["status"] == "healthy" and health["events_1h"] == 3
    assert api("GET", "/v1/connections/%s" % made["id"]).json_body()["receiver"][
        "token_hint"] == token[-4:]
    api("GET", "/v1/connections")
    api("GET", "/v1/collect-rules")

    # 8. Pause, resume, edit, delete. A paused endpoint answers 503 with the way out, so
    # a sender keeps the events and sends them again; a deleted one refuses the token.
    numbers = iter(range(5, 15))
    waiting = []
    refusals = []

    def arrive():
        event = notion_event(next(numbers))
        answer = api("POST", path, event, headers=webhook["headers"])
        if answer.status != 200:
            refusals.append((answer.status, answer.json_body()["error"]))
            waiting.append(event)

    def send_again():
        while waiting:
            assert api("POST", path, waiting.pop(), headers=webhook["headers"]).status == 200
    lifecycle(api, svc, clock, made["id"], "Notion audit log", arrive, count,
              on_resume=send_again)
    assert [(status, error["code"]) for status, error in refusals] == [
        (503, "paused"), (403, "invalid_token")]
    assert "/v1/connections/%s/resume" % made["id"] in refusals[0][1]["message"]
    assert "deleted connection" in refusals[1][1]["message"]
    assert all(token not in text for text in api.replies[after_create:])


@pytest.fixture
def aws():
    return FakeAws()


def audit_event(number):
    event = json.loads(json.dumps(get_source("k8s:audit").samples[0]))
    event["auditID"] = "audit-%d" % number
    event["requestReceivedTimestamp"] = "2026-12-20T11:59:%02d.000000Z" % number
    event["stageTimestamp"] = "2026-12-20T11:59:%02d.500000Z" % number
    return event


def test_kubernetes_audit_stream_from_the_catalogue_to_delete(app, api, aws, clock, transport,
                                                              tmp_path):
    svc = aws_service(app, clock, aws, transport, tmp_path)
    kinesis = stream_readers(svc)
    readers = kinesis.readers
    api = Recorder(api)
    count = lambda: len(app.engine.events(K8S_INDEX))         # noqa: E731

    # 1. The catalogue entry.
    assert error_of(api("GET", "/v1/sources/kubernetes"), 404)["suggestions"] == ["k8s:audit"]
    stream = guided(api("GET", "/v1/sources/k8s:audit").json_body(), "stream")
    assert stream["first_event"]["seconds"] <= 60
    assert any("kinesis:GetRecords" in line for line in stream["permissions"])
    fields = {field["name"]: field for field in stream["fields"]}
    assert fields["start"]["default"] == "latest" and fields["external_id"]["required"] is False

    # 2. What is wrong with a first draft, field by field.
    test = lambda **config: api("POST", "/v1/connections/test", {      # noqa: E731
        "source_type": "k8s:audit", "method": "stream", "config": config})
    untouched = error_of(api("POST", "/v1/connections/test", stream["request"]))
    assert untouched["field"] == "config.stream" and untouched["reason"] == "placeholder"
    assert "Kinesis > Data streams" in untouched["message"]
    assert error_of(test())["field"] == "config.kind"
    no_stream = error_of(test(kind="kinesis", region="us-east-1"))
    assert no_stream["field"] == "config.stream" and "for example app-logs" in no_stream[
        "message"]
    no_topics = error_of(test(kind="kafka", bootstrap="broker.example.com:9092"))
    assert no_topics["field"] == "config.topics"
    bad_start = error_of(test(kind="kinesis", stream="eks-audit", start="yesterday"))
    assert bad_start["field"] == "config.start" and "earliest" in bad_start["message"]

    # 3. What the vendor refuses, each with its own cause.
    config = {"kind": "kinesis", "stream": "eks-audit", "region": "us-east-1",
              "role_arn": STREAM_ROLE}
    ident, cause, detail, fix = failing(test(**config).json_body())
    assert cause == "bad_credentials" and "`config.external_id`" in fix    # the role wants it
    assert "stream" in fix and "bucket" not in fix
    config["external_id"] = STREAM_EXTERNAL_ID
    aws.fail["kinesis"] = json_error(400, "ResourceNotFoundException",
                                     "Stream eks-audit under account 111122223333 not found.")
    ident, cause, detail, fix = failing(test(**config).json_body())
    assert cause == "not_found" and "eks-audit in us-east-1" in detail and "region" in fix
    aws.fail["kinesis"] = json_error(400, "AccessDeniedException", "User is not authorized "
                                     "to perform: kinesis:ListShards")
    ident, cause, detail, fix = failing(test(**config).json_body())
    assert cause == "no_permission" and "kinesis:GetRecords" in fix
    aws.fail.clear()

    # 4. Test passes, create answers with what happens next.
    draft = {"source_type": "k8s:audit", "method": "stream", "name": "EKS audit",
             "config": config}
    tested = api("POST", "/v1/connections/test", draft).json_body()
    assert tested["ok"] is True
    assert tested["checks"][0]["detail"] == "Found 2 shards (1 open) in eks-audit."
    created = api("POST", "/v1/connections", draft)
    assert created.status == 201, created.json_body()
    made = created.json_body()
    assert made["index"] == K8S_INDEX and made["status"] == "waiting"
    assert "first record on the stream" in made["reason"]
    assert made["first_event"]["seconds"] <= 60
    assert made["config"]["stream"] == "eks-audit" and made["config"]["secret_fields"] == []

    # 5. First events: the reader is opened on the first tick, a record is indexed on
    # the next, and only then is the position committed.
    svc.tick(clock.advance(10))
    assert len(readers) == 1 and readers[0].config["external_id"] == STREAM_EXTERNAL_ID
    positions = iter(range(1, 20))

    def arrive():
        number = next(positions)
        kinesis.put(StreamBatch([audit_event(number)], {"shardId-000000000001": str(number)}))
    arrive()
    svc.tick(clock.advance(10))
    events = app.engine.events(K8S_INDEX)
    assert [event["auditID"] for event in events] == ["audit-1"]
    assert events[0]["_type"] == "k8s:audit" and events[0]["ecs"]
    assert readers[0].committed == [{"shardId-000000000001": "1"}]
    health = api("GET", "/v1/connections/%s/health" % made["id"]).json_body()
    assert health["status"] == "healthy" and health["events_1h"] == 1

    # 6. Pause closes the reader; resume opens one that continues; edit; delete.
    lifecycle(api, svc, clock, made["id"], "EKS audit", arrive, count)
    assert readers[0].closed is True and len(readers) >= 2
    assert readers[-1].closed is True              # deleting closes the last reader too
    api.never_returned(AWS_ENVIRON["AWS_SECRET_ACCESS_KEY"], "session-secret-EXAMPLE")
