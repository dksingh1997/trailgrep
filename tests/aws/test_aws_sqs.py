"""SQS client, S3 notification parsing and the at-least-once event source. No network."""

import json

import pytest
from fakes_aws import KEYS, T0, Clock, Sleeps

from trailgrep.aws.http import Response, TransportError
from trailgrep.aws.jsonapi import AwsApiError
from trailgrep.aws.sqs import (
    NotificationError,
    S3EventSource,
    S3Object,
    SqsClient,
    parse_s3_notification,
    queue_region,
)

QUEUE = "https://sqs.eu-west-1.amazonaws.com/111122223333/trailgrep-s3-events"


def json_error(status, kind, message):
    return Response(status, {"x-amzn-query-error": "%s;Sender" % kind.split("#")[-1]},
                    json.dumps({"__type": kind, "message": message}).encode())


class FakeSqs(object):
    """A queue with visibility timeouts, behind the SQS JSON protocol."""

    def __init__(self, clock):
        self.clock = clock
        self.messages = []  # dicts: id, body, visible_at, receives, deleted
        self.failures = []
        self.calls = []
        self.requests = []
        self.bad_handles = set()

    def send(self, body):
        if not isinstance(body, str):
            body = json.dumps(body)
        self.messages.append({"id": "msg-%d" % len(self.messages), "body": body,
                              "visible_at": 0.0, "receives": 0, "deleted": False})

    def visible(self):
        return [m["id"] for m in self.messages
                if not m["deleted"] and m["visible_at"] <= self.clock()]

    def remaining(self):
        return [m["id"] for m in self.messages if not m["deleted"]]

    def _find(self, handle):
        number, _, receives = handle[len("handle-"):].partition("#")
        message = self.messages[int(number)]
        if handle in self.bad_handles or message["deleted"] or int(receives) != message["receives"]:
            return None
        return message

    def __call__(self, request):
        self.requests.append(request)
        assert request.method == "POST" and request.url == "https://sqs.eu-west-1.amazonaws.com/"
        assert request.headers["Content-Type"] == "application/x-amz-json-1.0"
        assert "/eu-west-1/sqs/aws4_request" in request.headers["Authorization"]
        action = request.headers["X-Amz-Target"].split(".")[1]
        payload = json.loads(request.body)
        self.calls.append((action, payload))
        assert payload["QueueUrl"] == QUEUE
        if self.failures:
            failure = self.failures.pop(0)
            if isinstance(failure, Exception):
                raise failure
            return failure
        return Response(200, {"content-type": "application/x-amz-json-1.0"},
                        json.dumps(getattr(self, action)(payload)).encode())

    def ReceiveMessage(self, payload):
        out = []
        for index, message in enumerate(self.messages):
            if len(out) >= payload["MaxNumberOfMessages"]:
                break
            if message["deleted"] or message["visible_at"] > self.clock():
                continue
            message["receives"] += 1
            message["visible_at"] = self.clock() + payload.get("VisibilityTimeout", 30)
            out.append({"MessageId": message["id"], "Body": message["body"],
                        "ReceiptHandle": "handle-%d#%d" % (index, message["receives"]),
                        "MD5OfBody": "0" * 32,
                        "Attributes": {"ApproximateReceiveCount": str(message["receives"]),
                                       "SentTimestamp": "1798113600000"}})
        return {"Messages": out} if out else {}

    def DeleteMessageBatch(self, payload):
        reply = {"Successful": [], "Failed": []}
        for entry in payload["Entries"]:
            message = self._find(entry["ReceiptHandle"])
            if message is None:
                reply["Failed"].append({"Id": entry["Id"], "Code": "ReceiptHandleIsInvalid",
                                        "Message": "The receipt handle has expired.",
                                        "SenderFault": True})
            else:
                message["deleted"] = True
                reply["Successful"].append({"Id": entry["Id"]})
        return reply

    def ChangeMessageVisibility(self, payload):
        message = self._find(payload["ReceiptHandle"])
        if message is None:
            raise AssertionError("visibility change for an unknown handle")
        message["visible_at"] = self.clock() + payload["VisibilityTimeout"]
        return {}


def make():
    clock = Clock()
    queue = FakeSqs(clock)
    sleeps = Sleeps()
    client = SqsClient(QUEUE, credentials=KEYS, transport=queue, sleep=sleeps, clock=clock,
                       rand=lambda: 1.0, environ={"HOME": "/nonexistent"})
    return client, queue, clock, sleeps


# -- client --------------------------------------------------------------------------------


def test_queue_region_from_each_url_shape():
    assert queue_region(QUEUE) == "eu-west-1"
    assert queue_region("https://sqs.cn-north-1.amazonaws.com.cn/111122223333/q") == "cn-north-1"
    assert queue_region("https://us-west-2.queue.amazonaws.com/111122223333/q") == "us-west-2"
    assert queue_region("https://queue.amazonaws.com/111122223333/q") == "us-east-1"
    assert queue_region("http://sqs.internal.example.com:4566/000000000000/q") is None
    private = SqsClient("http://sqs.internal.example.com:4566/000000000000/q", region="us-east-2",
                        credentials=KEYS)
    assert private._api.endpoint == "http://sqs.internal.example.com:4566"
    with pytest.raises(ValueError):
        SqsClient("sqs.eu-west-1.amazonaws.com/111122223333/q")


def test_receive_long_polls_and_returns_messages():
    client, queue, _, _ = make()
    assert client.receive_message() == []
    action, payload = queue.calls[0]
    assert action == "ReceiveMessage"
    assert payload == {"QueueUrl": QUEUE, "MaxNumberOfMessages": 10, "WaitTimeSeconds": 20,
                       "MessageSystemAttributeNames": ["ApproximateReceiveCount", "SentTimestamp"]}
    assert queue.requests[0].timeout == 35.0  # longer than the long poll
    assert queue.requests[0].headers["X-Amz-Target"] == "AmazonSQS.ReceiveMessage"
    queue.send("first")
    queue.send("second")
    got = client.receive_message(max_messages=1, wait_seconds=0, visibility_timeout=120)
    assert [(m["Body"], m["Attributes"]["ApproximateReceiveCount"]) for m in got] == [("first", "1")]
    assert queue.calls[-1][1]["VisibilityTimeout"] == 120
    assert client.receive_message(max_messages=99, wait_seconds=99)[0]["Body"] == "second"
    assert queue.calls[-1][1]["MaxNumberOfMessages"] == 10
    assert queue.calls[-1][1]["WaitTimeSeconds"] == 20


def test_delete_batches_of_ten_and_reports_failures():
    client, queue, _, _ = make()
    for number in range(23):
        queue.send("m%d" % number)
    handles = []
    while True:
        got = client.receive_message(wait_seconds=0)
        if not got:
            break
        handles += [message["ReceiptHandle"] for message in got]
    assert len(handles) == 23
    queue.bad_handles.add(handles[11])
    failed = client.delete_message_batch(handles)
    assert failed == [{"ReceiptHandle": handles[11], "Code": "ReceiptHandleIsInvalid",
                       "Message": "The receipt handle has expired."}]
    sizes = [len(payload["Entries"]) for action, payload in queue.calls
             if action == "DeleteMessageBatch"]
    assert sizes == [10, 10, 3]
    assert queue.remaining() == ["msg-11"]
    assert client.delete_message_batch([]) == []


def test_change_visibility_and_errors():
    client, queue, clock, sleeps = make()
    queue.send("m")
    handle = client.receive_message(wait_seconds=0, visibility_timeout=30)[0]["ReceiptHandle"]
    client.change_message_visibility(handle, 600)
    assert queue.messages[0]["visible_at"] == T0 + 600
    queue.failures.append(json_error(400, "com.amazonaws.sqs#QueueDoesNotExist",
                                     "The specified queue does not exist."))
    with pytest.raises(AwsApiError) as caught:
        client.receive_message()
    assert (caught.value.code, caught.value.status) == ("QueueDoesNotExist", 400)
    assert sleeps == []
    queue.failures += [json_error(400, "com.amazonaws.sqs#RequestThrottled", "Slow down."),
                       Response(503, {}, b"Service Unavailable"),
                       TransportError("POST https://sqs.eu-west-1.amazonaws.com/ failed: timed out")]
    assert client.receive_message(wait_seconds=0) == []
    assert sleeps == [0.5, 1.0, 2.0]
    queue.failures += [Response(500, {}, b"")] * 4
    with pytest.raises(AwsApiError, match="HTTP 500"):
        client.receive_message()
    queue.failures.append(Response(200, {}, b"<html>not json</html>"))
    with pytest.raises(AwsApiError, match="not JSON"):
        client.receive_message()


# -- notification parsing ------------------------------------------------------------------


def record(key, bucket="amzn-s3-demo-bucket", name="ObjectCreated:Put", size=1024,
           etag="d41d8cd98f00b204e9800998ecf8427e"):
    return {"eventVersion": "2.7", "eventSource": "aws:s3", "awsRegion": "us-west-2",
            "eventTime": "2026-12-24T12:00:00.000Z", "eventName": name,
            "userIdentity": {"principalId": "AIDAJDPLRKLG7UEXAMPLE"},
            "requestParameters": {"sourceIPAddress": "198.51.100.7"},
            "responseElements": {"x-amz-request-id": "C3D13FE58DE4C810"},
            "s3": {"s3SchemaVersion": "1.0", "configurationId": "trailgrep-ingest",
                   "bucket": {"name": bucket, "ownerIdentity": {"principalId": "A3NL1KOZZKExample"},
                              "arn": "arn:aws:s3:::" + bucket},
                   "object": {"key": key, "size": size, "eTag": etag,
                              "sequencer": "0055AED6DCD90281E5"}}}


def direct(*records):
    return json.dumps({"Records": list(records)})


def sns(message, raw_type="Notification"):
    return json.dumps({
        "Type": raw_type, "MessageId": "da41e39f-ea4d-435a-b922-c6aae3915ebe",
        "TopicArn": "arn:aws:sns:us-west-2:111122223333:trailgrep-s3-events",
        "Subject": "Amazon S3 Notification", "Message": message,
        "Timestamp": "2026-12-24T12:00:01.000Z", "SignatureVersion": "1",
        "Signature": "EXAMPLE", "SigningCertURL": "https://sns.us-west-2.amazonaws.com/x.pem",
        "UnsubscribeURL": "https://sns.us-west-2.amazonaws.com/?Action=Unsubscribe"})


def eventbridge(key, detail_type="Object Created", source="aws.s3", size=5):
    item = {"key": key, "etag": "b1946ac92492d2347c6235b4d2611184",
            "version-id": "IYV3p45BT0ac8hjHg1houSdS1a.Mro8e", "sequencer": "617f08299329d189"}
    if size is not None:
        item["size"] = size
    return json.dumps({
        "version": "0", "id": "17793124-05d4-b198-2fde-7ededc63b103", "detail-type": detail_type,
        "source": source, "account": "111122223333", "time": "2026-12-24T12:00:00Z",
        "region": "ca-central-1", "resources": ["arn:aws:s3:::amzn-s3-demo-bucket1"],
        "detail": {"version": "0", "event-version": "1.3",
                   "bucket": {"name": "amzn-s3-demo-bucket1"}, "object": item,
                   "request-id": "N4N7GDK58NMKJ12R", "requester": "111122223333",
                   "source-ip-address": "198.51.100.7", "reason": "PutObject"}})


TEST_EVENT = json.dumps({"Service": "Amazon S3", "Event": "s3:TestEvent",
                         "Time": "2026-12-24T12:00:00.000Z", "Bucket": "amzn-s3-demo-bucket",
                         "RequestId": "5582815E1AEA5ADF", "HostId": "8cLeGAmw098X5cv4EXAMPLE"})


def test_notification_delivered_directly():
    assert parse_s3_notification(direct(record("AWSLogs/111122223333/CloudTrail/a.json.gz"))) == [
        S3Object("amzn-s3-demo-bucket", "AWSLogs/111122223333/CloudTrail/a.json.gz", 1024,
                 "d41d8cd98f00b204e9800998ecf8427e")]
    several = parse_s3_notification(direct(record("a"), record("b", bucket="other"), record("c")))
    assert [(item.bucket, item.key) for item in several] == [
        ("amzn-s3-demo-bucket", "a"), ("other", "b"), ("amzn-s3-demo-bucket", "c")]
    assert parse_s3_notification(direct(record("a")).encode("utf-8"))[0].key == "a"
    assert parse_s3_notification(json.loads(direct(record("a"))))[0].key == "a"


def test_notification_wrapped_by_sns_and_by_sns_twice():
    inner = direct(record("logs/2026/12/24/a.json.gz", size=77))
    assert parse_s3_notification(sns(inner)) == [
        S3Object("amzn-s3-demo-bucket", "logs/2026/12/24/a.json.gz", 77,
                 "d41d8cd98f00b204e9800998ecf8427e")]
    assert parse_s3_notification(sns(sns(inner)))[0].key == "logs/2026/12/24/a.json.gz"
    with pytest.raises(NotificationError, match="wrapped too many times"):
        parse_s3_notification(sns(sns(sns(sns(sns(inner))))))


def test_notification_through_eventbridge_directly_and_via_sns():
    expected = [S3Object("amzn-s3-demo-bucket1", "example-key", 5,
                         "b1946ac92492d2347c6235b4d2611184")]
    assert parse_s3_notification(eventbridge("example-key")) == expected
    assert parse_s3_notification(sns(eventbridge("example-key"))) == expected
    assert parse_s3_notification(eventbridge("k", size=None))[0].size is None
    assert parse_s3_notification(eventbridge("k", detail_type="Object Deleted")) == []
    assert parse_s3_notification(eventbridge("k", detail_type="Object Restore Completed")) == []
    assert parse_s3_notification(eventbridge("k", source="aws.ec2")) == []


def test_test_events_and_events_that_create_nothing_are_ignored():
    assert parse_s3_notification(TEST_EVENT) == []
    assert parse_s3_notification(sns(TEST_EVENT)) == []
    assert parse_s3_notification(direct(record("k", name="ObjectRemoved:Delete"))) == []
    assert parse_s3_notification(direct(record("k", name="ObjectRestore:Completed"))) == []
    assert parse_s3_notification(direct(record("k", name="MultipartUpload:PartUploaded"))) == []
    mixed = direct(record("gone", name="ObjectRemoved:DeleteMarkerCreated"),
                   record("kept", name="ObjectCreated:CompleteMultipartUpload"),
                   record("copied", name="ObjectCreated:Copy"))
    assert [item.key for item in parse_s3_notification(mixed)] == ["kept", "copied"]
    assert parse_s3_notification(direct()) == []


@pytest.mark.parametrize("encoded, key", [
    ("red+flower.jpg", "red flower.jpg"),
    ("a%2Bb/c+d%2Be.log", "a+b/c d+e.log"),
    ("caf%C3%A9/%E2%98%83+snow.log", "caf\u00e9/\u2603 snow.log"),
    ("100%25/literal%252Bplus", "100%/literal%2Bplus"),
    ("dt%3D2026-12-24/hour%3D12/part-0000.json.gz", "dt=2026-12-24/hour=12/part-0000.json.gz"),
    ("%E6%97%A5%E6%9C%AC%E8%AA%9E/%F0%9F%94%92.json", "\u65e5\u672c\u8a9e/\U0001f512.json"),
    ("plain/key.json", "plain/key.json"),
])
def test_keys_in_s3_notifications_are_url_decoded(encoded, key):
    assert parse_s3_notification(direct(record(encoded)))[0].key == key
    assert parse_s3_notification(sns(direct(record(encoded))))[0].key == key


@pytest.mark.parametrize("key", ["red flower.jpg", "a+b/c d+e.log", "100%/literal%2Bplus",
                                 "caf\u00e9/\u2603 snow.log"])
def test_keys_in_eventbridge_events_are_left_as_they_are(key):
    assert parse_s3_notification(eventbridge(key))[0].key == key


@pytest.mark.parametrize("body, message", [
    ("not json at all", "not JSON"),
    ("[1, 2, 3]", "not a JSON object"),
    ('{"hello": "world"}', "not an S3 event notification"),
    (json.dumps({"Records": [{"eventSource": "aws:s3", "eventName": "ObjectCreated:Put",
                              "s3": {"bucket": {"name": "b"}, "object": {}}}]}),
     "without a bucket or key"),
    (json.dumps({"Type": "Notification", "TopicArn": "arn:aws:sns:us-west-2:111122223333:t",
                 "Message": "plain text, not a notification"}), "not JSON"),
])
def test_unknown_shapes_are_errors(body, message):
    with pytest.raises(NotificationError, match=message):
        parse_s3_notification(body)


# -- the event source ----------------------------------------------------------------------


def source_with(*bodies, **options):
    client, queue, clock, _ = make()
    for body in bodies:
        queue.send(body)
    options.setdefault("visibility_timeout", 300)
    options.setdefault("wait_seconds", 0)
    return S3EventSource(client, clock=clock, **options), queue, clock


def test_events_unpack_and_a_message_is_deleted_only_after_every_object_is_confirmed():
    source, queue, _ = source_with(direct(record("a+b.json"), record("c.json", size=9)))
    events = source.poll()
    assert [tuple(event) for event in events] == [
        ("amzn-s3-demo-bucket", "a b.json", 1024, "d41d8cd98f00b204e9800998ecf8427e"),
        ("amzn-s3-demo-bucket", "c.json", 9, "d41d8cd98f00b204e9800998ecf8427e")]
    bucket, key, size, etag = events[0]
    assert (bucket, key, size) == ("amzn-s3-demo-bucket", "a b.json", 1024)
    assert "a b.json" in repr(events[0]) and "handle" not in repr(events[0])
    source.ack(events[0])
    source.flush()
    assert queue.remaining() == ["msg-0"] and source.in_flight == 1  # one object outstanding
    source.ack(events[1])
    source.ack(events[1])  # confirming twice is harmless
    source.flush()
    assert queue.remaining() == [] and source.in_flight == 0


def test_unconfirmed_objects_are_delivered_again_after_a_crash():
    source, queue, clock = source_with(direct(record("a.json")), direct(record("b.json")))
    first = source.poll()
    source.ack(first[0])
    # The process dies here: b.json was received but never confirmed, a.json's delete
    # was not flushed. A new process starts later.
    clock.now += 301
    restarted = S3EventSource(source.client, visibility_timeout=300, wait_seconds=0, clock=clock)
    again = restarted.poll()
    assert sorted(event.key for event in again) == ["a.json", "b.json"]  # at least once
    for event in again:
        restarted.ack(event)
    restarted.close()
    assert queue.remaining() == []


def test_a_failed_object_keeps_its_message_and_brings_it_back_soon():
    source, queue, clock = source_with(direct(record("ok.json"), record("broken.json")),
                                       retry_delay=45)
    ok, broken = source.poll()
    source.ack(ok)
    source.fail(broken)
    source.flush()
    assert queue.remaining() == ["msg-0"] and source.in_flight == 0
    assert queue.messages[0]["visible_at"] == clock.now + 45
    assert queue.calls[-1] == ("ChangeMessageVisibility", {
        "QueueUrl": QUEUE, "ReceiptHandle": "handle-0#1", "VisibilityTimeout": 45})
    clock.now += 46
    assert [event.key for event in source.poll()] == ["ok.json", "broken.json"]


def test_visibility_is_extended_while_work_is_in_flight():
    source, queue, clock = source_with(direct(record("slow.json")))
    (event,) = source.poll()
    assert queue.messages[0]["visible_at"] == T0 + 300
    clock.now += 100
    assert source.heartbeat() == 0  # more than half the timeout is left
    clock.now += 60  # 140 seconds left: due
    assert source.heartbeat() == 1
    assert queue.messages[0]["visible_at"] == clock.now + 300
    assert source.heartbeat() == 0
    for _ in range(10):  # an ingest that takes 25 minutes in all
        clock.now += 150
        source.heartbeat()
        assert queue.visible() == []  # never handed to another receiver meanwhile
    source.ack(event)
    assert source.heartbeat() == 0
    source.close()
    assert queue.remaining() == []


def test_poll_extends_in_flight_messages_and_flushes_confirmed_ones():
    source, queue, clock = source_with(direct(record("slow.json")), direct(record("fast.json")),
                                       max_messages=1)
    (slow,) = source.poll()
    clock.now += 200
    (fast,) = source.poll()  # polling again keeps the slow message hidden
    assert queue.messages[0]["visible_at"] == clock.now + 300
    source.ack(fast)
    assert queue.remaining() == ["msg-0", "msg-1"]  # deletes are batched...
    assert source.poll() == []
    assert queue.remaining() == ["msg-0"]  # ...and sent at the next poll
    source.ack(slow)
    source.close()
    assert queue.remaining() == []


def test_test_messages_are_deleted_and_unparseable_ones_are_left_for_the_dead_letter_queue(caplog):
    source, queue, _ = source_with(TEST_EVENT, "definitely not a notification",
                                   direct(record("k", name="ObjectRemoved:Delete")),
                                   sns(direct(record("real.json"))))
    events = source.poll()
    assert [event.key for event in events] == ["real.json"]
    assert source.unparseable == 1 and "msg-1" in caplog.text
    source.ack(events[0])
    source.close()
    assert queue.remaining() == ["msg-1"]


def test_ten_confirmed_messages_are_deleted_without_waiting_for_the_next_poll():
    source, queue, _ = source_with(*[direct(record("k%d" % n)) for n in range(12)])
    events = source.poll() + source.poll()
    assert len(events) == 12
    for event in events[:9]:
        source.ack(event)
    assert len(queue.remaining()) == 12
    source.ack(events[9])
    assert len(queue.remaining()) == 2
    deletes = [payload for action, payload in queue.calls if action == "DeleteMessageBatch"]
    assert len(deletes) == 1 and len(deletes[0]["Entries"]) == 10


def test_delete_and_extend_failures_do_not_lose_or_block_anything(caplog):
    source, queue, clock = source_with(direct(record("a.json")), direct(record("b.json")))
    a, b = source.poll()
    source.ack(a)
    queue.failures += [Response(500, {}, b"")] * 4  # the delete call fails, all retries
    assert source.flush() is False
    assert queue.remaining() == ["msg-0", "msg-1"]
    assert source.flush() is True  # kept, and deleted at the next attempt
    assert queue.remaining() == ["msg-1"]
    clock.now += 200
    queue.failures.append(json_error(400, "com.amazonaws.sqs#ReceiptHandleIsInvalid",
                                     "The receipt handle has expired."))
    assert source.heartbeat() == 0
    assert "could not extend SQS message visibility (ReceiptHandleIsInvalid)" in caplog.text
    assert source.heartbeat() == 0  # not tried again for a message that is gone
    assert len([c for c in queue.calls if c[0] == "ChangeMessageVisibility"]) == 1
    source.ack(b)
    source.close()


def test_heartbeat_thread_starts_and_stops():
    source, queue, clock = source_with(direct(record("slow.json")), visibility_timeout=4)
    source.poll()
    clock.now += 3
    stop = source.start_heartbeat(interval=0.01)
    import time
    deadline = time.time() + 5
    while queue.messages[0]["visible_at"] != clock.now + 4 and time.time() < deadline:
        time.sleep(0.01)
    stop()
    assert queue.messages[0]["visible_at"] == clock.now + 4


def test_notifications_yield_none_when_the_queue_is_quiet_and_fit_the_ingest_runner():
    source, queue, _ = source_with(direct(record("a.json.gz"), record("b.json.gz")))
    stream = source.notifications()
    first, second = next(stream), next(stream)
    # The attributes `IngestRunner.watch` reads from a notification.
    assert (first.key, first.size, first.etag) == (
        "a.json.gz", 1024, "d41d8cd98f00b204e9800998ecf8427e")
    assert second.key == "b.json.gz"
    source.ack(first)
    source.ack(second)
    assert next(stream) is None  # an empty poll: the caller may send what is waiting
    assert queue.remaining() == [] and source.in_flight == 0
    assert next(stream) is None
