"""Fixtures for the connections tests. Nothing here opens a network connection: vendor
APIs are a `FakeTransport`, buckets are folders under `tmp_path`, the engine is
`FakeEngine` and the clock is a number the test moves."""

import gzip
import hashlib
import json
import os
from urllib.parse import parse_qsl, unquote, urlsplit

import pytest

from trailgrep.api import Router
from trailgrep.api.routes import collect as collect_routes
from trailgrep.api.routes import connections as connection_routes
from trailgrep.api.testing import FakeApp, call
from trailgrep.aws.http import Response as AwsResponse
from trailgrep.collect.errors import TransportError
from trailgrep.collect.transport import Response
from trailgrep.connections import Clients, ConnectionsService
from trailgrep.engine import EngineError
from trailgrep.engine.fake import FakeEngine
from trailgrep.sources import get_source

# 2026-12-20T12:00:00Z
NOW = 1797768000.0
ACCOUNT = "111122223333"
TRAIL_PREFIX = "AWSLogs/%s/CloudTrail/us-east-1/2026/12/20/" % ACCOUNT


class Clock(object):
    def __init__(self, now=NOW):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds
        return self.now


class FakeTransport(object):
    """Answers vendor requests from a queue, in order, and records each request."""

    def __init__(self):
        self.requests = []
        self.queue = []
        self.default = None

    def quiet(self, body=()):
        """From now on answer 200 with `body` when nothing is queued: a vendor that has
        nothing new to say."""
        self.default = Response(200, {}, json.dumps(list(body)).encode("utf-8"))
        return self

    def add(self, status=200, body=None, headers=None):
        raw = b"" if body is None else json.dumps(body).encode("utf-8")
        lowered = {name.lower(): str(value) for name, value in (headers or {}).items()}
        self.queue.append(Response(status, lowered, raw))
        return self

    def fail(self, message="connection reset"):
        self.queue.append(TransportError(message))
        return self

    def __call__(self, request):
        self.requests.append(request)
        if not self.queue:
            if self.default is not None:
                return self.default
            raise AssertionError("unexpected request: %s %s" % (request.method, request.url))
        answer = self.queue.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer


class FlakyEngine(FakeEngine):
    """A FakeEngine that refuses `ingest` while `down` is true."""

    def __init__(self):
        FakeEngine.__init__(self)
        self.down = False
        self.refused = 0

    def ingest(self, name, events, *args, **kwargs):
        if self.down:
            self.refused += 1
            raise EngineError("engine is down", status=503)
        return FakeEngine.ingest(self, name, events, *args, **kwargs)


class Detect(object):
    """A detect service: sees every event before it is indexed, and takes system
    detections."""

    def __init__(self):
        self.seen = []
        self.raised = []
        self.cleared = []

    def observe(self, event):
        self.seen.append(event)
        return 0

    def raise_system(self, detection):
        self.raised.append(detection)

    def clear_system(self, rule_id, group):
        self.cleared.append((rule_id, dict(group)))


AWS_ENVIRON = {"AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE",
               "AWS_SECRET_ACCESS_KEY": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
               "AWS_EC2_METADATA_DISABLED": "true"}


def xml_error(status, code, message):
    """An S3 error reply."""
    body = ("<?xml version=\"1.0\"?><Error><Code>%s</Code><Message>%s</Message></Error>"
            % (code, message))
    return AwsResponse(status, {"content-type": "application/xml"}, body.encode("utf-8"))


def sts_error(status, code, message):
    body = ("<ErrorResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\"><Error>"
            "<Type>Sender</Type><Code>%s</Code><Message>%s</Message></Error>"
            "<RequestId>req-example</RequestId></ErrorResponse>" % (code, message))
    return AwsResponse(status, {"content-type": "text/xml"}, body.encode("utf-8"))


def json_error(status, kind, message):
    """An SQS or Kinesis error reply."""
    return AwsResponse(status, {"content-type": "application/x-amz-json-1.0"},
                       json.dumps({"__type": kind, "message": message}).encode("utf-8"))


class FakeAws(object):
    """A transport that answers STS, S3, SQS and Kinesis the way the services do.

    objects: key to bytes, the content of the one bucket. messages: what the queue
    holds; a received message is hidden until its visibility is changed, and gone once
    deleted. fail: maps a step (`sts`, `list`, `get`, `sqs`, `kinesis`) to a response
    or an exception handed out instead of the real answer.
    """

    def __init__(self):
        self.requests = []
        self.objects = {}
        self.messages = []
        self.hidden = []
        self.deleted = []
        self.released = []
        self.fail = {}

    def __call__(self, request):
        self.requests.append(request)
        parts = urlsplit(request.url)
        host = parts.netloc
        if host.startswith("sts."):
            return self._answer("sts", lambda: self._sts(request))
        if host.startswith("sqs."):
            return self._answer("sqs", lambda: self._sqs(request))
        if host.startswith("kinesis."):
            return self._answer("kinesis", lambda: self._json({"Shards": [
                {"ShardId": "shardId-000000000000",
                 "SequenceNumberRange": {"StartingSequenceNumber": "1",
                                         "EndingSequenceNumber": "9"}},
                {"ShardId": "shardId-000000000001",
                 "SequenceNumberRange": {"StartingSequenceNumber": "10"}}]}))
        key = unquote(parts.path).lstrip("/")
        if not key:
            query = dict(parse_qsl(parts.query))
            return self._answer("list", lambda: self._list(query.get("prefix", "")))
        return self._answer("get", lambda: self._get(request, key))

    def _answer(self, step, real):
        failure = self.fail.get(step)
        if isinstance(failure, Exception):
            raise failure
        return failure if failure is not None else real()

    @staticmethod
    def _json(value):
        return AwsResponse(200, {"content-type": "application/x-amz-json-1.0"},
                           json.dumps(value).encode("utf-8"))

    @staticmethod
    def _sts(request=None):
        # The role's trust policy requires the external id, as the shipped stack does.
        sent = getattr(request, "body", b"") or b""
        form = dict(parse_qsl(sent.decode("utf-8") if isinstance(sent, bytes) else str(sent)))
        if request is not None and "RoleArn" in form and not form.get("ExternalId"):
            return sts_error(403, "AccessDenied", "User is not authorized to perform: "
                             "sts:AssumeRole on resource: " + form["RoleArn"])
        body = ("<AssumeRoleResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\">"
                "<AssumeRoleResult><Credentials><AccessKeyId>ASIAIOSFODNN7EXAMPLE</AccessKeyId>"
                "<SecretAccessKey>session-secret-EXAMPLE</SecretAccessKey>"
                "<SessionToken>session-token-EXAMPLE</SessionToken>"
                "<Expiration>2099-01-01T00:00:00Z</Expiration></Credentials>"
                "</AssumeRoleResult></AssumeRoleResponse>")
        return AwsResponse(200, {}, body.encode("utf-8"))

    def etag(self, key):
        return hashlib.md5(self.objects[key]).hexdigest()

    def _list(self, prefix):
        items = "".join(
            "<Contents><Key>%s</Key><LastModified>2026-12-20T11:%02d:00.000Z</LastModified>"
            "<ETag>&quot;%s&quot;</ETag><Size>%d</Size></Contents>"
            % (key, number, self.etag(key), len(self.objects[key]))
            for number, key in enumerate(sorted(self.objects)) if key.startswith(prefix))
        body = ("<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">"
                "<IsTruncated>false</IsTruncated>%s</ListBucketResult>" % (items,))
        return AwsResponse(200, {}, body.encode("utf-8"))

    def _get(self, request, key):
        if key not in self.objects:
            return xml_error(404, "NoSuchKey", "The specified key does not exist.")
        data = self.objects[key]
        headers = {"etag": "\"%s\"" % (self.etag(key),),
                   "last-modified": "Sun, 20 Dec 2026 11:00:00 GMT"}
        wanted = request.headers.get("Range")
        status = 200
        if wanted:
            first, _, last = wanted.split("=", 1)[1].partition("-")
            end = int(last) + 1 if last else len(data)
            headers["content-range"] = "bytes %s-%d/%d" % (first, end - 1, len(data))
            data, status = data[int(first):end], 206
        headers["content-length"] = str(len(data))
        return AwsResponse(status, headers, b"" if request.method == "HEAD" else data)

    def notify(self, key, receipt):
        """Queue the notification S3 sends when `key` is created."""
        record = {"eventSource": "aws:s3", "eventName": "ObjectCreated:Put",
                  "s3": {"bucket": {"name": "logs-example"},
                         "object": {"key": key, "size": len(self.objects[key]),
                                    "eTag": self.etag(key)}}}
        self.messages.append({"MessageId": "id-" + receipt, "ReceiptHandle": receipt,
                              "Body": json.dumps({"Records": [record]}),
                              "Attributes": {"ApproximateReceiveCount": "1"}})

    def _sqs(self, request):
        action = request.headers["X-Amz-Target"].split(".")[-1]
        payload = json.loads(request.body.decode("utf-8"))
        if action == "ReceiveMessage":
            ready = [message for message in self.messages
                     if message["ReceiptHandle"] not in self.hidden][
                         :payload["MaxNumberOfMessages"]]
            if payload.get("VisibilityTimeout"):    # a real receive, not the access check
                self.hidden.extend(message["ReceiptHandle"] for message in ready)
            return self._json({"Messages": ready})
        if action == "DeleteMessageBatch":
            for entry in payload["Entries"]:
                self.deleted.append(entry["ReceiptHandle"])
            self.messages = [message for message in self.messages
                             if message["ReceiptHandle"] not in self.deleted]
            return self._json({"Successful": [{"Id": entry["Id"]}
                                              for entry in payload["Entries"]]})
        if action == "GetQueueAttributes":
            waiting = len([message for message in self.messages
                           if message["ReceiptHandle"] not in self.hidden])
            return self._json({"Attributes": {
                "ApproximateNumberOfMessages": str(waiting),
                "ApproximateNumberOfMessagesNotVisible": str(len(self.messages) - waiting)}})
        if action == "ChangeMessageVisibility":
            self.released.append((payload["ReceiptHandle"], payload["VisibilityTimeout"]))
            if payload["ReceiptHandle"] in self.hidden and payload["VisibilityTimeout"] <= 60:
                self.hidden.remove(payload["ReceiptHandle"])
            return self._json({})
        return json_error(400, "InvalidAction", action)


def trail_records(count=3, start_minute=0):
    """CloudTrail records made from the source type's reference sample."""
    sample = get_source("aws:cloudtrail").samples[0]
    records = []
    for number in range(count):
        record = json.loads(json.dumps(sample))
        record["eventID"] = "event-%d-%d" % (start_minute, number)
        record["eventTime"] = "2026-12-20T11:%02d:%02dZ" % (start_minute, number)
        records.append(record)
    return records


def write_trail(bucket, name, records, prefix=TRAIL_PREFIX):
    """Write one CloudTrail delivery file into a bucket folder. Returns its key."""
    key = "%s%s_CloudTrail_us-east-1_%s.json.gz" % (prefix, ACCOUNT, name)
    path = os.path.join(str(bucket), key)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with gzip.open(path, "wb") as handle:
        handle.write(json.dumps({"Records": records}).encode("utf-8"))
    return key


def no_feed_network(request):
    """The default transport of threat feeds in tests: none. A test that fetches a feed
    sets `svc.clients.feed_transport` to its own stand-in."""
    raise AssertionError("a test tried to fetch the feed at %s" % (request.url,))


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def engine():
    return FlakyEngine()


@pytest.fixture
def app(tmp_path, clock, engine):
    data = tmp_path / "data"
    data.mkdir()
    return FakeApp(str(data), engine=engine, now=clock,
                   config={"public_url": "https://trailgrep.example.com"})


@pytest.fixture
def transport():
    return FakeTransport()


@pytest.fixture
def svc(app, clock, transport):
    clients = Clients(app.config, collector_transport=transport, clock=clock,
                      sleep=lambda seconds: None)
    clients.feed_transport = no_feed_network
    service = ConnectionsService(app, clients=clients)
    app.services["connections"] = service
    return service


@pytest.fixture
def router():
    made = Router()
    connection_routes.register(made)
    collect_routes.register(made)
    return made


@pytest.fixture
def api(app, router, svc):
    def do(method, url, json_body=None, **options):
        """`json_body` is sent as JSON; pass `body=` for raw bytes and `headers=`."""
        return call(app, router, method, url, json_body, **options)
    return do


@pytest.fixture
def bucket(tmp_path):
    folder = tmp_path / "bucket"
    folder.mkdir()
    return folder


@pytest.fixture
def trail_draft(bucket):
    return {"source_type": "aws:cloudtrail", "method": "s3",
            "storage_account": {"type": "local", "path": str(bucket)},
            "prefix": "AWSLogs/"}
