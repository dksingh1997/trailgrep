"""Test doubles for the AWS clients: a clock, a sleep recorder and an in-memory S3.

`FakeS3` is a transport. It answers the five S3 operations with the XML and headers the
real service sends (taken from the Amazon S3 API reference), checks that each request is
signed consistently, and can be told to fail the next requests in a chosen way.
"""

import base64
import hashlib
import io
import json
from datetime import datetime, timezone
from urllib.parse import parse_qsl, quote_plus, unquote, urlsplit
from xml.sax.saxutils import escape

from trailgrep.aws.http import Response, TransportError
from trailgrep.aws.sigv4 import Credentials, sign_headers

T0 = 1798113600.0  # 2026-12-24T12:00:00Z
KEYS = Credentials("AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
NS = 'xmlns="http://s3.amazonaws.com/doc/2006-03-01/"'


class Clock(object):
    def __init__(self, now=T0):
        self.now = now

    def __call__(self):
        return self.now


class Sleeps(list):
    """Stands in for time.sleep and remembers every delay."""

    def __call__(self, seconds):
        self.append(seconds)


def error_xml(code, message, extra=""):
    return ('<?xml version="1.0" encoding="UTF-8"?>\n<Error><Code>%s</Code><Message>%s</Message>'
            "%s<RequestId>4442587FB7D0A2F9</RequestId><HostId>host-id-example</HostId></Error>"
            % (code, escape(message), extra)).encode()


def error(status, code, message, extra="", headers=None):
    return Response(status, dict({"x-amz-request-id": "4442587FB7D0A2F9"}, **(headers or {})),
                    error_xml(code, message, extra))


class FakeS3(object):
    """An in-memory S3. `objects` maps (bucket, key) to bytes.

    region: where every bucket lives; a request signed for another region is corrected
        the way S3 does it. style: `virtual`, `path` or `any`.
    failures: responses (or exceptions) handed out before real answers, first in first out.
    """

    def __init__(self, region="us-east-1", page_size=1000, host_suffix="amazonaws.com",
                 credentials=KEYS, encode_keys=True):
        self.objects = {}
        self.region = region
        self.page_size = page_size
        self.host_suffix = host_suffix
        self.credentials = credentials
        self.encode_keys = encode_keys
        self.failures = []
        self.requests = []
        #: How many times each key was written: what Cloud Storage calls the
        #: generation of an object.
        self.generations = {}
        self.when = datetime(2026, 12, 20, 10, 0, 0, tzinfo=timezone.utc)

    # -- request plumbing --------------------------------------------------------------

    def __call__(self, request):
        self.requests.append(request)
        self._check_signature(request)
        if self.failures:
            failure = self.failures.pop(0)
            if isinstance(failure, Exception):
                raise failure
            return failure
        parts = urlsplit(request.url)
        bucket, key = self._locate(parts)
        signed_region = request.headers["Authorization"].split("/")[2]
        if self.host_suffix == "amazonaws.com" and signed_region != self.region:
            return self._wrong_region(request.method, bucket)
        query = dict(parse_qsl(parts.query, keep_blank_values=True))
        if request.method == "GET" and not key:
            return self._list(bucket, query)
        handler = getattr(self, "_" + request.method.lower())
        return handler(request, bucket, key)

    def _check_signature(self, request):
        """Re-sign the request as received; the Authorization header must match."""
        headers = {k: v for k, v in request.headers.items() if k != "Authorization"}
        body = request.body
        if body is None:
            data = b""
        elif isinstance(body, bytes):
            data = body
        else:
            body.seek(0)
            data = body.read()
            body.seek(0)
            assert request.content_length == len(data)
        assert headers["x-amz-content-sha256"] == hashlib.sha256(data).hexdigest()
        assert headers["Host"] == urlsplit(request.url).netloc
        scope = request.headers["Authorization"].split("Credential=")[1].split(",")[0]
        _, _, region, service, _ = scope.split("/")
        when = datetime.strptime(headers["X-Amz-Date"], "%Y%m%dT%H%M%SZ").replace(
            tzinfo=timezone.utc)
        again = sign_headers(request.method, request.url, headers, self.credentials, region,
                             service, headers["x-amz-content-sha256"], when, s3=True)
        assert again["Authorization"] == request.headers["Authorization"]

    def _locate(self, parts):
        path = unquote(parts.path)
        host = parts.netloc
        if host.startswith("s3.") or not host.endswith(self.host_suffix) or (
                self.host_suffix != "amazonaws.com" and host == self.host_suffix):
            bucket, _, key = path.lstrip("/").partition("/")  # path style
        else:
            bucket, key = host.split(".", 1)[0], path[1:]  # virtual-hosted style
        return bucket, key

    def _wrong_region(self, method, bucket):
        headers = {"x-amz-bucket-region": self.region}
        if method == "HEAD":
            return Response(301, headers, b"")
        return error(301, "PermanentRedirect", "The bucket you are attempting to access must "
                     "be addressed using the specified endpoint.",
                     "<Endpoint>%s.s3.%s.amazonaws.com</Endpoint><Bucket>%s</Bucket>"
                     % (bucket, self.region, bucket), headers)

    # -- operations --------------------------------------------------------------------

    def _list(self, bucket, query):
        assert query.get("list-type") == "2"
        prefix = query.get("prefix", "")
        after = query.get("continuation-token") or query.get("start-after") or ""
        limit = min(int(query.get("max-keys", self.page_size)), self.page_size)
        keys = sorted(k for (b, k) in self.objects if b == bucket and k.startswith(prefix)
                      and k > after)
        delimiter = query.get("delimiter") or ""
        folded = []
        if delimiter:
            # Keys that hold the delimiter after the prefix are answered as one common
            # prefix each, as the service does.
            kept = []
            for k in keys:
                at = k.find(delimiter, len(prefix))
                if at < 0:
                    kept.append(k)
                elif k[:at + len(delimiter)] not in folded:
                    folded.append(k[:at + len(delimiter)])
            keys = kept
        page, rest = keys[:limit], keys[limit:]
        encoded = self.encode_keys and query.get("encoding-type") == "url"
        name = (lambda value: quote_plus(value, safe="/")) if encoded else escape
        parts = ['<?xml version="1.0" encoding="UTF-8"?>\n<ListBucketResult %s>' % NS,
                 "<Name>%s</Name><Prefix>%s</Prefix>" % (bucket, name(prefix)),
                 "<KeyCount>%d</KeyCount><MaxKeys>%d</MaxKeys>" % (len(page), limit)]
        if encoded:
            parts.append("<EncodingType>url</EncodingType>")
        parts.append("<IsTruncated>%s</IsTruncated>" % ("true" if rest else "false"))
        if rest:
            # Real tokens are opaque; the last key keeps this fake simple.
            parts.append("<NextContinuationToken>%s</NextContinuationToken>" % escape(page[-1]))
        for key in page:
            data = self.objects[(bucket, key)]
            parts.append(
                "<Contents><Key>%s</Key><LastModified>2026-12-20T10:00:00.000Z</LastModified>"
                "<ETag>&quot;%s&quot;</ETag><Size>%d</Size><StorageClass>STANDARD</StorageClass>"
                "</Contents>" % (name(key), hashlib.md5(data).hexdigest(), len(data)))
        for common in folded:
            parts.append("<CommonPrefixes><Prefix>%s</Prefix></CommonPrefixes>" % name(common))
        parts.append("</ListBucketResult>")
        return Response(200, {"content-type": "application/xml"}, "".join(parts).encode())

    def _object_headers(self, data):
        return {"etag": '"%s"' % hashlib.md5(data).hexdigest(),
                "last-modified": "Sun, 20 Dec 2026 10:00:00 GMT",
                "content-type": "binary/octet-stream", "accept-ranges": "bytes"}

    def _get(self, request, bucket, key):
        data = self.objects.get((bucket, key))
        if data is None:
            return error(404, "NoSuchKey", "The specified key does not exist.",
                         "<Key>%s</Key>" % escape(key))
        headers = self._object_headers(data)
        if request.headers.get("If-Match", headers["etag"]) != headers["etag"]:
            return error(412, "PreconditionFailed", "At least one of the pre-conditions you "
                         "specified did not hold")
        status, body = 200, data
        wanted = request.headers.get("Range")
        if wanted:
            first, _, last = wanted[len("bytes="):].partition("-")
            start = int(first)
            stop = min(int(last), len(data) - 1) if last else len(data) - 1
            status, body = 206, data[start:stop + 1]
            headers["content-range"] = "bytes %d-%d/%d" % (start, stop, len(data))
        headers["content-length"] = str(len(body))
        return Response(status, headers, stream=io.BytesIO(body))

    def _head(self, request, bucket, key):
        data = self.objects.get((bucket, key))
        if data is None:
            return Response(404, {"x-amz-request-id": "4442587FB7D0A2F9"}, b"")
        headers = dict(self._object_headers(data), **{"content-length": str(len(data))})
        if self.host_suffix.endswith("googleapis.com"):
            headers["x-goog-generation"] = str(self.generations.get((bucket, key), 1))
        return Response(200, headers, b"")

    def _put(self, request, bucket, key):
        body = request.body
        data = body if isinstance(body, bytes) else body.read()
        # The condition of a write that must not replace an object: S3's header, and
        # the one Cloud Storage takes.
        absent = request.headers.get("If-None-Match") == "*" \
            or request.headers.get("x-goog-if-generation-match") == "0"
        if absent and (bucket, key) in self.objects:
            return error(412, "PreconditionFailed",
                         "At least one of the pre-conditions you specified did not hold")
        # The condition of a write that replaces one object and no other: S3's header
        # (the etag), and the one Cloud Storage takes (the generation).
        tag = request.headers.get("If-Match")
        generation = request.headers.get("x-goog-if-generation-match")
        if tag is not None or generation not in (None, "0"):
            stored = self.objects.get((bucket, key))
            if stored is None and tag is not None:
                return error(404, "NoSuchKey", "The specified key does not exist.",
                             "<Key>%s</Key>" % escape(key))
            if stored is None or (tag is not None and tag != self._object_headers(stored)["etag"]) \
                    or (generation not in (None, "0")
                        and generation != str(self.generations.get((bucket, key), 1))):
                return error(412, "PreconditionFailed",
                             "At least one of the pre-conditions you specified did not hold")
        self.generations[(bucket, key)] = self.generations.get((bucket, key), 0) + 1
        self.objects[(bucket, key)] = data
        return Response(200, {"etag": '"%s"' % hashlib.md5(data).hexdigest()}, b"")

    def _delete(self, request, bucket, key):
        self.objects.pop((bucket, key), None)
        return Response(204, {}, b"")


def timeout(url="https://example.amazonaws.com/"):
    return TransportError("GET %s failed: timed out" % (url,))


# -- Kinesis ---------------------------------------------------------------------------------

STREAM = "trailgrep-logs"


def throughput_exceeded():
    return Response(400, {"x-amzn-errortype": "ProvisionedThroughputExceededException"},
                    json.dumps({"__type": "ProvisionedThroughputExceededException",
                                "message": "Rate exceeded for shard shardId-000000000000 in "
                                           "stream trailgrep-logs under account 111122223333."
                                }).encode())


def expired_iterator():
    return Response(400, {}, json.dumps({
        "__type": "ExpiredIteratorException",
        "message": "Iterator expired. The iterator was created at time ..."}).encode())


class FakeKinesis(object):
    """One stream. Shards hold (sequence number, bytes) records and may be closed."""

    def __init__(self, clock, page_size=100):
        self.clock = clock
        self.page_size = page_size
        self.shards = {}  # id -> {"parents": [...], "records": [...], "closed": bool}
        self.order = []
        self.failures = {}  # action -> list of responses or exceptions
        self.calls = []
        self.sequence = 49590338271490256608559692538361571095921575989136588800

    def add_shard(self, shard_id, parents=()):
        self.shards[shard_id] = {"parents": list(parents), "records": [], "closed": False}
        self.order.append(shard_id)

    def put(self, shard_id, data, arrived=None):
        if not isinstance(data, bytes):
            data = json.dumps(data).encode()
        self.sequence += 17
        self.shards[shard_id]["records"].append(
            (str(self.sequence), data, self.clock() if arrived is None else arrived))
        return str(self.sequence)

    def split(self, parent, *children):
        self.shards[parent]["closed"] = True
        for child in children:
            self.add_shard(child, [parent])

    def merge(self, first, second, child):
        self.shards[first]["closed"] = self.shards[second]["closed"] = True
        self.add_shard(child, [first, second])

    def __call__(self, request):
        assert request.url == "https://kinesis.us-east-1.amazonaws.com/"
        assert request.headers["Content-Type"] == "application/x-amz-json-1.1"
        assert "/us-east-1/kinesis/aws4_request" in request.headers["Authorization"]
        action = request.headers["X-Amz-Target"].split(".")[1]
        assert request.headers["X-Amz-Target"].startswith("Kinesis_20131202.")
        payload = json.loads(request.body)
        self.calls.append((action, payload))
        queued = self.failures.get(action)
        if queued:
            failure = queued.pop(0)
            if isinstance(failure, Exception):
                raise failure
            return failure
        return Response(200, {}, json.dumps(getattr(self, action)(payload)).encode())

    def ListShards(self, payload):
        if "NextToken" in payload:
            assert "StreamName" not in payload
            start = int(payload["NextToken"])
        else:
            assert payload["StreamName"] == STREAM
            start = 0
        page = self.order[start:start + self.page_size]
        shards = []
        for shard_id in page:
            shard = self.shards[shard_id]
            item = {"ShardId": shard_id,
                    "HashKeyRange": {"StartingHashKey": "0", "EndingHashKey": "1"},
                    "SequenceNumberRange": {"StartingSequenceNumber": "1"}}
            if shard["closed"]:
                item["SequenceNumberRange"]["EndingSequenceNumber"] = "9"
            if shard["parents"]:
                item["ParentShardId"] = shard["parents"][0]
            if len(shard["parents"]) > 1:
                item["AdjacentParentShardId"] = shard["parents"][1]
            shards.append(item)
        reply = {"Shards": shards}
        if start + self.page_size < len(self.order):
            reply["NextToken"] = str(start + self.page_size)
        return reply

    def GetShardIterator(self, payload):
        records = self.shards[payload["ShardId"]]["records"]
        kind = payload["ShardIteratorType"]
        if kind == "TRIM_HORIZON":
            index = 0
        elif kind == "LATEST":
            index = len(records)
        elif kind == "AT_TIMESTAMP":
            index = len([r for r in records if r[2] < payload["Timestamp"]])
        else:
            numbers = [r[0] for r in records]
            index = numbers.index(payload["StartingSequenceNumber"])
            index += 1 if kind == "AFTER_SEQUENCE_NUMBER" else 0
        return {"ShardIterator": "%s|%d|%d" % (payload["ShardId"], index, len(self.calls))}

    def GetRecords(self, payload):
        shard_id, index, _ = payload["ShardIterator"].split("|")
        shard = self.shards[shard_id]
        index = int(index)
        page = shard["records"][index:index + payload["Limit"]]
        end = index + len(page)
        reply = {"Records": [{"SequenceNumber": seq, "PartitionKey": "pk",
                              "ApproximateArrivalTimestamp": arrived,
                              "Data": base64.b64encode(data).decode()}
                             for seq, data, arrived in page],
                 "MillisBehindLatest": 1000 * (len(shard["records"]) - end)}
        if not (shard["closed"] and end >= len(shard["records"])):
            reply["NextShardIterator"] = "%s|%d|%d" % (shard_id, end, len(self.calls))
        else:
            reply["ChildShards"] = [{"ShardId": child, "ParentShards": self.shards[child]["parents"]}
                                    for child in self.order if shard_id in self.shards[child]["parents"]]
        return reply
