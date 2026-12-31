"""The S3 client against an in-memory S3 that speaks the real XML. No network."""

import io

import pytest
from fakes_aws import KEYS, T0, Clock, FakeS3, Sleeps, error, timeout

from trailgrep.aws.credentials import RefreshingCredentials
from trailgrep.aws.http import Response, TransportError
from trailgrep.aws.s3 import IncompleteBody, S3Client, S3Error
from trailgrep.aws.sigv4 import Credentials


def make(server=None, **options):
    server = server or FakeS3(region=options.get("region", "us-east-1"))
    sleeps = Sleeps()
    options.setdefault("region", "us-east-1")
    options.setdefault("credentials", KEYS)
    client = S3Client(transport=server, sleep=sleeps, clock=Clock(), rand=lambda: 1.0,
                      environ={"HOME": "/nonexistent"}, **options)
    return client, server, sleeps


# -- addressing --------------------------------------------------------------------------


def test_virtual_hosted_and_path_style_urls():
    client, _, _ = make(region="us-west-2")
    assert client.url("my-bucket", "logs/2026/a b+c.json.gz") == (
        "https://my-bucket.s3.us-west-2.amazonaws.com/logs/2026/a%20b%2Bc.json.gz")
    # A dotted name cannot match the wildcard certificate, so it falls back to path style.
    assert client.url("my.dotted.bucket", "k") == (
        "https://s3.us-west-2.amazonaws.com/my.dotted.bucket/k")
    assert client.url("Has_Caps", "k") == "https://s3.us-west-2.amazonaws.com/Has_Caps/k"
    path, _, _ = make(region="us-west-2", addressing_style="path")
    assert path.url("my-bucket", "k") == "https://s3.us-west-2.amazonaws.com/my-bucket/k"
    china, _, _ = make(region="cn-north-1")
    assert china.url("my-bucket", "k") == "https://my-bucket.s3.cn-north-1.amazonaws.com.cn/k"
    assert client.url("my-bucket", "snow/\u2603.log", "x=1") == (
        "https://my-bucket.s3.us-west-2.amazonaws.com/snow/%E2%98%83.log?x=1")
    with pytest.raises(ValueError):
        client.url("bad/bucket", "k")


def test_custom_endpoints_default_to_path_style():
    minio, _, _ = make(endpoint="http://minio.example.com:9000/")
    assert minio.url("logs", "a/b") == "http://minio.example.com:9000/logs/a/b"
    r2, _, _ = make(endpoint="https://111122223333.r2.example.com", addressing_style="virtual",
                    region="auto")
    assert r2.url("logs", "a/b") == "https://logs.111122223333.r2.example.com/a/b"
    for bad in ("minio.example.com:9000", "ftp://example.com"):
        with pytest.raises(ValueError, match="endpoint"):
            make(endpoint=bad)
    with pytest.raises(ValueError, match="addressing_style"):
        make(addressing_style="sideways")


def test_round_trip_against_a_custom_endpoint_signs_the_port():
    server = FakeS3(host_suffix="minio.example.com:9000")
    client, _, _ = make(server, endpoint="http://minio.example.com:9000")
    client.put_object(Bucket="logs", Key="a/1.json", Body=b'{"a": 1}\n')
    assert server.requests[0].headers["Host"] == "minio.example.com:9000"
    assert client.get_object(Bucket="logs", Key="a/1.json")["Body"].read() == b'{"a": 1}\n'
    assert [item["Key"] for item in client.iter_objects("logs")] == ["a/1.json"]


# -- the five operations -------------------------------------------------------------------


def test_put_get_head_delete():
    client, server, _ = make()
    reply = client.put_object(Bucket="my-bucket", Key="logs/a.json", Body=b'{"a": 1}\n')
    assert reply["ETag"].startswith('"')
    put = server.requests[0]
    assert put.method == "PUT" and put.headers["Content-Type"] == "application/octet-stream"
    got = client.get_object(Bucket="my-bucket", Key="logs/a.json")
    assert got["ContentLength"] == 9 and got["ETag"] == reply["ETag"]
    assert got["LastModified"].isoformat() == "2026-12-20T10:00:00+00:00"
    with got["Body"] as body:
        assert body.read(4) == b'{"a"' and body.read() == b": 1}\n" and body.read() == b""
    head = client.head_object(Bucket="my-bucket", Key="logs/a.json")
    assert (head["ContentLength"], head["ETag"]) == (9, reply["ETag"])
    assert client.delete_object(Bucket="my-bucket", Key="logs/a.json") == {}
    client.delete_object(Bucket="my-bucket", Key="logs/a.json")  # deleting twice is fine
    assert server.objects == {}


def test_put_accepts_a_stream_and_signs_its_hash():
    client, server, _ = make()
    data = b"0123456789" * 100000  # 1 MB, read in pieces

    class OneWay(object):  # a stream that cannot seek, like a pipe
        def __init__(self):
            self.inner = io.BytesIO(data)

        def read(self, size=-1):
            return self.inner.read(size)

    client.put_object(Bucket="my-bucket", Key="big.bin", Body=OneWay())
    assert server.objects[("my-bucket", "big.bin")] == data
    client.put_object(Bucket="my-bucket", Key="empty", Body=b"")
    assert server.objects[("my-bucket", "empty")] == b""


def test_range_requests():
    client, server, _ = make()
    server.objects[("my-bucket", "k")] = b"0123456789"
    part = client.get_object(Bucket="my-bucket", Key="k", Range="bytes=2-5")
    assert part["Body"].read() == b"2345"
    assert (part["ContentLength"], part["ContentRange"]) == (4, "bytes 2-5/10")
    assert server.requests[-1].headers["Range"] == "bytes=2-5"
    assert client.get_object(Bucket="my-bucket", Key="k", Range="bytes=7-")["Body"].read() == b"789"


def test_missing_objects_and_refused_calls():
    client, server, sleeps = make()
    with pytest.raises(S3Error) as caught:
        client.get_object(Bucket="my-bucket", Key="absent")
    assert (caught.value.code, caught.value.status) == ("NoSuchKey", 404)
    assert caught.value.response["Error"]["Code"] == "NoSuchKey"
    assert caught.value.request_id == "4442587FB7D0A2F9"
    with pytest.raises(S3Error) as caught:
        client.head_object(Bucket="my-bucket", Key="absent")
    assert (caught.value.code, caught.value.status) == ("404", 404)
    server.failures.append(error(403, "AccessDenied", "Access Denied"))
    with pytest.raises(S3Error, match="AccessDenied"):
        client.get_object(Bucket="my-bucket", Key="k")
    assert sleeps == []  # none of these is retried


# -- listing -------------------------------------------------------------------------------


def test_list_pages_prefix_and_start_after():
    client, server, _ = make(FakeS3(page_size=2))
    for name in ["logs/a", "logs/b", "logs/c", "logs/d", "logs/e", "other/z"]:
        server.objects[("my-bucket", name)] = name.encode()
    first = client.list_objects_v2(Bucket="my-bucket", Prefix="logs/")
    assert [item["Key"] for item in first["Contents"]] == ["logs/a", "logs/b"]
    assert first["IsTruncated"] and first["KeyCount"] == 2
    item = first["Contents"][0]
    assert item["Size"] == 6 and item["ETag"].startswith('"') and item["ETag"].endswith('"')
    assert item["LastModified"].isoformat() == "2026-12-20T10:00:00+00:00"
    second = client.list_objects_v2(Bucket="my-bucket", Prefix="logs/",
                                    ContinuationToken=first["NextContinuationToken"])
    assert [item["Key"] for item in second["Contents"]] == ["logs/c", "logs/d"]
    keys = [item["Key"] for item in client.iter_objects("my-bucket", "logs/")]
    assert keys == ["logs/a", "logs/b", "logs/c", "logs/d", "logs/e"]
    assert [item["Key"] for item in client.iter_objects("my-bucket", "logs/", "logs/c")] == [
        "logs/d", "logs/e"]
    pages = list(client.get_paginator("list_objects_v2").paginate(Bucket="my-bucket"))
    assert [len(page["Contents"]) for page in pages] == [2, 2, 2]
    assert "NextContinuationToken" not in pages[-1]
    empty = client.list_objects_v2(Bucket="my-bucket", Prefix="nothing/")
    assert empty["Contents"] == [] and empty["KeyCount"] == 0 and not empty["IsTruncated"]
    limited = client.list_objects_v2(Bucket="my-bucket", MaxKeys=1)
    assert len(limited["Contents"]) == 1
    query = server.requests[-1].url.split("?")[1]
    assert query == "encoding-type=url&list-type=2&max-keys=1"


AWKWARD = ["a b/c d.json", "a+b/c%2Bd.json", "caf\u00e9/\u2603 snow.log", "q?x=1&y=2#frag",
           "tab\there", "amp&lt;<>\"'.xml"]


def test_awkward_keys_survive_listing_and_fetching():
    client, server, _ = make()
    for name in AWKWARD:
        client.put_object(Bucket="my-bucket", Key=name, Body=name.encode("utf-8"))
    assert sorted(key for (_, key) in server.objects) == sorted(AWKWARD)
    listed = [item["Key"] for item in client.iter_objects("my-bucket")]
    assert listed == sorted(AWKWARD)
    for name in AWKWARD:
        assert client.get_object(Bucket="my-bucket", Key=name)["Body"].read() == name.encode()
    assert [item["Key"] for item in client.iter_objects("my-bucket", "a+b/")] == [
        "a+b/c%2Bd.json"]


def test_keys_are_not_decoded_when_the_store_ignores_encoding_type():
    client, server, _ = make(FakeS3(encode_keys=False))
    server.objects[("my-bucket", "a+b/c%2Bd.json")] = b"x"
    assert [item["Key"] for item in client.iter_objects("my-bucket")] == ["a+b/c%2Bd.json"]


BOMB = (b'<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">'
        b'<!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">]>'
        b"<ListBucketResult><Contents><Key>&lol2;</Key></Contents></ListBucketResult>")
EXTERNAL = (b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/hostname">]>'
            b"<Error><Code>&x;</Code></Error>")


def test_hostile_xml_is_refused_not_expanded():
    client, server, _ = make()
    server.failures.append(Response(200, {}, BOMB))
    with pytest.raises(S3Error, match="document type and entity declarations"):
        client.list_objects_v2(Bucket="my-bucket")
    server.failures.append(Response(403, {}, EXTERNAL))
    with pytest.raises(S3Error) as caught:
        client.get_object(Bucket="my-bucket", Key="k")
    assert caught.value.code == "403" and "not XML" in caught.value.message
    server.failures.append(Response(200, {}, b"<ListBucketResult><Contents>"))
    with pytest.raises(S3Error, match="malformed XML"):
        client.list_objects_v2(Bucket="my-bucket")
    deep = b"<a>" * 100 + b"</a>" * 100
    server.failures.append(Response(200, {}, deep))
    with pytest.raises(S3Error, match="nested deeper"):
        client.list_objects_v2(Bucket="my-bucket")


# -- region correction -----------------------------------------------------------------------


def test_wrong_region_is_corrected_from_the_redirect_and_remembered():
    server = FakeS3(region="eu-west-1")
    client, _, sleeps = make(server, region="us-east-1")
    server.objects[("my-bucket", "k")] = b"data"
    assert client.get_object(Bucket="my-bucket", Key="k")["Body"].read() == b"data"
    hosts = [request.headers["Host"] for request in server.requests]
    assert hosts == ["my-bucket.s3.us-east-1.amazonaws.com", "my-bucket.s3.eu-west-1.amazonaws.com"]
    assert "/eu-west-1/s3/aws4_request" in server.requests[1].headers["Authorization"]
    client.head_object(Bucket="my-bucket", Key="k")
    assert len(server.requests) == 3  # the region is remembered: no second redirect
    assert sleeps == []
    assert "s3.eu-west-1.amazonaws.com" in client.presigned_url("GET", "my-bucket", "k")


def test_wrong_region_on_head_and_on_a_malformed_authorization_error():
    server = FakeS3(region="ap-southeast-2")
    client, _, _ = make(server, region="us-east-1")
    server.objects[("my-bucket", "k")] = b"data"
    assert client.head_object(Bucket="my-bucket", Key="k")["ContentLength"] == 4  # 301, no body
    other, server2, _ = make(FakeS3(region="eu-central-1"), region="us-east-1")
    server2.objects[("b2", "k")] = b"x"
    server2.failures.append(error(
        400, "AuthorizationHeaderMalformed", "The authorization header is malformed; the "
        "region 'us-east-1' is wrong; expecting 'eu-central-1'", "<Region>eu-central-1</Region>"))
    assert other.get_object(Bucket="b2", Key="k")["Body"].read() == b"x"
    assert len(server2.requests) == 2


def test_redirects_are_not_followed_for_custom_endpoints_or_odd_regions():
    server = FakeS3(host_suffix="minio.example.com")
    client, _, _ = make(server, endpoint="https://minio.example.com")
    server.failures.append(error(301, "PermanentRedirect", "moved", "",
                                 {"x-amz-bucket-region": "eu-west-1"}))
    with pytest.raises(S3Error, match="PermanentRedirect"):
        client.get_object(Bucket="b", Key="k")
    aws, server, _ = make()
    server.failures.append(error(301, "PermanentRedirect", "moved", "",
                                 {"x-amz-bucket-region": "evil.example.com/x"}))
    with pytest.raises(S3Error, match="PermanentRedirect"):
        aws.get_object(Bucket="b", Key="k")
    assert len(server.requests) == 1  # a region that is not a region is never used as a host


# -- retries ---------------------------------------------------------------------------------


def test_slow_down_and_server_errors_are_retried_with_growing_backoff():
    client, server, sleeps = make()
    server.objects[("my-bucket", "k")] = b"data"
    server.failures += [
        error(503, "SlowDown", "Please reduce your request rate."),
        error(500, "InternalError", "We encountered an internal error. Please try again."),
        timeout(),
        Response(502, {}, b"<html>Bad Gateway</html>"),
    ]
    assert client.get_object(Bucket="my-bucket", Key="k")["Body"].read() == b"data"
    assert sleeps == [0.5, 1.0, 2.0, 4.0]  # rand() is pinned to 1.0, so no jitter
    assert len(server.requests) == 5


def test_retry_gives_up_after_max_attempts_and_reports_the_last_error():
    client, server, sleeps = make(max_attempts=3)
    server.failures += [error(503, "SlowDown", "Please reduce your request rate.")] * 3
    with pytest.raises(S3Error) as caught:
        client.list_objects_v2(Bucket="my-bucket")
    assert (caught.value.code, caught.value.status) == ("SlowDown", 503)
    assert len(server.requests) == 3 and sleeps == [0.5, 1.0]
    server.failures += [timeout()] * 3
    with pytest.raises(TransportError, match="timed out"):
        client.head_object(Bucket="my-bucket", Key="k")


def test_retry_after_header_and_put_body_are_replayed():
    client, server, sleeps = make()
    server.failures.append(Response(503, {"retry-after": "7"}, b""))
    client.put_object(Bucket="my-bucket", Key="k", Body=io.BytesIO(b"stream body"))
    assert sleeps == [7.0]
    assert server.objects[("my-bucket", "k")] == b"stream body"  # sent again from the start


def test_expired_token_reloads_credentials_and_signs_again():
    class Rotating(object):
        calls = 0

        def load(self):
            Rotating.calls += 1
            return Credentials("ASIAROTATE%d" % Rotating.calls, "secret", "token-%d" % Rotating.calls,
                               T0 + 3600)

    server = FakeS3()
    credentials = RefreshingCredentials(Rotating(), Clock())
    server._check_signature = lambda request: None  # keys rotate; checked below instead
    client, _, sleeps = make(server, credentials=credentials)
    server.objects[("my-bucket", "k")] = b"data"
    server.failures.append(error(400, "ExpiredToken", "The provided token has expired."))
    assert client.get_object(Bucket="my-bucket", Key="k")["Body"].read() == b"data"
    tokens = [request.headers["X-Amz-Security-Token"] for request in server.requests]
    assert tokens == ["token-1", "token-2"]
    assert "Credential=ASIAROTATE2/" in server.requests[1].headers["Authorization"]


# -- interrupted bodies ------------------------------------------------------------------------


class Dropping(io.RawIOBase):
    """A body whose connection closes, or breaks, after `good` bytes."""

    def __init__(self, data, good, explode=False):
        io.RawIOBase.__init__(self)
        self.data, self.good, self.explode, self.sent = data, good, explode, 0

    def read(self, size=-1):
        if self.sent >= self.good:
            if self.explode:
                raise ConnectionResetError("connection reset by peer")
            return b""  # Python 3.9's http.client reports an early close as end of data
        piece = self.data[self.sent:min(self.good, self.sent + (size if size > 0 else self.good))]
        self.sent += len(piece)
        return piece


@pytest.mark.parametrize("explode", [False, True])
def test_a_dropped_connection_is_resumed_with_a_range_request(explode):
    client, server, _ = make()
    data = bytes(range(256)) * 40
    server.objects[("my-bucket", "k")] = data
    etag = client.head_object(Bucket="my-bucket", Key="k")["ETag"]
    server.failures.append(Response(200, {"content-length": str(len(data)), "etag": etag},
                                    stream=Dropping(data, 1000, explode)))
    body = client.get_object(Bucket="my-bucket", Key="k")["Body"]
    assert body.read() == data
    resume = server.requests[-1]
    assert resume.headers["Range"] == "bytes=1000-" and resume.headers["If-Match"] == etag


@pytest.mark.parametrize("explode", [False, True])
def test_a_dropped_connection_in_a_ranged_read_is_resumed_with_the_rest_of_the_range(explode):
    """A search reads its chunks with ranged requests. Until 28 December 2026 only a
    whole object was asked for again: a round of the failure drills restarted the
    bucket in the middle of such a read, and two searches failed with "object body
    ended after 147696 of 262144 bytes"."""
    client, server, _ = make()
    data = bytes(range(256)) * 40
    server.objects[("my-bucket", "k")] = data
    etag = client.head_object(Bucket="my-bucket", Key="k")["ETag"]
    server.failures.append(Response(
        206, {"content-length": "3000", "etag": etag,
              "content-range": "bytes 2000-4999/%d" % (len(data),)},
        stream=Dropping(data[2000:5000], 1000, explode)))
    body = client.get_object(Bucket="my-bucket", Key="k", Range="bytes=2000-4999")["Body"]
    assert body.read() == data[2000:5000]
    resume = server.requests[-1]
    assert resume.headers["Range"] == "bytes=3000-4999" and resume.headers["If-Match"] == etag


def test_a_range_past_the_end_is_resumed_up_to_where_the_object_ends():
    """What is asked for again is the rest of what the store sent, not of what was
    asked for: the object can be shorter than the range."""
    client, server, _ = make()
    data = bytes(range(256)) * 40
    server.objects[("my-bucket", "k")] = data
    etag = client.head_object(Bucket="my-bucket", Key="k")["ETag"]
    server.failures.append(Response(
        206, {"content-length": "1240", "etag": etag, "content-range": "bytes 9000-10239/10240"},
        stream=Dropping(data[9000:], 200)))
    body = client.get_object(Bucket="my-bucket", Key="k", Range="bytes=9000-99999")["Body"]
    assert body.read() == data[9000:]
    assert server.requests[-1].headers["Range"] == "bytes=9200-10239"


@pytest.mark.parametrize("said", [{}, {"content-range": "bytes 2000-4998/10240"},
                                   {"content-range": "bytes */10240"}])
def test_a_ranged_body_that_does_not_say_where_it_lies_is_not_asked_for_again(said):
    """Never: bytes of another place of the object joined to a body. A range whose
    answer has no `Content-Range`, or one that does not fit its length, fails as before."""
    client, server, _ = make()
    data = b"x" * 10240
    server.objects[("my-bucket", "k")] = data
    etag = client.head_object(Bucket="my-bucket", Key="k")["ETag"]
    server.failures.append(Response(206, dict({"content-length": "3000", "etag": etag}, **said),
                                    stream=Dropping(data[2000:5000], 1000)))
    body = client.get_object(Bucket="my-bucket", Key="k", Range="bytes=2000-4999")["Body"]
    asked = len(server.requests)
    with pytest.raises(IncompleteBody, match="ended after 1000 of 3000 bytes"):
        body.read()
    assert len(server.requests) == asked


def test_the_rest_of_a_range_is_not_joined_to_an_answer_for_another_range():
    client, server, _ = make()
    first = {"content-length": "3", "content-range": "bytes 5-7/10", "etag": '"one"'}
    rest = {"content-length": "2", "content-range": "bytes 0-1/10", "etag": '"one"'}
    server.failures += [Response(206, first, stream=Dropping(b"abc", 1)),
                        Response(206, rest, stream=io.BytesIO(b"xy"))]
    with client.get_object(Bucket="my-bucket", Key="k", Range="bytes=5-7")["Body"] as body:
        with pytest.raises(IncompleteBody, match="version or range"):
            body.read()
    assert server.requests[-1].headers["Range"] == "bytes=6-7"


def test_a_body_that_keeps_dropping_raises_instead_of_ending_short():
    client, server, _ = make()
    data = b"x" * 5000
    server.objects[("my-bucket", "k")] = data
    etag = client.head_object(Bucket="my-bucket", Key="k")["ETag"]

    def short(start):
        return Response(206 if start else 200, {"content-length": str(len(data) - start),
                                               "etag": etag},
                        stream=Dropping(data[start:], 100))

    server.failures += [short(0), short(100), short(200), short(300)]
    body = client.get_object(Bucket="my-bucket", Key="k")["Body"]
    with pytest.raises(IncompleteBody, match="ended after 400 of 5000 bytes"):
        body.read()


def test_a_replaced_object_is_not_stitched_together():
    client, server, _ = make()
    data = b"a" * 3000
    server.objects[("my-bucket", "k")] = data
    etag = client.head_object(Bucket="my-bucket", Key="k")["ETag"]
    server.failures.append(Response(200, {"content-length": "3000", "etag": etag},
                                    stream=Dropping(data, 1000)))
    body = client.get_object(Bucket="my-bucket", Key="k")["Body"]
    assert body.read(1000) == b"a" * 1000
    server.objects[("my-bucket", "k")] = b"b" * 3000  # replaced while we were reading
    with pytest.raises(IncompleteBody, match="could not be resumed"):
        body.read()


def test_presigned_url_and_repr_hold_no_secret():
    client, _, _ = make()
    url = client.presigned_url("GET", "my-bucket", "logs/a b.json", expires=600)
    assert url.startswith("https://my-bucket.s3.us-east-1.amazonaws.com/logs/a%20b.json?")
    assert "X-Amz-Expires=600" in url and "X-Amz-Date=20261224T120000Z" in url
    assert KEYS.secret_key not in url and KEYS.secret_key not in repr(client)


@pytest.mark.parametrize("changed", [{"etag": '"new"'}, {"content-range": "bytes 0-1/3"},
                                      {"content-length": "1"}])
def test_broken_resume_cannot_splice_versions_or_ranges(changed):
    client, server, _ = make()
    first = {"content-length": "3", "etag": '"one"'}
    rest = {"content-length": "2", "content-range": "bytes 1-2/3", "etag": '"one"'}
    server.failures += [Response(200, first, stream=Dropping(b"abc", 1)),
                        Response(206, dict(rest, **changed), stream=io.BytesIO(b"xy"))]
    with client.get_object(Bucket="my-bucket", Key="k")["Body"] as body:
        with pytest.raises(IncompleteBody, match="version or range"):
            body.read()


def test_repeated_listing_reuses_only_the_parse_and_never_the_result(monkeypatch):
    from trailgrep.aws import s3

    client, server, _ = make()
    server.objects["my-bucket", "dir/a"] = b"abc"
    server.objects["my-bucket", "file"] = b"old"
    reads = []
    parse = s3.parse_xml

    def counted(document):
        reads.append(len(document))
        return parse(document)

    monkeypatch.setattr(s3, "parse_xml", counted)

    def listing():
        return client.list_objects_v2(Bucket="my-bucket", Delimiter="/")

    first = listing()
    tag = first["Contents"][0]["ETag"]
    first["Contents"][0]["ETag"] = "mutation"
    first["CommonPrefixes"][0]["Prefix"] = "bad/"
    first["IsTruncated"] = True
    again = listing()
    assert not again["IsTruncated"] and again["CommonPrefixes"] == [{"Prefix": "dir/"}]
    assert again["Contents"][0]["ETag"] == tag
    again["Contents"].clear()
    assert listing()["Contents"][0]["Key"] == "file"
    assert len(reads) == 1 and len(server.requests) == 3
    server.objects["my-bucket", "file"] = b"new"
    assert listing()["Contents"][0]["ETag"] != tag
    del server.objects["my-bucket", "file"]
    assert listing()["Contents"] == []
    assert len(reads) == 3 and len(server.requests) == 5
    server.failures.append(Response(200, body=b"<broken>"))
    with pytest.raises(S3Error, match="InvalidListing"):
        listing()


def test_listing_decode_cache_has_a_fixed_byte_limit():
    doc = b"<ListBucketResult>" + b" " * 65536 + b"</ListBucketResult>"
    client, _, _ = make(lambda request: Response(200, body=doc))
    assert client.list_objects_v2(Bucket="my-bucket")["KeyCount"] == 0
    assert client._decoded_listing is None


@pytest.mark.parametrize("cancel", [False, True])
def test_search_retry_after_stops_within_budget_and_counts_attempts(monkeypatch, cancel):
    from types import SimpleNamespace
    from trailgrep import measurements, searchguard
    from trailgrep.aws import capacity

    # Exercise the real S3 loop and counter, advancing only the search clock.
    now = [0.0]
    clock = SimpleNamespace(monotonic=lambda: now[0])
    monkeypatch.setattr(capacity, "time", clock)
    monkeypatch.setattr(searchguard, "time", clock)
    monkeypatch.setattr(measurements, "_events", {})

    def sleep(seconds):
        now[0] += seconds

    server = FakeS3()
    server.failures.extend([Response(503, {"retry-after": "7"}, b"") for _ in range(3)])
    client = S3Client(transport=server, sleep=sleep, clock=Clock(), rand=lambda: 1.0,
                      credentials=KEYS, region="us-east-1", environ={"HOME": "/nonexistent"})
    expected = searchguard.SearchCancelled if cancel else searchguard.SearchTimeout
    with pytest.raises(expected), searchguard.budget(1, lambda: cancel and now[0] >= .25):
        client.get_object(Bucket="my-bucket", Key="k")
    assert now[0] == (.25 if cancel else 1.0)
    assert len(server.requests) == 1
    series = {name: values for name, _, values in measurements.snapshot("reader")}
    assert series["storage_retries_total"][(("operation", "get"),)] == 1
    assert sum(series["storage_retries_total"].values()) == 1
