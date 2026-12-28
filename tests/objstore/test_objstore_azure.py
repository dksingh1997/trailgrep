"""Azure Blob Storage: Shared Key signing, SAS tokens and the store, against a fake service.

The signature strings are checked against the examples in Microsoft's "Authorize with
Shared Key" reference page. That page does not publish the account key behind its example
`Authorization` header, so the final HMAC step is checked against a value computed here
with `hmac` directly, and by the fake service re-signing every request it receives.
"""

import base64
import hashlib
import hmac
import io
import os
import pickle
from urllib.parse import parse_qsl, unquote, urlsplit
from xml.sax.saxutils import escape

import pytest

from trailgrep.aws.http import Response, TransportError
from trailgrep.objstore import (
    AzureBlobStore,
    InvalidKey,
    ObjectChanged,
    ObjectStoreError,
    open_listed,
    open_store,
)
from trailgrep.objstore.azure import (
    AzureBlobClient,
    AzureError,
    canonicalized_headers,
    canonicalized_resource,
    shared_key_signature,
    string_to_sign,
)

ACCOUNT = "myaccount"
KEY = base64.b64encode(b"an account key that is sixty-four bytes long, like a real one!!!!").decode()
SAS = "sv=2021-08-06&ss=b&srt=co&sp=rwdl&se=2027-01-01T00:00:00Z&sig=c2FzLXNpZ25hdHVyZQ%3D%3D"
T0 = 1798113600.0  # Thu, 24 Dec 2026 12:00:00 GMT


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch):
    for name in list(os.environ):
        if name.startswith("TRAILGREP_AZURE_"):
            monkeypatch.delenv(name)


# -- signing, against the documented examples ----------------------------------------------

DOC_HEADERS = {"x-ms-date": "Fri, 26 Jun 2015 23:39:12 GMT", "x-ms-version": "2015-02-21"}


def test_documented_signature_string_for_a_get():
    url = "http://myaccount.blob.core.windows.net/mycontainer?comp=metadata&restype=container&timeout=20"
    assert string_to_sign("GET", url, DOC_HEADERS, "myaccount") == (
        "GET\n\n\n\n\n\n\n\n\n\n\n\nx-ms-date:Fri, 26 Jun 2015 23:39:12 GMT\n"
        "x-ms-version:2015-02-21\n/myaccount/mycontainer\ncomp:metadata\nrestype:container\n"
        "timeout:20")


def test_documented_signature_string_for_a_put_with_no_body():
    url = "http://myaccount.blob.core.windows.net/mycontainer?restype=container&timeout=30"
    headers = dict(DOC_HEADERS, **{"Content-Length": "0"})
    assert string_to_sign("PUT", url, headers, "myaccount") == (
        "PUT\n\n\n\n\n\n\n\n\n\n\n\nx-ms-date:Fri, 26 Jun 2015 23:39:12 GMT\n"
        "x-ms-version:2015-02-21\n/myaccount/mycontainer\nrestype:container\ntimeout:30")


def test_documented_canonicalized_resources_and_headers():
    assert canonicalized_resource(
        "myaccount", "http://myaccount.blob.core.windows.net/mycontainer?restype=container"
        "&comp=metadata") == "/myaccount/mycontainer\ncomp:metadata\nrestype:container"
    assert canonicalized_resource(
        "myaccount", "http://myaccount.blob.core.windows.net/mycontainer?restype=container"
        "&comp=list&include=snapshots&include=metadata&include=uncommittedblobs") == (
        "/myaccount/mycontainer\ncomp:list\ninclude:metadata,snapshots,uncommittedblobs\n"
        "restype:container")
    assert canonicalized_resource(
        "myaccount", "https://myaccount-secondary.blob.core.windows.net/mycontainer/myblob"
    ) == "/myaccount/mycontainer/myblob"
    assert canonicalized_headers({"x-ms-version": "2014-02-14", "Content-Type": "text/plain",
                                  "X-MS-Date": "Sat, 21 Feb 2015 00:48:38 GMT"}) == (
        "x-ms-date:Sat, 21 Feb 2015 00:48:38 GMT\nx-ms-version:2014-02-14\n")


def test_signature_string_carries_the_standard_headers_in_order():
    url = "https://myaccount.blob.core.windows.net/logs/a%20b.json?Prefix=x%2Fy"
    headers = {"Content-Length": "11", "Content-Type": "application/json", "If-Match": '"0x8D"',
               "x-ms-blob-type": "BlockBlob", "x-ms-date": "Thu, 24 Dec 2026 12:00:00 GMT",
               "Date": "ignored because x-ms-date is set", "Range": "bytes=0-9"}
    assert string_to_sign("put", url, headers, "myaccount") == (
        'PUT\n\n\n11\n\napplication/json\n\n\n"0x8D"\n\n\nbytes=0-9\n'
        "x-ms-blob-type:BlockBlob\nx-ms-date:Thu, 24 Dec 2026 12:00:00 GMT\n"
        "/myaccount/logs/a%20b.json\nprefix:x/y")


def test_signature_is_hmac_sha256_with_the_decoded_key():
    text = "GET\n\n\n\n\n\n\n\n\n\n\n\nx-ms-date:Fri, 26 Jun 2015 23:39:12 GMT\n/myaccount/c"
    expected = base64.b64encode(hmac.new(base64.b64decode(KEY), text.encode("utf-8"),
                                         hashlib.sha256).digest()).decode()
    assert shared_key_signature(KEY, text) == expected and len(expected) == 44
    with pytest.raises(ObjectStoreError, match="not valid base64") as caught:
        shared_key_signature("not base64 at all!", text)
    assert "not base64 at all!" not in str(caught.value)


# -- a fake Blob service -------------------------------------------------------------------


class FakeAzure(object):
    """An in-memory Blob service. `blobs` maps (container, name) to bytes."""

    def __init__(self, page_size=5000, sas=None):
        self.blobs = {}
        self.page_size = page_size
        self.sas = sas
        self.failures = []
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        parts = urlsplit(request.url)
        query = parse_qsl(parts.query, keep_blank_values=True)
        if self.sas:
            assert "Authorization" not in request.headers
            assert parts.query.endswith(self.sas)
        else:
            text = string_to_sign(request.method, request.url, request.headers, ACCOUNT)
            assert request.headers["Authorization"] == "SharedKey %s:%s" % (
                ACCOUNT, shared_key_signature(KEY, text))
        assert request.headers["x-ms-version"] == "2021-08-06"
        assert request.headers["x-ms-date"] == "Thu, 24 Dec 2026 12:00:00 GMT"
        if self.failures:
            failure = self.failures.pop(0)
            if isinstance(failure, Exception):
                raise failure
            return failure
        container, _, name = unquote(parts.path).lstrip("/").partition("/")
        if request.method == "GET" and not name:
            return self._list(container, dict(query))
        return getattr(self, "_" + request.method.lower())(request, container, name)

    @staticmethod
    def error(status, code, message):
        return Response(status, {"x-ms-error-code": code}, (
            '<?xml version="1.0" encoding="utf-8"?><Error><Code>%s</Code><Message>%s\n'
            "RequestId:4c3b0f0e-example\nTime:2026-12-24T12:00:00.0000000Z</Message></Error>"
            % (code, message)).encode())

    def _etag(self, data):
        """The tag of a blob. The service gives a new one with every write; this one
        follows the size, which is enough for the tests of this file."""
        return "0x8DE3F%04X" % len(data)

    def _list(self, container, query):
        assert query["restype"] == "container" and query["comp"] == "list"
        prefix, marker = query.get("prefix", ""), query.get("marker", "")
        delimiter = query.get("delimiter", "")
        limit = min(int(query.get("maxresults", self.page_size)), self.page_size)
        names = sorted(n for (c, n) in self.blobs if c == container and n.startswith(prefix)
                       and n >= marker)
        page, rest = names[:limit], names[limit:]
        parts = ['<?xml version="1.0" encoding="utf-8"?><EnumerationResults ServiceEndpoint='
                 '"https://myaccount.blob.core.windows.net/" ContainerName="%s"><Prefix>%s'
                 "</Prefix><MaxResults>%d</MaxResults><Blobs>" % (container, escape(prefix), limit)]
        folded = []
        for name in page:
            at = name.find(delimiter, len(prefix)) if delimiter else -1
            if at >= 0:
                # As the service does: one entry for everything behind the delimiter.
                common = name[:at + len(delimiter)]
                if common not in folded:
                    folded.append(common)
                    parts.append("<BlobPrefix><Name>%s</Name></BlobPrefix>" % escape(common))
                continue
            data = self.blobs[(container, name)]
            parts.append(
                "<Blob><Name>%s</Name><Properties><Creation-Time>Sun, 20 Dec 2026 09:59:00 GMT"
                "</Creation-Time><Last-Modified>Sun, 20 Dec 2026 10:00:00 GMT</Last-Modified>"
                "<Etag>%s</Etag><Content-Length>%d</Content-Length><Content-Type>"
                "application/octet-stream</Content-Type><BlobType>BlockBlob</BlobType>"
                "<AccessTier>Hot</AccessTier><LeaseStatus>unlocked</LeaseStatus><LeaseState>"
                "available</LeaseState><ServerEncrypted>true</ServerEncrypted></Properties>"
                "<OrMetadata /></Blob>" % (escape(name), self._etag(data), len(data)))
        parts.append("</Blobs>%s</EnumerationResults>" % (
            "<NextMarker>%s</NextMarker>" % escape(rest[0]) if rest else "<NextMarker />"))
        return Response(200, {"content-type": "application/xml"}, "".join(parts).encode())

    def _headers(self, data):
        return {"etag": '"%s"' % self._etag(data), "content-length": str(len(data)),
                "last-modified": "Sun, 20 Dec 2026 10:00:00 GMT", "x-ms-blob-type": "BlockBlob"}

    def _get(self, request, container, name):
        data = self.blobs.get((container, name))
        if data is None:
            return self.error(404, "BlobNotFound", "The specified blob does not exist.")
        headers, status = self._headers(data), 200
        wanted = request.headers.get("x-ms-range")
        if wanted:
            first, _, last = wanted[len("bytes="):].partition("-")
            if int(first) >= len(data):
                return self.error(416, "InvalidRange", "The range specified is invalid for "
                                  "the current size of the resource.")
            stop = min(int(last), len(data) - 1) if last else len(data) - 1
            headers["content-range"] = "bytes %s-%d/%d" % (first, stop, len(data))
            data, status = data[int(first):stop + 1], 206
            headers["content-length"] = str(len(data))
        return Response(status, headers, stream=io.BytesIO(data))

    def _head(self, request, container, name):
        data = self.blobs.get((container, name))
        if data is None:
            return Response(404, {"x-ms-error-code": "BlobNotFound"}, b"")
        return Response(200, self._headers(data), b"")

    def _put(self, request, container, name):
        assert request.headers["x-ms-blob-type"] == "BlockBlob"
        body = request.body
        data = body if isinstance(body, bytes) else body.read()
        assert request.headers["Content-Length"] == str(len(data))
        if request.headers.get("If-None-Match") == "*" and (container, name) in self.blobs:
            return self.error(409, "BlobAlreadyExists", "The specified blob already exists.")
        tag = request.headers.get("If-Match")
        if tag is not None:
            stored = self.blobs.get((container, name))
            if stored is None:
                return self.error(404, "BlobNotFound", "The specified blob does not exist.")
            if tag != '"%s"' % self._etag(stored):
                return self.error(412, "ConditionNotMet", "The condition specified using "
                                  "HTTP conditional header(s) is not met.")
        self.blobs[(container, name)] = data
        return Response(201, {"etag": '"%s"' % self._etag(data)}, b"")

    def _delete(self, request, container, name):
        if self.blobs.pop((container, name), None) is None:
            return self.error(404, "BlobNotFound", "The specified blob does not exist.")
        return Response(202, {}, b"")


def make(prefix="", server=None, **auth):
    server = server or FakeAzure()
    sleeps = []
    if not auth:
        auth = {"key": KEY}
    client = AzureBlobClient(ACCOUNT, transport=server, sleep=sleeps.append,
                             clock=lambda: T0, rand=lambda: 1.0, **auth)
    return AzureBlobStore("logs", prefix, client=client), server, sleeps


# -- the store -----------------------------------------------------------------------------


def test_store_round_trip_with_shared_key():
    store, server, _ = make("tenant/")
    store.put("a/1.gz", b"one")
    store.put("a/2.gz", io.BytesIO(b"two!"))
    store.put("b/3 with space+plus.gz", bytearray(b"three"))
    server.blobs[("logs", "elsewhere/4.gz")] = b"four"
    assert sorted(name for (_, name) in server.blobs) == [
        "elsewhere/4.gz", "tenant/a/1.gz", "tenant/a/2.gz", "tenant/b/3 with space+plus.gz"]
    assert server.requests[0].url == "https://myaccount.blob.core.windows.net/logs/tenant/a/1.gz"
    listed = list(store.list())
    assert [info.key for info in listed] == ["a/1.gz", "a/2.gz", "b/3 with space+plus.gz"]
    assert (listed[1].size, listed[1].etag) == (4, "0x8DE3F0004")
    assert listed[1].last_modified.isoformat() == "2026-12-20T10:00:00+00:00"
    assert [info.key for info in store.list("a/")] == ["a/1.gz", "a/2.gz"]
    with store.open("b/3 with space+plus.gz") as stream:
        assert stream.read() == b"three"
    assert store.exists("a/1.gz") and not store.exists("a/missing.gz")
    store.delete("a/1.gz")
    store.delete("a/1.gz")  # deleting a missing blob is not an error
    with pytest.raises(FileNotFoundError):
        store.open("a/1.gz")
    with pytest.raises(InvalidKey):
        store.put("", b"x")


def test_list_pages_with_markers_and_skips_folder_entries():
    store, server, _ = make(server=FakeAzure(page_size=2))
    for name in ["a", "b", "c", "d", "e"]:
        server.blobs[("logs", name)] = b"x"
    assert [info.key for info in store.list()] == ["a", "b", "c", "d", "e"]
    markers = [dict(parse_qsl(urlsplit(r.url).query)).get("marker") for r in server.requests]
    assert markers == [None, "c", "e"]
    server.failures.append(Response(200, {}, (
        '<?xml version="1.0" encoding="utf-8"?><EnumerationResults><Blobs>'
        "<Blob><Name>dir</Name><Properties><Content-Length>0</Content-Length>"
        "<ResourceType>directory</ResourceType></Properties></Blob>"
        '<Blob><Name Encoded="true">dir/odd%EF%BF%BFname</Name><Properties><Last-Modified>'
        "Sun, 20 Dec 2026 10:00:00 GMT</Last-Modified><Etag>0x1</Etag><Content-Length>7"
        "</Content-Length></Properties></Blob></Blobs><NextMarker /></EnumerationResults>"
    ).encode()))
    assert [(info.key, info.size) for info in store.list()] == [("dir/odd\uffffname", 7)]


def test_get_blob_ranges():
    store, server, _ = make()
    server.blobs[("logs", "k")] = b"0123456789"
    part = store.client.get_blob("logs", "k", range="bytes=2-5")
    assert part["Body"].read() == b"2345" and part["ContentRange"] == "bytes 2-5/10"
    assert server.requests[-1].headers["x-ms-range"] == "bytes=2-5"


class Dropping(io.RawIOBase):
    """A body whose connection closes after `good` bytes."""

    def __init__(self, data, good):
        io.RawIOBase.__init__(self)
        self.data, self.good, self.sent = data, good, 0

    def read(self, size=-1):
        piece = self.data[self.sent:min(self.good, self.sent + (size if size > 0 else self.good))]
        self.sent += len(piece)
        return piece


def test_a_ranged_read_that_broke_off_is_finished_with_the_rest_of_the_range():
    store, server, _ = make()
    data = bytes(range(256)) * 40
    store.put("k", data)
    etag = store.client.get_blob_properties("logs", "k")["ETag"]
    server.failures.append(Response(
        206, {"content-length": "3000", "etag": '"%s"' % (etag,),
              "content-range": "bytes 2000-4999/10240"},
        stream=Dropping(data[2000:5000], 1000)))
    assert store.read_range("k", 2000, 3000) == data[2000:5000]
    resume = server.requests[-1]
    assert resume.headers["x-ms-range"] == "bytes=3000-4999"
    assert resume.headers["If-Match"] == '"%s"' % (etag,)
    # A whole blob is asked for from where it broke to its end, as before.
    server.failures.append(Response(200, {"content-length": str(len(data)),
                                          "etag": '"%s"' % (etag,)},
                                    stream=Dropping(data, 1000)))
    with store.open("k") as body:
        assert body.read() == data
    assert server.requests[-1].headers["x-ms-range"] == "bytes=1000-"


def test_ranged_reads_and_one_level_listings():
    """What the chunk engine asks of a store: a part of a blob with one request, and a
    listing that leaves out what lies behind a delimiter."""
    from trailgrep.objstore import list_folded, read_range
    store, server, _ = make("lake/")
    store.put("k", b"0123456789")
    del server.requests[:]
    assert store.read_range("k", 2, 4) == b"2345"
    assert server.requests[-1].headers["x-ms-range"] == "bytes=2-5"
    assert read_range(store, "k", 6, 100) == b"6789", "fewer at the end"
    assert read_range(store, "k", 10, 5) == b"" and read_range(store, "k", 99, 5) == b""
    assert len(server.requests) == 4, "one request each"
    with pytest.raises(FileNotFoundError):
        store.read_range("missing", 0, 4)
    for key in ("ix-a/index.json", "ix-a/001.tgs", "ix-a/002.tgs", "ix-b/index.json",
                "ix-b/sub/deeper", "top"):
        store.put(key, b"x")
    del server.requests[:]
    assert [info.key for info in list_folded(store, "ix-", "/0")] == [
        "ix-a/index.json", "ix-b/index.json", "ix-b/sub/deeper"]
    assert [info.key for info in store.list_folded("ix-a/", "/")] == [
        "ix-a/001.tgs", "ix-a/002.tgs", "ix-a/index.json"]
    assert [info.key for info in store.list_folded("", "/")] == ["k", "top"]
    assert len(server.requests) == 3
    asked = dict(parse_qsl(urlsplit(server.requests[0].url).query))
    assert asked["delimiter"] == "/0" and asked["prefix"] == "lake/ix-"
    # Pages are followed with a delimiter as without one.
    paged, server, _ = make(server=FakeAzure(page_size=2))
    for name in ("a", "b/1", "b/2", "c", "d/1", "e"):
        server.blobs[("logs", name)] = b"x"
    assert [info.key for info in paged.list_folded("", "/")] == ["a", "c", "e"]


def test_sas_token_goes_in_the_url_and_never_in_messages():
    store, server, _ = make(server=FakeAzure(sas=SAS), sas_token="?" + SAS)
    store.put("a.json", b"{}")
    assert server.requests[0].url == (
        "https://myaccount.blob.core.windows.net/logs/a.json?" + SAS)
    assert [info.key for info in store.list("a")] == ["a.json"]
    assert server.requests[1].url.endswith("comp=list&prefix=a&" + SAS)
    server.failures.append(FakeAzure.error(403, "AuthenticationFailed",
                                           "Server failed to authenticate the request."))
    with pytest.raises(AzureError) as caught:
        store.open("a.json")
    assert caught.value.code == "AuthenticationFailed"
    assert caught.value.message == "Server failed to authenticate the request."
    for shown in (str(caught.value), repr(store), repr(store.client), repr(server.requests[0])):
        assert "c2FzLXNpZ25hdHVyZQ" not in shown and KEY not in shown


def test_server_busy_is_retried_and_auth_errors_are_not():
    store, server, sleeps = make()
    server.blobs[("logs", "k")] = b"data"
    server.failures += [FakeAzure.error(503, "ServerBusy", "The server is busy."),
                        TransportError("GET https://myaccount.blob.core.windows.net/logs/k "
                                       "failed: timed out"),
                        FakeAzure.error(500, "InternalError", "The server encountered an error.")]
    assert store.open("k").read() == b"data"
    assert sleeps == [0.5, 1.0, 2.0]
    server.failures.append(FakeAzure.error(403, "AuthorizationFailure", "Not authorized."))
    with pytest.raises(AzureError, match="AuthorizationFailure"):
        store.exists("k") or store.open("k")
    server.failures += [FakeAzure.error(503, "ServerBusy", "The server is busy.")] * 5
    with pytest.raises(AzureError, match="ServerBusy"):
        store.put("k2", b"x")
    assert ("logs", "k2") not in server.blobs


# -- the retry settings ----------------------------------------------------------------------


def retrying(environ=None, **options):
    server = FakeAzure()
    sleeps = []
    client = AzureBlobClient(ACCOUNT, key=KEY, transport=server, sleep=sleeps.append,
                             clock=lambda: T0, rand=lambda: 1.0, environ=environ or {},
                             **options)
    return AzureBlobStore("logs", client=client), server, sleeps


AWAY = TransportError("GET https://myaccount.blob.core.windows.net/logs/k failed: "
                      "[Errno 111] Connection refused")


def test_nothing_set_gives_the_numbers_that_were_in_the_code():
    from trailgrep.aws.retries import Retries
    store, _, _ = retrying()
    assert store.client.retries == Retries() == (5, 0.5, 20.0, 60.0, 3)
    assert (store.client.max_attempts, store.client.timeout) == (5, 60.0)


def test_a_service_that_is_away_for_six_attempts():
    """The settings of the S3 client are those of this one. Five attempts fail the
    call, eight wait and are answered; a write is sent whole again."""
    store, server, sleeps = retrying()
    server.blobs[("logs", "k")] = b"data"
    server.failures += [AWAY] * 6
    with pytest.raises(TransportError, match="Connection refused"):
        store.open("k")
    assert len(server.requests) == 5 and sleeps == [0.5, 1.0, 2.0, 4.0]

    store, server, sleeps = retrying({"TRAILGREP_BUCKET_ATTEMPTS": "8"})
    server.blobs[("logs", "k")] = b"data"
    server.failures += [AWAY] * 6
    assert store.open("k").read() == b"data"
    assert len(server.requests) == 7 and sleeps == [0.5, 1.0, 2.0, 4.0, 8.0, 16.0]
    server.failures += [AWAY] * 6
    store.put("k2", io.BytesIO(b"stream body"))
    assert server.blobs[("logs", "k2")] == b"stream body"
    assert sleeps[6:] == [0.5, 1.0, 2.0, 4.0, 8.0, 16.0]


def test_the_waits_and_the_time_of_one_attempt_follow_the_settings():
    store, server, sleeps = retrying({
        "TRAILGREP_BUCKET_ATTEMPTS": "7", "TRAILGREP_BUCKET_RETRY_SECONDS": "0.1",
        "TRAILGREP_BUCKET_RETRY_MAX_SECONDS": "1", "TRAILGREP_BUCKET_REQUEST_SECONDS": "7.5"})
    server.blobs[("logs", "k")] = b"data"
    server.failures += [FakeAzure.error(503, "ServerBusy", "The server is busy.")] * 6
    assert store.open("k").read() == b"data"
    assert sleeps == pytest.approx([0.1, 0.2, 0.4, 0.8, 1.0, 1.0])
    assert {request.timeout for request in server.requests} == {7.5}
    # One attempt: no wait and no second request.
    store, server, sleeps = retrying({"TRAILGREP_BUCKET_ATTEMPTS": "1"})
    server.failures.append(FakeAzure.error(503, "ServerBusy", "The server is busy."))
    with pytest.raises(AzureError, match="ServerBusy"):
        store.put("k", b"x")
    assert len(server.requests) == 1 and sleeps == []
    # An error that is not the service being busy is not sent again, however many attempts.
    store, server, sleeps = retrying({"TRAILGREP_BUCKET_ATTEMPTS": "12"})
    server.failures.append(FakeAzure.error(403, "AuthorizationFailure", "Not authorized."))
    with pytest.raises(AzureError, match="AuthorizationFailure"):
        store.put("k", b"x")
    assert len(server.requests) == 1 and sleeps == []


def test_what_is_given_to_the_client_comes_before_the_environment(monkeypatch):
    from trailgrep.aws.retries import Retries
    environ = {"TRAILGREP_BUCKET_ATTEMPTS": "8", "TRAILGREP_BUCKET_REQUEST_SECONDS": "7.5"}
    store, _, _ = retrying(environ, max_attempts=2, timeout=3.0)
    assert (store.client.max_attempts, store.client.timeout) == (2, 3.0)
    store, server, sleeps = retrying(environ, retries=Retries(3, 2.0, 3.0, 9.0, 0))
    assert (store.client.max_attempts, store.client.timeout) == (3, 9.0)
    server.failures += [AWAY] * 3
    with pytest.raises(TransportError):
        store.put("k", b"x")
    assert sleeps == [2.0, 3.0]
    store, _, _ = retrying(max_attempts=0)
    assert store.client.max_attempts == 1
    # Without an environment of its own the client reads that of the process.
    monkeypatch.setenv("TRAILGREP_BUCKET_ATTEMPTS", "9")
    monkeypatch.setenv("TRAILGREP_BUCKET_BODY_RESUMES", "1")
    client = AzureBlobClient(ACCOUNT, key=KEY, transport=FakeAzure())
    assert (client.max_attempts, client.retries.body_resumes) == (9, 1)
    # And so does a store that makes its client itself.
    monkeypatch.setenv("TRAILGREP_AZURE_STORAGE_KEY", KEY)
    made = AzureBlobStore("logs", account=ACCOUNT)
    assert made.client.max_attempts == 9


@pytest.mark.parametrize("resumes, breaks, whole", [
    (None, 3, True), (None, 4, False), ("0", 1, False), ("1", 1, True), ("1", 2, False),
])
def test_the_rest_of_a_blob_is_asked_for_as_often_as_the_setting_says(resumes, breaks, whole):
    environ = {} if resumes is None else {"TRAILGREP_BUCKET_BODY_RESUMES": resumes}
    store, server, _ = retrying(environ)
    data = bytes(range(256)) * 40
    store.put("k", data)
    etag = '"%s"' % (store.client.get_blob_properties("logs", "k")["ETag"],)
    for index in range(breaks):
        offset = index * 1000
        if index == 0:
            head = {"content-length": str(len(data)), "etag": etag}
            server.failures.append(Response(200, head, stream=Dropping(data, 1000)))
        else:
            head = {"content-length": str(len(data) - offset), "etag": etag,
                    "content-range": "bytes %d-%d/%d" % (offset, len(data) - 1, len(data))}
            server.failures.append(Response(206, head, stream=Dropping(data[offset:], 1000)))
    body = store.open("k")
    before = len(server.requests)
    if whole:
        assert body.read() == data
        assert len(server.requests) - before == breaks
    else:
        with pytest.raises(Exception, match="ended after"):
            body.read()
        assert len(server.requests) - before == store.client.retries.body_resumes


# -- open_store ----------------------------------------------------------------------------


def test_open_store_needs_an_account_and_a_secret(monkeypatch):
    with pytest.raises(ObjectStoreError, match="TRAILGREP_AZURE_STORAGE_ACCOUNT"):
        open_store("az://logs/prefix")
    with pytest.raises(ObjectStoreError, match="TRAILGREP_AZURE_STORAGE_KEY") as caught:
        open_store("az://logs/prefix?account=myaccount")
    assert "Entra ID sign-in is not supported" in str(caught.value)
    monkeypatch.setenv("TRAILGREP_AZURE_STORAGE_KEY", "not base64 at all!")
    with pytest.raises(ObjectStoreError, match="not valid base64"):
        open_store("az://logs/prefix?account=myaccount")


def test_open_store_azure_from_the_environment_and_pickling(monkeypatch):
    monkeypatch.setenv("TRAILGREP_AZURE_STORAGE_ACCOUNT", ACCOUNT)
    monkeypatch.setenv("TRAILGREP_AZURE_STORAGE_KEY", KEY)
    store = open_store("az://logs/some/prefix")
    assert isinstance(store, AzureBlobStore)
    assert repr(store) == "AzureBlobStore('logs', 'some/prefix/')"
    assert store.client.endpoint == "https://myaccount.blob.core.windows.net"
    assert repr(store.client) == "AzureBlobClient('myaccount', auth=shared-key)"
    other = open_store("az://logs?account=other&endpoint=https://other.blob.core.usgovcloudapi.net/")
    assert (other.client.account, other.client.endpoint) == (
        "other", "https://other.blob.core.usgovcloudapi.net")
    explicit = AzureBlobStore("logs", account=ACCOUNT, sas_token=SAS)
    blob = pickle.dumps(explicit)
    assert b"c2FzLXNpZ25hdHVyZQ" not in blob and KEY.encode() not in pickle.dumps(store)
    copy = pickle.loads(blob)
    assert repr(copy.client) == "AzureBlobClient('myaccount', auth=shared-key)"  # from env
    monkeypatch.delenv("TRAILGREP_AZURE_STORAGE_KEY")
    monkeypatch.setenv("TRAILGREP_AZURE_SAS_TOKEN", SAS)
    assert repr(pickle.loads(blob).client) == "AzureBlobClient('myaccount', auth=sas)"


# -- reading the blob a listing described --------------------------------------------------


def read(stream):
    with stream:
        return stream.read()


@pytest.mark.parametrize("auth", [{"key": KEY}, {"sas_token": SAS}], ids=["key", "sas"])
def test_a_blob_is_read_as_the_one_a_listing_described(auth):
    """Never: the body of a blob that replaced the listed one is handed out for the
    etag of the listing."""
    server = FakeAzure(sas=SAS if "sas_token" in auth else None)
    store, server, sleeps = make("tenant/", server=server, **auth)
    store.put("a.gz", b"first")
    info = next(store.list("a.gz"))
    quoted = '"%s"' % info.etag

    # The request carries the condition, signed with the rest.
    assert read(store.open("a.gz", etag=info.etag)) == b"first"
    assert server.requests[-1].headers["If-Match"] == quoted
    assert store.read_range("a.gz", 1, 3, etag=info.etag) == b"irs"
    sent = server.requests[-1].headers
    assert (sent["If-Match"], sent["x-ms-range"]) == (quoted, "bytes=1-3")
    assert read(store.open_from("a.gz", 2, etag=info.etag)) == b"rst"
    sent = server.requests[-1].headers
    assert (sent["If-Match"], sent["x-ms-range"]) == (quoted, "bytes=2-")
    stream, confirm = open_listed(store, info)
    assert read(stream) == b"first" and confirm is None, "one answer is one blob"

    # A service that holds to the condition answers 412, which is not tried again.
    server.failures.append(FakeAzure.error(
        412, "ConditionNotMet", "The condition specified using HTTP conditional "
        "header(s) is not met."))
    with pytest.raises(ObjectChanged) as caught:
        store.open("a.gz", etag=info.etag)
    assert (caught.value.key, caught.value.expected, sleeps) == ("a.gz", info.etag, [])

    # The answer is looked at as well: this service sends the blob whatever was asked.
    server.blobs[("logs", "tenant/a.gz")] = b"second!"
    asked = len(server.requests)
    with pytest.raises(ObjectChanged) as caught:
        store.open("a.gz", etag=info.etag)
    assert caught.value.found == next(store.list("a.gz")).etag != info.etag
    with pytest.raises(ObjectChanged):
        store.read_range("a.gz", 0, 3, etag=info.etag)
    with pytest.raises(ObjectChanged):
        open_listed(store, info)
    assert len(server.requests) == asked + 4, "one request each, and the listing"
    with pytest.raises(ObjectChanged):
        store.open_from("a.gz", 2, etag=info.etag)
    with pytest.raises(FileNotFoundError):
        store.open("gone.gz", etag=info.etag)

    # Without the etag every call is what it was.
    assert read(store.open("a.gz")) == b"second!"
    assert "If-Match" not in server.requests[-1].headers
    assert store.read_range("a.gz", 0, 3) == b"sec"
    assert "If-Match" not in server.requests[-1].headers
    assert store.client.get_blob("logs", "tenant/a.gz")["Body"].read() == b"second!"


def test_a_blob_client_without_the_condition_is_still_looked_at():
    """A client of another make, whose `get_blob` knows no condition: the answer
    names the blob, and that is enough to refuse another one."""
    class Plain(object):
        def __init__(self):
            self.blobs = {}

        def get_blob(self, container, blob, range=None):
            data = self.blobs[blob]
            return {"Body": io.BytesIO(data), "ETag": "tag-%d" % len(data)}

    client = Plain()
    client.blobs["a.gz"] = b"first"
    store = AzureBlobStore("logs", client=client)
    assert read(store.open("a.gz", etag="tag-5")) == b"first"
    client.blobs["a.gz"] = b"second!"
    with pytest.raises(ObjectChanged) as caught:
        store.open("a.gz", etag="tag-5")
    assert caught.value.found == "tag-7"

