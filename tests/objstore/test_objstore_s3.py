"""S3Store and GcsStore on trailgrep's own S3 client, against an in-memory S3. No network."""

import io
import os
import pickle
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "aws"))
from fakes_aws import KEYS, Clock, FakeS3, Sleeps, error  # noqa: E402

from trailgrep.aws.http import Response  # noqa: E402
from trailgrep.aws.s3 import IncompleteBody, S3Client, S3Error  # noqa: E402
from trailgrep.aws.sigv4 import Credentials  # noqa: E402
from trailgrep.objstore import (  # noqa: E402
    GcsStore,
    InvalidKey,
    ObjectChanged,
    ObjectStoreError,
    S3Store,
    open_listed,
    open_store,
)


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch, tmp_path):
    """No test may see real AWS settings or the real home folder."""
    for name in list(os.environ):
        if name.startswith(("AWS_", "TRAILGREP_S3_", "TRAILGREP_GCS_")):
            monkeypatch.delenv(name)
    monkeypatch.setenv("HOME", str(tmp_path))


def s3_store(prefix="", server=None, **options):
    server = server or FakeS3()
    client = S3Client(region="us-east-1", credentials=KEYS, transport=server, sleep=Sleeps(),
                      clock=Clock(), **options)
    return S3Store("my-bucket", prefix, client=client), server


def test_store_round_trip_under_a_prefix():
    store, server = s3_store("/tenant/logs/")
    store.put("a/1.gz", b"one")
    store.put("a/2.gz", io.BytesIO(b"two!"))
    store.put("b/3.gz", bytearray(b"three"))
    server.objects[("my-bucket", "elsewhere/4.gz")] = b"four"
    server.objects[("other-bucket", "tenant/logs/a/0.gz")] = b"zero"
    assert sorted(key for (bucket, key) in server.objects if bucket == "my-bucket") == [
        "elsewhere/4.gz", "tenant/logs/a/1.gz", "tenant/logs/a/2.gz", "tenant/logs/b/3.gz"]
    listed = list(store.list())
    assert [info.key for info in listed] == ["a/1.gz", "a/2.gz", "b/3.gz"]
    assert (listed[1].size, len(listed[1].etag)) == (4, 32)  # the quotes are stripped
    assert listed[1].last_modified.isoformat() == "2026-12-20T10:00:00+00:00"
    assert [info.key for info in store.list("a/")] == ["a/1.gz", "a/2.gz"]
    assert list(store.list("zzz")) == []
    with store.open("a/1.gz") as stream:
        assert stream.read() == b"one"
    assert store.exists("b/3.gz") and not store.exists("b/missing.gz")
    store.delete("b/3.gz")
    store.delete("b/3.gz")
    assert not store.exists("b/3.gz")
    with pytest.raises(FileNotFoundError):
        store.open("b/3.gz")
    with pytest.raises(InvalidKey):
        store.open("")


def test_store_lists_across_pages_in_key_order():
    store, server = s3_store("p", FakeS3(page_size=3))
    names = ["b.txt", "a/z.txt", "a.txt", "a/b/c.txt", "a/b.txt", "a-1.txt", "a/b/a.txt",
             "a b/c+d.txt", "caf\u00e9.txt"]
    for name in names:
        store.put(name, b"x")
    assert [info.key for info in store.list()] == sorted(names)
    assert len([r for r in server.requests if r.method == "GET"]) == 3


def test_store_passes_other_errors_through_and_retries_slow_down():
    store, server = s3_store()
    server.failures.append(error(403, "AccessDenied", "Access Denied"))
    with pytest.raises(S3Error, match="AccessDenied"):
        store.open("a")
    server.failures.append(error(403, "AccessDenied", "Access Denied"))
    with pytest.raises(S3Error):
        store.exists("a")
    store.put("a", b"data")
    server.failures.append(error(503, "SlowDown", "Please reduce your request rate."))
    assert store.open("a").read() == b"data"


def test_store_feeds_the_push_buffer_and_reads_it_back():
    import gzip

    from trailgrep.ingest.push import PushBuffer
    store, _ = s3_store("collect")
    buffer = PushBuffer(store, "buffer", "kafka:audit", clock=Clock())
    buffer.add({"user": "alice", "action": "login"})
    key = buffer.flush()
    assert key.startswith("buffer/kafka_audit/2026/12/24/12/") and key.endswith(".ndjson.gz")
    assert [info.key for info in store.list("buffer/")] == [key]
    assert gzip.decompress(store.open(key).read()) == b'{"user":"alice","action":"login"}\n'


def test_store_is_picklable_and_workers_build_their_own_client():
    store, _ = s3_store("p", endpoint=None)
    store.region, store.role_arn = "eu-west-1", "arn:aws:iam::111122223333:role/trailgrep-read"
    copy = pickle.loads(pickle.dumps(store))
    assert (copy.bucket, copy.prefix, copy._client) == ("my-bucket", "p/", None)
    assert (copy.region, copy.role_arn) == ("eu-west-1", store.role_arn)
    assert KEYS.secret_key.encode() not in pickle.dumps(store)
    assert copy.client.region == "eu-west-1"  # built on first use, nothing contacted


# -- open_store ----------------------------------------------------------------------------


def test_open_store_reads_s3_options_from_the_url():
    store = open_store("s3://my-bucket/some/prefix?endpoint=https%3A%2F%2Fminio.example.com%3A9000"
                       "&region=us-west-2&addressing_style=path")
    assert isinstance(store, S3Store)
    assert (store.bucket, store.prefix) == ("my-bucket", "some/prefix/")
    assert (store.region, store.endpoint, store.addressing_style) == (
        "us-west-2", "https://minio.example.com:9000", "path")
    client = store.client
    assert (client.region, client.endpoint, client.addressing_style) == (
        "us-west-2", "https://minio.example.com:9000", "path")
    assert client.url("my-bucket", "k") == "https://minio.example.com:9000/my-bucket/k"
    plain = open_store("s3://my-bucket")
    assert (plain.prefix, plain.region, plain.endpoint, plain.addressing_style) == (
        "", None, None, "auto")
    role = open_store("s3://b/p?role_arn=arn:aws:iam::111122223333:role/trailgrep-read"
                      "&external_id=ext-7421&profile=audit")
    assert (role.role_arn, role.external_id, role.profile) == (
        "arn:aws:iam::111122223333:role/trailgrep-read", "ext-7421", "audit")


def test_open_store_reads_s3_options_from_the_environment(monkeypatch):
    monkeypatch.setenv("TRAILGREP_S3_ENDPOINT", "https://s3.wasabi.example.com")
    monkeypatch.setenv("TRAILGREP_S3_REGION", "eu-central-1")
    monkeypatch.setenv("TRAILGREP_S3_ADDRESSING_STYLE", "VIRTUAL")
    monkeypatch.setenv("TRAILGREP_S3_ROLE_ARN", "arn:aws:iam::111122223333:role/from-env")
    monkeypatch.setenv("TRAILGREP_S3_EXTERNAL_ID", "ext-env")
    store = open_store("s3://my-bucket/p")
    assert (store.region, store.endpoint, store.addressing_style, store.role_arn,
            store.external_id) == ("eu-central-1", "https://s3.wasabi.example.com", "virtual",
                                   "arn:aws:iam::111122223333:role/from-env", "ext-env")
    # The URL wins over the environment.
    assert open_store("s3://my-bucket/p?region=us-east-2").region == "us-east-2"
    assert store.client.url("my-bucket", "k") == "https://my-bucket.s3.wasabi.example.com/k"


def test_a_store_that_makes_its_client_gives_it_the_retry_settings(monkeypatch):
    """`TRAILGREP_BUCKET_ATTEMPTS` and the settings beside it are read from the
    environment when a store makes its client. A worker process makes its own."""
    from trailgrep.aws import retries

    names = (retries.ATTEMPTS_VARIABLE, retries.RETRY_SECONDS_VARIABLE,
             retries.RETRY_MAX_SECONDS_VARIABLE, retries.REQUEST_SECONDS_VARIABLE,
             retries.BODY_RESUMES_VARIABLE)
    for name in names:
        monkeypatch.delenv(name, raising=False)
    plain = open_store("s3://my-bucket/p").client
    assert plain.retries == retries.Retries() == (5, 0.5, 20.0, 60.0, 3)
    assert (plain.max_attempts, plain.timeout) == (5, 60.0)
    for name, value in zip(names, ("8", "1", "30", "15", "1")):
        monkeypatch.setenv(name, value)
    store = open_store("s3://my-bucket/p")
    client = store.client
    assert client.retries == (8, 1.0, 30.0, 15.0, 1)
    assert (client.max_attempts, client.timeout) == (8, 15.0)
    again = pickle.loads(pickle.dumps(store)).client
    assert again is not client and again.retries == client.retries
    monkeypatch.setenv("TRAILGREP_GCS_HMAC_ACCESS_ID", "GOOG1EXAMPLEACCESSID")
    monkeypatch.setenv("TRAILGREP_GCS_HMAC_SECRET", "gcs-hmac-secret")
    cloud = open_store("gs://my-bucket/logs").client
    assert cloud.retries == (8, 1.0, 30.0, 15.0, 1)
    assert (cloud.max_attempts, cloud.timeout) == (8, 15.0)


@pytest.mark.parametrize("url, message", [
    ("s3://b/p?addressing_style=sideways", "addressing style"),
    ("s3://b/p?regoin=us-east-1", "unknown option 'regoin'"),
    ("s3://b/p?secret_access_key=abc", "credentials do not belong in a store URL"),
    ("gs://b/p?access_key=abc", "credentials do not belong in a store URL"),
    ("az://c/p?sas_token=abc", "credentials do not belong in a store URL"),
    ("s3://b/p?endpoint=minio.example.com", "endpoint"),
])
def test_open_store_refuses_bad_options(url, message):
    with pytest.raises(ObjectStoreError, match=message) as caught:
        open_store(url).client
    assert "abc" not in str(caught.value)


# -- Google Cloud Storage ------------------------------------------------------------------


def test_gcs_needs_an_hmac_key_and_says_what_is_not_supported():
    with pytest.raises(ObjectStoreError, match="TRAILGREP_GCS_HMAC_ACCESS_ID") as caught:
        open_store("gs://my-bucket/logs")
    assert "service-account JSON keys are not supported" in str(caught.value)
    with pytest.raises(ObjectStoreError):
        GcsStore("my-bucket", access_id="GOOG1EXAMPLE")


def test_gcs_store_talks_to_the_interoperability_endpoint(monkeypatch):
    monkeypatch.setenv("TRAILGREP_GCS_HMAC_ACCESS_ID", "GOOG1EXAMPLEACCESSID")
    monkeypatch.setenv("TRAILGREP_GCS_HMAC_SECRET", "gcs-hmac-secret")
    store = open_store("gs://my-bucket/logs")
    assert isinstance(store, GcsStore) and repr(store) == "GcsStore('my-bucket', 'logs/')"
    client = store.client
    assert (client.endpoint, client.region, client.addressing_style) == (
        "https://storage.googleapis.com", "auto", "path")
    server = FakeS3(host_suffix="storage.googleapis.com",
                    credentials=Credentials("GOOG1EXAMPLEACCESSID", "gcs-hmac-secret"))
    client._transport = server
    store.put("2026/a.json.gz", b"payload")
    assert server.requests[0].url == "https://storage.googleapis.com/my-bucket/logs/2026/a.json.gz"
    assert "Credential=GOOG1EXAMPLEACCESSID/20" in server.requests[0].headers["Authorization"]
    assert "/auto/s3/aws4_request" in server.requests[0].headers["Authorization"]
    assert [info.key for info in store.list()] == ["2026/a.json.gz"]
    assert store.open("2026/a.json.gz").read() == b"payload"
    assert store.exists("2026/a.json.gz") and not store.exists("nope")
    store.delete("2026/a.json.gz")
    assert list(store.list()) == []


def test_gcs_explicit_key_is_hidden_and_not_pickled(monkeypatch):
    store = GcsStore("my-bucket", "p", access_id="GOOG1EXAMPLE", secret="gcs-hmac-secret",
                     endpoint="https://gcs.example.com")
    assert "gcs-hmac-secret" not in repr(store) and "gcs-hmac-secret" not in repr(store.__dict__)
    assert store.client.endpoint == "https://gcs.example.com"
    blob = pickle.dumps(store)
    assert b"gcs-hmac-secret" not in blob
    copy = pickle.loads(blob)
    with pytest.raises(ObjectStoreError, match="TRAILGREP_GCS_HMAC_SECRET"):
        copy.client  # a worker without the environment variables says so
    monkeypatch.setenv("TRAILGREP_GCS_HMAC_ACCESS_ID", "GOOG1EXAMPLE")
    monkeypatch.setenv("TRAILGREP_GCS_HMAC_SECRET", "gcs-hmac-secret")
    assert copy.client.endpoint == "https://gcs.example.com"


# -- reading the object a listing described ------------------------------------------------


def read(stream):
    with stream:
        return stream.read()


def gets(server):
    """The requests for an object (not the listings) the server has had."""
    return [r for r in server.requests if r.method == "GET" and "list-type" not in r.url]


def check_read_as_listed(store, server, bucket_key):
    """What every store of the S3 kind does with the etag of a listing."""
    store.put("a.gz", b"first")
    info = next(store.list("a.gz"))
    assert read(store.open("a.gz", etag=info.etag)) == b"first"
    assert store.read_range("a.gz", 1, 3, etag=info.etag) == b"irs"
    assert read(store.open_from("a.gz", 2, etag=info.etag)) == b"rst"
    assert gets(server)[-1].headers["Range"] == "bytes=2-"
    stream, confirm = open_listed(store, info)
    assert read(stream) == b"first" and confirm is None, "one answer is one object"

    server.objects[bucket_key] = b"second"      # replaced after it was listed
    with pytest.raises(ObjectChanged):
        store.open_from("a.gz", 2, etag=info.etag)
    before = len(gets(server))
    with pytest.raises(ObjectChanged) as caught:
        store.open("a.gz", etag=info.etag)
    changed = caught.value
    assert (changed.key, changed.expected) == ("a.gz", info.etag)
    assert changed.found in (None, next(store.list("a.gz")).etag)
    with pytest.raises(ObjectChanged):
        store.read_range("a.gz", 0, 3, etag=info.etag)
    with pytest.raises(ObjectChanged):
        open_listed(store, info)
    assert len(gets(server)) == before + 3, "one request each: nothing is asked twice"
    with pytest.raises(FileNotFoundError):
        store.open("gone.gz", etag=info.etag)

    # Without the etag every call is what it was.
    assert read(store.open("a.gz")) == b"second"
    assert store.read_range("a.gz", 0, 3) == b"sec"
    assert "If-Match" not in gets(server)[-1].headers


def test_an_object_is_read_as_the_one_a_listing_described():
    """Never: the body of an object that replaced the listed one is handed out for
    the etag of the listing."""
    store, server = s3_store("logs")
    check_read_as_listed(store, server, ("my-bucket", "logs/a.gz"))


def test_a_cloud_storage_object_is_read_as_the_one_a_listing_described(monkeypatch):
    monkeypatch.setenv("TRAILGREP_GCS_HMAC_ACCESS_ID", "GOOG1EXAMPLEACCESSID")
    monkeypatch.setenv("TRAILGREP_GCS_HMAC_SECRET", "gcs-hmac-secret")
    store = open_store("gs://my-bucket/logs")
    server = FakeS3(host_suffix="storage.googleapis.com",
                    credentials=Credentials("GOOG1EXAMPLEACCESSID", "gcs-hmac-secret"))
    store.client._transport = server
    check_read_as_listed(store, server, ("my-bucket", "logs/a.gz"))


class Dropping(io.RawIOBase):
    """A body whose connection closes after `good` bytes."""

    def __init__(self, data, good):
        io.RawIOBase.__init__(self)
        self.data, self.good, self.sent = data, good, 0

    def read(self, size=-1):
        piece = self.data[self.sent:min(self.good, self.sent + (size if size > 0 else self.good))]
        self.sent += len(piece)
        return piece


def test_the_rest_of_a_body_that_broke_off_is_asked_for_of_the_listed_object():
    """Never: a body that is resumed after a broken connection goes on with the bytes
    of another object."""
    store, server = s3_store()
    data = b"a" * 3000
    store.put("k", data)
    info = next(store.list("k"))
    quoted = '"%s"' % info.etag
    server.failures.append(Response(200, {"content-length": "3000", "etag": quoted},
                                    stream=Dropping(data, 1000)))
    body = store.open("k", etag=info.etag)
    assert body.read(1000) == b"a" * 1000
    server.objects[("my-bucket", "k")] = b"b" * 3000   # replaced while it was read
    with pytest.raises(IncompleteBody, match="could not be resumed") as caught:
        body.read()
    resume = server.requests[-1]
    assert (resume.headers["Range"], resume.headers["If-Match"]) == ("bytes=1000-", quoted)
    assert caught.value.__context__.status == 412


def test_a_ranged_read_that_broke_off_is_finished_with_the_rest_of_the_range():
    """What the chunk engine asks of a store is a part of an object. A connection that
    drops in the middle of it costs one more request, and not the search."""
    from trailgrep.objstore import read_range

    store, server = s3_store()
    data = bytes(range(256)) * 40
    store.put("k", data)
    quoted = '"%s"' % next(store.list("k")).etag
    server.failures.append(Response(
        206, {"content-length": "3000", "etag": quoted, "content-range": "bytes 2000-4999/10240"},
        stream=Dropping(data[2000:5000], 1000)))
    assert read_range(store, "k", 2000, 3000) == data[2000:5000]
    resume = server.requests[-1]
    assert (resume.headers["Range"], resume.headers["If-Match"]) == ("bytes=3000-4999", quoted)


def test_an_answer_with_a_weak_or_quoted_etag_is_the_listed_object():
    store, server = s3_store()
    store.put("k", b"data")
    info = next(store.list("k"))
    for sent in ('W/"%s"' % info.etag, info.etag, ' "%s" ' % info.etag):
        server.failures.append(Response(200, {"content-length": "4", "etag": sent},
                                        stream=io.BytesIO(b"data")))
        assert read(store.open("k", etag='"%s"' % info.etag)) == b"data"



def test_mutable_control_read_restarts_after_failed_resume():
    from trailgrep.objstore import read_current

    store, server = s3_store()
    store.put("state", b"new")
    server.failures.append(Response(200, {"content-length": "20", "etag": '"old"'},
                                    stream=Dropping(b"old-prefix", 5)))
    assert read_current(store, "state") == b"new"
    assert [r.headers.get("Range") for r in gets(server)] == [None, "bytes=5-", None]


def test_control_read_is_bounded_on_permanent_short_body(monkeypatch):
    from trailgrep.objstore import read_current

    store, server = s3_store()
    server.failures.extend(Response(200, {"content-length": "20"},
                                    stream=Dropping(b"short", 4)) for i in range(5))
    with pytest.raises(IncompleteBody):
        read_current(store, "state")
    assert len(gets(server)) == 3


def test_tagged_control_read_discards_torn_body_and_its_etag_together():
    from trailgrep.objstore import read_tagged

    store, server = s3_store()
    store.put("receipt", b"VOID")
    current = next(store.list("receipt"))
    server.failures.append(Response(200, {"content-length": "7", "etag": '"earlier"'},
                                    stream=Dropping(b"PENDING", 5)))
    assert read_tagged(store, "receipt") == (b"VOID", current.etag)
    assert [r.headers.get("Range") for r in gets(server)] == [None, "bytes=5-", None]
