"""A write that must not replace an object (`objstore.put_if_absent`): of any number
of writers of one key, one stores its bytes. The leases of a cluster are made of it.
And a write that replaces one object and no other (`objstore.put_if_match`), at the
end of the file."""

import os
import sys
import threading

import pytest

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(here), "aws"))
sys.path.insert(0, here)
from fakes_aws import KEYS, Clock, FakeS3, Sleeps, error  # noqa: E402
from test_objstore_azure import make as azure_store  # noqa: E402

from trailgrep.aws.s3 import S3Client, S3Error  # noqa: E402
from trailgrep.aws.sigv4 import Credentials  # noqa: E402
from trailgrep.objstore import (  # noqa: E402
    GcsStore,
    LocalStore,
    S3Store,
    open_store,
    put_if_absent,
    put_if_match,
    read_tagged,
)


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch, tmp_path):
    for name in list(os.environ):
        if name.startswith(("AWS_", "TRAILGREP_S3_", "TRAILGREP_GCS_", "TRAILGREP_AZURE_")):
            monkeypatch.delenv(name)
    monkeypatch.setenv("HOME", str(tmp_path))


def read(store, key):
    with store.open(key) as stream:
        return stream.read()


def s3_store(prefix="", server=None):
    server = server or FakeS3()
    client = S3Client(region="us-east-1", credentials=KEYS, transport=server, sleep=Sleeps(),
                      clock=Clock())
    return S3Store("my-bucket", prefix, client=client), server


# --------------------------------------------------------------------------- a folder


def test_a_folder_stores_the_first_and_refuses_the_second(tmp_path):
    store = LocalStore(str(tmp_path / "store"))
    assert put_if_absent(store, "locks/a.json", b"first") is True
    assert put_if_absent(store, "locks/a.json", b"second") is False
    assert read(store, "locks/a.json") == b"first"
    assert [info.key for info in store.list()] == ["locks/a.json"], "nothing is left behind"
    store.delete("locks/a.json")
    assert put_if_absent(store, "locks/a.json", b"third") is True
    assert read(store, "locks/a.json") == b"third"


def test_a_folder_does_not_replace_what_put_stored(tmp_path):
    store = LocalStore(str(tmp_path / "store"))
    store.put("a", b"there")
    assert store.put_if_absent("a", b"new") is False
    assert read(store, "a") == b"there"


def test_of_many_writers_to_a_folder_one_stores(tmp_path):
    root = str(tmp_path / "store")
    for round_number in range(20):
        key = "race/%d" % round_number
        start = threading.Barrier(12)
        won = []

        def write(number):
            store = LocalStore(root)    # as another process would have it
            start.wait()
            if store.put_if_absent(key, b"writer %d" % number):
                won.append(number)

        threads = [threading.Thread(target=write, args=(number,)) for number in range(12)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert len(won) == 1, won
        assert read(LocalStore(root), key) == b"writer %d" % won[0]


def test_a_folder_without_hard_links_still_has_one_writer(tmp_path, monkeypatch):
    def no_links(source, target):
        raise OSError(95, "Operation not supported")

    monkeypatch.setattr(os, "link", no_links)
    store = LocalStore(str(tmp_path / "store"))
    assert store.put_if_absent("a/b", b"one") is True
    assert store.put_if_absent("a/b", b"two") is False
    assert read(store, "a/b") == b"one"


# --------------------------------------------------------------------------- S3


def test_s3_sends_the_condition_and_reads_the_answer():
    store, server = s3_store("prefix")
    assert put_if_absent(store, "locks/a", b"first") is True
    assert server.requests[-1].headers["If-None-Match"] == "*"
    assert put_if_absent(store, "locks/a", b"second") is False
    assert read(store, "locks/a") == b"first"
    assert server.objects[("my-bucket", "prefix/locks/a")] == b"first"
    store.put("locks/a", b"replaced")
    assert "If-None-Match" not in server.requests[-1].headers, "a plain put has no condition"
    assert read(store, "locks/a") == b"replaced"


def test_s3_asks_again_when_another_request_for_the_key_is_under_way(monkeypatch):
    monkeypatch.setattr("trailgrep.objstore.time.sleep", lambda seconds: None)
    store, server = s3_store()
    server.failures.extend([
        error(409, "ConditionalRequestConflict", "A conflicting conditional operation is "
              "currently in progress against this resource."),
        error(409, "ConditionalRequestConflict", "again")])
    assert store.put_if_absent("a", b"mine") is True
    assert len(server.requests) == 3 and read(store, "a") == b"mine"
    # The other request won in the meantime.
    server.objects[("my-bucket", "b")] = b"theirs"
    server.failures.append(error(409, "ConditionalRequestConflict", "busy"))
    assert store.put_if_absent("b", b"mine") is False
    assert read(store, "b") == b"theirs"
    # A service that never stops saying so: not stored, as far as is known.
    server.failures.extend([error(409, "ConditionalRequestConflict", "busy")] * 4)
    assert store.put_if_absent("c", b"mine") is False
    assert ("my-bucket", "c") not in server.objects


def test_a_service_without_the_condition_is_told_apart():
    store, server = s3_store()
    server.failures.append(error(501, "NotImplemented", "A header you provided implies "
                                 "functionality that is not implemented"))
    assert store.put_if_absent("a", b"x") is None
    assert ("my-bucket", "a") not in server.objects
    server.failures.append(error(403, "AccessDenied", "Access Denied"))
    with pytest.raises(S3Error):
        store.put_if_absent("a", b"x")


def test_a_client_of_another_make_without_the_condition():
    class Plain(object):
        def put_object(self, Bucket, Key, Body):
            raise AssertionError("not reached: the call has one argument too many")

    assert S3Store("bucket", client=Plain()).put_if_absent("a", b"x") is None


def test_a_store_without_the_method_cannot_promise():
    class Minimal(object):
        def put(self, key, data):
            raise AssertionError("nothing is written")

    assert put_if_absent(Minimal(), "a", b"x") is None


def test_cloud_storage_names_the_condition_its_own_way(monkeypatch):
    monkeypatch.setenv("TRAILGREP_GCS_HMAC_ACCESS_ID", "GOOG1EXAMPLEACCESSID")
    monkeypatch.setenv("TRAILGREP_GCS_HMAC_SECRET", "gcs-hmac-secret")
    store = open_store("gs://my-bucket/logs")
    assert isinstance(store, GcsStore)
    server = FakeS3(host_suffix="storage.googleapis.com",
                    credentials=Credentials("GOOG1EXAMPLEACCESSID", "gcs-hmac-secret"))
    store.client._transport = server
    assert put_if_absent(store, "locks/a", b"first") is True
    sent = server.requests[-1].headers
    assert sent["x-goog-if-generation-match"] == "0" and "If-None-Match" not in sent
    assert put_if_absent(store, "locks/a", b"second") is False
    assert read(store, "locks/a") == b"first"


# --------------------------------------------------------------------------- Azure


def test_azure_sends_the_condition_and_reads_the_answer():
    store, server, _ = azure_store("prefix")
    assert put_if_absent(store, "locks/a", b"first") is True
    assert put_if_absent(store, "locks/a", b"second") is False
    assert read(store, "locks/a") == b"first"
    store.put("locks/a", b"replaced")
    assert read(store, "locks/a") == b"replaced"


# --------------------------------------------------------------------------- replacing
#
# A write that replaces one object and no other (`objstore.put_if_match`): what keeps a
# request that arrives late from putting old content over newer. The settings of an
# index of the chunk engine are written with it.


def tag_of(store, key):
    (info,) = [info for info in store.list() if info.key == key]
    return info.etag


def test_a_folder_replaces_the_object_that_was_read_and_no_other(tmp_path):
    store = LocalStore(str(tmp_path))
    store.put("index.json", b"one")
    data, tag = read_tagged(store, "index.json")
    assert data == b"one" and tag and tag == tag_of(store, "index.json"), \
        "the tag of what was read is the tag a listing gives"
    assert put_if_match(store, "index.json", b"two", tag) is True
    assert read(store, "index.json") == b"two"
    # The tag that was read is now the tag of an object that is gone.
    assert put_if_match(store, "index.json", b"late", tag) is False
    assert read(store, "index.json") == b"two"
    assert put_if_match(store, "missing.json", b"x", tag) is False
    assert [info.key for info in store.list()] == ["index.json"], \
        "a refused write leaves nothing behind"
    with pytest.raises(FileNotFoundError):
        read_tagged(store, "missing.json")


def test_a_folder_never_gives_the_new_object_the_tag_of_the_old(tmp_path):
    """The tag of a file is its size and the time it was written. Two writes of the
    same size within one tick of the clock would have one tag, and a late request
    with that tag would be let through: the new file is given a later time."""
    store = LocalStore(str(tmp_path))
    store.put("a", b"0000")
    seen = [tag_of(store, "a")]
    for number in range(1, 60):
        assert store.put_if_match("a", b"%04d" % number, seen[-1]) is True
        seen.append(tag_of(store, "a"))
    assert len(set(seen)) == len(seen) and read(store, "a") == b"0059"
    for old in seen[:-1]:
        assert store.put_if_match("a", b"late", old) is False


def test_a_folder_gives_the_new_object_a_later_time_than_the_old(tmp_path):
    """Three writes within one tick of a coarse clock: the second is moved past the
    first, and the third, which the clock gives the time of the first again, used to
    keep it, because it differed from the second. It then had the tag of the first, and
    a late request with that tag was let through. Here the clock is behind the file,
    which is the same to the store: the new file must still be the later one."""
    store = LocalStore(str(tmp_path))
    store.put("a", b"0000")
    path = os.path.join(str(tmp_path), "a")
    ahead = (os.stat(path).st_mtime_ns // 1000000000 + 3600) * 1000000000
    os.utime(path, ns=(ahead, ahead))
    seen = [tag_of(store, "a")]
    assert seen[0] == "4-%x" % ahead
    for number in range(1, 6):
        # Another size as well: a tag is the size and the time, and the time alone
        # must tell the files of a key apart.
        data = (b"%04d" % number) * (1 + number % 2)
        assert store.put_if_match("a", data, seen[-1]) is True
        seen.append(tag_of(store, "a"))
    times = [int(tag.split("-")[1], 16) for tag in seen]
    assert times == sorted(set(times)) and times[0] == ahead, times
    for old in seen[:-1]:
        assert store.put_if_match("a", b"late", old) is False
    assert read(store, "a") == b"00050005"


def test_of_many_writers_of_a_folder_none_is_lost(tmp_path):
    """Each adds one to a number, as often as it takes: read, add, replace what was
    read. A replace that went through on another object than the one read would lose
    a count."""
    store = LocalStore(str(tmp_path))
    store.put("n", b"0")
    refused = []

    def add(times):
        mine = LocalStore(str(tmp_path))
        for _ in range(times):
            while True:
                data, tag = mine.read_tagged("n")
                if mine.put_if_match("n", b"%d" % (int(data) + 1), tag):
                    break
                refused.append(1)

    threads = [threading.Thread(target=add, args=(25,)) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert read(store, "n") == b"200"


def test_s3_sends_the_tag_and_reads_the_answer():
    store, server = s3_store("prefix")
    store.put("index.json", b"one")
    data, tag = read_tagged(store, "index.json")
    assert data == b"one" and tag == tag_of(store, "index.json") and '"' not in tag
    assert put_if_match(store, "index.json", b"two", tag) is True
    assert server.requests[-1].headers["If-Match"] == '"%s"' % tag
    assert put_if_match(store, "index.json", b"late", tag) is False, "412: another object"
    assert read(store, "index.json") == b"two"
    assert put_if_match(store, "gone.json", b"x", tag) is False, "404: no object"
    assert ("my-bucket", "prefix/gone.json") not in server.objects
    store.put("index.json", b"plain")
    assert "If-Match" not in server.requests[-1].headers, "a plain put has no condition"
    with pytest.raises(FileNotFoundError):
        read_tagged(store, "gone.json")


def test_s3_asks_again_when_another_replace_of_the_key_is_under_way(monkeypatch):
    monkeypatch.setattr("trailgrep.objstore.time.sleep", lambda seconds: None)
    store, server = s3_store()
    store.put("a", b"one")
    tag = tag_of(store, "a")
    server.failures.extend([error(409, "ConditionalRequestConflict", "busy")] * 2)
    assert store.put_if_match("a", b"two", tag) is True and read(store, "a") == b"two"
    # A service or a client without the condition is told apart from a refusal.
    tag = tag_of(store, "a")
    server.failures.append(error(501, "NotImplemented", "A header you provided implies "
                                 "functionality that is not implemented"))
    assert store.put_if_match("a", b"x", tag) is None
    server.failures.append(error(403, "AccessDenied", "Access Denied"))
    with pytest.raises(S3Error):
        store.put_if_match("a", b"x", tag)
    assert read(store, "a") == b"two"

    class Plain(object):
        def put_object(self, Bucket, Key, Body):
            raise AssertionError("not reached: the call has one argument too many")

    assert S3Store("bucket", client=Plain()).put_if_match("a", b"x", "tag") is None


def test_a_store_without_the_method_or_a_tag_cannot_promise(tmp_path):
    class Minimal(object):
        def put(self, key, data):
            raise AssertionError("nothing is written")

        def open(self, key):
            import io

            return io.BytesIO(b"content")

    assert put_if_match(Minimal(), "a", b"x", "tag") is None
    assert read_tagged(Minimal(), "a") == (b"content", ""), "and it has no tag to give"
    store = LocalStore(str(tmp_path))
    store.put("a", b"one")
    assert put_if_match(store, "a", b"x", "") is None and read(store, "a") == b"one"


def test_cloud_storage_replaces_by_the_generation_of_the_object(monkeypatch):
    monkeypatch.setenv("TRAILGREP_GCS_HMAC_ACCESS_ID", "GOOG1EXAMPLEACCESSID")
    monkeypatch.setenv("TRAILGREP_GCS_HMAC_SECRET", "gcs-hmac-secret")
    store = open_store("gs://my-bucket/logs")
    server = FakeS3(host_suffix="storage.googleapis.com",
                    credentials=Credentials("GOOG1EXAMPLEACCESSID", "gcs-hmac-secret"))
    store.client._transport = server
    store.put("index.json", b"one")
    data, tag = read_tagged(store, "index.json")
    assert data == b"one" and tag
    assert put_if_match(store, "index.json", b"two", tag) is True
    sent = server.requests[-1].headers
    assert sent["x-goog-if-generation-match"] == "1" and "If-Match" not in sent, \
        "the generation the object had when it was looked at, not its tag"
    # The tag of an object that is gone: told by the look, and nothing is sent.
    before = len(server.requests)
    assert put_if_match(store, "index.json", b"late", tag) is False
    assert [request.method for request in server.requests[before:]] == ["HEAD"]
    assert read(store, "index.json") == b"two"
    # Replaced between the look and the write: the service refuses by the generation.
    current = tag_of(store, "index.json")
    real = server._put

    def replaced_first(request, bucket, key):
        server._put = real
        server.objects[(bucket, key)] = b"two"       # the same content, so the same tag
        server.generations[(bucket, key)] += 1
        return real(request, bucket, key)

    server._put = replaced_first
    assert put_if_match(store, "index.json", b"three", current) is False
    assert read(store, "index.json") == b"two"
    assert put_if_match(store, "gone.json", b"x", tag) is False


def test_cloud_storage_that_names_no_generation_cannot_promise(monkeypatch):
    monkeypatch.setenv("TRAILGREP_GCS_HMAC_ACCESS_ID", "GOOG1EXAMPLEACCESSID")
    monkeypatch.setenv("TRAILGREP_GCS_HMAC_SECRET", "gcs-hmac-secret")
    store = open_store("gs://my-bucket/logs")
    server = FakeS3(host_suffix="other.example",          # answers without the header
                    credentials=Credentials("GOOG1EXAMPLEACCESSID", "gcs-hmac-secret"))
    store.client._transport = server
    store.put("index.json", b"one")
    assert put_if_match(store, "index.json", b"two", tag_of(store, "index.json")) is None
    assert read(store, "index.json") == b"one"


def test_azure_sends_the_tag_and_reads_the_answer():
    store, server, _ = azure_store("prefix")
    store.put("index.json", b"one")
    data, tag = read_tagged(store, "index.json")
    assert data == b"one" and tag == tag_of(store, "index.json")
    assert put_if_match(store, "index.json", b"second", tag) is True
    assert server.requests[-1].headers["If-Match"] == '"%s"' % tag
    assert put_if_match(store, "index.json", b"late", tag) is False
    assert read(store, "index.json") == b"second"
    assert put_if_match(store, "gone.json", b"x", tag) is False
    with pytest.raises(FileNotFoundError):
        read_tagged(store, "gone.json")
