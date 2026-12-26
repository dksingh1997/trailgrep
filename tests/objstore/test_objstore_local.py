import io
import os
import pickle
from datetime import datetime, timezone

import pytest

from trailgrep.objstore import (
    InvalidKey,
    LocalStore,
    ObjectChanged,
    ObjectInfo,
    ObjectStoreError,
    S3Store,
    open_listed,
    open_store,
)


@pytest.fixture
def store(tmp_path):
    return LocalStore(str(tmp_path / "root"))


def keys(store, prefix=""):
    return [info.key for info in store.list(prefix)]


# -- LocalStore ------------------------------------------------------------------------


def test_put_open_exists_delete_round_trip(store):
    assert not store.exists("logs/a.json")
    store.put("logs/a.json", b'{"a": 1}\n')
    assert store.exists("logs/a.json")
    with store.open("logs/a.json") as stream:
        assert stream.read() == b'{"a": 1}\n'
    store.delete("logs/a.json")
    assert not store.exists("logs/a.json")
    store.delete("logs/a.json")  # deleting a missing object is not an error
    with pytest.raises(FileNotFoundError):
        store.open("logs/a.json")


def test_put_accepts_a_stream_and_replaces_the_old_object(store):
    store.put("a.bin", b"first")
    store.put("a.bin", io.BytesIO(b"second, from a stream"))
    with store.open("a.bin") as stream:
        assert stream.read() == b"second, from a stream"
    assert keys(store) == ["a.bin"]


def test_list_returns_keys_in_key_order_like_s3(store):
    names = ["b.txt", "a/z.txt", "a.txt", "a/b/c.txt", "a/b.txt", "a-1.txt", "a/b/a.txt"]
    for name in names:
        store.put(name, b"x")
    assert keys(store) == sorted(names)


def test_list_filters_by_plain_prefix_not_by_folder(store):
    for name in ["logs/2026-12-20/a.gz", "logs/2026-12-21.gz", "logs/2026-11-30/b.gz",
                 "other/c.gz"]:
        store.put(name, b"x")
    assert keys(store, "logs/2026-12-2") == ["logs/2026-12-20/a.gz", "logs/2026-12-21.gz"]
    assert keys(store, "logs/") == ["logs/2026-11-30/b.gz", "logs/2026-12-20/a.gz",
                                    "logs/2026-12-21.gz"]
    assert keys(store, "nothing") == []
    assert keys(store, "../") == []


def test_list_reports_size_etag_and_time(store):
    store.put("a.txt", b"12345")
    before = list(store.list())[0]
    assert isinstance(before, ObjectInfo)
    assert before.size == 5
    assert before.last_modified.tzinfo is not None
    assert abs((datetime.now(timezone.utc) - before.last_modified).total_seconds()) < 60
    assert list(store.list())[0].etag == before.etag  # stable while the object is unchanged
    store.put("a.txt", b"1234567")
    after = list(store.list())[0]
    assert after.size == 7 and after.etag != before.etag


def test_list_of_a_missing_root_is_empty(tmp_path):
    assert list(LocalStore(str(tmp_path / "absent")).list()) == []


def test_temporary_files_of_put_are_never_listed(store):
    store.put("a/b.txt", b"x")
    assert os.path.isdir(os.path.join(store.root, ".trailgrep-tmp"))
    assert os.listdir(os.path.join(store.root, ".trailgrep-tmp")) == []
    assert keys(store) == ["a/b.txt"]


@pytest.mark.parametrize("key", [
    "", ".", "..", "../outside.txt", "a/../../outside.txt", "/etc/hosts", "a//b", "a/./b",
    "a/", "nul\x00byte", ".trailgrep-tmp/x", None, 7,
])
def test_keys_that_could_leave_the_root_are_refused(store, key):
    for call in (store.open, store.exists, store.delete, lambda k: store.put(k, b"x")):
        with pytest.raises(InvalidKey):
            call(key)


def test_put_cannot_write_outside_the_root(tmp_path):
    store = LocalStore(str(tmp_path / "root"))
    with pytest.raises(InvalidKey):
        store.put("../escaped.txt", b"x")
    assert not (tmp_path / "escaped.txt").exists()


def test_symlinks_cannot_be_used_to_leave_the_root(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_bytes(b"secret")
    store = LocalStore(str(tmp_path / "root"))
    store.put("ok.txt", b"ok")
    os.symlink(str(outside / "secret.txt"), os.path.join(store.root, "link.txt"))
    os.symlink(str(outside), os.path.join(store.root, "linkdir"))
    for key in ("link.txt", "linkdir/secret.txt"):
        with pytest.raises(InvalidKey):
            store.open(key)
        with pytest.raises(InvalidKey):
            store.put(key, b"overwritten")
    assert (outside / "secret.txt").read_bytes() == b"secret"
    assert keys(store) == ["ok.txt"]


def test_keys_may_contain_dots_and_spaces(store):
    for name in ["a b/c..d.txt", "..hidden", "x/.y/z"]:
        store.put(name, b"x")
        assert store.exists(name)
    assert keys(store) == sorted(["a b/c..d.txt", "..hidden", "x/.y/z"])


# -- open_store ------------------------------------------------------------------------


def test_open_store_file_url(tmp_path):
    store = open_store("file://" + str(tmp_path / "with space").replace(" ", "%20"))
    assert isinstance(store, LocalStore)
    assert store.root == os.path.realpath(str(tmp_path / "with space"))
    store.put("a.txt", b"x")
    assert (tmp_path / "with space" / "a.txt").read_bytes() == b"x"


def test_open_store_s3_url_does_not_need_boto3():
    store = open_store("s3://my-bucket/some/prefix")
    assert isinstance(store, S3Store)
    assert (store.bucket, store.prefix) == ("my-bucket", "some/prefix/")
    assert open_store("s3://my-bucket").prefix == ""


@pytest.mark.parametrize("url", ["", "/plain/path", "http://example.com/x", "s3:///no-bucket",
                                 "file://host/path", "ftp://example.com/x", "gs:///no-bucket",
                                 "az:///no-container"])
def test_open_store_rejects_other_urls(url):
    with pytest.raises(ObjectStoreError):
        open_store(url)


# -- S3Store, against a hand-written fake client -----------------------------------------


class FakeClientError(Exception):
    def __init__(self, code):
        Exception.__init__(self, code)
        self.response = {"Error": {"Code": code}}


class FakeS3(object):
    """Just enough of a boto3 S3 client, keeping objects in a dict."""

    def __init__(self, page_size=2):
        self.objects = {}
        self.page_size = page_size
        self.when = datetime(2026, 12, 20, 10, 0, 0, tzinfo=timezone.utc)

    def get_paginator(self, name):
        assert name == "list_objects_v2"
        return self

    def paginate(self, Bucket, Prefix):
        found = sorted(key for key in self.objects if key.startswith(Prefix))
        if not found:
            yield {"KeyCount": 0}
        for start in range(0, len(found), self.page_size):
            yield {"Contents": [
                {"Key": key, "Size": len(self.objects[key]), "ETag": '"etag-%s"' % key,
                 "LastModified": self.when}
                for key in found[start:start + self.page_size]]}

    def get_object(self, Bucket, Key):
        if Key not in self.objects:
            raise FakeClientError("NoSuchKey")
        return {"Body": io.BytesIO(self.objects[Key])}

    def put_object(self, Bucket, Key, Body):
        self.objects[Key] = Body if isinstance(Body, bytes) else Body.read()

    def head_object(self, Bucket, Key):
        if Key not in self.objects:
            raise FakeClientError("404")
        return {}

    def delete_object(self, Bucket, Key):
        self.objects.pop(Key, None)


def test_s3_store_keys_are_relative_to_the_prefix():
    client = FakeS3()
    store = S3Store("bucket", "/tenant/logs/", client=client)
    store.put("a/1.gz", b"one")
    store.put("a/2.gz", io.BytesIO(b"two!"))
    store.put("b/3.gz", bytearray(b"three"))
    client.objects["elsewhere/4.gz"] = b"four"
    assert sorted(client.objects) == ["elsewhere/4.gz", "tenant/logs/a/1.gz",
                                      "tenant/logs/a/2.gz", "tenant/logs/b/3.gz"]
    listed = list(store.list())
    assert [info.key for info in listed] == ["a/1.gz", "a/2.gz", "b/3.gz"]
    assert listed[1] == ObjectInfo("a/2.gz", 4, "etag-tenant/logs/a/2.gz", client.when)
    assert [info.key for info in store.list("a/")] == ["a/1.gz", "a/2.gz"]
    assert list(store.list("zzz")) == []
    assert store.open("a/1.gz").read() == b"one"
    assert store.exists("b/3.gz") and not store.exists("b/missing.gz")
    store.delete("b/3.gz")
    assert not store.exists("b/3.gz")
    with pytest.raises(FileNotFoundError):
        store.open("b/3.gz")
    with pytest.raises(InvalidKey):
        store.open("")


def test_s3_store_passes_other_errors_through():
    class Broken(FakeS3):
        def get_object(self, Bucket, Key):
            raise FakeClientError("AccessDenied")

        head_object = get_object

    store = S3Store("bucket", client=Broken())
    with pytest.raises(FakeClientError):
        store.open("a")
    with pytest.raises(FakeClientError):
        store.exists("a")


def test_s3_store_is_picklable_without_its_client():
    store = S3Store("bucket", "p", client=FakeS3())
    copy = pickle.loads(pickle.dumps(store))
    assert (copy.bucket, copy.prefix, copy._client) == ("bucket", "p/", None)
    assert store._client is not None


def test_s3_store_default_client_needs_no_third_party_package(tmp_path, monkeypatch):
    # The store used to need boto3. Its default client is now trailgrep's own.
    for name in [name for name in os.environ if name.startswith(("AWS_", "TRAILGREP_S3_"))]:
        monkeypatch.delenv(name)
    monkeypatch.setenv("HOME", str(tmp_path))
    from trailgrep.aws.s3 import S3Client
    client = S3Store("bucket").client
    assert isinstance(client, S3Client)
    assert client.region == "us-east-1" and client.endpoint is None


# -- reading the object a listing described ------------------------------------------------
#
# An object can be replaced between its listing and its read. Whoever keeps a record
# per etag must then not be given the bytes of the other object.


def listed(store, key):
    return next(info for info in store.list(key) if info.key == key)


def read(stream):
    with stream:
        return stream.read()


def test_a_file_is_opened_as_the_one_a_listing_described(store):
    """Never: the bytes of a file that replaced the listed one are handed out for the
    etag of the listing."""
    store.put("logs/a.txt", b"first")
    info = listed(store, "logs/a.txt")
    assert read(store.open("logs/a.txt", etag=info.etag)) == b"first"
    assert store.read_range("logs/a.txt", 1, 3, etag=info.etag) == b"irs"

    store.put("logs/a.txt", b"second, and longer")
    with pytest.raises(ObjectChanged) as caught:
        store.open("logs/a.txt", etag=info.etag)
    changed = caught.value
    assert (changed.key, changed.expected) == ("logs/a.txt", info.etag)
    assert changed.found == listed(store, "logs/a.txt").etag
    assert "logs/a.txt changed after it was listed" in str(changed)
    assert isinstance(changed, ObjectStoreError)
    with pytest.raises(ObjectChanged):
        store.read_range("logs/a.txt", 0, 5, etag=info.etag)
    with pytest.raises(FileNotFoundError):
        store.open("logs/gone.txt", etag=info.etag)

    # Without the etag every call is what it was.
    assert read(store.open("logs/a.txt")) == b"second, and longer"
    assert store.read_range("logs/a.txt", 0, 6) == b"second"
    assert read(store.open("logs/a.txt", etag=None)) == b"second, and longer"


@pytest.mark.parametrize("made_up", ["5", "etag", "5-zz", "5-18F4", "d41d8cd98f00b204"])
def test_an_etag_that_no_listing_gave_opens_the_file_as_it_is(store, made_up):
    """Never: a caller that names a file itself, with an etag of its own making, is
    told that the file changed. It read the file before there was a condition, and
    it reads it now."""
    store.put("logs/a.txt", b"first")
    assert read(store.open("logs/a.txt", etag=made_up)) == b"first"
    assert store.read_range("logs/a.txt", 1, 3, etag=made_up) == b"irs"
    stream, confirm = open_listed(store, ObjectInfo("logs/a.txt", 5, made_up, None))
    assert read(stream) == b"first" and confirm is None


def test_a_file_that_is_written_to_before_it_is_read_is_not_read(store):
    """Never: bytes that were read after the file was written to are handed out as
    those of the listed file."""
    store.put("logs/a.txt", b"x" * 1000)
    info = listed(store, "logs/a.txt")
    stream = store.open("logs/a.txt", etag=info.etag)
    with open(os.path.join(store.root, "logs", "a.txt"), "ab") as handle:
        handle.write(b"more")       # written to in place, after it was opened
    with pytest.raises(ObjectChanged):
        stream.read()
    with pytest.raises(ObjectChanged):
        stream.confirm()            # and it stays that way
    stream.close()


def test_a_file_that_is_written_to_between_two_reads_is_not_read_on(store):
    """Never: a file is read on after it was written to. What was read before that is
    of the listed file, and is handed out."""
    body = b"".join(b"%07d\n" % number for number in range(100000))   # 800 000 bytes
    store.put("logs/big.txt", body)
    info = listed(store, "logs/big.txt")
    stream = store.open("logs/big.txt", etag=info.etag)
    assert stream.read(16) == body[:16]
    with open(os.path.join(store.root, "logs", "big.txt"), "ab") as handle:
        handle.write(b"more")
    assert stream.read(1000) == body[16:1016], "read before the file was written to"
    with pytest.raises(ObjectChanged):
        while stream.read(65536):
            pass
    stream.close()


def test_a_file_that_was_replaced_under_its_name_is_read_to_its_end(store):
    store.put("logs/a.txt", b"first")
    info = listed(store, "logs/a.txt")
    stream = store.open("logs/a.txt", etag=info.etag)
    store.put("logs/a.txt", b"second!")     # another file under the name
    assert stream.read() == b"first", "the open file is still the listed one"
    stream.confirm()
    stream.close()
    stream.confirm()                        # nothing to look at any more: no error


def test_open_listed_holds_the_read_to_the_listing_where_the_store_can(store):
    store.put("a.txt", b"first")
    info = listed(store, "a.txt")
    stream, confirm = open_listed(store, info)
    assert read(stream) == b"first"
    stream, confirm = open_listed(store, info)
    confirm()
    stream.close()

    store.put("a.txt", b"second!")
    with pytest.raises(ObjectChanged):
        open_listed(store, info)
    # A listing entry without an etag says nothing to hold the read to.
    stream, confirm = open_listed(store, ObjectInfo("a.txt", 5, "", info.last_modified))
    assert confirm is None and read(stream) == b"second!"
    with pytest.raises(FileNotFoundError):
        open_listed(store, ObjectInfo("gone.txt", 5, info.etag, info.last_modified))


class Wrapped(object):
    """A store around another one, the way the wrappers of the ingest are made: an
    `open` of its own, and every other name handed on to the store it wraps."""

    def __init__(self, store):
        self._store = store
        self.opened = []

    def __getattr__(self, name):
        return getattr(self._store, name)

    def open(self, key):
        self.opened.append(key)
        return self._store.open(key)


def test_a_store_that_cannot_hold_the_read_is_asked_again_after_it(store):
    """Never: a wrapper that hands every name on is taken for a store that reads with
    the condition, and its own `open` is passed by. And never: what such a store gave
    is relied on without a look at what it lists afterwards."""
    store.put("a.txt", b"first")
    info = listed(store, "a.txt")
    wrapped = Wrapped(store)
    stream, confirm = open_listed(wrapped, info)
    assert wrapped.opened == ["a.txt"] and read(stream) == b"first"
    confirm()                               # still the listed one

    store.put("a.txt", b"second!")
    stream, confirm = open_listed(wrapped, info)    # opened as it is: it cannot be told
    assert read(stream) == b"second!"
    with pytest.raises(ObjectChanged) as caught:
        confirm()
    assert caught.value.found == listed(store, "a.txt").etag

    # An object that is gone after the read is not one that changed.
    store.put("a.txt", b"third")
    info = listed(store, "a.txt")
    stream, confirm = open_listed(wrapped, info)
    assert read(stream) == b"third"
    store.delete("a.txt")
    confirm()

    class OnlyOpens(object):
        def open(self, key):
            return io.BytesIO(b"bytes")

    # And a store that cannot list cannot be asked: it is read as it always was.
    stream, confirm = open_listed(OnlyOpens(), info)
    assert read(stream) == b"bytes"
    confirm()


def test_a_store_class_with_an_open_of_its_own_keeps_working(store):
    """Never: a class made from a built-in store, whose `open` knows no etag, is
    called with one."""
    class Counting(LocalStore):
        opened = 0

        def open(self, key):
            self.opened += 1
            return LocalStore.open(self, key)

    counting = Counting(store.root)
    counting.put("a.txt", b"first")
    info = listed(counting, "a.txt")
    stream, confirm = open_listed(counting, info)
    assert counting.opened == 1 and read(stream) == b"first"
    assert counting.read_range("a.txt", 0, 3) == b"fir"
    counting.put("a.txt", b"second!")
    with pytest.raises(ObjectChanged):
        confirm()

    class Passing(Wrapped):
        def open_listed(self, info):
            return open_listed(self._store, info)

    # A wrapper that passes the question on gets the answer of the store it wraps.
    with pytest.raises(ObjectChanged):
        open_listed(Passing(store), info)


class SdkClient(FakeS3):
    """A client that takes the condition and names the object it answers with, as
    the AWS SDK's does."""

    def __init__(self):
        FakeS3.__init__(self)
        self.asked = []

    def get_object(self, Bucket, Key, IfMatch=None, Range=None):
        self.asked.append((Key, IfMatch, Range))
        if Key not in self.objects:
            raise FakeClientError("NoSuchKey")
        etag = '"etag-%s-%d"' % (Key, len(self.objects[Key]))
        if IfMatch is not None and IfMatch != etag:
            raise FakeClientError("PreconditionFailed")
        return {"Body": io.BytesIO(self.objects[Key]), "ETag": etag}


def test_s3_store_gives_the_condition_to_a_client_that_takes_it():
    """Never: the store asks for an object by its key alone when it was told which
    object is meant, and the client can pass that on."""
    client = SdkClient()
    store = S3Store("bucket", "p", client=client)
    store.put("a.gz", b"first")
    assert read(store.open("a.gz", etag="etag-p/a.gz-5")) == b"first"
    assert client.asked[-1] == ("p/a.gz", '"etag-p/a.gz-5"', None)
    # The quotes of a header are taken off and put on; this client answers a range
    # with the whole object.
    assert store.read_range("a.gz", 1, 3, etag='"etag-p/a.gz-5"') == b"fir"
    assert client.asked[-1] == ("p/a.gz", '"etag-p/a.gz-5"', "bytes=1-3")

    store.put("a.gz", b"second!")
    with pytest.raises(ObjectChanged) as caught:
        store.open("a.gz", etag="etag-p/a.gz-5")
    assert (caught.value.key, caught.value.expected) == ("a.gz", "etag-p/a.gz-5")
    with pytest.raises(FileNotFoundError):
        store.open("gone.gz", etag="etag-p/gone.gz-5")
    # Without an etag nothing of it is sent.
    assert read(store.open("a.gz")) == b"second!"
    assert client.asked[-1] == ("p/a.gz", None, None)


def test_s3_store_works_with_a_client_that_knows_no_condition():
    """A client of another make, without `IfMatch` and without an ETag in its answer:
    every call still works, and the store cannot tell which object it was given."""
    client = FakeS3()
    store = S3Store("bucket", client=client)
    store.put("a.gz", b"first")
    assert read(store.open("a.gz", etag="etag-a.gz")) == b"first"
    assert read(store.open("a.gz", etag="another")) == b"first"
    assert store._if_match is False, "the condition is not tried with every read"


def test_a_file_is_opened_in_the_middle_as_the_one_a_listing_described(store):
    """What reads a large object in pieces opens it at an offset, long after it was
    listed: that read is held to the listing as well."""
    store.put("a.txt", b"0123456789")
    info = listed(store, "a.txt")
    assert read(store.open_from("a.txt", 4, etag=info.etag)) == b"456789"
    assert read(store.open_from("a.txt", 0, etag=info.etag)) == b"0123456789"
    assert read(store.open_from("a.txt", 4)) == b"456789"
    stream = store.open_from("a.txt", 4, etag=info.etag)
    stream.confirm()
    stream.close()

    store.put("a.txt", b"another one")          # replaced after it was listed
    with pytest.raises(ObjectChanged) as caught:
        store.open_from("a.txt", 4, etag=info.etag)
    assert (caught.value.key, caught.value.expected) == ("a.txt", info.etag)
    assert read(store.open_from("a.txt", 8)) == b"one"
    with pytest.raises(FileNotFoundError):
        store.open_from("gone.txt", 4, etag=info.etag)


def test_s3_store_opens_in_the_middle_with_the_condition():
    client = SdkClient()
    store = S3Store("bucket", "p", client=client)
    store.put("a.gz", b"first")
    store.open_from("a.gz", 2, etag="etag-p/a.gz-5").close()
    assert client.asked[-1] == ("p/a.gz", '"etag-p/a.gz-5"', "bytes=2-")
    store.open_from("a.gz", 0, etag="etag-p/a.gz-5").close()
    assert client.asked[-1] == ("p/a.gz", '"etag-p/a.gz-5"', None)
    store.open_from("a.gz", 2).close()
    assert client.asked[-1] == ("p/a.gz", None, "bytes=2-")

    store.put("a.gz", b"second!")
    with pytest.raises(ObjectChanged):
        store.open_from("a.gz", 2, etag="etag-p/a.gz-5")
    with pytest.raises(FileNotFoundError):
        store.open_from("gone.gz", 2, etag="etag-p/gone.gz-5")
