"""The chunk engine with its indexes in object storage (`engine/chunk/remote.py`).

Three stand-ins for a bucket, no network: a folder behind `LocalStore` (`as_bucket`),
`S3Store` on trailgrep's own S3 client talking to the in-memory S3 of the AWS tests,
and `AzureBlobStore` on the in-memory Blob service of the object store tests. The two
services check every signature and answer ranged reads and listings the way the real
ones do. What a search returns is checked against `FakeEngine`, as in test_chunk_engine.py;
what it costs is checked on the count of requests and bytes.

The other chunk suites run through the same code when `TRAILGREP_CHUNK_AS_BUCKET=1` is set.
"""

import hashlib
import json
import os
import pickle
import sys
import threading
import time

import pytest

from trailgrep.engine import INDEX_PREFIX, EngineError, open_engine
from trailgrep.engine.chunk import maintain, remote, tokenindex
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.chunk.segment import SUFFIX
from trailgrep.engine.fake import FakeEngine
from trailgrep.objstore import LocalStore, S3Store, list_folded, read_range
from trailgrep.objstore import lease as lease_module

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "aws"))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "objstore"))
from fakes_aws import KEYS, Clock, FakeS3, Sleeps  # noqa: E402
from test_objstore_azure import ACCOUNT, KEY, T0, FakeAzure  # noqa: E402
from test_chunk_engine import (TRICKY_AGGS, TRICKY_CALLS, TRICKY_EVENTS,  # noqa: E402
                               TRICKY_QUERIES, TRICKY_ROWS, check_walk, compare, compare_many,
                               every_match, load, stamp, term, walk)

from trailgrep.aws.s3 import S3Client  # noqa: E402
from trailgrep.objstore import AzureBlobStore  # noqa: E402
from trailgrep.objstore.azure import AzureBlobClient  # noqa: E402

KINDS = ("folder", "s3", "azure")
BUCKET = "my-bucket"
CONTAINER = "logs"
ROOT = "lake/trailgrep"
DIR = INDEX_PREFIX + "t"
#: The lease of the index `t` is the objects with this start and a number.
LEASE = "%s/%s.lease." % (DIR, remote.LEASE_NAME)


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch, tmp_path):
    """No test may see real cloud settings, the real home folder, or the bucket
    settings of the shell that runs it. What reads the chunks stays as the shell says
    (`TRAILGREP_CHUNK_NATIVE`): it changes no answer, and the suite is run once with
    each reader."""
    for name in list(os.environ):
        if name.startswith(("AWS_", "TRAILGREP_S3_", "TRAILGREP_GCS_", "TRAILGREP_CHUNK_")) \
                and name != "TRAILGREP_CHUNK_NATIVE":
            monkeypatch.delenv(name)
    monkeypatch.setenv("HOME", str(tmp_path))


class BlobService(FakeAzure):
    """The in-memory Blob service with a tag that follows the content of a blob, where
    the one of the object store tests follows its size alone."""

    def _etag(self, data):
        return "0x" + hashlib.md5(bytes(data)).hexdigest()[:15].upper()


class Lake(object):
    """A bucket and the engines opened on it. Each engine has a cache folder of its own,
    as each machine would."""

    def __init__(self, tmp_path, kind):
        self.tmp_path = tmp_path
        self.kind = kind
        self.server = BlobService() if kind == "azure" else FakeS3()
        self.folder = str(tmp_path / "bucket")
        self.count = 0

    def store(self):
        if self.kind == "folder":
            return LocalStore(self.folder)
        if self.kind == "azure":
            client = AzureBlobClient(ACCOUNT, transport=self.server, sleep=lambda _: None,
                                     clock=lambda: T0, rand=lambda: 1.0, key=KEY)
            return AzureBlobStore(CONTAINER, ROOT, client=client)
        client = S3Client(region="us-east-1", credentials=KEYS, transport=self.server,
                          sleep=Sleeps(), clock=Clock())
        return S3Store(BUCKET, ROOT, client=client)

    def engine(self, **options):
        self.count += 1
        options.setdefault("chunk_rows", 10)
        options.setdefault("cache_dir", str(self.tmp_path / ("cache-%d" % self.count)))
        options.setdefault("lease_settle", 0)
        options.setdefault("scan_workers", 0)
        if self.kind == "folder":
            return ChunkEngine(self.folder, as_bucket=True, **options)
        if self.kind == "azure":
            return ChunkEngine("az://%s/%s" % (CONTAINER, ROOT), store=self.store(), **options)
        return ChunkEngine("s3://%s/%s" % (BUCKET, ROOT), store=self.store(), **options)

    def keys(self, suffix=""):
        """The keys in the bucket below the root, in order."""
        if self.kind == "folder":
            found = [info.key for info in LocalStore(self.folder).list()]
        elif self.kind == "azure":
            found = [name[len(ROOT) + 1:] for (container, name) in self.server.blobs
                     if container == CONTAINER and name.startswith(ROOT + "/")]
        else:
            found = [key[len(ROOT) + 1:] for (bucket, key) in self.server.objects
                     if bucket == BUCKET and key.startswith(ROOT + "/")]
        return sorted(key for key in found if key.endswith(suffix))

    def read(self, key):
        return read_range(self.store(), key, 0, 1 << 30)

    def write(self, key, data):
        self.store().put(key, data)

    def segments(self):
        return self.keys(SUFFIX)


@pytest.fixture(params=KINDS)
def lake(request, tmp_path):
    return Lake(tmp_path, request.param)


def leases(lake):
    """The lease objects of the index `t`, the newest last: `(number, what it says)`."""
    return [(int(key[len(LEASE):]), json.loads(lake.read(key).decode("utf-8")))
            for key in lake.keys() if key.startswith(LEASE)]


def events_of(count, step=1000, start=0):
    """Events a second apart: `n` is the number, `who` one of seven names, and every
    event carries a word of its own (`only<n>`)."""
    return [{"_time": stamp((start + number) * step), "_id": "e%05d" % (start + number),
             "n": start + number, "who": "user%d" % ((start + number) % 7),
             "note": "only%d shared words here" % (start + number)}
            for number in range(count)]


def filled(lake, events, calls=None, **options):
    """`(fake, engine)` with the index `t` holding `events` in the bucket."""
    fake = FakeEngine()
    fake.create_index("t")
    fake.ingest("t", events)
    engine = lake.engine(**options)
    engine.create_index("t")
    load(engine, "t", events, calls)
    return fake, engine


#: What a reader that has not read the settings of an index asks for besides the
#: segments, the first time it reads the index: the settings object, once. They hold
#: the identity of the index, and a segment that names another index of the name is not
#: read (tests/engine/test_chunk_faults.py). After that the tag in each listing says
#: whether they changed.
SETTINGS_READ = 1
#: What such a reader asks for on top: the commit record of the index, once, side by
#: side with the settings, so that it is no round trip more. Every index has one from
#: its creation (an index from before there were records has none until it is first
#: rewritten). After that each listing says whether there is a newer one.
COMMIT_READ = 1
#: Both: what a reader new to an index asks for besides the segments.
COLD_READ = SETTINGS_READ + COMMIT_READ
#: What a search costs a reader that keeps its listing (`TRAILGREP_CHUNK_LIST_SECONDS`),
#: so that what was deleted or merged on another machine is not read again: two small
#: requests, side by side, that ask whether the commit record of that listing is still
#: there and the next one is not.
LISTING_CHECK = 2


def spent(engine, action):
    """What `action()` asked of the bucket: the difference of `Bucket.stats`, less
    what every look asks after its listing: two requests by key, side by side, for the
    commit record the listing shows as the newest and for the one after it. A listing
    can leave the newest record out, and nothing else in the look says so. They are
    counted on their own (`newest_asked`), so that the numbers below stay what a
    search asks for the events it reads."""
    before = engine.bucket.stats()
    result = action()
    after = engine.bucket.stats()
    cost = dict((name, after[name] - before[name]) for name in after)
    cost["gets"] -= cost["newest_asked"]
    cost["requests"] -= cost["newest_asked"]
    return result, cost


def no_footers_object(monkeypatch):
    """Have no index get the object that holds the footers of its segments, for a test
    of how the segments themselves are read. With the usual end of a quarter megabyte
    the segments of these tests are too small to be listed in one; a test that reads
    less of their end says so here. The object has test_chunk_footers.py."""
    monkeypatch.setattr(remote, "FOOTERS_MIN", 1 << 30)


COUNT = {"size": 0, "track_total_hits": True}
BY_WHO = {"size": 0, "aggs": {"who": {"terms": {"field": "who", "size": 20}}}}
NEWEST = {"size": 5, "sort": [{"_time": "desc"}]}


def bodies_for(queries):
    bodies = [{"query": query, "size": 1000, "track_total_hits": True,
               "sort": [{"_time": "desc"}, {"_shard_doc": "desc"}]} for query in queries]
    bodies.extend({"size": 0, "aggs": aggs} for aggs in TRICKY_AGGS)
    bodies.append({"size": 1000, "track_total_hits": True, "sort": [{"_time": "asc"}]})
    return bodies


# --------------------------------------------------------------------------- answers


def test_a_bucket_gives_the_answers_of_the_reference(lake):
    fake = FakeEngine()
    fake.create_index("t")
    fake.ingest("t", TRICKY_EVENTS)
    writer = lake.engine(chunk_rows=TRICKY_ROWS)
    writer.create_index("t")
    load(writer, "t", TRICKY_EVENTS, TRICKY_CALLS)
    compare_many(fake, writer, bodies_for(TRICKY_QUERIES[::2]))
    # Another machine: nothing in its cache, everything read from the bucket.
    reader = lake.engine(chunk_rows=TRICKY_ROWS)
    compare_many(fake, reader, bodies_for(TRICKY_QUERIES[1::2]))
    assert reader.bucket.stats()["puts"] == 0
    assert reader.describe("t") == writer.describe("t")
    assert reader.storage("t") == writer.storage("t")
    assert reader.field_types(["t"]) == writer.field_types(["t"])


@pytest.mark.parametrize("order", ["asc", "desc"])
def test_pages_are_walked_through_a_bucket(lake, order):
    events = events_of(137)
    fake, writer = filled(lake, events, (40, 50, 47))
    reader = lake.engine()
    query = {"bool": {"must": [{"match_all": {}}], "must_not": [term("who", "user3")]}}
    found = walk(reader, ["t"], query, 9, order)
    check_walk(found, every_match(fake, ["t"], {"query": query}), order)


def test_merges_deletions_and_retention_in_a_bucket(lake, monkeypatch):
    monkeypatch.setattr(maintain, "CHUNK_ROWS", 20)
    monkeypatch.setattr(maintain, "SMALL_CHUNK", 10)
    fake = FakeEngine()
    fake.create_index("t")
    fake.ingest("t", TRICKY_EVENTS)
    engine = lake.engine(chunk_rows=TRICKY_ROWS, grace_seconds=0)
    engine.create_index("t")
    load(engine, "t", TRICKY_EVENTS, TRICKY_CALLS)
    before = engine.storage("t")["chunk_count"]
    assert engine.compact("t") >= 1
    merged = engine.storage("t")
    assert merged["events"] == len(TRICKY_EVENTS) and merged["chunk_count"] < before
    assert len(lake.segments()) == merged["segments"]
    compare_many(fake, engine, bodies_for(TRICKY_QUERIES[::3]))
    text = "n:[0 TO 10] OR status:*"
    removed = fake.count_delete_query("t", text)
    assert removed >= 5 and engine.count_delete_query("t", text) == removed
    fake.delete_matching("t", text)
    fake.mature("t")
    engine.delete_matching("t", text)
    assert engine.describe("t")["num_published_docs"] == len(TRICKY_EVENTS) - removed
    assert [task["query"] for task in engine.delete_tasks("t")] == [text]
    compare_many(fake, engine, bodies_for(TRICKY_QUERIES[::4]))
    # Another machine sees the same, from the bucket alone.
    compare_many(fake, lake.engine(chunk_rows=TRICKY_ROWS), bodies_for(TRICKY_QUERIES[2::5]))
    assert leases(lake)[-1][1]["released"], "the lease is given back"


def test_retention_removes_old_events_from_a_bucket(lake):
    now = time.time()
    day = 86400

    def at(age_days, number):
        moment = time.gmtime(now - age_days * day + number)
        return {"_time": time.strftime("%Y-%m-%dT%H:%M:%S.000Z", moment),
                "_id": "r%d-%d" % (age_days, number), "n": number}

    old = [at(40, number) for number in range(25)]
    recent = [at(2, number) for number in range(25)]
    engine = lake.engine(grace_seconds=0)
    engine.create_index("t", retention_days=30)
    load(engine, "t", old + recent, (20, 30))     # the second segment holds both ages
    assert engine.retention("t") == 30
    assert engine.apply_retention("t") == 25
    other = lake.engine()
    found = other.search(["t"], {"size": 100, "track_total_hits": True})
    assert found["hits"]["total"]["value"] == 25
    assert sorted(hit["_source"]["_id"] for hit in found["hits"]["hits"]) == \
        sorted(event["_id"] for event in recent)
    assert other.set_retention("t", 7) == 7 and engine.retention("t") == 7


def test_worker_processes_read_a_bucket(tmp_path):
    """The workers open the segments by what `Segment.locator` says, with the cache
    the engine filled before it handed them the chunks."""
    lake = Lake(tmp_path, "folder")
    events = events_of(240)
    fake, engine = filled(lake, events, (80, 80, 80), scan_workers=2, scan_min_rows=0)
    try:
        reader = lake.engine(scan_workers=2, scan_min_rows=0)
        try:
            bodies = [dict(COUNT, query=term("who", "user2")), BY_WHO,
                      {"size": 30, "track_total_hits": True, "sort": [{"_time": "desc"}],
                       "query": term("who", "user5")}]
            compare_many(fake, reader, bodies)
            assert reader._fan is not None and reader._fan.workers == 2, \
                "the workers answered"
        finally:
            reader.close()
    finally:
        engine.close()


# --------------------------------------------------------------------------- layout


def test_the_objects_are_the_files_of_a_folder(lake, tmp_path):
    """A folder copied into a bucket is the same index there, and the other way round."""
    events = events_of(90)
    fake = FakeEngine()
    fake.create_index("t")
    fake.ingest("t", events)
    local = ChunkEngine(str(tmp_path / "local"), chunk_rows=10, scan_workers=0)
    local.create_index("t", retention_days=9)
    load(local, "t", events, (30, 30, 30))
    folder = os.path.join(local.root, DIR)
    for name in sorted(os.listdir(folder)):
        # The settings, the segments and the commit record: an index without its
        # record is not read (tests/engine/test_chunk_faults.py).
        if name == "index.json" or name.endswith(SUFFIX) or name.startswith("commit."):
            with open(os.path.join(folder, name), "rb") as handle:
                lake.write("%s/%s" % (DIR, name), handle.read())
    engine = lake.engine()
    assert engine.list_indexes() == ["t"] and engine.retention("t") == 9
    bodies = [COUNT, BY_WHO, dict(NEWEST, track_total_hits=True),
              {"query": term("note", "only41"), "size": 3, "track_total_hits": True}]
    compare_many(fake, engine, bodies)
    # And back: what the bucket holds, as files.
    more = events_of(20, start=90)
    fake.ingest("t", more)
    load(engine, "t", more)
    back = str(tmp_path / "back")
    for key in lake.keys():
        if key.startswith(LEASE):
            continue
        path = os.path.join(back, *key.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(lake.read(key))
    compare_many(fake, ChunkEngine(back, chunk_rows=10, scan_workers=0), bodies)


def only_the_mark(lake, name="t"):
    """A deleted index leaves one object in a bucket: its settings, written over with
    the bytes that say it is deleted (`remote.gone_mark`). They are not deleted, so
    that a request to delete them cannot arrive late and take an index made since."""
    key = "%s%s/index.json" % (INDEX_PREFIX, name)
    assert [found for found in lake.keys()
            if found.startswith("%s%s/" % (INDEX_PREFIX, name))] == [key]
    data = lake.read(key)
    assert remote.is_gone(data) and len(data) == remote.GONE_SIZE
    return key


def test_indexes_are_listed_with_one_request(lake):
    engine = lake.engine()
    assert engine.list_indexes() == [] and engine.health() is True
    for name in ("b", "a", "c"):
        engine.create_index(name)
        load(engine, name, events_of(30), (10, 20))
    assert lake.engine().list_indexes() == ["a", "b", "c"]
    other = lake.engine()
    names, cost = spent(other, other.list_indexes)
    assert names == ["a", "b", "c"]
    assert cost["lists"] == 1 and cost["requests"] == 1
    if lake.kind == "s3":
        # The service leaves the segments out of its answer: only the settings come.
        listing = lake.server.requests[-1]
        assert "delimiter=%2F0" in listing.url
    engine.delete_index("b")
    assert other.list_indexes() == ["a", "c"]
    only_the_mark(lake, "b")
    # The mark of the deleted index costs the listing nothing: still one request.
    names, cost = spent(other, other.list_indexes)
    assert names == ["a", "c"] and cost["lists"] == 1 and cost["requests"] == 1
    assert other.index_exists("a") and not other.index_exists("b")
    with pytest.raises(EngineError) as caught:
        other.search(["b"], COUNT)
    assert caught.value.status == 404


def test_one_level_listings_of_the_stores(lake):
    store = lake.store()
    for key in ("x/index.json", "x/0001.tgs", "x/0002.tgs", "y/index.json", "y/lease.json",
                "y/0003.tgs", "top"):
        store.put(key, b"data")
    assert [info.key for info in list_folded(store, "", "/0")] == [
        "top", "x/index.json", "y/index.json", "y/lease.json"]
    assert [info.key for info in list_folded(store, "y/", "/")] == [
        "y/0003.tgs", "y/index.json", "y/lease.json"]
    assert [info.key for info in list_folded(store, "", "/")] == ["top"]
    assert len(list(list_folded(store, "x/", ""))) == 3
    assert read_range(store, "top", 1, 2) == b"at" and read_range(store, "top", 3, 50) == b"a"
    assert read_range(store, "top", 0, 0) == b""
    with pytest.raises(FileNotFoundError):
        read_range(store, "missing", 0, 4)


def test_a_store_without_ranged_reads_or_folded_listings_still_works(tmp_path):
    """A store of a plugin has the five methods of `ObjectStore` and no more."""
    inner = LocalStore(str(tmp_path / "bucket"))

    class Plain(object):
        def list(self, prefix=""):
            return inner.list(prefix)

        def open(self, key):
            return inner.open(key)

        def put(self, key, data):
            inner.put(key, data)

        def exists(self, key):
            return inner.exists(key)

        def delete(self, key):
            inner.delete(key)

    events = events_of(60)
    fake = FakeEngine()
    fake.create_index("t")
    fake.ingest("t", events)
    writer = ChunkEngine("plain://lake", store=Plain(), chunk_rows=10, lease_settle=0,
                         cache_dir=str(tmp_path / "cache-a"))
    writer.create_index("t")
    load(writer, "t", events, (25, 35))
    reader = ChunkEngine("plain://lake", store=Plain(), chunk_rows=10, lease_settle=0,
                         cache_dir=str(tmp_path / "cache-b"))
    assert reader.list_indexes() == ["t"]
    compare_many(fake, reader, [COUNT, BY_WHO, dict(NEWEST, track_total_hits=True),
                                {"query": term("note", "only7"), "size": 2}])
    assert writer.scan_workers == 0 and writer.process_safe is False
    with pytest.raises(Exception) as caught:
        pickle.dumps(writer)
    assert "cannot be copied to another process" in str(caught.value)


def test_a_machine_that_only_searches_needs_to_read_and_list_only(lake):
    """Searching writes nothing to the bucket, so the credentials of a machine that
    only searches can be read-only. Everything a reader calls is tried here on a store
    that refuses every write."""
    from trailgrep.query import execute, parse
    events = events_of(90)
    fake = FakeEngine()
    fake.create_index("t")
    fake.ingest("t", events)
    writer = lake.engine(grace_seconds=300)
    writer.create_index("t")
    load(writer, "t", events, (10,) * 9)            # with segments a merge replaced
    writer.set_retention("t", 30)
    reader = lake.engine()
    store = reader.bucket.store

    def refuse(*_args, **_kwargs):
        raise AssertionError("a search wrote to the bucket")

    store.put = refuse
    store.delete = refuse
    compare_many(fake, reader, [COUNT, BY_WHO, dict(NEWEST, track_total_hits=True),
                                {"query": term("who", "user6"), "size": 50,
                                 "track_total_hits": True}])
    assert reader.list_indexes() == ["t"] and reader.health()
    assert reader.index_exists("t") and reader.retention("t") == 30
    assert reader.describe("t")["num_published_docs"] == 90
    assert reader.field_types(["t"], ["who", "n"])
    assert reader.count_delete_query("t", 'who:"user6"') == 12
    rows = execute(parse("_index=t | stats count() as events"), reader, None, None,
                   limit=10, max_scan=10 ** 6).rows
    assert rows == [[90]]
    # Writing with such credentials fails with the store's refusal, not silently.
    with pytest.raises(Exception):
        reader.ingest("t", events_of(1, start=90))


# --------------------------------------------------------------------------- requests and the cache


def test_a_second_search_asks_only_for_the_listing(lake):
    fake, writer = filled(lake, events_of(200), (100, 100))
    reader = lake.engine()
    body = dict(COUNT, query=term("who", "user3"))
    first, cold = spent(reader, lambda: reader.search(["t"], body))
    second, warm = spent(reader, lambda: reader.search(["t"], body))
    assert first["hits"]["total"] == second["hits"]["total"] == {"value": 29, "relation": "eq"}
    assert cold["gets"] >= 2 and cold["bytes_read"] > 0
    assert warm == dict(warm, lists=1, gets=0, puts=0, deletes=0, requests=1, bytes_read=0)
    assert warm["cache_hits"] >= 20, "the chunks came from the cache"
    # The machine that wrote the events has their parts already.
    _, own = spent(writer, lambda: writer.search(["t"], body))
    assert own["gets"] == 0 and own["lists"] == 1


def cached_chunks(engine):
    """The names of the chunk parts in the cache of an engine."""
    return sorted(name for _, _, names in os.walk(engine.bucket.cache.directory)
                  for name in names if name.startswith("c") and name[1:].isdigit())


def test_a_query_looks_at_the_bucket_once(lake):
    """One query makes several calls of the engine: the index names, the settings, the
    kinds of its fields, a search to check what the engine can count and the search
    itself. Inside `snapshot`, which the query layer opens, they share one listing of
    the index, and the settings are read again only when the listing says they changed."""
    from trailgrep.query import execute, parse
    events = events_of(60)
    fake, engine = filled(lake, events, (20, 20, 20))
    query = parse("_index=t who=user3 | stats count() as events by who")

    def run(target):
        return execute(query, target, None, None, limit=10, max_scan=10 ** 6).rows

    expected = run(fake)
    assert expected == [["user3", 9]]
    assert run(engine) == expected
    rows, cost = spent(engine, lambda: run(engine))
    assert rows == expected
    assert (cost["lists"], cost["gets"]) == (1, 0), "only the requested index"
    # The same calls outside a view ask every time.
    with_view = cost["requests"]
    engine.list_indexes(), engine.index_caps("t")
    _, apart = spent(engine, lambda: (engine.list_indexes(), engine.index_caps("t"),
                                      engine.search(["t"], COUNT), engine.search(["t"], COUNT)))
    assert apart["requests"] > with_view
    # Settings another machine changed are read once more, and then not again.
    other = lake.engine()
    assert other.set_retention("t", 30) == 30
    _, cost = spent(engine, lambda: run(engine))
    assert (cost["lists"], cost["gets"]) == (1, 1)
    assert engine.retention("t") == 30
    _, cost = spent(engine, lambda: run(engine))
    assert (cost["lists"], cost["gets"]) == (1, 0)
    # Events another machine wrote are in the next query.
    more = events_of(7, start=60)
    fake.ingest("t", more)
    load(other, "t", more)
    assert run(engine) == run(fake) == [["user3", 10]]


def test_literal_index_checks_access_before_io_and_patterns_still_list(lake):
    from trailgrep.query import QueryError, execute, parse
    _, engine = filled(lake, events_of(3))

    def run(pattern, allowed=None):
        return execute(parse("_index=" + pattern + " | stats count() as n"),
                       engine, None, None, allowed_indexes=allowed).rows

    def denied():
        with pytest.raises(QueryError, match="may not read"):
            run("t", ["elsewhere"])

    _, cost = spent(engine, denied)
    assert cost["requests"] == 0
    with pytest.raises(QueryError, match="unknown index"):
        run("missing")
    result, cost = spent(engine, lambda: run("t*", ["t"]))
    assert result == [[3]]
    assert cost["lists"] == 2


def test_a_view_is_one_listing_for_the_thread_that_opened_it(lake):
    import threading
    events = events_of(30)
    fake, engine = filled(lake, events, (15, 15))
    engine.search(["t"], COUNT)
    with engine.snapshot():
        _, cost = spent(engine, lambda: [engine.search(["t"], COUNT) for _ in range(3)])
        assert cost["lists"] == 1
        with engine.snapshot():                      # a view inside a view is the same view
            _, cost = spent(engine, lambda: engine.search(["t"], BY_WHO))
            assert cost["requests"] == 0
        _, cost = spent(engine, lambda: engine.search(["t"], COUNT))
        assert cost["requests"] == 0, "the outer view is still open"
        # Another thread is not inside this view.
        seen = []
        thread = threading.Thread(target=lambda: seen.append(
            spent(engine, lambda: engine.search(["t"], COUNT))[1]["lists"]))
        thread.start()
        thread.join()
        assert seen == [1]
        # What this engine writes itself is seen at once, view or not.
        more = events_of(5, start=30)
        fake.ingest("t", more)
        load(engine, "t", more)
        assert engine.search(["t"], COUNT)["hits"]["total"]["value"] == 35
    _, cost = spent(engine, lambda: engine.search(["t"], COUNT))
    assert cost["lists"] == 1, "outside a view every search lists"
    assert not compare(fake, engine, BY_WHO)


def test_a_folder_needs_no_view(tmp_path):
    engine = ChunkEngine(str(tmp_path / "chunks"), scan_workers=0)
    engine.create_index("t")
    load(engine, "t", events_of(12))
    with engine.snapshot():
        assert engine.search(["t"], COUNT)["hits"]["total"]["value"] == 12
        load(engine, "t", events_of(3, start=12))
        assert engine.search(["t"], COUNT)["hits"]["total"]["value"] == 15


def test_a_search_for_one_word_reads_one_chunk(lake, monkeypatch):
    # These segments are a few kilobytes: read less of their end than the usual quarter
    # megabyte, or the first read brings all of them.
    monkeypatch.setattr(remote, "TAIL_BYTES", 256)
    no_footers_object(monkeypatch)
    # A token index that is not cut into slices, as one of this size is; one that is cut
    # is in test_chunk_slices.py.
    monkeypatch.setattr(tokenindex, "SLICE_PAIRS", 0)
    events = events_of(480)
    fake, writer = filled(lake, events, (160, 160, 160))
    stored = writer.storage("t")
    assert (stored["chunk_count"], stored["segments"]) == (48, 3)
    reader = lake.engine()
    body = {"query": term("note", "only123"), "size": 5, "track_total_hits": True}
    found, cost = spent(reader, lambda: reader.search(["t"], body))
    assert [hit["_source"]["_id"] for hit in found["hits"]["hits"]] == ["e00123"]
    # Per segment the end, the footer and the token index; then one chunk of the 48;
    # and, once for a reader that has not read them, the settings of the index, which
    # say which creation of the index this is (`SETTINGS_READ`).
    assert cost["lists"] == 1 and cost["gets"] == 3 * 3 + 1 + COLD_READ
    assert cached_chunks(reader) == ["c12"]
    assert cost["bytes_read"] < stored["total"] / 2
    assert cost["bytes_read"] < stored["token_index"] + stored["footers"] + 3 * 256 + 2000


def test_neighbouring_chunks_come_in_one_request(tmp_path, monkeypatch):
    lake = Lake(tmp_path, "s3")
    monkeypatch.setattr(remote, "TAIL_BYTES", 1024)   # so that the chunks are not in the tail
    no_footers_object(monkeypatch)
    fake, writer = filled(lake, events_of(600), (300, 300), chunk_rows=10)
    assert writer.storage("t")["chunk_count"] == 60
    reader = lake.engine()
    start = len(lake.server.requests)
    found, cost = spent(reader, lambda: reader.search(["t"], BY_WHO))
    assert not compare(fake, reader, BY_WHO)
    ranged = [request.headers.get("Range") for request in lake.server.requests[start:]
              if request.headers.get("Range")]
    # Four segments. Of each: the end with the footer, the footer itself when it is
    # longer than the end that was read, and one read for all of its chunks. The one
    # request without a range is for the settings of the index.
    assert writer.storage("t")["segments"] == 4
    assert cost["gets"] == len(ranged) + COLD_READ and 8 <= len(ranged) <= 12
    assert cost["cache_hits"] >= 60
    monkeypatch.setattr(remote, "RUN_BYTES", 2000)    # now a request carries a few chunks
    again = lake.engine()
    _, split = spent(again, lambda: again.search(["t"], BY_WHO))
    assert 8 < split["gets"] < 60


def test_a_small_segment_is_read_whole_with_one_request(lake):
    fake, writer = filled(lake, events_of(30))
    reader = lake.engine()
    body = {"query": term("note", "only7"), "size": 5, "track_total_hits": True}
    found, cost = spent(reader, lambda: reader.search(["t"], body))
    assert found["hits"]["total"]["value"] == 1
    assert (cost["lists"], cost["gets"]) == (1, 1 + COLD_READ), \
        "the end that was read held everything"
    # The settings are read once; the tag in the listing says they have not changed.
    _, again = spent(reader, lambda: reader.search(["t"], body))
    assert (again["lists"], again["gets"]) == (1, 0)


def test_a_page_of_the_newest_events_reads_few_chunks(lake, monkeypatch):
    monkeypatch.setattr(remote, "TAIL_BYTES", 256)
    no_footers_object(monkeypatch)
    fake, writer = filled(lake, events_of(640), (320, 320))
    assert writer.storage("t")["segments"] == 4
    reader = lake.engine()
    found, cost = spent(reader, lambda: reader.search(["t"], NEWEST))
    assert [hit["_source"]["n"] for hit in found["hits"]["hits"]] == [639, 638, 637, 636, 635]
    assert cached_chunks(reader) == ["c15"], "the newest chunk filled the page"
    # Counting everything reads no chunk at all: the footers know.
    other = lake.engine()
    count, cost = spent(other, lambda: other.search(["t"], COUNT))
    assert count["hits"]["total"]["value"] == 640
    assert cost["gets"] == 2 * 4 + COLD_READ and cached_chunks(other) == []
    # The newest events with the exact total: the footers count, and only the chunks
    # that can be on the page are fetched. Before, every chunk was.
    exact = lake.engine()
    body = dict(NEWEST, track_total_hits=True)
    found, cost = spent(exact, lambda: exact.search(["t"], body))
    assert found["hits"]["total"] == {"value": 640, "relation": "eq"}
    assert [hit["_source"]["n"] for hit in found["hits"]["hits"]] == [639, 638, 637, 636, 635]
    assert cached_chunks(exact) == ["c15"]
    assert not compare(fake, exact, body)
    # The same from the other end, and the pages that follow, against the reference.
    for order in ("asc", "desc"):
        body = {"size": 7, "sort": [{"_time": order}], "track_total_hits": True}
        assert not compare(fake, lake.engine(), body)
        check_walk(walk(lake.engine(), ["t"], {"match_all": {}}, 150, order),
                   every_match(fake, ["t"], {}), order)
    # With a time range that cuts a chunk in two, that chunk is read and the rest counted.
    ranged = {"size": 3, "sort": [{"_time": "desc"}], "track_total_hits": True,
              "query": {"range": {"_time": {"gte": stamp(95 * 1000), "lt": stamp(405 * 1000)}}}}
    assert not compare(fake, lake.engine(), ranged)
    # A walk through many pages reads ahead: fewer requests than chunks.
    walker = lake.engine()
    found, cost = spent(walker, lambda: walk(walker, ["t"], {"match_all": {}}, 200, "desc"))
    assert len(found) == 640 and len(cached_chunks(walker)) > 16


def test_the_cache_is_filled_again_when_it_is_gone_or_damaged(lake):
    import shutil

    events = events_of(120)
    fake, writer = filled(lake, events, (60, 60))
    reader = lake.engine()
    bodies = [dict(COUNT, query=term("who", "user1")), BY_WHO,
              {"query": term("note", "only77"), "size": 3, "track_total_hits": True}]
    compare_many(fake, reader, bodies)
    folder = reader.bucket.cache.directory
    shutil.rmtree(folder)
    compare_many(fake, reader, bodies)
    assert os.path.isdir(folder), "the cache is back"
    # Every part of it, damaged one after the other, in a new engine each time: a
    # damaged part is read from the bucket again, never believed.
    damaged = 0
    for where, _, names in os.walk(folder):
        for name in sorted(names):
            if name.endswith(".lock") or name == "lock":
                continue
            path = os.path.join(where, name)
            with open(path, "rb") as handle:
                data = bytearray(handle.read())
            if not data:
                continue
            data[len(data) // 2] ^= 0x55
            with open(path, "wb") as handle:
                handle.write(bytes(data))
            damaged += 1
            again = lake.engine(cache_dir=os.path.dirname(folder))
            assert again.bucket.cache.directory == folder
            compare_many(fake, again, bodies)
    assert damaged >= 14
    # Cut short instead of changed.
    for where, _, names in os.walk(folder):
        for name in names:
            if not name.endswith(".lock"):
                with open(os.path.join(where, name), "r+b") as handle:
                    handle.truncate(3)
    compare_many(fake, lake.engine(cache_dir=os.path.dirname(folder)), bodies)


def test_the_cache_stays_under_its_limit(lake):
    events = events_of(600)
    fake, writer = filled(lake, events, (300, 300))
    total = writer.storage("t")["total"]
    limit = total // 3
    reader = lake.engine(cache_bytes=limit)

    def held():
        return sum(os.path.getsize(os.path.join(where, name))
                   for where, _, names in os.walk(reader.bucket.cache.directory)
                   for name in names if not name.endswith(".lock"))

    for body in (BY_WHO, dict(COUNT, query=term("who", "user4")), NEWEST, BY_WHO):
        assert not compare(fake, reader, body)
        assert held() <= limit
    assert held() > 0
    assert reader.bucket.cache.trim() <= limit


def test_the_cache_can_be_turned_off(lake):
    fake, writer = filled(lake, events_of(80), (40, 40), cache_bytes=0)
    assert not os.path.exists(writer.bucket.cache.directory) \
        or not [name for _, _, names in os.walk(writer.bucket.cache.directory)
                for name in names if not name.endswith(".lock")]
    reader = lake.engine(cache_bytes="0")
    compare_many(fake, reader, [BY_WHO, dict(COUNT, query=term("who", "user4")), NEWEST])
    _, cost = spent(reader, lambda: reader.search(["t"], BY_WHO))
    assert cost["cache_hits"] == 0 and cost["gets"] >= 4


def test_cache_sizes_are_read_from_the_settings(tmp_path, monkeypatch):
    lake = Lake(tmp_path, "folder")
    assert lake.engine(cache_bytes="64MB").bucket.cache.limit == 64 << 20
    assert lake.engine(cache_bytes="2GiB").bucket.cache.limit == 2 << 30
    assert lake.engine(cache_bytes="1.5 k").bucket.cache.limit == 1536
    assert lake.engine(cache_bytes=123456).bucket.cache.limit == 123456
    assert lake.engine().bucket.cache.limit == remote.DEFAULT_CACHE_BYTES
    monkeypatch.setenv(remote.CACHE_BYTES_VARIABLE, "512mb")
    monkeypatch.setenv(remote.GRACE_VARIABLE, "42")
    monkeypatch.setenv(remote.LIST_VARIABLE, "2.5")
    engine = ChunkEngine(lake.folder, as_bucket=True)
    assert engine.bucket.cache.limit == 512 << 20
    assert (engine.bucket.grace, engine.bucket.list_seconds) == (42.0, 2.5)
    for name, value in ((remote.CACHE_BYTES_VARIABLE, "lots"), (remote.GRACE_VARIABLE, "-1"),
                        (remote.LIST_VARIABLE, "soon")):
        monkeypatch.setenv(name, value)
        with pytest.raises(EngineError) as caught:
            ChunkEngine(lake.folder, as_bucket=True)
        assert name in str(caught.value)
        monkeypatch.delenv(name)


def test_each_bucket_has_a_cache_folder_of_its_own(tmp_path, monkeypatch):
    monkeypatch.setenv(remote.CACHE_DIR_VARIABLE, str(tmp_path / "caches"))
    one = ChunkEngine("s3://bucket-one/trailgrep")
    two = ChunkEngine("s3://bucket-two/trailgrep/")
    same = ChunkEngine("s3://bucket-one/trailgrep/?region=eu-west-1")
    assert os.path.dirname(one.bucket.cache.directory) == str(tmp_path / "caches")
    assert one.bucket.cache.directory != two.bucket.cache.directory
    assert one.bucket.cache.directory == same.bucket.cache.directory
    assert one.root == "s3://bucket-one/trailgrep" == same.root, "options are not shown"


@pytest.mark.skipif(not hasattr(os, "geteuid"), reason="needs file modes")
def test_a_cache_folder_others_can_write_is_refused(tmp_path):
    lake = Lake(tmp_path, "folder")
    open_to_all = tmp_path / "shared"
    open_to_all.mkdir()
    engine = lake.engine(cache_dir=str(open_to_all))
    os.makedirs(engine.bucket.cache.directory)
    os.chmod(engine.bucket.cache.directory, 0o777)
    engine.create_index("t")
    with pytest.raises(EngineError) as caught:
        engine.ingest("t", events_of(5))
    assert remote.CACHE_DIR_VARIABLE in str(caught.value)


# --------------------------------------------------------------------------- several machines


def test_events_can_be_searched_from_another_machine_at_once(lake):
    writer = lake.engine()
    reader = lake.engine()
    writer.create_index("t")
    assert reader.search(["t"], COUNT)["hits"]["total"]["value"] == 0
    for round_number in range(4):
        load(writer, "t", events_of(15, start=round_number * 15))
        assert reader.search(["t"], COUNT)["hits"]["total"]["value"] == 15 * (round_number + 1)
    assert reader.describe("t")["num_published_docs"] == 60


def test_listings_can_be_kept_to_save_requests(lake):
    writer = lake.engine()
    reader = lake.engine(list_seconds=60)
    writer.create_index("t")
    load(writer, "t", events_of(20))
    count, first = spent(reader, lambda: reader.search(["t"], COUNT))
    assert count["hits"]["total"]["value"] == 20 and first["lists"] == 1
    load(writer, "t", events_of(20, start=20))
    count, second = spent(reader, lambda: reader.search(["t"], COUNT))
    assert count["hits"]["total"]["value"] == 20, "the listing of a minute ago is used"
    assert (second["requests"], second["gets"], second["lists"]) == (LISTING_CHECK, 2, 0)
    _, settings = spent(reader, lambda: (reader.retention("t"), reader.retention("t")))
    assert settings["gets"] == 0, "and so are the settings, which the first search read"
    # What this engine writes itself is seen at once.
    load(reader, "t", events_of(5, start=40))
    assert reader.search(["t"], COUNT)["hits"]["total"]["value"] == 45
    assert reader.set_retention("t", 3) == 3

    # An index that has a commit record: the listing is kept as long as that record is
    # the newest, which two small requests say.
    assert writer.compact("t") >= 1
    other = lake.engine(list_seconds=60)
    assert other.search(["t"], COUNT)["hits"]["total"]["value"] == 45
    load(writer, "t", events_of(5, start=45))
    count, third = spent(other, lambda: other.search(["t"], COUNT))
    assert count["hits"]["total"]["value"] == 45
    assert (third["requests"], third["gets"], third["lists"]) == (LISTING_CHECK, 2, 0)
    # What is taken out of the index on another machine is seen at once, with a
    # listing; the events that came in meanwhile are seen with it.
    writer.delete_matching("t", 'who:"user6"')
    count, fourth = spent(other, lambda: other.search(["t"], COUNT))
    assert count["hits"]["total"]["value"] == 50 - 7 and fourth["lists"] == 1


def test_a_merge_leaves_what_it_replaced_for_a_while(lake):
    events = events_of(90)
    fake = FakeEngine()
    fake.create_index("t")
    fake.ingest("t", events)
    writer = lake.engine(grace_seconds=300)
    writer.create_index("t")
    load(writer, "t", events, (10,) * 9)          # the eighth small segment starts a merge
    live = writer.describe("t")["num_published_splits"]
    assert live < 9 and len(lake.segments()) > live, "the merged segments are still there"
    bodies = [COUNT, BY_WHO, dict(NEWEST, track_total_hits=True),
              {"query": term("who", "user6"), "size": 50, "track_total_hits": True}]
    compare_many(fake, writer, bodies)
    reader = lake.engine()
    compare_many(fake, reader, bodies)            # no event twice
    assert reader.describe("t")["num_published_docs"] == 90
    # More merging on top, and a deletion that rewrites a merged segment: nothing that
    # was replaced may come back.
    assert writer.compact("t") >= 0
    fake.delete_matching("t", 'who:"user6"')
    fake.mature("t")
    writer.delete_matching("t", 'who:"user6"')
    compare_many(fake, writer, bodies)
    compare_many(fake, lake.engine(), bodies)
    # When the grace period is over, the next ingest takes them away.
    writer.bucket.grace = 0.0
    more = events_of(3, start=90)
    fake.ingest("t", more)
    load(writer, "t", more)
    assert len(lake.segments()) == writer.describe("t")["num_published_splits"]
    compare_many(fake, lake.engine(), bodies)


def test_replaced_segments_go_with_the_regular_retention_call(lake):
    """An index that is no longer written to still loses what a merge replaced: the
    lifecycle service calls `apply_retention` for every index, with or without a
    retention period."""
    events = events_of(90)
    fake = FakeEngine()
    fake.create_index("t")
    fake.ingest("t", events)
    writer = lake.engine(grace_seconds=300)
    writer.create_index("t")
    load(writer, "t", events, (10,) * 9)
    live = writer.describe("t")["num_published_splits"]
    assert len(lake.segments()) > live
    assert writer.apply_retention("t") == 0
    assert len(lake.segments()) > live, "the grace period is not over"
    writer.bucket.grace = 0.0
    assert writer.apply_retention("t") == 0
    assert len(lake.segments()) == live
    compare_many(fake, lake.engine(), [COUNT, BY_WHO, dict(NEWEST, track_total_hits=True)])


def test_events_are_written_again_only_a_few_times_as_an_index_grows(lake, monkeypatch):
    """Segments are merged with others of their size, so the bytes sent to the bucket
    stay a small multiple of the events however small the calls of `ingest` are. With
    every small segment merged into one growing segment, these 64 calls would write
    each event six times."""
    monkeypatch.setattr(maintain, "CHUNK_ROWS", 16)
    monkeypatch.setattr(maintain, "SMALL_CHUNK", 8)
    written = []
    real = remote.IndexBucket.write

    def write(self, segment_id, chunks, *args, **kwargs):
        written.append(sum(info.rows for info, _ in chunks))
        return real(self, segment_id, chunks, *args, **kwargs)

    monkeypatch.setattr(remote.IndexBucket, "write", write)
    events = events_of(256)
    fake, engine = filled(lake, events, (4,) * 64, chunk_rows=16, grace_seconds=0)
    assert written[:8] == [4] * 8 and written[8] == 32, "eight calls, then their merge"
    assert sum(written) == 2 * len(events), "once as it came, once merged"
    assert engine.describe("t")["num_published_splits"] == 8
    bodies = [COUNT, BY_WHO, dict(NEWEST, track_total_hits=True),
              {"query": term("who", "user6"), "size": 50, "track_total_hits": True}]
    compare_many(fake, engine, bodies)
    # The eight merged segments are merged in turn, by the call that finds eight.
    more = events_of(4, start=256)
    fake.ingest("t", more)
    load(engine, "t", more)
    assert written[-2:] == [4, 256]
    assert sum(written) == 3 * len(events) + 4, "once more for the next tier"
    assert engine.describe("t")["num_published_splits"] == 2
    assert len(lake.segments()) == 2
    compare_many(fake, engine, bodies)
    # A forced merge takes every small segment, whatever its tier.
    assert engine.compact("t") == 1
    assert engine.describe("t")["num_published_splits"] == 1
    compare_many(fake, engine, bodies)


def test_a_search_goes_on_when_its_segments_are_merged_away(lake):
    events = events_of(120)
    fake = FakeEngine()
    fake.create_index("t")
    fake.ingest("t", events)
    writer = lake.engine(grace_seconds=0)
    writer.create_index("t")
    load(writer, "t", events, (40, 40, 40))
    # This reader listed the index a moment ago and has nothing of it in its cache.
    reader = lake.engine(list_seconds=3600, cache_bytes=0)
    assert reader.search(["t"], COUNT)["hits"]["total"]["value"] == 120
    before = lake.segments()
    assert writer.compact("t") >= 1
    assert not set(before) & set(lake.segments()), "every segment it knows is gone"
    body = dict(BY_WHO, query=term("who", "user2"))
    found, cost = spent(reader, lambda: reader.search(["t"], body))
    assert not compare(fake, reader, body)
    assert cost["lists"] >= 1, "it listed the index again"


def test_a_worker_that_finds_a_segment_gone_has_the_search_run_again(tmp_path):
    lake = Lake(tmp_path, "folder")
    events = events_of(120)
    fake = FakeEngine()
    fake.create_index("t")
    fake.ingest("t", events)
    writer = lake.engine(grace_seconds=0)
    writer.create_index("t")
    load(writer, "t", events, (40, 40, 40))
    reader = lake.engine(list_seconds=3600, cache_bytes=0, scan_workers=2, scan_min_rows=0)
    try:
        body = dict(BY_WHO, query=term("who", "user2"))
        assert not compare(fake, reader, body)
        assert reader._fan is not None and reader._fan.workers == 2
        assert writer.compact("t") >= 1
        found, cost = spent(reader, lambda: reader.search(["t"], body))
        assert not compare(fake, reader, body)
        assert cost["lists"] >= 1, "it listed the index again"
        assert reader._fan.workers == 2, "the workers are still in use"
    finally:
        reader.close()
    gone = remote.Vanished("chunk engine: gone")
    assert isinstance(pickle.loads(pickle.dumps(gone)), remote.Vanished)


def test_only_one_machine_rewrites_an_index_at_a_time(lake):
    one = lake.engine()
    two = lake.engine()
    one.create_index("t")
    load(one, "t", events_of(20))
    mine = one._folder("t")
    theirs = two._folder("t")
    with mine.locked() as held:
        assert held is True
        (first, said), = leases(lake)
        assert said["owner"] == mine._owner and not said["released"]
        with theirs.locked(wait=False) as also:
            assert also is False, "the lease is held by the other machine"
        with pytest.raises(EngineError):
            # A deletion waits for the lease; here it is not given up in time.
            theirs_wait = remote.LEASE_SECONDS
            try:
                remote.LEASE_SECONDS = -60.0     # the wait ends at once
                with theirs.locked():
                    pass
            finally:
                remote.LEASE_SECONDS = theirs_wait
    (number, said), = leases(lake)
    assert number == first and said["released"], "given back; it stays until the next"
    with theirs.locked(wait=False) as held:
        assert held is True
        (number, said), = leases(lake)
        assert number == first + 1 and said["owner"] == theirs._owner
    # A lease whose holder died ends by itself.
    lake.write(LEASE + "%010d" % (first + 6),
               b'{"owner": "a-machine-that-died", "expires": 12.5}')
    with theirs.locked(wait=False) as held:
        assert held is True
    assert [number for number, _ in leases(lake)] == [first + 7]
    # And one that cannot be read holds nothing.
    lake.write(LEASE + "%010d" % (first + 8), b"not json")
    with mine.locked(wait=False) as held:
        assert held is True
    (number, said), = leases(lake)
    assert number == first + 9 and said["released"] and said["owner"] == mine._owner


def test_of_the_machines_that_try_in_the_same_moment_one_gets_the_lease(tmp_path):
    """The lease is taken with a write that succeeds for one writer only. A folder is
    the store here: its conditional write is the file system's, and real."""
    lake = Lake(tmp_path, "folder")
    first = lake.engine()
    first.create_index("t")
    load(first, "t", events_of(20))
    folders = [lake.engine()._folder("t") for _ in range(6)]
    start = threading.Barrier(len(folders))
    guard = threading.Lock()
    inside, most, got = [0], [0], []

    def take(folder):
        start.wait()
        with folder.locked(wait=False) as held:
            if not held:
                return
            with guard:
                inside[0] += 1
                most[0] = max(most[0], inside[0])
                got.append(folder._owner)
            time.sleep(0.15)
            with guard:
                inside[0] -= 1

    for turn in range(5):
        threads = [threading.Thread(target=take, args=(folder,)) for folder in folders]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert len(got) >= turn + 1, "somebody got it"
    assert most[0] == 1, "and never two at once"


def test_a_lease_is_short_and_its_holder_keeps_it_alive(lake, monkeypatch):
    """A machine that dies in the middle of a merge must not keep the others from
    merging for long, so the lease is short and written again while it is held."""
    assert remote.LEASE_SECONDS <= 120
    monkeypatch.setattr(remote, "LEASE_SECONDS", 1.2)
    monkeypatch.setattr(lease_module, "MARGIN_SECONDS", 0.1)
    one = lake.engine()
    two = lake.engine()
    one.create_index("t")
    load(one, "t", events_of(20))
    mine = one._folder("t")
    theirs = two._folder("t")
    with mine.locked() as held:
        assert held is True
        first = leases(lake)[-1][1]["expires"]
        deadline = time.time() + 5
        while leases(lake)[-1][1]["expires"] == first and time.time() < deadline:
            time.sleep(0.05)
        assert leases(lake)[-1][1]["expires"] > first, "the holder wrote its lease again"
        time.sleep(1.4)     # longer than the lease: it is still held
        with theirs.locked(wait=False) as also:
            assert also is False
        mine._renew()       # and the holder may go on writing
    number, said = leases(lake)[-1]
    assert said["released"]
    # The holder is gone and wrote nothing more: its lease ends, and the other merges.
    lake.write(LEASE + "%010d" % (number + 1), json.dumps(
        {"owner": "a-machine-that-died", "released": False,
         "expires": time.time() + 0.4}).encode("utf-8"))
    began = time.time()
    with theirs.locked() as held:
        assert held is True
        assert leases(lake)[-1][1]["owner"] == theirs._owner
    assert 0.3 < time.time() - began < 5


def test_a_holder_whose_lease_ran_out_writes_nothing_more(lake):
    engine = lake.engine()
    engine.create_index("t")
    load(engine, "t", events_of(20))
    folder = engine._folder("t")
    before = lake.segments()
    with folder.locked() as held:
        assert held is True
        folder._kept._good_until = time.time() - 1     # held up for longer than the lease
        with pytest.raises(EngineError) as stopped:
            folder.write("0f0f0f0f0f0f0f0f", [], b"", {})
        assert "ran out" in str(stopped.value)
        with pytest.raises(EngineError):
            folder.remove(folder.segments())
    assert lake.segments() == before
    # Without a lease, a write is an ingest and goes on as always.
    assert folder._kept is None
    load(engine, "t", events_of(5, start=500))
    assert engine.describe("t")["num_published_docs"] == 25


def test_a_holder_whose_lease_was_taken_writes_nothing_more(lake, monkeypatch):
    monkeypatch.setattr(remote, "LEASE_SECONDS", 0.9)
    engine = lake.engine()
    engine.create_index("t")
    load(engine, "t", events_of(20))
    folder = engine._folder("t")
    with folder.locked() as held:
        assert held is True
        number = leases(lake)[-1][0]
        lake.write(LEASE + "%010d" % (number + 1), json.dumps(
            {"owner": "another-machine", "released": False,
             "expires": time.time() + 60}).encode("utf-8"))
        deadline = time.time() + 5
        while folder._kept.held and time.time() < deadline:
            time.sleep(0.05)
        with pytest.raises(EngineError):
            folder._renew()
    # What is another machine's is left as it is.
    assert leases(lake)[-1] == (number + 1, {"owner": "another-machine", "released": False,
                                             "expires": leases(lake)[-1][1]["expires"]})



def test_an_index_made_again_does_not_bring_old_events_back(lake):
    engine = lake.engine()
    engine.create_index("t")
    load(engine, "t", events_of(30), (10, 20))
    leftovers = dict((key, lake.read(key)) for key in lake.segments())
    engine.delete_index("t")
    assert lake.keys() == [only_the_mark(lake)]
    # A deletion that died half way: the settings say deleted, a segment is still there.
    for key, data in leftovers.items():
        lake.write(key, data)
    other = lake.engine()
    assert not other.index_exists("t") and other.list_indexes() == []
    other.create_index("t")
    assert other.search(["t"], COUNT)["hits"]["total"]["value"] == 0
    assert lake.segments() == []
    other.create_index("t")                       # again: nothing happens
    with pytest.raises(EngineError):
        other.create_index("t", exist_ok=False)
    other.delete_index("t")
    assert lake.keys() == [only_the_mark(lake)]
    other.delete_index("t")
    assert lake.keys() == [only_the_mark(lake)]
    with pytest.raises(EngineError) as caught:
        other.delete_index("t", missing_ok=False)
    assert caught.value.status == 404


# --------------------------------------------------------------------------- damage and refusals


def test_an_object_that_is_no_segment_is_refused(lake):
    engine = lake.engine()
    engine.create_index("t")
    load(engine, "t", events_of(20))
    lake.write("%s/0000000000000-aaaaaaaaaaaa%s" % (DIR, SUFFIX), b"x" * 500)
    with pytest.raises(EngineError) as caught:
        lake.engine().search(["t"], COUNT)
    assert "cannot be read" in str(caught.value) and "aaaaaaaaaaaa" in str(caught.value)
    lake.write("%s/0000000000000-aaaaaaaaaaaa%s" % (DIR, SUFFIX), b"short")
    with pytest.raises(EngineError):
        lake.engine().search(["t"], COUNT)


@pytest.mark.parametrize("part", ["chunk", "token index", "footer"])
def test_damage_in_the_bucket_is_refused(lake, part):
    engine = lake.engine()
    engine.create_index("t")
    load(engine, "t", events_of(100))
    key, = lake.segments()
    segment, = engine._folder("t").live()
    data = bytearray(lake.read(key))
    if part == "chunk":
        at = segment.chunks[3].offset + segment.chunks[3].length // 2
    elif part == "token index":
        at = segment._tix[0] + segment._tix[1] // 2
    else:
        at = len(data) - 40
    data[at] ^= 0x41
    lake.write(key, bytes(data))
    reader = lake.engine()
    with pytest.raises(EngineError) as caught:
        reader.search(["t"], dict(BY_WHO, query=term("note", "shared")))
    assert "chunk engine" in str(caught.value)
    with pytest.raises(EngineError):                 # and again: nothing bad was kept
        reader.search(["t"], dict(BY_WHO, query=term("note", "shared")))


def test_a_store_that_fails_says_where(tmp_path):
    lake = Lake(tmp_path, "s3")
    fake, writer = filled(lake, events_of(40))
    reader = lake.engine()
    from trailgrep.aws.http import TransportError

    lake.server.failures.extend([TransportError("connection refused")] * 40)
    with pytest.raises(EngineError) as caught:
        reader.search(["t"], COUNT)
    assert caught.value.status is None, "the engine could not be reached"
    assert "s3://%s/%s" % (BUCKET, ROOT) in str(caught.value)
    assert reader.health() is False
    del lake.server.failures[:]
    assert reader.health() is True
    assert reader.search(["t"], COUNT)["hits"]["total"]["value"] == 40


def test_addresses_the_engine_takes(tmp_path, monkeypatch):
    assert remote.is_bucket_url("s3://bucket/prefix") and remote.is_bucket_url("GS://b")
    assert remote.is_bucket_url("az://container/a/b")
    for text in ("/var/lib/trailgrep/chunks", "file:///var/lib/x", "http://127.0.0.1:7280",
                 "relative/folder", "", None, "ftp://host/x"):
        assert not remote.is_bucket_url(text)
    with pytest.raises(EngineError) as caught:
        ChunkEngine("ftp://host/folder")
    assert "s3://bucket/prefix" in str(caught.value)
    with pytest.raises(EngineError):
        ChunkEngine("http://127.0.0.1:7280")
    # Nothing is contacted until the engine is used, and secrets are refused in the
    # address, where they would be logged.
    engine = open_engine("chunk", "s3://bucket/trailgrep?secret_key=abc",
                         environ={"TRAILGREP_CHUNK_CACHE_DIR": str(tmp_path)})
    monkeypatch.setenv(remote.CACHE_DIR_VARIABLE, str(tmp_path))
    engine = ChunkEngine("s3://bucket/trailgrep?secret_key=abc")
    with pytest.raises(EngineError) as caught:
        engine.list_indexes()
    assert "credentials do not belong in a store URL" in str(caught.value)
    assert "abc" not in engine.root
    folder = ChunkEngine(str(tmp_path / "plain"))
    assert folder.bucket is None


def test_an_engine_on_a_bucket_is_copied_to_another_process(tmp_path):
    lake = Lake(tmp_path, "folder")
    fake, engine = filled(lake, events_of(50), grace_seconds=7, list_seconds=0)
    copy = pickle.loads(pickle.dumps(engine))
    assert copy.bucket is not None and copy.bucket.spec == engine.bucket.spec
    assert (copy.bucket.grace, copy.root) == (7.0, engine.root)
    compare_many(fake, copy, [COUNT, BY_WHO])
    load(copy, "t", events_of(5, start=50))
    assert engine.search(["t"], COUNT)["hits"]["total"]["value"] == 55
