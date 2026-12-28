"""The S3 stand-in of the benchmarks (`bench.harness.s3_standin`), over real HTTP on
127.0.0.1, and the chunk engine with its indexes in it.

These tests open a port. Where that is not allowed (a sandbox) they are skipped; run
this file outside it. Nothing here leaves the machine, and the two keys are the example
keys of the AWS documentation.
"""

import json
import os
import threading
import urllib.request

import pytest

from bench.harness import s3_standin
from trailgrep.engine import EngineError
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.fake import FakeEngine
from trailgrep.objstore import ObjectStoreError, list_folded, open_store, read_range


@pytest.fixture()
def standin(tmp_path, monkeypatch):
    """A stand-in that listens, and the environment a client of it needs."""
    for name in list(os.environ):
        if name.startswith(("AWS_", "TRAILGREP_S3_", "TRAILGREP_CHUNK_")):
            monkeypatch.delenv(name)
    monkeypatch.setenv("HOME", str(tmp_path))
    try:
        server = s3_standin.serve(str(tmp_path / "standin"), 0)
    except PermissionError as err:
        pytest.skip("a port on 127.0.0.1 cannot be bound here (%s); run this file outside "
                    "the sandbox" % (err,))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    endpoint = "http://127.0.0.1:%d" % server.server_address[1]
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", s3_standin.ACCESS_KEY)
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", s3_standin.SECRET_KEY)
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    monkeypatch.setenv("TRAILGREP_S3_ENDPOINT", endpoint)
    monkeypatch.setenv("TRAILGREP_CHUNK_CACHE_DIR", str(tmp_path / "cache"))
    try:
        yield server, endpoint
    finally:
        server.shutdown()
        server.server_close()


def stats(endpoint, reset=False):
    with urllib.request.urlopen(endpoint + "/-/stats" + ("?reset=1" if reset else "")) as reply:
        return json.loads(reply.read().decode("utf-8"))


def test_the_stand_in_answers_the_store(standin):
    server, endpoint = standin
    store = open_store("s3://standin/some/prefix")
    assert list(store.list()) == []
    store.put("a/one.bin", b"0123456789")
    store.put("a/two words.bin", b"two")
    store.put("b/three.bin", bytes(range(256)) * 40)
    store.put("top", b"")
    assert [info.key for info in store.list()] == ["a/one.bin", "a/two words.bin",
                                                   "b/three.bin", "top"]
    assert [(info.key, info.size) for info in store.list("b/")] == [("b/three.bin", 10240)]
    assert [info.key for info in list_folded(store, "", "/")] == ["top"]
    assert [info.key for info in list_folded(store, "a/", "/")] == ["a/one.bin",
                                                                    "a/two words.bin"]
    with store.open("a/two words.bin") as stream:
        assert stream.read() == b"two"
    assert read_range(store, "a/one.bin", 2, 3) == b"234"
    assert read_range(store, "a/one.bin", 8, 100) == b"89"
    assert read_range(store, "a/one.bin", 50, 10) == b""
    assert read_range(store, "b/three.bin", 250, 12) == bytes(range(250, 256)) + bytes(range(6))
    with pytest.raises(FileNotFoundError):
        read_range(store, "a/missing", 0, 1)
    with pytest.raises(FileNotFoundError):
        store.open("missing")
    assert store.exists("top") and not store.exists("nope")
    store.delete("a/one.bin")
    store.delete("a/one.bin")
    assert not store.exists("a/one.bin")
    # The objects are files under the root.
    assert os.path.isfile(os.path.join(server.root, "standin", "some", "prefix", "b",
                                       "three.bin"))
    counted = stats(endpoint)
    assert counted["put"] == 4 and counted["delete"] == 2 and counted["list"] >= 4
    assert counted["bytes_in"] == 10 + 3 + 10240


def test_the_requests_of_a_client_come_over_a_connection_that_is_kept(standin, monkeypatch):
    _, endpoint = standin
    store = open_store("s3://standin/kept")
    # The old way, which a limit of 0 still gives: a connection for every request.
    monkeypatch.setenv("TRAILGREP_BUCKET_IDLE_CONNECTIONS", "0")
    store.put("k", b"0123456789")
    stats(endpoint, reset=True)
    for _ in range(40):
        assert read_range(store, "k", 2, 3) == b"234"
    assert store.exists("k")
    store.put("other", b"x")
    old = stats(endpoint)
    assert (old["get"], old["connections"]) == (40, 42)
    monkeypatch.delenv("TRAILGREP_BUCKET_IDLE_CONNECTIONS")
    stats(endpoint, reset=True)
    for _ in range(40):
        assert read_range(store, "k", 2, 3) == b"234"
    assert store.exists("k") and not store.exists("nope")
    store.put("other", b"y")
    store.delete("other")
    assert [info.key for info in store.list()] == ["k"]
    kept = stats(endpoint)
    assert (kept["get"], kept["connections"]) == (40, 1)


def test_a_listing_longer_than_a_page_is_followed(standin):
    _, endpoint = standin
    store = open_store("s3://standin/many")
    for number in range(1037):
        store.put("k%05d" % number, b"x")
    stats(endpoint, reset=True)
    assert [info.key for info in store.list()] == ["k%05d" % number for number in range(1037)]
    assert stats(endpoint)["list"] == 2


def test_requests_signed_with_other_keys_are_refused(standin, monkeypatch):
    _, endpoint = standin
    open_store("s3://standin/x").put("object", b"data")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "another-secret-that-opens-nothing")
    with pytest.raises(Exception) as caught:
        list(open_store("s3://standin/x").list())
    assert "SignatureDoesNotMatch" in str(caught.value) or "403" in str(caught.value)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAOTHERKEYEXAMPLE0")
    with pytest.raises(Exception) as caught:
        open_store("s3://standin/x").put("object", b"other")
    assert "InvalidAccessKeyId" in str(caught.value) or "403" in str(caught.value)
    with pytest.raises(urllib.error.HTTPError) as unsigned:
        urllib.request.urlopen(endpoint + "/standin/x/object")
    assert unsigned.value.code == 403
    assert stats(endpoint)["refused"] >= 3
    assert ObjectStoreError is not None


def events_of(count, start=0):
    return [{"_time": "2026-12-20T10:%02d:%02d.000Z" % ((start + number) // 60 % 60,
                                                        (start + number) % 60),
             "_id": "e%05d" % (start + number), "n": start + number,
             "who": "user%d" % ((start + number) % 7),
             "note": "only%d shared words here" % (start + number)}
            for number in range(count)]


def test_the_chunk_engine_keeps_its_indexes_in_the_stand_in(standin, tmp_path, monkeypatch):
    _, endpoint = standin
    fake = FakeEngine()
    fake.create_index("t")
    writer = ChunkEngine("s3://standin/trailgrep", chunk_rows=20, scan_workers=0,
                         cache_dir=str(tmp_path / "cache-writer"), lease_settle=0)
    assert writer.health() and writer.list_indexes() == []
    writer.create_index("t", retention_days=30)
    for start in range(0, 400, 50):
        batch = events_of(50, start)
        fake.ingest("t", batch)
        assert writer.ingest("t", batch) == {"ingested": 50, "rejected": 0}
    reader = ChunkEngine("s3://standin/trailgrep", chunk_rows=20, scan_workers=0,
                         cache_dir=str(tmp_path / "cache-reader"))
    assert reader.list_indexes() == ["t"] and reader.retention("t") == 30
    bodies = [
        {"size": 0, "track_total_hits": True},
        {"size": 0, "aggs": {"who": {"terms": {"field": "who", "size": 20}}}},
        {"size": 5, "sort": [{"_time": "desc"}], "track_total_hits": True},
        {"size": 3, "track_total_hits": True, "query": {"term": {"note": "only123"}}},
        {"size": 0, "track_total_hits": True, "query": {"term": {"who": "user3"}}},
    ]

    def same(engine):
        for body in bodies:
            want, got = fake.search(["t"], body), engine.search(["t"], body)
            assert got["hits"]["total"] == want["hits"]["total"], body
            assert got.get("aggregations") == want.get("aggregations"), body
            assert [hit["_source"]["_id"] for hit in got["hits"]["hits"]] == \
                [hit["_source"]["_id"] for hit in want["hits"]["hits"]], body

    same(reader)
    stats(endpoint, reset=True)
    same(reader)
    warm = stats(endpoint)
    assert warm["get"] == 0 and warm["list"] == len(bodies), "a warm search only lists"
    fake.delete_matching("t", 'who:"user3"')
    fake.mature("t")
    writer.delete_matching("t", 'who:"user3"')
    assert writer.compact("t") >= 0
    same(writer)
    same(reader)
    # Worker processes open the bucket themselves, from the same environment.
    workers = ChunkEngine("s3://standin/trailgrep", scan_workers=2, scan_min_rows=0,
                          cache_dir=str(tmp_path / "cache-workers"))
    try:
        same(workers)
        assert workers._fan is not None and workers._fan.workers == 2
    finally:
        workers.close()
    writer.delete_index("t")
    assert reader.list_indexes() == []
    with pytest.raises(EngineError) as caught:
        reader.search(["t"], bodies[0])
    assert caught.value.status == 404


def test_a_write_that_must_not_replace_is_refused_the_second_time(standin):
    from trailgrep.objstore import put_if_absent

    server, endpoint = standin
    store = open_store("s3://standin/locks")
    assert put_if_absent(store, "parts/p0001.lease.0000000001", b"first") is True
    assert put_if_absent(store, "parts/p0001.lease.0000000001", b"second") is False
    with store.open("parts/p0001.lease.0000000001") as stream:
        assert stream.read() == b"first"
    store.put("parts/p0001.lease.0000000001", b"replaced")      # a plain write still may
    with store.open("parts/p0001.lease.0000000001") as stream:
        assert stream.read() == b"replaced"
    assert [info.key for info in store.list()] == ["parts/p0001.lease.0000000001"], \
        "a refused write leaves nothing behind"


def test_of_many_takers_of_a_lease_in_the_stand_in_one_holds(standin):
    from trailgrep.objstore.lease import Lease, atomic_create

    server, endpoint = standin
    assert atomic_create(open_store("s3://standin/job"), "parts/") is True
    for round_number in range(5):
        start = threading.Barrier(8)
        won = []

        def take(number):
            lease = Lease(open_store("s3://standin/job"), "parts/p%04d" % round_number,
                          "owner-%d" % number)
            start.wait()
            if lease.take():
                won.append(number)

        threads = [threading.Thread(target=take, args=(number,)) for number in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert len(won) == 1, won
        held = Lease(open_store("s3://standin/job"), "parts/p%04d" % round_number, "reader")
        assert held.holder()["owner"] == "owner-%d" % won[0]


def test_a_write_that_replaces_one_object_is_refused_for_another(standin):
    """`If-Match` on a PUT, as S3 takes it: what the settings of an index are written
    with, so that a request that arrives late does not put old settings back."""
    from trailgrep.objstore import put_if_match, read_tagged

    server, endpoint = standin
    store = open_store("s3://standin/indexes")
    store.put("t/index.json", b'{"retention_days": null}')
    data, tag = read_tagged(store, "t/index.json")
    assert data == b'{"retention_days": null}'
    assert tag == [info.etag for info in store.list()][0], "the tag a listing gives"
    assert put_if_match(store, "t/index.json", b'{"retention_days": 365}', tag) is True
    assert put_if_match(store, "t/index.json", b'{"retention_days": 1}', tag) is False
    assert read_tagged(store, "t/index.json")[0] == b'{"retention_days": 365}'
    assert put_if_match(store, "t/gone.json", b"{}", tag) is False
    # Two replacements of the same size, one after the other: each has its own tag.
    seen = [read_tagged(store, "t/index.json")[1]]
    for days in (366, 367, 368):
        assert put_if_match(store, "t/index.json", b'{"retention_days": %d}' % days,
                            seen[-1]) is True
        seen.append(read_tagged(store, "t/index.json")[1])
    assert len(set(seen)) == 4
    assert [info.key for info in store.list()] == ["t/index.json"], \
        "a refused write leaves nothing behind"


def test_a_late_settings_write_is_refused_by_the_stand_in(standin, tmp_path):
    """The third review's first item, over HTTP: worker A's request to set a day of
    retention is done by the store after worker B set a year."""
    server, endpoint = standin
    a = ChunkEngine("s3://standin/late", cache_dir=str(tmp_path / "a"), lease_settle=0,
                    scan_workers=0)
    b = ChunkEngine("s3://standin/late", cache_dir=str(tmp_path / "b"), lease_settle=0,
                    scan_workers=0)
    a.create_index("t")
    real, kept = a.bucket.store.put_if_match, []

    def timed_out(key, data, tag):
        kept.append((key, data, tag))
        raise OSError("the request timed out")

    a.bucket.store.put_if_match = timed_out
    with pytest.raises(EngineError):
        a.set_retention("t", 1)
    a.bucket.store.put_if_match = real
    assert b.set_retention("t", 365) == 365
    assert real(*kept[0]) is False
    for reader in (a, b):
        assert reader.retention("t") == 365


def test_a_failed_scan_never_reports_an_incomplete_success(standin, monkeypatch):
    server, _ = standin
    store = open_store("s3://standin/scan")
    store.put("index.json", b"settings")
    store.put("visible", b"data")
    path = os.path.join(server.root, "standin", "scan", "index.json")
    real = os.stat

    missed = []

    def fail(pathname, *args, **kwargs):
        if pathname == path and not missed:
            missed.append(pathname)
            raise PermissionError("unreadable during listing")
        return real(pathname, *args, **kwargs)

    monkeypatch.setattr(os, "stat", fail)
    # The client retries a failed list. A silently skipped key would instead
    # make it return only "visible" and leave the index looking deleted.
    assert [info.key for info in store.list()] == ["index.json", "visible"]
    assert missed == [path]
    assert server.counts["list"] == 2


def test_listing_and_publishing_share_a_snapshot_lock(standin, monkeypatch):
    server, _ = standin
    store = open_store("s3://standin/writers")
    store.put("index.json", b"old")
    observed = []
    keys = s3_standin.Handler._keys

    def snapshot(handler, *args):
        observed.append(server.swap.locked())
        return keys(handler, *args)

    monkeypatch.setattr(s3_standin.Handler, "_keys", snapshot)
    assert [info.key for info in store.list()] == ["index.json"]
    assert observed == [True]
    assert sorted(os.listdir(server.root)) == ["standin"]


def test_client_disconnects_are_counted_and_server_faults_still_reported(monkeypatch):
    server = object.__new__(s3_standin.Standin)
    server.lock = threading.Lock()
    server.counts = dict.fromkeys(s3_standin._COUNTS, 0)
    failures = []
    monkeypatch.setattr(s3_standin.ThreadingHTTPServer, "handle_error",
                        lambda *a: failures.append(1))
    for exc in (ConnectionResetError(), BrokenPipeError(), OSError("disk")):
        try:
            raise exc
        except OSError:
            server.handle_error(None, None)
    assert failures == [1]
    assert server.counts["disconnects"] == 2
