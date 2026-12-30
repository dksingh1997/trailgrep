"""The S3 stand-in of the benchmarks (`bench.harness.s3_standin`), over real HTTP on
127.0.0.1, and the chunk engine with its indexes in it.

These tests open a port. Where that is not allowed (a sandbox) they are skipped; run
this file outside it. Nothing here leaves the machine, and the two keys are the example
keys of the AWS documentation.
"""

import json
import os
import threading
import time
import urllib.request

import pytest

from bench.harness import s3_standin
from trailgrep.engine import EngineError
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.fake import FakeEngine
from trailgrep.objstore import ObjectStoreError, list_folded, open_store, read_range


def listening(tmp_path, monkeypatch, **options):
    """A stand-in that listens, its address, and the environment a client of it needs."""
    for name in list(os.environ):
        if name.startswith(("AWS_", "TRAILGREP_S3_", "TRAILGREP_CHUNK_")):
            monkeypatch.delenv(name)
    monkeypatch.setenv("HOME", str(tmp_path))
    try:
        server = s3_standin.serve(str(tmp_path / "standin"), 0, **options)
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
    return server, endpoint


@pytest.fixture()
def standin(tmp_path, monkeypatch):
    """A stand-in that listens, and the environment a client of it needs."""
    server, endpoint = listening(tmp_path, monkeypatch)
    try:
        yield server, endpoint
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture()
def weathered(tmp_path, monkeypatch):
    """A stand-in with a control file that is not there yet: the server, its address,
    and the path of the file."""
    (tmp_path / "control").mkdir()
    control = tmp_path / "control" / "store.json"
    server, endpoint = listening(tmp_path, monkeypatch, control=str(control))
    try:
        yield server, endpoint, control
    finally:
        server.shutdown()
        server.server_close()


def say(control, value):
    """Put a control file in place the way it has to be done: under another name, then
    renamed. None takes it away."""
    if value is None:
        control.unlink()
        return
    other = control.with_name(control.name + ".new")
    other.write_bytes(value if isinstance(value, bytes) else json.dumps(value).encode())
    os.replace(str(other), str(control))


def until(endpoint, wanted, seconds=10.0):
    """What the stand-in says of itself once `wanted` holds of it."""
    end = time.monotonic() + seconds
    while True:
        said = s3_standin.weather(endpoint)
        if wanted(said):
            return said
        assert time.monotonic() < end, said
        time.sleep(0.05)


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


# --------------------------------------------------------------------------- the control file


def test_a_stand_in_without_a_control_file_says_what_it_was_started_with(standin):
    server, endpoint = standin
    assert server.control is None and server.weather() == (0.0, 0.0, False)
    assert s3_standin.weather(endpoint) == {
        "control": "none", "latency_ms": 0.0, "mb_per_second": 0.0, "full": False,
        "changes": 0, "damaged": 0, "slowed": 0, "slowed_seconds": 0.0, "full_refused": 0}
    # The count of requests is what it was: the weather is no request to the store,
    # and what it answers is not among the bytes the store served.
    assert stats(endpoint) == dict.fromkeys(s3_standin._COUNTS, 0)
    status, _, said = s3_standin.ask(endpoint, "PUT", "/standin/plain/k", b"0123456789")
    assert (status, said) == (200, b"")
    status, _, said = s3_standin.ask(endpoint, "GET", "/standin/plain/k")
    assert (status, said) == (200, b"0123456789")
    assert s3_standin.ask(endpoint, "HEAD", "/standin/plain/k")[0] == 200
    assert s3_standin.ask(endpoint, "DELETE", "/standin/plain/k")[0] == 204
    assert s3_standin.ask(endpoint, "GET", "/standin/plain/k")[0] == 404
    assert server.seen["slowed"] == 0


@pytest.mark.parametrize("text, found", [
    (b'{"latency_ms": 250, "mb_per_second": 1, "full": true}', (0.25, float(1 << 20), True)),
    (b'{"full": true}', (0.02, 5.0, True)),
    (b'{"latency_ms": 0}', (0.0, 5.0, False)),
    (b'{"mb_per_second": 0.5}', (0.02, float(1 << 19), False)),
    (b"{}", (0.02, 5.0, False)),
    (b"", None), (b"not json", None), (b"[1]", None), (b"null", None), (b"\xff\xfe", None),
    (b'{"mb_per_second": "fast"}', None), (b'{"latency_ms": -1}', None),
    (b'{"latency_ms": true}', None), (b'{"latency_ms": NaN}', None),
    (b'{"mb_per_second": Infinity}', None), (b'{"full": "yes"}', None),
    (b'{"full": 1}', None), (b'{"speed": 3}', None),
    (b'{"latency_ms": 250, "pace": 1}', None),
])
def test_a_control_file_is_taken_whole_or_not_at_all(text, found):
    assert s3_standin.control_of(text, 0.02, 5.0) == found


def test_a_control_file_slows_the_store_while_it_is_there(weathered):
    server, endpoint, control = weathered
    assert until(endpoint, lambda said: True)["control"] == "absent"
    assert s3_standin.ask(endpoint, "PUT", "/standin/pace/before", b"x" * 1000)[0] == 200
    assert server.seen["slowed"] == 0 and server.seen["changes"] == 0
    # Every answer comes later.
    say(control, {"latency_ms": 300})
    said = until(endpoint, lambda said: said["control"] == "applied")
    assert (said["latency_ms"], said["mb_per_second"], said["full"]) == (300.0, 0.0, False)
    assert said["changes"] == 1
    status, seconds, _ = s3_standin.ask(endpoint, "GET", "/standin/pace/before")
    assert status == 200 and seconds >= 0.29
    assert server.seen["slowed"] == 1 and 0.29 <= server.seen["slowed_seconds"] < 5
    # Bytes pass more slowly: half a megabyte at a megabyte a second.
    say(control, {"mb_per_second": 1})
    said = until(endpoint, lambda said: said["mb_per_second"] == 1.0)
    assert said["latency_ms"] == 0.0 and said["changes"] == 2
    status, seconds, _ = s3_standin.ask(endpoint, "PUT", "/standin/pace/half", b"x" * (1 << 19))
    assert status == 200 and seconds >= 0.48
    assert server.seen["slowed"] == 2
    # A request that waits before its answer and again for its bytes is one request.
    say(control, {"mb_per_second": 1, "latency_ms": 100})
    until(endpoint, lambda said: said["latency_ms"] == 100.0)
    waited = server.seen["slowed_seconds"]
    status, seconds, _ = s3_standin.ask(endpoint, "PUT", "/standin/pace/both", b"x" * (1 << 18))
    assert status == 200 and seconds >= 0.34
    assert server.seen["slowed"] == 3 and server.seen["slowed_seconds"] - waited >= 0.34
    say(control, {"mb_per_second": 1})
    until(endpoint, lambda said: said["latency_ms"] == 0.0)
    # Taken away, the store is what it was started as, and no request waits.
    say(control, None)
    said = until(endpoint, lambda said: said["control"] == "absent")
    assert (said["latency_ms"], said["mb_per_second"], said["changes"]) == (0.0, 0.0, 5)
    assert s3_standin.ask(endpoint, "PUT", "/standin/pace/after", b"x" * (1 << 19))[0] == 200
    assert s3_standin.ask(endpoint, "GET", "/standin/pace/half")[0] == 200
    assert server.seen["slowed"] == 3 and said["slowed"] == 3
    assert server.weather() == (0.0, 0.0, False)


def test_a_pace_that_is_taken_away_lets_go_of_the_request_it_held(weathered):
    server, endpoint, control = weathered
    # A hundred kilobytes at a kilobyte a second would take a hundred seconds.
    say(control, {"mb_per_second": 1.0 / 1024})
    until(endpoint, lambda said: said["control"] == "applied")
    done = []
    thread = threading.Thread(target=lambda: done.append(s3_standin.ask(
        endpoint, "PUT", "/standin/held/k", b"x" * 100000)))
    thread.start()
    time.sleep(0.6)
    assert not done
    say(control, None)
    thread.join(20)
    assert done and done[0][0] == 200 and 0.5 <= done[0][1] < 20
    assert server.seen["slowed"] == 1 and server.seen["slowed_seconds"] >= 0.5


def test_a_full_store_refuses_writes_and_still_answers_everything_else(weathered):
    from trailgrep.aws.s3 import S3Error

    server, endpoint, control = weathered
    store = open_store("s3://standin/full")
    store.put("kept", b"0123456789")
    store.put("other", b"abc")
    stats(endpoint, reset=True)
    say(control, {"full": True})
    said = until(endpoint, lambda said: said["full"] is True)
    assert (said["control"], said["latency_ms"], said["mb_per_second"]) == ("applied", 0.0, 0.0)
    status, _, body = s3_standin.ask(endpoint, "PUT", "/standin/full/new", b"x" * 100)
    assert status == 507 == s3_standin.FULL_STATUS
    assert b"<Code>XMinioStorageFull</Code>" in body and b"<RequestId>standin</RequestId>" in body
    # A client is told the same, whatever the write was to replace or to leave alone.
    for write in (lambda: store.put("new", b"x"), lambda: store.put("kept", b"replaced"),
                  lambda: __import__("trailgrep.objstore").objstore.put_if_absent(
                      store, "lease", b"mine")):
        with pytest.raises(S3Error) as caught:
            write()
        assert caught.value.status == 507 and caught.value.code == "XMinioStorageFull"
    # Nothing was written, and nothing is left behind.
    assert sorted(os.listdir(os.path.join(server.root, "standin", "full"))) == ["kept", "other"]
    assert sorted(os.listdir(server.root)) == ["standin"]
    # What is there is read, listed, asked for and deleted as before.
    assert read_range(store, "kept", 2, 3) == b"234"
    with store.open("kept") as stream:
        assert stream.read() == b"0123456789"
    assert store.exists("kept") and not store.exists("new")
    assert [info.key for info in store.list()] == ["kept", "other"]
    store.delete("other")
    assert [info.key for info in store.list()] == ["kept"]
    counted = stats(endpoint)
    assert counted["put"] == 0 and counted["bytes_in"] == 0
    assert counted["refused"] == server.seen["full_refused"] >= 4
    assert counted["delete"] == 1 and counted["list"] == 2 and counted["get"] >= 2
    # With room again a write is a write.
    refused = server.seen["full_refused"]
    say(control, None)
    until(endpoint, lambda said: said["full"] is False and said["control"] == "absent")
    store.put("new", b"now")
    assert [info.key for info in store.list()] == ["kept", "new"]
    assert server.seen["full_refused"] == refused and stats(endpoint)["put"] == 1


@pytest.mark.parametrize("text", [b"not json", b'{"mb_per_second": "fast"}', b'{"full": 1}',
                                  b'{"latency_ms": 300, "speed": 9}',
                                  b'{"latency_ms": 300}' + b" " * (1 << 16)])
def test_a_damaged_control_file_changes_nothing(weathered, text):
    server, endpoint, control = weathered
    say(control, text)
    said = until(endpoint, lambda said: said["control"] == "damaged")
    assert (said["latency_ms"], said["mb_per_second"], said["full"]) == (0.0, 0.0, False)
    assert (said["damaged"], said["changes"]) == (1, 0)
    assert server.weather() == (0.0, 0.0, False)
    status, _, _ = s3_standin.ask(endpoint, "PUT", "/standin/damaged/k", b"data")
    assert status == 200 and server.seen["slowed"] == 0 and server.seen["full_refused"] == 0
    # It is counted once and not at every look, and a good file after it is taken.
    time.sleep(3 * s3_standin.CONTROL_SECONDS)
    assert s3_standin.weather(endpoint)["damaged"] == 1
    say(control, {"full": True})
    assert until(endpoint, lambda said: said["full"] is True)["control"] == "applied"
    assert s3_standin.ask(endpoint, "PUT", "/standin/damaged/k", b"data")[0] == 507
    # A damaged file after a good one takes what the good one said away again.
    say(control, b"{")
    said = until(endpoint, lambda said: said["control"] == "damaged")
    assert said["full"] is False and said["damaged"] == 2
    assert s3_standin.ask(endpoint, "PUT", "/standin/damaged/k", b"data")[0] == 200


def test_a_control_file_keeps_what_it_does_not_name(tmp_path, monkeypatch):
    (tmp_path / "control").mkdir()
    control = tmp_path / "control" / "store.json"
    server, endpoint = listening(tmp_path, monkeypatch, latency_ms=40, mb_per_second=2,
                                 control=str(control))
    try:
        said = until(endpoint, lambda said: True)
        assert (said["control"], said["latency_ms"], said["mb_per_second"]) == ("absent", 40.0, 2.0)
        say(control, {"full": True})
        said = until(endpoint, lambda said: said["full"] is True)
        assert (said["latency_ms"], said["mb_per_second"]) == (40.0, 2.0)
        say(control, {"mb_per_second": 0.5})
        said = until(endpoint, lambda said: said["mb_per_second"] == 0.5)
        assert (said["latency_ms"], said["full"]) == (40.0, False)
        # What it was started with is no drill: only a wait the file asked for is counted.
        say(control, None)
        until(endpoint, lambda said: said["control"] == "absent")
        waited = server.seen["slowed"]
        status, seconds, _ = s3_standin.ask(endpoint, "PUT", "/standin/own/k", b"x")
        assert status == 200 and seconds >= 0.039 and server.seen["slowed"] == waited
    finally:
        server.shutdown()
        server.server_close()


def test_the_command_line_of_the_stand_in_takes_a_control_file(tmp_path, monkeypatch):
    seen = {}

    class Listening(object):
        server_address = ("127.0.0.1", 9444)
        root = "/r"

        def serve_forever(self):
            raise KeyboardInterrupt()

    def serve(root, port, latency_ms, mb_per_second, **more):
        seen.update(root=root, port=port, latency_ms=latency_ms, mb_per_second=mb_per_second,
                    **more)
        return Listening()

    monkeypatch.setattr(s3_standin, "serve", serve)
    assert s3_standin.main(["--root", "/r", "--control", "/c/store.json"]) == 0
    assert seen == {"root": "/r", "port": 9444, "latency_ms": 0.0, "mb_per_second": 0.0,
                    "control": "/c/store.json"}
    assert s3_standin.main(["--root", "/r"]) == 0 and seen["control"] is None
