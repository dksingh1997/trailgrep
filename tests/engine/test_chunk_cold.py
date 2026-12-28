"""Concurrent readers can warm different parts without duplicating shared work."""

from concurrent.futures import ThreadPoolExecutor
import threading
from types import SimpleNamespace

import pytest

from trailgrep.cluster import searchnode
from trailgrep.engine.chunk import fanout, remote


@pytest.mark.parametrize("fail", [False, True])
def test_overlapping_ranges_share_downloads_and_release_on_failure(tmp_path, monkeypatch, fail):
    bucket = remote.Bucket("s3://test/chunks", cache_dir=str(tmp_path), store=object())
    a, b = [remote.RemoteSource(bucket, "idx/one.tgs", 12) for _ in range(2)]
    reads = []
    first, release, second = threading.Event(), threading.Event(), threading.Event()

    def read(key, offset, size):
        reads.append((offset, size))
        if offset == 0:
            first.set()
            assert release.wait(10)
            if fail:
                raise OSError("interrupted")
        else:
            second.set()
        return b"abcdefghijkl"[offset:offset + size]

    monkeypatch.setattr(bucket, "read", read)
    _, left = a._job([(0, 4, 0), (4, 4, 1)])
    _, right = b._job([(4, 4, 1), (8, 4, 2)])
    with ThreadPoolExecutor(2) as pool:
        one = pool.submit(left)
        try:
            assert first.wait(5)
            two = pool.submit(right)
            assert second.wait(5), "a different part must not wait on a blocked read"
            assert not two.done()
        finally:
            release.set()
        if fail:
            with pytest.raises(OSError):
                one.result(timeout=5)
        else:
            one.result(timeout=5)
        two.result(timeout=5)
    assert not bucket._fills
    assert reads == [(0, 8), (8, 4)]
    assert b.chunk(1, 4, 4) == b"efgh"
    assert b.chunk(2, 8, 4) == b"ijkl"
    assert len(reads) == (3 if fail else 2)


def test_node_releases_lru_before_network_transfer(monkeypatch):
    engine = SimpleNamespace(name="chunk", bucket=object(), formats=SimpleNamespace(compact=True))
    node = searchnode.SearchNode(engine, b"test", workers=1)
    rendezvous = threading.Barrier(2, timeout=5)
    monkeypatch.setattr(fanout, "_segment", lambda locator, formats: locator)
    monkeypatch.setattr(remote, "warm", lambda pairs: rendezvous.wait())
    with ThreadPoolExecutor(2) as pool:
        list(pool.map(node._warm, [[("one", 0)], [("two", 1)]]))


@pytest.mark.parametrize("token_index", [False, True])
def test_cancel_warmup_keeps_running_reads_bounded_and_releases_fills(
        tmp_path, monkeypatch, token_index):
    """A stalled storage call outlives its client. It cannot queue unlimited retries."""
    from trailgrep import searchguard

    monkeypatch.setattr(remote, "FETCH_THREADS", 1)
    bucket = remote.Bucket("s3://test/chunks", cache_dir=str(tmp_path), store=object())
    source = remote.RemoteSource(bucket, "idx/test.tgs", 12)
    begun, release, reused = threading.Event(), threading.Event(), threading.Event()
    reads = []

    def read(key, offset, size):
        reads.append(offset)
        begun.set()
        release.wait(3)
        raise OSError("storage disconnected")

    monkeypatch.setattr(bucket, "read", read)
    size, job = source._job([(0, 4, 0)])
    segment = SimpleNamespace(remote=source, token_index_jobs=lambda _: [job])

    def prefetch():
        if token_index:
            remote.warm_token_indexes([segment])
        else:
            bucket.fetch_all([(size, job)])

    try:
        with searchguard.budget(2, begun.is_set), pytest.raises(searchguard.SearchCancelled):
            prefetch()
        assert begun.is_set() and bucket._fills
        for _ in range(3):
            with searchguard.budget(0.02), pytest.raises(searchguard.SearchTimeout):
                prefetch()
        assert reads == [0]
        release.set()
        with searchguard.budget(2):
            bucket.fetch_all([(1, reused.set)])
        assert reused.is_set() and not bucket._fills and reads == [0]
    finally:
        release.set()
        bucket.close()


def test_cancelled_prefetch_discards_queued_fetches_without_losing_slots(tmp_path, monkeypatch):
    from trailgrep import searchguard

    monkeypatch.setattr(remote, "FETCH_THREADS", 1)
    bucket = remote.Bucket("s3://test/chunks", cache_dir=str(tmp_path), store=object())
    release, stale, fresh = threading.Event(), threading.Event(), threading.Event()
    try:
        with ThreadPoolExecutor(1) as threads:
            bucket._threads = threads
            holding = threads.submit(release.wait, 3)
            try:
                with searchguard.budget(0.05), pytest.raises(searchguard.SearchTimeout):
                    bucket.fetch_all([(1, stale.set), (1, stale.set)])
            finally:
                release.set()
            assert holding.result(1)
            with searchguard.budget(1):
                bucket.fetch_all([(1, fresh.set)])
            assert fresh.is_set() and not stale.is_set()
    finally:
        bucket.close()


def test_rejected_submission_returns_the_warm_slot_and_metadata_still_runs(tmp_path, monkeypatch):
    from trailgrep import searchguard

    monkeypatch.setattr(remote, "FETCH_THREADS", 1)
    bucket = remote.Bucket("s3://test/chunks", cache_dir=str(tmp_path), store=object())
    done = []
    try:
        bucket._threads = ThreadPoolExecutor(1)
        bucket._threads.shutdown()
        with searchguard.budget(1), pytest.raises(RuntimeError, match="shutdown"):
            bucket.fetch_all([(1, lambda: done.append("rejected"))])
        bucket.close()
        with searchguard.budget(1):
            bucket.fetch_all([(1, lambda: done.append("warm"))])
        cancelled = threading.Event()
        with searchguard.budget(1, cancelled.is_set):
            cancelled.set()
            bucket.run_all([lambda: done.append("metadata")])
        assert done == ["warm", "metadata"]
    finally:
        bucket.close()
