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
