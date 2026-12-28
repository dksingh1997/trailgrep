"""Routine maintenance cannot hold up a distributed ingest receipt."""

from concurrent.futures import ThreadPoolExecutor
import threading

from trailgrep.engine.chunk.engine import ChunkEngine


def test_coalesce_and_drain(tmp_path, monkeypatch):
    engine = ChunkEngine(str(tmp_path), background_maintenance=True)
    engine.create_index("t")
    entered, release = threading.Event(), threading.Event()
    calls = []

    def blocked(folder):
        calls.append(folder)
        entered.set()
        release.wait(10)

    monkeypatch.setattr(engine, "_tidy", blocked)
    with ThreadPoolExecutor(1) as pool:
        try:
            future = pool.submit(engine.ingest, "t", [{"_time": "2025-01-01T00:00:00Z", "x": 1}])
            assert entered.wait(5)
            assert future.result(timeout=2)["ingested"] == 1
            for i in range(2, 10):
                assert engine.ingest("t", [{"_time": "2025-01-01T00:00:00Z", "x": i}])["ingested"] == 1
            assert len(calls) == 1
            assert calls[0] is not engine._folder("t")
            closing = pool.submit(engine.close)
            assert not closing.done()
        finally:
            release.set()
            engine.close()
    assert len(calls) == 2
    assert sum(s.rows for s in calls[1].live()) == 9


def test_scheduler_failure_does_not_fail_a_published_write(tmp_path, monkeypatch, caplog):
    engine = ChunkEngine(str(tmp_path), background_maintenance=True)
    engine.create_index("t")

    def broken(*args):
        raise RuntimeError("worker unavailable")

    monkeypatch.setattr(engine._maintenance._pool, "submit", broken)
    try:
        assert engine.ingest("t", [{"_time": "2025-01-01T00:00:00Z", "x": 1}])["ingested"] == 1
        assert "Cannot schedule maintenance" in caplog.text
    finally:
        engine.close()
