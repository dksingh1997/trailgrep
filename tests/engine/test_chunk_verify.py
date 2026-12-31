from pathlib import Path
from types import SimpleNamespace

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.chunk import store
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.health.checks import check_engine


def make(tmp_path):
    e = ChunkEngine(str(tmp_path), scan_workers=0)
    e.create_index("demo")
    e.ingest("demo", [{"_time": "2026-12-20T10:00:00Z", "_type": "custom:json", "n": 1}])
    return e


def test_verify_preserves_corrupt_data(tmp_path):
    engine = make(tmp_path)
    assert engine.verify_index("demo", deep=True)["events"] == 1
    segment = engine._folder("demo").live()[0]
    path = next(tmp_path.rglob("*.tgs"))
    data = bytearray(path.read_bytes())
    data[segment.chunks[0].offset + 10] ^= 1
    engine.close()
    path.write_bytes(data)
    engine = ChunkEngine(str(tmp_path), scan_workers=0)
    with pytest.raises(EngineError):
        engine.verify_index("demo", deep=True)
    assert path.read_bytes() == data
    engine.close()


def test_reachable_engine_with_missing_segment_is_unhealthy(tmp_path):
    engine = make(tmp_path)
    engine.close()
    next(tmp_path.rglob("*.tgs")).unlink()
    engine = ChunkEngine(str(tmp_path), scan_workers=0)
    app = SimpleNamespace(engine=engine, config={"engine": "chunk"})
    health = check_engine(app, 1234)
    assert health["level"] == "fail" and health["reachable"]
    assert app.index_verification["failed"] == 1
    engine.close()


def test_deep_verification_reads_the_token_index(tmp_path):
    engine = make(tmp_path)
    segment = engine._folder("demo").live()[0]
    start, length = segment._placed()
    assert length > 0
    path = next(tmp_path.rglob("*.tgs"))
    engine.close()
    data = bytearray(path.read_bytes())
    data[start + length // 2] ^= 1
    path.write_bytes(data)
    engine = ChunkEngine(str(tmp_path), scan_workers=0)
    try:
        assert engine.verify_index("demo")["events"] == 1
        with pytest.raises(EngineError, match="token index"):
            engine.verify_index("demo", deep=True)
    finally:
        engine.close()


def test_deep_verification_compares_decoded_and_recorded_rows(tmp_path, monkeypatch):
    engine = make(tmp_path)
    try:
        original = engine.formats.decode

        def wrong_count(data):
            return SimpleNamespace(count=original(data).count + 1)

        monkeypatch.setattr(engine.formats, "decode", wrong_count)
        with pytest.raises(EngineError, match="row count"):
            engine.verify_index("demo", deep=True)
    finally:
        engine.close()


def test_verification_counts_a_publication_whose_receipt_is_missing(tmp_path, monkeypatch):
    """A segment whose receipt is gone cannot be told from one that a writer is
    still publishing. Verification counts it as unresolved, and the health check of
    the engine fails on that."""
    monkeypatch.setattr(store, "SEAL_SECONDS", 600)
    engine = ChunkEngine(str(tmp_path), scan_workers=0, background_maintenance=False)
    engine.create_index("demo")
    engine.ingest("demo", [{"_time": "2026-12-20T10:00:00Z", "_type": "custom:json", "n": 1}])
    assert engine.verify_index("demo")["unresolved"] == 0
    folder = engine._folder("demo")
    receipt, = folder.survey().receipts.values()
    (Path(folder.path) / receipt).unlink()
    engine.close()
    engine = ChunkEngine(str(tmp_path), scan_workers=0, background_maintenance=False)
    try:
        assert engine.verify_index("demo")["unresolved"] == 1
        app = SimpleNamespace(engine=engine, config={"engine": "chunk"})
        assert check_engine(app, 1234)["level"] == "fail"
        assert app.index_verification["unresolved"] == 1
    finally:
        engine.close()
