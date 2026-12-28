from types import SimpleNamespace

import pytest

from trailgrep.engine import EngineError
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
