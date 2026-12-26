"""The writer can skip LZMA2 without changing how an index is read."""

import pytest

from trailgrep.engine import EngineError, open_engine
from trailgrep.engine.chunk import codec, store


def events(prefix):
    return [{"_time": "2026-12-20T12:00:00Z", "_id": "%s-%d" % (prefix, n),
             "name": "event-%d" % (n % 7), "data": "example/repeated/%d" % n}
            for n in range(500)]


@pytest.mark.parametrize("effort", ["dense", "fast"])
def test_deflate_retains_the_plan_and_skips_lzma(monkeypatch, effort):
    data = events("one")
    monkeypatch.delenv(store.COMPRESSION_VARIABLE, raising=False)
    default = store.Formats(use_native=False)
    assert default.compression == "auto"
    assert default.encode(data, effort) == codec.encode_chunk(data, effort)
    monkeypatch.setenv(store.COMPRESSION_VARIABLE, " Deflate ")
    writer = store.Formats(use_native=False)
    assert writer.compression == "deflate"

    def unexpected(*args):
        pytest.fail("DEFLATE-only compression attempted LZMA2")

    monkeypatch.setattr(codec, "_lzma_stream", unexpected)
    blob = writer.encode(data, effort)

    def force_deflate(raw, effort, quick):
        return codec._squeeze(raw, effort, True)

    assert blob == codec._write_two(codec._plan(data, effort), effort, force_deflate)
    assert default.decode(blob).rows() == data


def test_interleaved_writers_need_no_reader_setting(tmp_path, monkeypatch):
    monkeypatch.setattr("trailgrep.engine.chunk.maintain.SMALL_CHUNK", 100)
    for step, mode in enumerate(("auto", "deflate", "auto")):
        monkeypatch.setenv(store.COMPRESSION_VARIABLE, mode)
        db = open_engine("chunk", str(tmp_path), chunk_rows=500, scan_workers=0)
        try:
            if step == 0:
                db.create_index("events")
                db.ingest("events", events("one"))
            elif step == 1:
                db.ingest("events", events("two"))
                db.compact("events")
            else:
                result = db.search(["events"], {"size": 1000, "track_total_hits": True})
                assert result["hits"]["total"] == {"relation": "eq", "value": 1000}
                assert {h["_source"]["_id"] for h in result["hits"]["hits"]} == {
                    e["_id"] for e in events("one") + events("two")}
        finally:
            db.close()


def test_unknown_compression_fails_clearly(monkeypatch):
    monkeypatch.setenv(store.COMPRESSION_VARIABLE, "unknown")
    with pytest.raises(EngineError, match=store.COMPRESSION_VARIABLE):
        store.Formats()
