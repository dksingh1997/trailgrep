"""The writer can skip LZMA2, or be told how readily to, without changing how an index
is read."""

import random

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


def varied(count=2000):
    """Events whose streams gain differently from LZMA2: one a fifth, one a quarter and
    one several times over deflate."""
    rng = random.Random(7)
    words = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel"]
    return [{"_time": "2026-12-20T12:%02d:%02dZ" % (n // 60 % 60, n % 60),
             "_id": "id-%06d" % n,
             "name": "event-%d" % (n % 7),
             "path": "/srv/%s/%s/%d" % (rng.choice(words), rng.choice(words),
                                        rng.randrange(400)),
             "note": " ".join(rng.choice(words) for _ in range(12)),
             "token": "%032x" % rng.getrandbits(128)}
            for n in range(count)]


def test_the_share_that_deflate_may_cost_is_a_setting(monkeypatch):
    data = varied()
    monkeypatch.delenv(store.COMPRESSION_VARIABLE, raising=False)
    monkeypatch.delenv(store.DEFLATE_WITHIN_VARIABLE, raising=False)
    default = store.Formats(use_native=False)
    assert default.deflate_within is None
    smallest = default.encode(data)
    assert smallest == codec.encode_chunk(data)
    sizes = []
    for percent in ("5", "20", "30", "700"):
        monkeypatch.setenv(store.DEFLATE_WITHIN_VARIABLE, " %s " % percent)
        writer = store.Formats(use_native=False)
        assert writer.deflate_within == float(percent) / 100
        blob = writer.encode(data)
        assert blob == codec.encode_chunk(data, deflate_within=float(percent) / 100)
        # Every reader reads it, whatever it is set to.
        assert default.decode(blob).rows() == data
        assert store.Formats().decode(blob).rows() == data
        # A small chunk is deflated lightly and never tries LZMA2: nothing to change.
        assert writer.encode(data[:50], "fast") == codec.encode_chunk(data[:50], "fast")
        sizes.append(len(blob))
    # Thirty percent is what the codec has; each larger share moves one more stream.
    assert codec._DEFLATE_WITHIN == 0.30 and sizes[2] == len(default.encode(data))
    assert sizes == sorted(sizes) and len(set(sizes)) == 4
    # A share that no stream is beyond leaves nothing to LZMA2.
    assert blob == codec.encode_chunk(data, deflate_only=True)


def test_no_share_takes_the_smaller_of_the_two(monkeypatch):
    data = varied()
    monkeypatch.delenv(store.COMPRESSION_VARIABLE, raising=False)
    monkeypatch.setenv(store.DEFLATE_WITHIN_VARIABLE, "0")
    writer = store.Formats(use_native=False)
    assert writer.deflate_within == 0.0
    blob = writer.encode(data)

    def smaller(raw, effort, quick):
        return codec._squeeze(raw, effort, quick, 0.0)

    assert blob == codec._write_two(codec._plan(data, "dense"), "dense", smaller)
    assert len(blob) <= len(codec.encode_chunk(data))
    assert writer.decode(blob).rows() == data


def test_deflate_only_does_not_ask_for_the_share(monkeypatch):
    data = varied(600)
    monkeypatch.setenv(store.COMPRESSION_VARIABLE, "deflate")
    monkeypatch.setenv(store.DEFLATE_WITHIN_VARIABLE, "0")
    writer = store.Formats(use_native=False)
    assert writer.encode(data) == codec.encode_chunk(data, deflate_only=True)


def test_the_reference_format_has_no_share(monkeypatch):
    data = varied(200)
    monkeypatch.delenv(store.COMPRESSION_VARIABLE, raising=False)
    monkeypatch.setenv(store.DEFLATE_WITHIN_VARIABLE, "30")
    writer = store.Formats(use_reference=True)
    assert writer.decode(writer.encode(data)).rows() == data


@pytest.mark.parametrize("text", ["-1", "1001", "nan", "inf", "five", "5%"])
def test_a_share_that_is_no_percentage_fails_clearly(monkeypatch, text):
    monkeypatch.setenv(store.DEFLATE_WITHIN_VARIABLE, text)
    with pytest.raises(EngineError, match=store.DEFLATE_WITHIN_VARIABLE):
        store.Formats()


def test_writers_with_other_shares_need_no_reader_setting(tmp_path, monkeypatch):
    monkeypatch.setattr("trailgrep.engine.chunk.maintain.SMALL_CHUNK", 100)
    monkeypatch.delenv(store.COMPRESSION_VARIABLE, raising=False)
    for step, percent in enumerate(("0", "60", "")):
        monkeypatch.setenv(store.DEFLATE_WITHIN_VARIABLE, percent)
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
