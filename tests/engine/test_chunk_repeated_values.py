"""A token may be reused within a chunk, but its row-level evidence cannot be lost."""
import pytest

from trailgrep.engine import open_engine
from trailgrep.engine.chunk import rows


def test_repeated_values_and_numeric_pairs_match_rebuilt_index(monkeypatch):
    monkeypatch.setattr(rows, "_SEEN_LIMIT", 3)
    seen, tokens = set(), set()
    values = ["10", "20", "10.20.30", "ip-001/002", "One Two", "33-" + "a" * 255 + "-77"]
    for texts in [values, list(reversed(values)), values[:2]]:
        assert not rows._add_all_tokens(texts, tokens, seen)
    assert tokens == rows.tokens_of(values)
    assert "30.001" not in tokens and "33.77" not in tokens
    assert "x" not in tokens
    assert len(seen) == 3
    assert not rows._add_all_tokens(["x"], tokens, seen)
    assert "x" in tokens


def test_short_ascii_only_and_per_row_unicode_folding():
    seen, tokens = set(), set()
    texts = ["123.45", "word", "A" * 201, "İSTANBUL", "ſearch"]
    for _ in range(3):
        copies = rows._add_all_tokens(texts, tokens, seen)
        assert copies == [rows.folded(text) for text in texts[-2:]]
    assert seen == {"123.45", "word"}
    assert tokens == rows.tokens_of(texts)


@pytest.mark.parametrize("reference", [True, False])
def test_word_hits_survive_chunk_and_segment_boundaries(tmp_path, reference):
    engine = open_engine("chunk", str(tmp_path), chunk_rows=3, scan_workers=0, reference=reference)
    try:
        engine.create_index("events")
        for batch in range(3):
            engine.ingest("events", [{"_time": "2026-12-20T00:00:00Z", "_id": str(i + 6 * batch),
                                      "message": "repeat", "other": "10.1.2.3"} for i in range(6)])
        for compact in (False, True):
            if compact:
                engine.compact("events")
            result = engine.search(["events"], {"query": {"term": {"_all": "repeat"}}, "size": 30})
            assert result["hits"]["total"]["value"] == 18
            assert len({r["_source"]["_id"] for r in result["hits"]["hits"]}) == 18
    finally:
        engine.close()
