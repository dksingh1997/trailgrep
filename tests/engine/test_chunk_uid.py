"""Permanent event numbers across independent writers and segment rewrites."""

import os
import sys

import pytest

from trailgrep.engine.chunk import maintain

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_chunk_faults import Place, event  # noqa: E402


@pytest.fixture(params=["folder", "bucket"])
def place(tmp_path, request):
    return Place(tmp_path, request.param)


@pytest.mark.parametrize("order", ["asc", "desc"])
def test_repeated_chunk_numbers_do_not_lose_a_page_across_a_merge(place, monkeypatch, order):
    """Two writers use the same clock and random draw, including for two chunks
    of their own. An event's cursor must survive both a merge and a deletion."""
    first = place.open(chunk_rows=2)
    first.create_index("t")
    with monkeypatch.context() as patch:
        patch.setattr(maintain, "new_chunk_uid", lambda: 12345)
        first.ingest("t", [event(n) for n in range(4)])
        place.open(chunk_rows=2).ingest("t", [event(n) for n in range(4, 8)])

    reader = place.open()
    body = {"size": 8, "query": {"match_all": {}},
            "sort": [{"_time": order}, {"_shard_doc": order}]}
    before = reader.search(["t"], body)["hits"]["hits"]
    assert sorted(hit["_source"]["n"] for hit in before) == list(range(8))
    assert len({hit["sort"][1] for hit in before}) == 8
    page = dict(body, size=1, track_total_hits=False)
    for position, expected in enumerate(before):
        assert reader.search(["t"], page)["hits"]["hits"] == [expected]
        page["search_after"] = expected["sort"]
        if position == 0:
            assert first.compact("t") >= 1
        if position == 1:
            first.delete_matching("t", '_id:"%s"' % before[0]["_source"]["_id"])
    assert reader.search(["t"], page)["hits"]["hits"] == []


def test_old_and_new_chunk_numbers_keep_their_cursors(place, monkeypatch):
    writer = place.open()
    writer.create_index("t")
    with monkeypatch.context() as patch:
        patch.setattr(maintain, "identify_chunks", lambda segment_id, chunks: None)
        patch.setattr(maintain, "new_chunk_uid", lambda: (1 << 112) - 1)
        writer.ingest("t", [event(1)])
    body = {"size": 1, "sort": [{"_time": "asc"}, {"_shard_doc": "asc"}]}
    old = writer.search(["t"], body)["hits"]["hits"][0]
    with monkeypatch.context() as patch:
        patch.setattr(maintain, "new_chunk_uid", lambda: 0)
        writer.ingest("t", [event(2)])
    assert writer.compact("t") >= 1
    reader = place.open()
    assert reader.search(["t"], body)["hits"]["hits"] == [old]
    page = reader.search(["t"], dict(body, search_after=old["sort"]))["hits"]["hits"]
    assert [hit["_source"]["n"] for hit in page] == [2]
