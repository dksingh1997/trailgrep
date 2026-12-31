"""Search nodes, and a published receipt that is not listed and is said, more than
once, not to be there.

The engine that plans a search takes the look at the index and hands the chunks of
its segments to the nodes. A segment the look leaves out is read by no node, so what
the planner says of its answer is all a caller is told (tests/engine/
test_engine_receipt_asked_repeatedly.py has the engine alone). The node here is a
real one, as in tests/cluster/test_cluster_search.py.
"""

import os
import sys

import pytest

from test_cluster_search import Running, planner_of
from trailgrep.engine import open_engine
from trailgrep.engine.chunk import store

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "engine"))
from test_engine_receipt_asked_repeatedly import hide  # noqa: E402

INDEX = "fan"
BATCH = 800
BODY = {"query": {"match_all": {}}, "size": 0, "track_total_hits": True,
        "aggs": {"batches": {"terms": {"field": "batch", "size": 5}}}}


def events(batch):
    return [{"_id": "%s%04d" % (batch, number), "_type": "custom:json", "batch": batch,
             "_time": "2026-12-20T%02d:%02d:%02dZ" % (9 + number % 3, number // 60 % 60,
                                                      number % 60)}
            for number in range(BATCH)]


@pytest.fixture
def cluster(tmp_path, monkeypatch):
    """`(planner, node, the name of the receipt)`: an index of two batches of several
    chunks each. A commit record names the first; the second is part of the index by
    its receipt."""
    monkeypatch.setattr(store, "SEAL_SECONDS", 86400.0)
    root = str(tmp_path / "chunks")
    alone = open_engine("chunk", root, scan_workers=0, search_nodes=(), chunk_rows=200)
    alone.create_index(INDEX)
    alone.ingest(INDEX, events("first"))
    alone.compact(INDEX)
    folder = os.path.join(root, "trailgrep-" + INDEX)
    before = set(os.listdir(folder))
    alone.ingest(INDEX, events("second"))
    receipt, = [name for name in set(os.listdir(folder)) - before
                if name.startswith("added.")]
    alone.close()
    node = Running(root)
    planner = planner_of(root, [node.url])
    yield planner, node, receipt
    planner.close()
    node.stop()


def counted(found):
    return dict((part["key"], part["doc_count"])
                for part in found["aggregations"]["batches"]["buckets"])


@pytest.mark.parametrize("kind,value", [("times", 2), ("times", 3), ("times", 4),
                                        ("times", 20), ("always", None)],
                         ids=["2-times", "3-times", "4-times", "20-times", "always"])
def test_a_search_over_nodes_has_the_segment_or_says_that_it_is_not_whole(
        cluster, monkeypatch, kind, value):
    planner, node, receipt = cluster
    before = node.chunks()
    hidden = hide(monkeypatch, planner, receipt, kind, value)
    found = planner.search([INDEX], BODY)
    assert hidden.listings and hidden.wrong
    assert node.chunks() > before, "the node read chunks of the search"
    total = found["hits"]["total"]
    if found.get("partial"):
        assert found["unacknowledged"] and total["relation"] == "gte"
        assert not (kind == "times" and value < 5), "the look is taken again"
    else:
        assert total == {"value": 2 * BATCH, "relation": "eq"}, total
        assert counted(found) == {"first": BATCH, "second": BATCH}
        assert kind != "always"


def test_a_search_over_nodes_is_whole_once_the_store_answers_as_it_is(cluster, monkeypatch):
    planner, _node, receipt = cluster
    with monkeypatch.context() as fault:
        hide(fault, planner, receipt, "always")
        assert planner.search([INDEX], BODY).get("partial")
    found = planner.search([INDEX], BODY)
    assert not found.get("partial")
    assert found["hits"]["total"] == {"value": 2 * BATCH, "relation": "eq"}
    assert counted(found) == {"first": BATCH, "second": BATCH}
