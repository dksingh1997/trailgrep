"""`matched` behind a `head` when the chunks are read on search nodes.

The nodes read chunks; the query runs where the search was asked, and it is there that
a `head` stops the read. So the count of a query is the same with nodes as without:
the engine's own count where it counts the filter, and no `matched` (`at_least`
instead) where the filter is checked row by row and `head` had its rows first.

The nodes are real ones, as in `test_cluster_search`.
"""

import importlib

import pytest

from trailgrep.engine import open_engine
from trailgrep.engine.fake import FakeEngine
from trailgrep.query import parse
from trailgrep.store import timestamp

from test_cluster_search import Running, planner_of

execute = importlib.import_module("trailgrep.query.execute").execute

INDEX = "msgs"
NOW = 1797854400         # 2026-12-21T12:00:00Z
START = NOW - 7200
EVENTS = 3000            # all match the filters below
PART = 800               # events in one segment
ROWS = 5                 # what `head 5` takes
ROW_CHECKED = "_index=msgs msg=*ell*"       # more distinct values than a filter is expanded into
COUNTED = "_index=msgs _type=t"             # the engine counts it


def events():
    return [{"_time": timestamp(NOW - 1 - number)[:19] + "Z", "_id": "e%05d" % number,
             "_type": "t", "msg": "hello world %d" % number, "n": number}
            for number in range(EVENTS)]


@pytest.fixture(scope="module")
def engines(tmp_path_factory):
    """(one process, a planner with two search nodes, the in-memory engine)."""
    root = str(tmp_path_factory.mktemp("chunks"))
    alone = open_engine("chunk", root, scan_workers=0, search_nodes=(), chunk_rows=200)
    alone.create_index(INDEX)
    fake = FakeEngine()
    fake.create_index(INDEX)
    rows = events()
    for start in range(0, len(rows), PART):
        alone.ingest(INDEX, rows[start:start + PART])
        fake.ingest(INDEX, rows[start:start + PART])
    nodes = [Running(root, workers=0), Running(root, workers=2)]
    planner = planner_of(root, [node.url for node in nodes])
    yield alone, planner, fake, nodes
    planner.close()
    for node in nodes:
        node.stop()


def said(engine, text, limit=100):
    result = execute(parse(text), engine, START, NOW, limit=limit)
    meta = result.meta
    rows = result.rows if result.rows is not None else [event["_id"] for event in result.events]
    return rows, (meta["matched"], meta.get("at_least"), meta["more"], meta["exact"],
                  meta["partial"])


@pytest.mark.parametrize("stages, rows", [
    ("| head 5", ["e%05d" % number for number in range(ROWS)]),
    ("| eval x = 1 | head 5", ["e%05d" % number for number in range(ROWS)]),
    ("| head 5 | stats count() as events", [[ROWS]]),
])
def test_a_head_that_stopped_the_read_gives_no_total_with_nodes_either(engines, stages, rows):
    alone, planner, fake, nodes = engines
    before = sum(node.chunks() for node in nodes)
    text = "%s %s" % (ROW_CHECKED, stages)
    want = (rows, (None, ROWS, False, False, False))
    assert said(planner, text) == want
    assert said(alone, text) == want and said(fake, text) == want
    assert sum(node.chunks() for node in nodes) > before, "the nodes read the chunks"


@pytest.mark.parametrize("text, count", [
    (COUNTED + " | head 5", (EVENTS, None, False, True, False)),             # the engine's count
    (COUNTED + " | eval x = 1 | head 5", (EVENTS, None, False, True, False)),
    (ROW_CHECKED + " | sort n | head 5", (EVENTS, None, False, False, False)),   # read to the end
    (ROW_CHECKED + " | stats count() as events", (EVENTS, None, False, False, False)),
])
def test_a_total_is_the_same_with_nodes(engines, text, count):
    alone, planner, fake, _ = engines
    rows, found = said(planner, text)
    assert found == count
    assert said(alone, text) == (rows, count) and said(fake, text) == (rows, count)


def test_a_limit_that_cut_the_read_keeps_its_number_and_says_more_with_nodes(engines):
    alone, planner, fake, _ = engines
    for engine in (planner, alone, fake):
        rows, found = said(engine, ROW_CHECKED, limit=ROWS)
        assert len(rows) == ROWS and found == (ROWS, None, True, False, False)
