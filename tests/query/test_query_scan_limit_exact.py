"""A read that ends exactly at the scan limit read everything: it is not partial.

`max_scan` is the most hits one search reads from the engine. A search whose hits were
exactly that many read every one of them and was still called partial, with a note that
it had read "the newest 40 of 40 matching events" and that the result covered those only.
One hit more than the limit is the first that is left unread, and only then is the
answer partial."""

import importlib

import pytest

from trailgrep.engine.fake import FakeEngine
from trailgrep.query import ast

from test_query_enginefilter import make_corpus

execute = importlib.import_module("trailgrep.query.execute").execute

T, V, Q = ast.Term, ast.Value, ast.Query
EVENTS = 40
#: More than any read here: the scan limit plays no part.
NO_LIMIT = 10 ** 6
#: A filter the engine cannot answer exactly: every hit is checked row by row.
CHECKED = T("userIdentity.*", ":", V("alice"))
#: A table made from the events read, not by the engine.
MODE = (ast.Stats((ast.Agg("mode", "eventName", None, "names"),)),)
SHAPES = {
    "events": (ast.MatchAll(), ()),
    "checked events": (CHECKED, ()),
    "table": (ast.MatchAll(), MODE),
    "checked table": (CHECKED, MODE),
}


class Uncounted(FakeEngine):
    """An engine that gives a lower bound for its count of hits, not the count."""

    def search(self, *args, **kwargs):
        response = super().search(*args, **kwargs)
        total = (response.get("hits") or {}).get("total")
        if isinstance(total, dict):
            total["relation"] = "gte"
        return response


@pytest.fixture(scope="module")
def engine():
    engine = FakeEngine()
    engine.add("main", make_corpus(EVENTS))
    return engine


def run(engine, shape, max_scan):
    node, stages = SHAPES[shape]
    return execute(Q(node, stages), engine, None, None, limit=10000, max_scan=max_scan)


def answer(result):
    return result.events if result.rows is None else result.rows


def capped(result):
    return [note for note in result.meta["notes"] if "scan limit" in note]


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_a_read_of_exactly_the_scan_limit_is_whole(engine, shape):
    whole = run(engine, shape, NO_LIMIT)
    hits = whole.meta["scanned"]
    assert hits > 1 and whole.meta["partial"] is False and not capped(whole), shape

    exactly = run(engine, shape, hits)
    assert exactly.meta["scanned"] == hits
    assert exactly.meta["partial"] is False and exactly.meta["more"] is False, exactly.meta["notes"]
    assert exactly.meta["notes"] == whole.meta["notes"]
    assert exactly.meta["exact"] is whole.meta["exact"]
    assert exactly.meta["matched"] == whole.meta["matched"]
    assert answer(exactly) == answer(whole)


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_one_hit_more_than_the_scan_limit_is_partial(engine, shape):
    hits = run(engine, shape, NO_LIMIT).meta["scanned"]
    short = run(engine, shape, hits - 1)
    assert short.meta["scanned"] == hits - 1
    assert short.meta["partial"] is True and short.meta["more"] is True
    assert short.meta["exact"] is False
    assert len(capped(short)) == 1, short.meta["notes"]


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_a_scan_limit_above_the_hits_plays_no_part(engine, shape):
    whole = run(engine, shape, NO_LIMIT)
    above = run(engine, shape, whole.meta["scanned"] + 1)
    assert above.meta["partial"] is False and above.meta["more"] is False
    assert above.meta["notes"] == whole.meta["notes"] and answer(above) == answer(whole)


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_an_engine_that_does_not_count_cannot_say_the_read_is_whole(shape):
    """Without the engine's count nobody knows whether a hit follows the last one read:
    the read stopped at its limit and says so."""
    engine = Uncounted()
    engine.add("main", make_corpus(EVENTS))
    hits = run(engine, shape, NO_LIMIT).meta["scanned"]
    exactly = run(engine, shape, hits)
    assert exactly.meta["partial"] is True and exactly.meta["more"] is True
    assert len(capped(exactly)) == 1, exactly.meta["notes"]
