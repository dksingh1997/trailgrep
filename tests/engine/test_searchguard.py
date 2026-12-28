"""The query deadline bounds nested work and never spills into the next request."""

import math
import threading

import pytest

from trailgrep import searchguard


def test_nested_budgets_and_thread_isolation(monkeypatch):
    now = [1.0]
    monkeypatch.setattr(searchguard.time, "monotonic", lambda: now[0])
    answers = []
    with searchguard.budget(3):
        with searchguard.budget(8):
            assert searchguard.remaining() == 3
            assert searchguard.wait_time(None) == 3
            other = threading.Thread(target=lambda: answers.append(searchguard.remaining()))
            other.start()
            other.join()
            assert answers == [None]
        with pytest.raises(searchguard.SearchTimeout) as caught:
            with searchguard.budget(1):
                now[0] += 1
                searchguard.check()
        assert caught.value.status == 504
        assert searchguard.remaining() == 2
    assert searchguard.remaining() is None
    assert searchguard.wait_time(None) is None


def test_nested_cancellation_is_preserved_and_reset():
    cancelled = threading.Event()
    with pytest.raises(searchguard.SearchCancelled) as caught:
        with searchguard.budget(1, cancelled.is_set):
            with searchguard.budget(60, lambda: False):
                assert searchguard.wait_time(20) <= 0.25
                cancelled.set()
                searchguard.check()
    assert caught.value.status == 499
    searchguard.check()
    with pytest.raises(searchguard.SearchCancelled):
        with searchguard.budget(1, cancelled.is_set):
            pytest.fail("an already cancelled search must not start")
    searchguard.check()


@pytest.mark.parametrize("duration", [0, -1, math.inf, math.nan])
def test_unsafe_budget_refused(duration):
    with pytest.raises(ValueError):
        with searchguard.budget(duration):
            pytest.fail("invalid request budget")


def test_distinct_aggregation_documents_and_codes_are_charged_once():
    from array import array

    from trailgrep import searchlimits
    from trailgrep.engine.chunk.search import _Thin

    keys = [(None, None, (("key",),))]
    with searchlimits.budget(1500, 1):
        thin = _Thin({"by": {"terms": {"field": "eventName"}}})
        thin.absorb(keys, array("I", [0]).tobytes(), [(0, 0)], 0)
        for _ in range(20):
            thin.settle()
        thin.absorb(keys, array("I", [0]).tobytes(), [(0, 0)], 1)
        with pytest.raises(searchlimits.LimitExceeded, match="memory"):
            thin.absorb(keys, array("I", [0] * 100).tobytes(), [(0, 0)], 2)
        assert len(thin.codes) == 2
    with searchlimits.budget(4096, 1):
        thin = _Thin({"by": {"terms": {"field": "eventName"}}})
        with pytest.raises(searchlimits.LimitExceeded, match="memory"):
            thin.absorb([(None, None, (("x" * 4096,),))], b"", [], 0)
        assert thin.keys == []


@pytest.mark.parametrize("failure", [searchguard.SearchCancelled, searchguard.SearchTimeout])
def test_chunk_search_preserves_deadline_and_cancel_outcomes(tmp_path, monkeypatch, failure):
    from trailgrep.engine import open_engine
    from trailgrep.engine.chunk import search

    engine = open_engine("chunk", str(tmp_path), scan_workers=0, search_nodes=())

    def interrupt(*args):
        raise failure("query interrupted")

    monkeypatch.setattr(search, "run", interrupt)
    try:
        engine.create_index("timeouts")
        with pytest.raises(failure, match="query interrupted"):
            engine.search(["timeouts"], {"query": {"match_all": {}}, "size": 0})
    finally:
        engine.close()
