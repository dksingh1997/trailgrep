"""A stream comparison with incomplete input must retry, preserving prior gaps."""

import pytest
from test_detect_faults import (END, MEAN, engine_with, key_event, mean_rule, reads, spec_rule,
                                started)

from trailgrep import searchguard
from trailgrep.detect.state import DetectState
from trailgrep.server.admission import SystemAdmission


@pytest.mark.parametrize("damage", [
    {"partial": True}, {"unacknowledged": True}, {"aggregations": {}},
    {"hits": {"total": {"value": 0, "relation": "gte"}}},
    {"hits": {"total": 1}},  # the claimed event is missing from the histogram
    {"aggregations": {"minutes": {"buckets": [{"key": 0}]}}},
])
def test_unknown_stream_coverage_is_reported_and_retried(monkeypatch, damage):
    engine = engine_with([])
    admission = SystemAdmission({})
    evaluator, matcher, _ = started(spec_rule(), engine, system_admission=admission)
    matcher.observe(key_event(60, _id="k1"), "test")
    real = engine.search
    calls = []

    def incomplete(*args, **kwargs):
        calls.append(searchguard.remaining())
        return dict(real(*args, **kwargs), **damage)

    monkeypatch.setattr(engine, "search", incomplete)
    evaluator.tick(END)
    assert calls and 0 < calls[0] <= 120
    assert "_stream_check" in evaluator.errors
    assert evaluator._fed_minute is None
    monkeypatch.setattr(engine, "search", real)
    evaluator.tick(END + 15)
    assert "_stream_check" not in evaluator.errors


def test_unacknowledged_result_without_partial_flag_retries_the_window(monkeypatch):
    state = DetectState()
    evaluator, _, _ = started(mean_rule(), reads(), state=state)
    execute = evaluator._execute

    def uncertain(*args, **kwargs):
        result = execute(*args, **kwargs)
        result.meta["unacknowledged"] = True
        result.meta["partial"] = False
        return result

    with monkeypatch.context() as patch:
        patch.setattr(evaluator, "_execute", uncertain)
        evaluator.tick(END)
        assert MEAN in evaluator.errors and state.last_slots()[MEAN] == END - 60
    evaluator.tick(END + 60)
    assert MEAN not in evaluator.errors and state.last_slots()[MEAN] == END + 60
