"""Deletion verification must not turn a busy or incomplete read into a write."""

import time
from types import SimpleNamespace

import pytest
from lifecycle_testlib import data
from test_lifecycle_deletions import ALICE, URL, delete

from trailgrep.api import ApiError
from trailgrep.lifecycle import deletions


def ask(api):
    return api("POST", URL, dict(ALICE, reason="Erasure request", confirm=10))


@pytest.mark.parametrize("status", [429, 504])
@pytest.mark.parametrize("position", [1, 2, 3])
def test_retry_only_the_affected_read(app, api, monkeypatch, status, position):
    calls, waits = [], []
    query = app.query

    def transient(*args, **kwargs):
        calls.append(args)
        if len(calls) == position:
            raise ApiError(status, "search_busy", "retry")
        return query(*args, **kwargs)

    monkeypatch.setattr(app, "query", transient)
    clock = SimpleNamespace(monotonic=time.monotonic, sleep=waits.append)
    monkeypatch.setattr(deletions, "time", clock)
    response = ask(api)
    assert response.status == 201, data(response)
    assert len(calls) == 4 and calls[position - 1] == calls[position]
    assert len(waits) == 1 and 0 < waits[0] <= 1
    assert len(app.engine.delete_tasks("main")) == 1


@pytest.mark.parametrize("status,times", [(429, 2), (504, 2), (403, 1), (499, 1)])
def test_persistent_failure_or_access_denial_never_deletes(app, api, monkeypatch, status, times):
    calls = []

    def fail(*args, **kwargs):
        calls.append(args)
        raise ApiError(status, "failed", "refused")

    monkeypatch.setattr(app, "query", fail)
    clock = SimpleNamespace(monotonic=time.monotonic, sleep=lambda _: None)
    monkeypatch.setattr(deletions, "time", clock)
    assert ask(api).status == status and len(calls) == times
    assert not app.engine.delete_tasks("main")


@pytest.mark.parametrize("position", [1, 2, 3])
@pytest.mark.parametrize("flag", ["partial", "unacknowledged", "approximate"])
def test_incomplete_visibility_checks_refuse_deletion(app, api, monkeypatch, position, flag):
    calls = []
    query = app.query

    def fail(*args, **kwargs):
        calls.append(args)
        result = query(*args, **kwargs)
        if len(calls) == position:
            result.meta[flag] = True
        return result

    monkeypatch.setattr(app, "query", fail)
    assert ask(api).status == 409
    assert not app.engine.delete_tasks("main")


@pytest.mark.parametrize("damage", [
    {"unacknowledged": True}, {"partial": True}, {"approximate": True}, {"hits": {}},
    {"hits": {"total": {"value": 0, "relation": "gte"}}},
])
def test_partial_raw_count_never_proves_no_matches(app, api, life, monkeypatch, damage):
    result = dict({"hits": {"total": 0}}, **damage)
    monkeypatch.setattr(app.engine, "search", lambda *args, **kwargs: result)
    assert not life.deletions._matches_nothing("user.name=nobody", ("other",))
    assert ask(api).status == 502
    assert not app.engine.delete_tasks("main")


def test_incomplete_zero_cannot_end_a_pending_deletion(app, api, life, monkeypatch):
    delete(api, ALICE)
    assert app.engine.mature() == 10
    with monkeypatch.context() as patch:
        patch.setattr(app.engine, "search", lambda *args, **kwargs: {
            "unacknowledged": True, "hits": {"total": {"value": 0, "relation": "eq"}}})
        assert life.deletions.tick() == {"applied": 0, "pending": 1, "requeued": 0}
        assert life.deletions.any_pending()
    assert life.deletions.tick()["applied"] == 1


@pytest.mark.parametrize("rows", [None, [], [[]], [[0], [0]], [[0, 1]], [5], ["7"],
                                  [{"n": 1}]])
@pytest.mark.parametrize("position", [1, 2])
def test_missing_or_ambiguous_count_never_authorizes_deletion(app, api, monkeypatch, rows, position):
    calls = []
    query = app.query

    def malformed(*args, **kwargs):
        calls.append(args)
        if len(calls) == position:
            return SimpleNamespace(meta={"exact": True}, rows=rows)
        return query(*args, **kwargs)

    monkeypatch.setattr(app, "query", malformed)
    response = ask(api)
    assert response.status == 409 and b"count_unavailable" in response.body
    assert len(calls) == position
    assert not app.engine.delete_tasks("main")
