"""A published receipt that is not listed and is said, more than once, not to be there
must not make the server call an answer whole.

Every search of the server goes through `App.query`: a query, a count, a query job, a
download and a live tail. The engine has the cases (tests/engine/
test_engine_receipt_asked_repeatedly.py); here the same fault is under a server.
"""

import os
import sys

import pytest
from server_testlib import make_app

from trailgrep.api import ApiError
from trailgrep.auth import Principal
from trailgrep.health.checks import check_engine

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "engine"))
from test_engine_receipt_asked_repeatedly import (PLACES, hide, open_engine,  # noqa: E402
                                                  published_by_receipt)

ASKED = ("_index=t", "_index=t | stats count() as events")


def events_of(result):
    """How many events an answer stands for: the events of a query, the count of a
    count."""
    if result.events is not None:
        return len(result.events)
    (row,) = result.rows
    return row[result.columns.index("events")]


@PLACES
@pytest.mark.parametrize("allow", [False, True], ids=["refuse", "allow-partial"])
@pytest.mark.parametrize("text", ASKED, ids=["query", "count"])
@pytest.mark.parametrize("kind,value", [("times", 2), ("times", 3), ("times", 20),
                                        ("always", None)],
                         ids=["2-times", "3-times", "20-times", "always"])
def test_the_server_answers_with_every_event_or_says_that_it_cannot(
        tmp_path, monkeypatch, bucket, allow, text, kind, value):
    receipt, _segment = published_by_receipt(tmp_path, monkeypatch, bucket)
    engine = open_engine(tmp_path, bucket, "server")
    hidden = hide(monkeypatch, engine, receipt, kind, value)
    app = make_app(tmp_path, engine=engine, config={"search_allow_partial_results": allow})
    try:
        try:
            result = app.query(Principal.system(), text)
        except ApiError as refused:
            assert (refused.status, refused.code) == (503, "incomplete_index")
            assert not allow and (kind, value) not in (("times", 2), ("times", 3))
        else:
            if result.meta.get("partial"):
                assert allow and result.meta["unacknowledged"]
                assert (kind, value) not in (("times", 2), ("times", 3))
            else:
                assert events_of(result) == 2, result.meta
        assert hidden.listings and hidden.wrong
        level = check_engine(app, app.now())["level"]
        if kind == "always":
            assert level == "fail"
            assert app.index_verification["unresolved"] == 1
        elif value < 5:
            assert level != "fail"
            assert app.index_verification["unresolved"] == 0
    finally:
        app.close()


@PLACES
@pytest.mark.parametrize("text", ASKED, ids=["query", "count"])
def test_the_server_answers_whole_once_the_store_answers_as_it_is(
        tmp_path, monkeypatch, bucket, text):
    receipt, _segment = published_by_receipt(tmp_path, monkeypatch, bucket)
    engine = open_engine(tmp_path, bucket, "server")
    app = make_app(tmp_path, engine=engine)
    try:
        with monkeypatch.context() as fault:
            hide(fault, engine, receipt, "always")
            with pytest.raises(ApiError) as refused:
                app.query(Principal.system(), text)
            assert refused.value.code == "incomplete_index"
        result = app.query(Principal.system(), text)
        assert events_of(result) == 2 and not result.meta.get("partial")
        assert check_engine(app, app.now())["level"] != "fail"
    finally:
        app.close()
