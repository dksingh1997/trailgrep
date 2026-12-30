"""The backtest routes read a window past one read to its end.

`POST /v1/rules/{id}/backtest` and `POST /v1/rules/backtest` search as the caller, and
the server returns at most `query_max_limit` events for one query. A rule that is run
through the engine at every evaluation time reads a window on that holds more, when its
search takes the place to read on from (`after`). The searches of the two routes took
none: such a window was evaluated on its newest events and the answer said `partial`,
although `App.query` can read on and every event could be read.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import T0, arn  # noqa: E402
from test_detect_backtest_reads_on import (END, LIMIT, READ, RULE, SIZES, UNREAD,  # noqa: E402
                                           check, counts, env, reads, rule_doc)

from trailgrep.detect.alerting import iso  # noqa: E402

__all__ = ["env"]

ONE = "/v1/rules/%s/backtest" % RULE
MANY = "/v1/rules/backtest"
RANGE = {"start": iso(T0), "end": iso(END)}


class Queries(object):
    """The app's search, returning at most `READ` events for one query, as `App.query`
    does for a caller (`query_max_limit`). Without `says` its results carry no word on
    whether events remain and no count of the matching ones."""

    def __init__(self, app, says=True):
        self.calls = []
        self._says = says
        self._real = app.query
        app.query = self

    def __call__(self, request, text, start=None, end=None, limit=100, **options):
        result = self._real(request, text, start, end, limit=min(limit, READ), **options)
        if not self._says:
            result.meta.pop("more", None)
            result.meta.pop("matched", None)
        self.calls.append({"on": options.get("after") is not None,
                           "events": 0 if result.is_table else len(result.records())})
        return result

    @property
    def returned(self):
        return sum(call["events"] for call in self.calls)


def test_the_backtest_route_reads_a_window_past_one_read_to_its_end(env):
    """One read and one event more. It was `partial`, and bob's read was missing."""
    env.app.engine.add("main", reads(READ + 1))
    queries = Queries(env.app)
    found = env.ok("POST", ONE, RANGE)
    assert counts(found) == {arn("alice"): READ, arn("bob"): 1}
    assert found["would_raise"] == 2 and found["mode"] == "query"
    assert found["partial"] is False and found["lower_bound"] is False
    assert found["notes"] == [] and all(day["partial"] is False for day in found["by_day"])
    assert [(call["on"], call["events"]) for call in queries.calls] == [
        (False, 0), (False, READ), (True, 1)]


@pytest.mark.parametrize("count", SIZES)
def test_every_size_of_window_through_the_backtest_route(env, count):
    env.app.engine.add("main", reads(count))
    queries = Queries(env.app)
    found = env.ok("POST", ONE, RANGE)
    check(found, queries, count)
    assert queries.returned == min(count, LIMIT)
    assert found["would_raise"] == len(counts(found))
    assert any(UNREAD in note for note in found["notes"]) is (count > LIMIT)


@pytest.mark.parametrize("count", SIZES)
def test_every_size_of_window_through_the_route_with_a_search_that_does_not_say(env, count):
    env.app.engine.add("main", reads(count))
    queries = Queries(env.app, says=False)
    check(env.ok("POST", ONE, RANGE), queries, count)
    assert queries.returned == min(count, LIMIT + 1)


def test_the_route_reads_an_unsaved_edit_of_the_rule_on_as_well(env):
    env.app.engine.add("main", reads(LIMIT))
    Queries(env.app)
    found = env.ok("POST", ONE, dict(RANGE, rule=rule_doc(severity="high", sinks=[])))
    assert counts(found) == {arn("alice"): LIMIT - 1, arn("bob"): 1}
    assert found["partial"] is False


@pytest.mark.parametrize("count, raised", [
    pytest.param(READ + 1, 2, id="one read and one event"),
    pytest.param(LIMIT, 2, id="exactly the limit"),
    pytest.param(LIMIT + 1, 1, id="one over the limit")])
def test_the_check_of_many_rules_reads_a_window_past_one_read(env, count, raised):
    env.app.engine.add("main", reads(count))
    queries = Queries(env.app)
    found = env.ok("POST", MANY, dict(RANGE, rule_ids=[RULE]))
    assert found["state"] == "done" and [row["rule_id"] for row in found["rules"]] == [RULE]
    row = found["rules"][0]
    assert not row["error"] and row["mode"] == "query"
    assert row["would_raise"] == raised and row["partial"] is (count > LIMIT)
    assert found["summary"]["rules_partial"] == (1 if count > LIMIT else 0)
    assert queries.returned == min(count, LIMIT)



class Server(object):
    """`trailgrep.server.App` over the fake engine, asked as an API key. For a caller
    that is not the system the server returns at most `query_max_limit` events for one
    query: here `READ`."""

    def __init__(self, tmp_path, events):
        there = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "cli")
        if there not in sys.path:
            sys.path.append(there)
        from cli_testlib import SECRET_KEY

        from trailgrep.engine.fake import FakeEngine
        from trailgrep.server import App
        engine = FakeEngine()
        engine.add("main", events)
        self.app = App({"data_dir": str(tmp_path / "data"), "query_max_limit": READ},
                       engine=engine, clock=lambda: END + 60, log=lambda line: None,
                       auth_overrides={"password_iterations": 1000},
                       env={"TRAILGREP_SECRET_KEY": SECRET_KEY})
        user = self.app.auth.create_user("rule-bot", roles=["admin"], type="service")
        self.key, _ = self.app.auth.keys.create(user.id, "test key", roles=["admin"])

    def ok(self, method, path, body, status=200):
        from trailgrep.api import Request
        answer = self.app.handle(Request.build(method, path, json_body=body,
                                               headers={"authorization": "Bearer " + self.key}))
        assert answer.status == status, answer.json_body()
        return answer.json_body()


@pytest.mark.parametrize("count", [
    pytest.param(READ, id="exactly one read"),
    pytest.param(READ + 1, id="one read and one event"),
    pytest.param(3 * READ + 2, id="three reads and two events")])
def test_the_real_server_reads_a_window_on_for_a_caller_it_limits(tmp_path, count):
    """It was: the newest `READ` events of the window, `partial`, and the note that an
    evaluation could not read every matching event."""
    server = Server(tmp_path, reads(count))
    try:
        server.ok("POST", "/v1/rules", rule_doc(sinks=[]), status=201)
        found = server.ok("POST", ONE, RANGE)
        assert found["mode"] == "query"
        assert counts(found) == {arn("alice"): count - 1, arn("bob"): 1}
        assert found["would_raise"] == 2 and found["partial"] is False
        assert found["notes"] == [] and found["warnings"] == []
        many = server.ok("POST", MANY, dict(RANGE, rule_ids=[RULE], wait_seconds=30))
        assert many["state"] == "done" and many["summary"]["rules_partial"] == 0
        assert many["rules"][0]["would_raise"] == 2 and not many["rules"][0]["partial"]
    finally:
        server.app.close()
