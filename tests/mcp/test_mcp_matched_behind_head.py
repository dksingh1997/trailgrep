"""`matched` of `run_query` behind a `head`.

3,000 events match `msg=*world*`, a filter that is checked event by event. `| head 5`
has its five and the read stops. The server's answer is whole (`more` false), so the
tool gave `matched: 5` with nothing beside it, the way it gives a total. The server now
gives no `matched` for such a read (`at_least` instead). A tool result keeps its own
shape for a lower bound: the number in `matched`, with `matched_exact: false`.
"""

import time

import pytest

from trailgrep.engine.fake import FakeEngine
from trailgrep.mcp.server import McpServer
from trailgrep.mcp.testing import NOW, Client, ScopedApp, agent_request, system_request
from trailgrep.mcp.tools_partial import counted

EVENTS = 3000
ROWS = 5            # what `head 5` takes
ROW_CHECKED = "_index=idx msg=*world*"
MASKED = {"name": "limited-analyst", "indexes": ["idx"],
          "permissions": ["agents:use", "query:run", "indexes:read"],
          "masked_fields": ["requestParameters.password"]}


def event(number):
    """Event `number`: 0 is the newest, one every 20 seconds going back."""
    return {"_time": time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(NOW - 1 - number * 20)),
            "_id": "%016x" % (number + 1), "_type": "t%02d" % (number % 3),
            "eventName": "Action%d" % (number % 7), "msg": "hello world %d" % number,
            "requestParameters": {"password": "pw-not-real-%d" % number}}


@pytest.fixture(scope="module")
def app():
    engine = FakeEngine()
    engine.add("idx", [event(number) for number in range(EVENTS)])
    return ScopedApp(engine=engine)


@pytest.fixture(scope="module")
def client(app):
    return Client(McpServer(app), system_request())


def run(client, query, **more):
    payload, failed = client.call("run_query", dict({"query": query, "start": "-30d"}, **more))
    assert not failed, payload
    return payload


@pytest.mark.parametrize("stages, kind, rows", [
    ("| head 5", "events", ROWS),
    ("| eval x = 1 | head 5", "events", ROWS),
    ("| head 5 | stats count() as events", "table", 1),
])
def test_the_rows_of_a_head_are_not_given_as_the_events_that_match(client, stages, kind, rows):
    payload = run(client, "%s %s" % (ROW_CHECKED, stages))
    assert payload["kind"] == kind and payload["rows_total"] == rows
    assert payload["matched"] == ROWS and payload["matched_exact"] is False
    # The result is whole: nothing is said about rows that are left out.
    for key in ("complete", "rows_left_out", "partial"):
        assert key not in payload, key


def test_the_same_holds_for_a_query_the_server_runs_in_memory(app):
    """A role masks a field and the query has a free-text term: the server reads the
    events itself, and stops when `head` has its rows."""
    client = Client(McpServer(app), agent_request(app, role=MASKED))
    payload = run(client, "hello | head %d" % ROWS)
    assert payload["rows_total"] == ROWS and payload["matched_exact"] is False
    assert ROWS <= payload["matched"] < EVENTS
    assert "complete" not in payload


def test_the_audit_entry_of_the_call_holds_what_the_server_said(app, client):
    run(client, "%s | head %d" % (ROW_CHECKED, ROWS))
    entry = app.audit_log[-1]
    assert entry["action"] == "mcp.tool.run_query"
    query, = entry["detail"]["queries"]
    assert query["matched"] is None and query["at_least"] == ROWS

    run(client, "_index=idx | head %d" % ROWS)
    query, = app.audit_log[-1]["detail"]["queries"]
    assert query["matched"] == EVENTS and "at_least" not in query


@pytest.mark.parametrize("query, matched", [
    ("_index=idx | head 5", EVENTS),                        # the index counts the filter
    ("_index=idx eventName=Action0 | head 5", len(range(0, EVENTS, 7))),
    (ROW_CHECKED + " | sort _time | head 5", EVENTS),       # a sort reads every event
    (ROW_CHECKED + " | stats count() as events", EVENTS),
])
def test_a_total_is_given_as_a_total(client, query, matched):
    payload = run(client, query)
    assert payload["matched"] == matched and "matched_exact" not in payload


def test_what_counts_as_counted():
    assert counted({"matched": 7, "more": False, "exact": False}) is True      # read to the end
    assert counted({"matched": None, "at_least": 5, "more": False, "exact": False}) is False
    assert counted({"matched": None, "at_least": 0, "more": False, "exact": True}) is False
    assert counted({"matched": 7, "more": True, "exact": False}) is False
    assert counted({"matched": 7, "partial": True}) is False
