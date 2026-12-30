"""A result that holds fewer rows than its query produced says so in the tool result.

`run_query` keeps at most `MAX_ROWS_PER_RESULT` table rows (and `STORE_ROWS` events) for
paging. A table with more rows than that used to come back as `rows_total: 5000` with
nothing about the rows beyond it, and the last page of `fetch_results` ended without a
word, so a caller took the kept rows for the whole table.
"""

import pytest

from trailgrep.mcp.results import MAX_ROWS_PER_RESULT
from trailgrep.mcp.server import McpServer
from trailgrep.mcp.testing import Client, make_app, system_request
from trailgrep.mcp.tools_search import STORE_ROWS

EXTRA = 200
USERS = MAX_ROWS_PER_RESULT + EXTRA

TABLE = "bulk=yes | stats count() by ecs.user.name"
SMALL_TABLE = "bulk=yes | stats count() by _type"


def _events(count):
    return [{"_time": "2026-12-24T09:%02d:%02d.000Z" % (n // 60 % 60, n % 60),
             "_type": "okta:system", "ecs": {"user": {"name": "user%05d" % n}},
             "bulk": "yes"} for n in range(count)]


@pytest.fixture(scope="module")
def client():
    app = make_app()
    app.engine.add("okta", _events(USERS))
    return Client(McpServer(app), system_request())


def ok(client, name, arguments):
    payload, failed = client.call(name, arguments)
    assert not failed, payload
    return payload


def run(client, query, **more):
    return ok(client, "run_query", dict({"query": query, "start": "-24h"}, **more))


def says_cut(payload, left_out):
    assert payload.get("complete") is False, payload.keys()
    assert payload.get("rows_left_out") == left_out
    assert isinstance(payload.get("note"), str) and payload["note"]
    return payload["note"]


@pytest.mark.parametrize("query", [TABLE, "bulk=yes | fields ecs.user.name"])
def test_a_table_larger_than_a_result_keeps_says_that_it_is_cut(client, query):
    payload = run(client, query)
    assert payload["kind"] == "table"
    assert payload["rows_total"] == MAX_ROWS_PER_RESULT
    note = says_cut(payload, EXTRA)
    assert "returned %d rows" % USERS in note
    assert "first %d" % MAX_ROWS_PER_RESULT in note
    assert "other %d" % EXTRA in note
    # ...and how to get the rest, which paging cannot do
    assert "fetch_results cannot read them" in note
    assert "head" in note and "narrow the range" in note
    # the rows shown here are still there to count
    assert len(payload["rows"]) == 20


def test_the_cut_is_still_said_when_the_rows_shown_fill_the_size_limit(client):
    payload = run(client, TABLE, max_rows=200)
    says_cut(payload, EXTRA)
    assert 0 < len(payload["rows"]) <= 200


def test_the_last_page_of_a_cut_table_does_not_end_in_silence(client):
    result_id = run(client, TABLE)["result_id"]
    page = ok(client, "fetch_results", {"result_id": result_id,
                                        "offset": MAX_ROWS_PER_RESULT - 10, "limit": 50})
    assert page["returned"] == 10 and "next_offset" not in page
    assert page["rows_total"] == MAX_ROWS_PER_RESULT
    note = says_cut(page, EXTRA)
    assert "returned %d rows" % USERS in note and "fetch_results cannot read them" in note


def test_every_page_of_a_cut_table_says_so(client):
    result_id = run(client, TABLE)["result_id"]
    first = ok(client, "fetch_results", {"result_id": result_id, "limit": 5})
    assert first["returned"] == 5 and first["next_offset"] == 5
    says_cut(first, EXTRA)
    picked = ok(client, "fetch_results", {"result_id": result_id, "limit": 5,
                                          "fields": ["ecs.user.name"],
                                          "filter_regex": "user0000"})
    says_cut(picked, EXTRA)


def test_a_cut_event_result_says_so_on_the_result_and_on_its_pages(client):
    payload = run(client, "bulk=yes")
    assert payload["kind"] == "events" and payload["rows_total"] == STORE_ROWS
    note = says_cut(payload, USERS - STORE_ROWS)
    assert note == ("%d events matched; the newest %d are kept for paging. Aggregate with "
                    "stats, or narrow the range, to see them all." % (USERS, STORE_ROWS))
    last = ok(client, "fetch_results", {"result_id": payload["result_id"],
                                        "offset": STORE_ROWS - 10, "limit": 50})
    assert last["returned"] == 10 and "next_offset" not in last
    assert says_cut(last, USERS - STORE_ROWS) == note


def test_a_whole_table_says_nothing_about_a_cut(client):
    payload = run(client, SMALL_TABLE)
    assert payload["kind"] == "table" and payload["rows_total"] == 1
    for key in ("complete", "rows_left_out", "note"):
        assert key not in payload
    page = ok(client, "fetch_results", {"result_id": payload["result_id"]})
    for key in ("complete", "rows_left_out", "note"):
        assert key not in page


def test_a_table_of_exactly_what_a_result_keeps_is_whole():
    app = make_app()
    app.engine.add("okta", _events(MAX_ROWS_PER_RESULT))
    whole = Client(McpServer(app), system_request())
    payload = run(whole, TABLE)
    assert payload["rows_total"] == MAX_ROWS_PER_RESULT
    assert "complete" not in payload and "rows_left_out" not in payload
    last = ok(whole, "fetch_results", {"result_id": payload["result_id"],
                                       "offset": MAX_ROWS_PER_RESULT - 10})
    assert last["returned"] == 10 and "complete" not in last


def test_events_that_the_query_itself_limits_are_not_called_cut(client):
    payload = run(client, "bulk=yes | head 5")
    assert payload["rows_total"] == 5
    assert "complete" not in payload and "rows_left_out" not in payload
    page = ok(client, "fetch_results", {"result_id": payload["result_id"]})
    assert page["returned"] == 5 and "complete" not in page
