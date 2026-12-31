"""A result an agent pages through is read again only under the data scope it was read
under.

`run_query` and `entity_timeline` keep the rows they read for half an hour and
`fetch_results` pages them. The rows were read under the data scope the key had at that
moment. A role can change in that half hour: an index is taken away, a filter is added,
a field is hidden. A new query follows at once. The kept rows were read before, and the
cache only checked whose they were: they stayed readable until they expired.
"""

import json

import pytest
from test_mcp_server_app import build, call, key_for

from trailgrep.api import Request
from trailgrep.mcp.results import ResultCache
from trailgrep.mcp.server import McpServer
from trailgrep.mcp.testing import Client, agent_request, make_app, system_request

PERMISSIONS = ["agents:use", "query:run", "indexes:read"]
ROLE = "hr-agent"
SECRETS = ("payroll", "salary", "carol", "100000")


@pytest.fixture()
def app(tmp_path):
    """The real server, where every request reads the key's rights from the store."""
    made = build(tmp_path)
    made.store.create("roles", {"name": ROLE, "permissions": PERMISSIONS,
                                "indexes": ["cloudtrail", "hr"]})
    return made


@pytest.fixture()
def key(app):
    return key_for(app, [ROLE], "hr-bot")


def kept(app, key, query="_index=hr"):
    """Run a query and page its result once; return the result's id."""
    made, failed = call(app, key, "run_query", {"query": query})
    assert failed is False, made
    page, failed = call(app, key, "fetch_results", {"result_id": made["result_id"]})
    assert failed is False, page
    assert any(value in json.dumps(page) for value in SECRETS)
    return made["result_id"]


def gone(app, key, result_id):
    """The result is not there for this caller, and the answer shows nothing of it."""
    out, failed = call(app, key, "fetch_results", {"result_id": result_id})
    assert failed is True, out
    assert out["code"] == "unknown_result" and "run_query again" in out["hint"]
    assert not any(value in json.dumps(out) for value in SECRETS)
    return True


def test_a_result_is_not_paged_after_its_index_was_taken_away(app, key):
    result_id = kept(app, key)
    app.store.patch("roles", ROLE, {"indexes": ["cloudtrail"]})
    refused, failed = call(app, key, "run_query", {"query": "_index=hr"})
    assert failed is True and refused["code"] == "forbidden"
    assert gone(app, key, result_id)
    # Gone for good: giving the index back does not bring the rows back.
    app.store.patch("roles", ROLE, {"indexes": ["cloudtrail", "hr"]})
    assert gone(app, key, result_id)
    # Running the query again is what works.
    assert kept(app, key) != result_id


def test_a_result_is_not_paged_after_a_field_was_hidden(app, key):
    result_id = kept(app, key)
    app.store.patch("roles", ROLE, {"masked_fields": ["salary"]})
    assert gone(app, key, result_id)
    again, failed = call(app, key, "run_query", {"query": "_index=hr"})
    assert failed is False and "100000" not in json.dumps(again)


def test_a_result_is_not_paged_after_a_filter_was_put_on_the_role(app, key):
    result_id = kept(app, key)
    app.store.patch("roles", ROLE, {"restriction_filter": "ecs.user.name=alice"})
    assert gone(app, key, result_id)
    again, failed = call(app, key, "run_query", {"query": "_index=hr"})
    assert failed is False and again["rows_total"] == 0


def test_a_table_is_not_paged_either(app, key):
    result_id = kept(app, key, "_index=hr | stats count() as n by employee")
    app.store.patch("roles", ROLE, {"indexes": ["cloudtrail"]})
    assert gone(app, key, result_id)


def test_a_change_that_leaves_the_scope_as_it_was_keeps_the_result(app, key):
    result_id = kept(app, key)
    # A permission that opens no index, and somebody else's role.
    app.store.patch("roles", ROLE, {"permissions": PERMISSIONS + ["dashboards:read"]})
    app.store.create("roles", {"name": "other", "permissions": PERMISSIONS, "indexes": ["okta"]})
    page, failed = call(app, key, "fetch_results", {"result_id": result_id})
    assert failed is False and "carol" in json.dumps(page)
    # A permission that opens a built-in index is a change of the scope.
    app.store.patch("roles", ROLE, {"permissions": PERMISSIONS + ["audit:read"]})
    assert gone(app, key, result_id)


def test_the_events_of_an_entity_are_not_paged_under_another_scope():
    """The second tool that keeps rows, on the app the tool tests use: one request stands
    for the calls made under the first scope and a new one for those after the change."""
    app = make_app()
    server = McpServer(app)
    before = agent_request(app, role={"name": ROLE, "permissions": PERMISSIONS,
                                      "indexes": ["cloudtrail", "hr"]})
    made, failed = Client(server, before).call("entity_timeline", {"entity": "user:carol"})
    assert failed is False and len(made["events"]) == 2
    page, failed = Client(server, before).call("fetch_results", {"result_id": made["result_id"]})
    assert failed is False and "carol" in json.dumps(page)
    app.store.patch("roles", ROLE, {"indexes": ["cloudtrail"]})
    after = Request.build("POST", "/mcp", principal=before.principal,
                          access=app.access.context(before.principal))
    out, failed = Client(server, after).call("fetch_results", {"result_id": made["result_id"]})
    assert failed is True and out["code"] == "unknown_result"
    assert not any(value in json.dumps(out) for value in SECRETS)
    # The rows went with that read: the first request does not find them again.
    out, failed = Client(server, before).call("fetch_results", {"result_id": made["result_id"]})
    assert failed is True and out["code"] == "unknown_result"
    assert len(server.cache) == 0


def test_a_caller_without_a_data_scope_reads_its_own_results_as_before():
    """The system principal has no scope to compare: its results stay its own."""
    app = make_app()
    server = McpServer(app)
    made, failed = Client(server, system_request()).call("run_query", {"query": "_index=hr"})
    assert failed is False
    page, failed = Client(server, system_request()).call(
        "fetch_results", {"result_id": made["result_id"]})
    assert failed is False and "carol" in json.dumps(page)
    # And a key with a scope does not read them.
    limited = Client(server, agent_request(app, role={
        "name": ROLE, "permissions": PERMISSIONS, "indexes": ["cloudtrail", "hr"]}))
    out, failed = limited.call("fetch_results", {"result_id": made["result_id"]})
    assert failed is True and out["code"] == "unknown_result"


def test_the_cache_gives_a_result_back_only_under_the_scope_it_was_kept_with():
    cache = ResultCache(lambda: 1000.0)
    rows = [{"n": 1}, {"n": 2}]
    one = cache.put("key-1", rows, [], scope="scope:a")
    two = cache.put("key-1", rows, [], scope="scope:a")
    assert cache.get("key-1", one, scope="scope:a").records == rows
    assert cache.get("key-2", one, scope="scope:a") is None       # somebody else: no change
    assert cache.get("key-1", one, scope="scope:a") is not None
    # The owner under another scope, or one that does not say: the rows are dropped.
    assert cache.get("key-1", one, scope="scope:b") is None
    assert cache.get("key-1", one, scope="scope:a") is None
    assert cache.get("key-1", two) is None
    assert cache.get("key-1", two, scope="scope:a") is None
    assert len(cache) == 0
    # Kept without a scope and read without one, as a caller that has none does.
    plain = cache.put("key-1", rows, [])
    assert cache.get("key-1", plain).records == rows
    assert cache.get("key-1", plain, scope="scope:a") is None and len(cache) == 0
