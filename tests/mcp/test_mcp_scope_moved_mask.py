"""A masked field stays masked for a tool whose query moves the object that holds it.

The role masks `requestParameters.password`. A query that names that field is refused.
`rename requestParameters as rp` names only the object above it, and a join takes whole
events from a subquery: the tools answer both without the hidden value, as the search
route does (`tests/server/test_server_scope_moved_mask.py`).
"""

import json

import pytest

from trailgrep.mcp.server import McpServer
from trailgrep.mcp.testing import Client, agent_request, make_app, sample_events, system_request

PERMISSIONS = ["agents:use", "query:run", "indexes:read"]
LIMITED = {"name": "limited-analyst", "permissions": PERMISSIONS,
           "indexes": ["cloudtrail", "okta"], "masked_fields": ["requestParameters.password"]}
#: What every password of the sample events begins with: the part before the number.
SECRET = sample_events()["cloudtrail"][0]["requestParameters"]["password"].split("-")[0]
MOVED = [
    "_index=cloudtrail | rename requestParameters as rp",
    "_index=cloudtrail | rename requestParameters as rp | fields rp.password",
    "_index=cloudtrail | rename requestParameters as rp | stats count() as n by rp.password",
    "_index=cloudtrail | rename requestParameters as rp | stats values(rp.password) as seen",
    "_index=cloudtrail | stats count() as n by eventName "
    "| join type=left {{ _index=cloudtrail }} on eventName prefix got",
    "let seen = {{ _index=cloudtrail }}; _index=cloudtrail | stats count() as n by eventName "
    "| join type=left $seen on eventName prefix got",
    "_index=cloudtrail | eval e=toscalar({{ _index=cloudtrail | rename requestParameters as rp "
    "| fields rp.password }}) | fields e",
]


@pytest.fixture()
def app():
    return make_app()


@pytest.fixture()
def limited(app):
    return Client(McpServer(app), agent_request(app, role=LIMITED))


def answers(client, name, arguments):
    """The answer of a tool as text, without the arguments it repeats."""
    out, failed = client.call(name, arguments)
    return json.dumps(out).replace(json.dumps(arguments), ""), failed


def test_the_moved_field_is_there_for_a_caller_who_may_read_it(app):
    client = Client(McpServer(app), system_request())
    for text in MOVED:
        found, failed = answers(client, "run_query", {"query": text, "max_rows": 200})
        assert not failed and SECRET in found, text


def test_a_query_tool_does_not_return_the_moved_field(limited):
    refused, failed = limited.call("run_query", {"query": "requestParameters.password=*"})
    assert failed and refused["code"] == "forbidden"
    for text in MOVED:
        found, failed = answers(limited, "run_query", {"query": text, "max_rows": 200})
        assert not failed, (text, found[:300])
        assert SECRET not in found, (text, found[:400])


def test_the_rows_a_tool_keeps_do_not_hold_the_moved_field(limited):
    """`run_query` keeps its rows for `fetch_results`; they were read under the mask."""
    for text in MOVED[:2]:
        kept, failed = limited.call("run_query", {"query": text, "max_rows": 200})
        assert not failed, kept
        found, failed = answers(limited, "fetch_results",
                                {"result_id": kept["result_id"], "limit": 200})
        assert not failed and SECRET not in found, (text, found[:400])


def test_the_plan_of_such_a_query_holds_no_hidden_value(limited):
    """`explain_query` runs the subqueries of a query to plan it."""
    for text in MOVED:
        found, _ = answers(limited, "explain_query", {"query": text, "estimate": True})
        assert SECRET not in found, (text, found[:400])
