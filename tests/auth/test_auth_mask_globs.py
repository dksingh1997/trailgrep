"""A role mask written with `**` hides what the same glob finds in a query, through the
whole server: `**.team` covers the top-level field `team`."""

import auth_flowlib as flow
import pytest


def run_query(app, request):
    body = request.json_object()
    result = app.query(request, body.get("query"), body.get("start"), body.get("end"),
                       limit=body.get("limit", 100))
    return {"columns": result.columns, "rows": result.rows, "events": result.events}


@pytest.fixture
def server(tmp_path):
    made = flow.make_app(tmp_path)              # the server tests' clock and sample events
    made.router.post("/v1/query", run_query, permission="query:run")
    yield made
    made.close()


@pytest.fixture
def root(server):
    client = flow.Client(server)
    assert client.setup().status == 201
    return client


def masked_caller(server, root, name, masks):
    role = {"name": name, "permissions": ["query:run"],
            "data_scope": {"indexes": ["ma*"], "masked_fields": masks}}
    assert root.post("/v1/roles", role).status == 201
    flow.new_user(root, "%s@example.com" % name, name)
    client = flow.Client(server)
    assert client.login("%s@example.com" % name).status == 200
    return client


def test_a_deep_mask_hides_the_top_level_field_from_results(server, root):
    everything = root.post("/v1/query", {"query": "msg:hello"}).json_body()["events"]
    assert len(everything) == 7 and all("team" in event for event in everything)   # 6 in main
    caller = masked_caller(server, root, "deep", ["**.team"])
    found = caller.post("/v1/query", {"query": "msg:hello"})
    assert found.status == 200
    events = found.json_body()["events"]
    assert len(events) == 6
    assert all("team" not in event for event in events)            # top level: hidden
    assert all(event["user"]["email"] for event in events)         # another name: untouched


def test_a_deep_mask_hides_the_nested_field_and_leaves_other_leaves(server, root):
    caller = masked_caller(server, root, "nested", ["**.email"])
    events = caller.post("/v1/query", {"query": "msg:hello"}).json_body()["events"]
    assert len(events) == 6
    assert all("email" not in event["user"] and event["user"]["name"] for event in events)
    assert all(event["team"] in ("a", "b") for event in events)


@pytest.mark.parametrize("query", ["team=a", "**.team=a", "te*=a", "msg:hello | stats count() by team",
                                   "msg:hello | where team == \"a\"", "msg:hello | fields team"])
def test_a_query_that_names_the_top_level_field_is_refused(server, root, query):
    assert root.post("/v1/query", {"query": query}).status == 200          # fine for an admin
    caller = masked_caller(server, root, "deep", ["**.team"])
    refused = caller.post("/v1/query", {"query": query})
    assert refused.status == 403, refused.data()
    assert "team" not in [column for column in (refused.json_body().get("columns") or [])]
    # the answer cannot be used to tell the values apart
    assert "\"a\"" not in refused.data().decode("utf-8").replace(query, "")
