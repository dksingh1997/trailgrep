"""The caller's data scope holds for every tool: a role that hides an index, masks a
field or restricts rows never sees what it must not, whichever tool it calls."""

import json

import pytest

from trailgrep.mcp.registry import all_tools
from trailgrep.mcp.server import McpServer
from trailgrep.mcp.testing import Client, agent_request, make_app, sample_events, system_request

PERMISSIONS = ["agents:use", "query:run", "indexes:read", "alerts:read", "rules:read",
               "cases:read"]
#: Sees `cloudtrail` and `okta` but not `hr`; never sees `requestParameters.password`.
LIMITED = {"name": "limited-analyst", "permissions": PERMISSIONS,
           "indexes": ["cloudtrail", "okta"], "masked_fields": ["requestParameters.password"]}
#: Sees every index, but only alice's events.
ALICE_ONLY = {"name": "alice-only", "permissions": PERMISSIONS, "indexes": ["*"],
              "restriction_filter": "ecs.user.name=alice"}
HR_ID = "%016x" % 2000
SECRETS = ("hunter2", "payroll", "salary", "carol", "100000")


@pytest.fixture()
def app():
    return make_app()


@pytest.fixture()
def limited(app):
    return Client(McpServer(app), agent_request(app, role=LIMITED))


@pytest.fixture()
def alice_only(app):
    return Client(McpServer(app), agent_request(app, role=ALICE_ONLY))


def ok(client, name, arguments=None):
    payload, failed = client.call(name, arguments)
    assert failed is False, payload
    return payload


def bad(client, name, arguments=None):
    payload, failed = client.call(name, arguments)
    assert failed is True, payload
    return payload


def test_the_unrestricted_caller_sees_what_the_role_must_not(app):
    """The control: without the role, the hidden things are there to be seen."""
    client = Client(McpServer(app), system_request())
    text = json.dumps(ok(client, "run_query", {"query": "_index=hr"}))
    assert "payroll" in text and "carol" in text
    event = ok(client, "get_event", {"id": "0000000000000001"})["event"]
    assert event["requestParameters"]["password"] == "hunter2-0"


def test_orientation_tools_omit_the_hidden_index(limited):
    context = ok(limited, "get_context")
    assert [item["index"] for item in context["indexes"]] == ["cloudtrail", "okta"]
    assert [item["index"] for item in ok(limited, "list_indexes")["indexes"]] \
        == ["cloudtrail", "okta"]
    for value in SECRETS:
        assert value not in json.dumps(context)


def test_naming_the_hidden_index_is_refused_with_a_way_forward(limited, app):
    for name, arguments in [
            ("run_query", {"query": "_index=hr"}),
            ("run_query", {"query": "_index=hr | stats count() by employee"}),
            ("count_by", {"filter": "_index=hr", "field": "employee"}),
            ("top_fields", {"index": "hr"}),
            ("get_event", {"id": HR_ID, "index": "hr"}),
            ("surrounding_events", {"id": HR_ID, "index": "hr"})]:
        out = bad(limited, name, arguments)
        assert out["code"] in ("forbidden", "not_found"), (name, out)
        assert out["hint"], name
        assert not any(value in json.dumps(out) for value in SECRETS), (name, out)
    denied = [entry for entry in app.audit_log if entry["outcome"] != "success"]
    assert denied, "the refusal is audited"
    # explaining a query reads no events; its cost estimate says the index is out of reach
    explained = ok(limited, "explain_query", {"query": "_index=hr salary>0"})
    assert "cannot read the index hr" in explained["cost"]["error"]
    assert not any(value in json.dumps(explained["cost"]) for value in SECRETS)


def test_searches_across_all_indexes_skip_the_hidden_one(limited):
    counts = ok(limited, "count_by", {"field": "ecs.user.name"})
    # The role masks a field, so normalised values are shown only where the source's
    # normaliser still produces them without it. The six okta events here carry a type
    # the product has no normaliser for; their `ecs` cannot be checked and is left out.
    assert counts["values"] == [["alice", 15], ["bob", 15]]
    assert counts["events"] == 36, "30 cloudtrail + 6 okta, no hr"
    everything = ok(limited, "run_query", {"query": "*", "max_rows": 200})
    assert everything["rows_total"] == 36
    assert bad(limited, "get_event", {"id": HR_ID})["code"] == "not_found"
    assert ok(limited, "first_last_seen", {"value": "carol", "field": "ecs.user.name"}
              )["seen"] is False
    assert ok(limited, "entity_timeline", {"entity": "user:carol"})["events"] == []
    assert ok(limited, "search_entities", {"q": "carol"})["entities"] == []
    around = ok(limited, "surrounding_events", {"id": "%016x" % 1005, "after": "30m"})
    assert not any("payroll" in line for line in around["events"])


def test_the_masked_field_never_appears(limited):
    event = ok(limited, "get_event", {"id": "0000000000000001"})["event"]
    assert "password" not in event.get("requestParameters", {})
    assert event["requestParameters"]["userName"] == "deploy-bot"
    fields = ok(limited, "top_fields", {"index": "cloudtrail"})
    assert "requestParameters.password" not in [item["field"] for item in fields["fields"]]
    assert "requestParameters.userName" in [item["field"] for item in fields["fields"]]
    for name, arguments in [
            ("run_query", {"query": "requestParameters.password=hunter2-0"}),
            ("run_query", {"query": "* | stats count() by requestParameters.password"}),
            ("count_by", {"field": "requestParameters.password"}),
            ("first_last_seen", {"value": "hunter2-0", "field": "requestParameters.password"})]:
        out, failed = limited.call(name, arguments)
        assert "hunter2" not in json.dumps(out).replace(json.dumps(arguments), ""), (name, out)
        if failed:
            assert out["code"] == "forbidden", (name, out)


def test_no_tool_result_leaks_hidden_or_masked_data(limited, app):
    """Call every read tool the role may use and look for the forbidden values."""
    rule_id = "test.rule"
    app.store.create("rules", {"id": rule_id, "name": "Key created", "severity": "low",
                               "status": "active", "query": "eventName=CreateAccessKey",
                               "window": "15m"})
    stored = ok(limited, "run_query", {"query": "*", "max_rows": 200})
    calls = [
        ("get_context", {}), ("get_docs", {"section": "fields:aws:cloudtrail"}),
        ("list_indexes", {}), ("top_fields", {"index": "cloudtrail"}),
        ("top_fields", {"index": "okta"}),
        ("run_query", {"query": "* | sort -_time", "max_rows": 200}),
        ("run_query", {"query": "* | stats count() by _type, ecs.user.name"}),
        ("fetch_results", {"result_id": stored["result_id"], "limit": 200}),
        ("fetch_results", {"result_id": stored["result_id"], "filter_regex": "hunter|carol"}),
        ("count_by", {"field": "_type"}), ("count_by", {"field": "ecs.user.name"}),
        ("explain_query", {"query": "eventName=ConsoleLogin", "estimate": True}),
        ("get_event", {"id": "0000000000000003"}),
        ("surrounding_events", {"id": "0000000000000003", "before": "1h", "after": "1h"}),
        ("search_entities", {"q": "alice"}), ("search_entities", {"q": "ConsoleLogin"}),
        ("entity_timeline", {"entity": "user:alice"}),
        ("entity_timeline", {"entity": "ip:198.51.100.1"}),
        ("first_last_seen", {"value": "alice"}),
        ("backtest_rule", {"rule_id": rule_id, "start": "-2h"}),
    ]
    called = set()
    for name, arguments in calls:
        out, _ = limited.call(name, arguments)
        called.add(name)
        text = json.dumps(out).replace(json.dumps(arguments), "")
        for value in SECRETS:
            assert value not in text, (name, arguments, value)
    events = {"get_context", "get_docs", "list_indexes", "top_fields", "run_query",
              "fetch_results", "count_by", "explain_query", "get_event", "surrounding_events",
              "search_entities", "entity_timeline", "first_last_seen", "backtest_rule"}
    assert events <= called
    store_only = {"list_alerts", "get_alert", "list_cases", "get_case", "add_case_note",
                  "list_rules", "get_rule", "propose_rule", "translate_query"}
    # These run a route of the API as the caller, which this fake app does not serve.
    # tests/mcp/test_mcp_hunt.py holds them to the data scope on the real server.
    routes = {"backtest_rules", "get_backtest", "get_price_quote", "get_alert_metrics"}
    assert events | store_only | routes == {tool.name for tool in all_tools()}, \
        "a new tool must be added to this test"


def test_a_restriction_filter_limits_rows_everywhere(alice_only):
    counts = ok(alice_only, "count_by", {"field": "ecs.user.name"})
    assert counts["values"] == [["alice", 21]]
    assert ok(alice_only, "run_query", {"query": "ecs.user.name=bob"})["rows_total"] == 0
    assert ok(alice_only, "first_last_seen", {"value": "bob", "field": "ecs.user.name"}
              )["seen"] is False
    assert bad(alice_only, "get_event", {"id": "0000000000000001"})["code"] == "not_found", \
        "event 1 is bob's"
    assert ok(alice_only, "get_event", {"id": "0000000000000002"})["event"]["ecs"]["user"] \
        == {"name": "alice"}
    table = ok(alice_only, "run_query", {"query": "* | stats count() as n by ecs.user.name"})
    assert table["rows"] == [["alice", 21]] or table["rows"] == [[21, "alice"]]


def test_the_plan_of_a_query_is_asked_inside_the_data_scope(app, monkeypatch):
    """`explain_query` asks the executor how it would run a query. The question is put
    the way `app.query` puts a run: for the caller's indexes, with the restriction of
    their role, and not at all for a query the scope refuses."""
    import importlib
    import sys
    importlib.import_module("trailgrep.query.execute")
    executor = sys.modules["trailgrep.query.execute"]  # the package's `execute` is the function
    asked = []
    real = executor.explain

    def spy(query, engine, start, end, **options):
        asked.append(options)
        return real(query, engine, start, end, **options)
    monkeypatch.setattr(executor, "explain", spy)

    alice = Client(McpServer(app), agent_request(app, role=ALICE_ONLY, username="alice-bot"))
    out = ok(alice, "explain_query", {"query": "* | stats count() by ecs.user.name"})
    assert out["indexes"] == ["cloudtrail", "hr", "okta"]
    assert out["plan"]["executor_plan"] == "engine" and out["plan"]["first_stage_in_engine"]
    assert len(asked) == 1 and asked[0]["allowed_indexes"] == ["cloudtrail", "hr", "okta"]
    assert "alice" in repr(asked[0]["restrict"]), "the restriction is part of what is planned"

    limited = Client(McpServer(app), agent_request(app, role=LIMITED, username="limited-bot"))
    del asked[:]
    # a role that hides a field: a normalised field is answered from the events as the
    # caller sees them, so the server reads them itself, and the plan says so
    out = ok(limited, "explain_query", {"query": "* | stats count() by ecs.user.name"})
    assert out["indexes"] == ["cloudtrail", "okta"], "hr is not this caller's to search"
    assert out["plan"]["executor_plan"] == "rows"
    assert out["plan"]["first_stage_in_engine"] is False
    assert "data scope of your role" in out["plan"]["first_stage_note"]
    assert asked and all("hr" not in options["allowed_indexes"] for options in asked)
    # without a normalised field or a free-text term the engine takes the stage
    out = ok(limited, "explain_query", {"query": "_index=cloudtrail | stats count() by eventName"})
    assert out["plan"]["executor_plan"] == "engine"

    # refused by the scope: the executor is not asked, the refusal is audited
    for query, words in [("_index=hr | stats count() by employee", "cannot read the index hr"),
                         ("requestParameters.password=x | count", "hides the field")]:
        del asked[:]
        del app.audit_log[:]
        out = ok(limited, "explain_query", {"query": query})
        assert asked == [], query
        assert "executor_plan" not in out["plan"], query
        assert any(words in note for note in out["plan"]["notes"]), out["plan"]
        denied = [entry for entry in app.audit_log if entry["action"] == "access.denied"]
        assert denied and all(entry["detail"]["source"] == "mcp" for entry in denied), query
        assert not any(value in json.dumps(out).replace(query, "") for value in SECRETS)


def test_roles_that_restrict_indexes_differently_are_planned_as_the_server_runs_them(app):
    for role in ({"name": "trail-alice", "permissions": PERMISSIONS, "indexes": ["cloudtrail"],
                  "restriction_filter": "ecs.user.name=alice"},
                 {"name": "okta-all", "permissions": PERMISSIONS, "indexes": ["okta"]}):
        app.store.create("roles", role)
    client = Client(McpServer(app), agent_request(app, roles=["trail-alice", "okta-all"]))
    both = ok(client, "explain_query", {"query": "* | stats count() by ecs.user.name"})
    assert both["indexes"] == ["cloudtrail", "okta"]
    assert both["plan"]["executor_plan"] == "rows" and not both["plan"]["first_stage_in_engine"]
    assert "restrict the indexes read in different ways" in both["plan"]["first_stage_note"]
    one = ok(client, "explain_query", {"query": "_index=okta | stats count() by eventType"})
    assert one["plan"]["executor_plan"] == "engine" and one["plan"]["first_stage_in_engine"]


def test_alerts_follow_the_data_scope(app, limited):
    """One rule for alerts (trailgrep.server.visibility): every index the alert's events came
    from must be readable, every sample must pass the restriction filter, masked fields
    go, and so does text made from them."""
    cloud = dict(sample_events()["cloudtrail"][0], _index="cloudtrail")
    payroll = dict(sample_events()["hr"][0], _index="hr")
    unknown = dict(sample_events()["hr"][1])
    create = app.store.create
    mixed = create("alerts", {
        "rule_id": "r1", "severity": "high", "status": "open", "title": "Mixed evidence",
        "samples": [cloud, payroll]}).id
    no_origin = create("alerts", {
        "rule_id": "r1", "severity": "high", "status": "open", "title": "No origin",
        "samples": [unknown]}).id
    seen = create("alerts", {
        "rule_id": "r2", "rule_name": "Password set", "severity": "high", "status": "open",
        "title": "Password hunter2-0 set by bob", "samples": [cloud],
        "fields": [{"label": "Password", "value": "hunter2-0"},
                   {"label": "Region", "value": "us-east-1"}],
        "group": {"ecs.user.name": "bob"},
        "provenance": {"indexes": ["cloudtrail"], "samples": {"stored": True},
                       "title": ["ecs.user.name", "requestParameters.password"],
                       "fields": [["requestParameters.password"], ["awsRegion"]],
                       "group": {"ecs.user.name": ["ecs.user.name"]}, "runbook": []}}).id

    # an alert with events from an index the role cannot read, or of unknown origin, is not there
    listed = [row["id"] for row in ok(limited, "list_alerts", {})["alerts"]]
    assert listed == [seen]
    for hidden in (mixed, no_origin):
        assert bad(limited, "get_alert", {"id": hidden})["code"] == "not_found"

    # the visible one comes without the masked field and without text made from it
    out = ok(limited, "get_alert", {"id": seen})
    assert out["title"] == "Password set", "the title was made from a masked field"
    assert out["fields"] == [{"label": "Region", "value": "us-east-1"}]
    assert out["group"] == "ecs.user.name=bob" and len(out["sample_events"]) == 1
    assert "title" in out["redacted"] and "fields" in out["redacted"]
    for value in SECRETS:
        assert value not in json.dumps(out)

    # a restriction filter hides an alert whose sample does not pass it (the sample is bob's)
    alice_only = Client(McpServer(app), agent_request(app, role=ALICE_ONLY,
                                                      username="alice-bot"))
    assert ok(alice_only, "list_alerts", {})["alerts"] == []
    assert bad(alice_only, "get_alert", {"id": seen})["code"] == "not_found"

    # the unrestricted caller sees everything as stored
    full = Client(McpServer(app), system_request())
    assert len(ok(full, "list_alerts", {})["alerts"]) == 3
    assert ok(full, "get_alert", {"id": seen})["title"] == "Password hunter2-0 set by bob"
    assert len(ok(full, "get_alert", {"id": mixed})["sample_events"]) == 2


def test_tools_without_permission_are_hidden_and_refused(app):
    client = Client(McpServer(app), agent_request(app, role={
        "name": "search-only", "permissions": ["agents:use", "query:run"], "indexes": ["*"]}))
    names = [tool["name"] for tool in client.result("tools/list")["tools"]]
    assert "run_query" in names and "get_context" in names
    for hidden in ("list_alerts", "get_alert", "list_rules", "propose_rule", "list_cases",
                   "add_case_note", "list_indexes", "backtest_rule"):
        assert hidden not in names
        out, failed = client.call(hidden, {})
        assert failed is True and out["code"] == "forbidden", hidden


def test_a_result_belongs_to_the_caller_who_made_it(app, limited):
    server = limited.server
    stored = ok(Client(server, system_request()), "run_query", {"query": "_index=hr"})
    out = bad(limited, "fetch_results", {"result_id": stored["result_id"]})
    assert out["code"] == "unknown_result"
    assert not any(value in json.dumps(out) for value in SECRETS)
