"""The tools built on API routes: the bulk backtest (`backtest_rules`, `get_backtest`) and
the price quote (`get_price_quote`), on the real server (`trailgrep.server.App`) with a real
store, real API keys and the fake engine. Also what `explain_query` and `backtest_rule`
say about the plan and the step. Nothing opens a socket."""

import json
import time

import pytest

from trailgrep.api import Request
from trailgrep.engine.fake import FakeEngine
from trailgrep.mcp import http as mcp_http
from trailgrep.mcp.server import PROTOCOL_VERSION, McpServer
from trailgrep.mcp.testing import NOW, Client, make_app, modern_meta, sample_events, system_request
from trailgrep.server import App

KEY_RULE = """\
id: test.key-created
name: Access key created
severity: high
status: active
query: _index=cloudtrail eventName=CreateAccessKey
window: 15m
every: 5m
group_by: [ecs.user.name]
"""
PAYROLL_RULE = """\
id: test.payroll-read
name: Payroll record read
severity: medium
status: active
query: _index=hr employee=carol
window: 15m
every: 5m
group_by: [employee]
"""
HUNTER = ["agents:use", "query:run", "indexes:read", "rules:read", "rules:write"]
SECRETS = ("hunter2", "payroll", "salary", "carol", "100000")


@pytest.fixture()
def app(tmp_path):
    engine = FakeEngine()
    for index, items in sample_events().items():
        engine.add(index, items)
    logs = []
    made = App({"data_dir": str(tmp_path / "data")}, engine=engine, clock=lambda: NOW,
               auth_overrides={"password_iterations": 1000},
               env={"TRAILGREP_SECRET_KEY": "test-only-secret-key-0123456789abcdef"},
               log=logs.append)
    made.test_logs = logs
    admin = key_for(made, ["admin"], "root-bot")
    for rule in (KEY_RULE, PAYROLL_RULE):
        assert api(made, admin, "POST", "/v1/rules", {"yaml": rule}).status == 201
    made.admin_key = admin
    yield made
    made.close()


def key_for(app, roles, username):
    user = app.auth.create_user(username, roles=roles, type="service")
    key, _ = app.auth.keys.create(user.id, "mcp test key", roles=roles)
    return key


def role_key(app, name, permissions, **scope):
    app.store.create("roles", dict({"name": name, "permissions": permissions,
                                    "indexes": ["*"]}, **scope))
    return key_for(app, [name], name + "-bot")


def api(app, key, method, path, body=None):
    return app.handle(Request.build(method, path, json_body=body,
                                    headers={"authorization": "Bearer " + key}))


def call(app, key, name, arguments=None):
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": arguments or {}, "_meta": modern_meta()}}
    headers = {"content-type": "application/json", "mcp-protocol-version": PROTOCOL_VERSION,
               "accept": "application/json, text/event-stream", "mcp-method": "tools/call",
               "mcp-name": mcp_http.encode_header_value(name),
               "authorization": "Bearer " + key}
    response = app.handle(Request.build("POST", "/mcp", json_body=body, headers=headers))
    assert response.status == 200, response.json_body()
    result = response.json_body()["result"]
    return result["structuredContent"], result["isError"]


def alerts(app):
    return api(app, app.admin_key, "GET", "/v1/alerts").json_body()["items"]


def by_id(result):
    return {row["rule_id"]: row for row in result["rules"]}


# -- the bulk backtest -----------------------------------------------------------------


def test_the_bulk_backtest_shows_what_the_rules_would_have_raised_and_writes_nothing(app):
    key = role_key(app, "hunter", HUNTER)
    out, failed = call(app, key, "backtest_rules", {"start": "-2h"})
    assert not failed, out
    assert out["state"] == "done" and out["job_id"].startswith("bt_")
    assert out["range"] == {"start": "2026-12-24T08:00:00.000Z", "end": "2026-12-24T10:00:00.000Z"}
    summary = out["summary"]
    assert summary["rules_selected"] == 2 and summary["rules_run"] == 2
    assert summary["rules_fired"] == 2 and summary["rules_failed"] == 0
    assert summary["open_alerts"] is False
    rows = by_id(out)
    assert rows["test.key-created"]["would_raise"] >= 1
    assert rows["test.key-created"]["severity"] == "high"
    assert {group for group, _ in rows["test.key-created"]["top_groups"]} == {"alice", "bob"}
    assert summary["would_raise"] == sum(row["would_raise"] for row in out["rules"])
    assert out["note"].startswith("Nothing was written.")
    assert alerts(app) == [], "a check without open_alerts opens nothing"


def test_the_selection_arguments_reach_the_check(app):
    key = role_key(app, "hunter", HUNTER)
    one, _ = call(app, key, "backtest_rules", {"start": "-2h",
                                               "rule_ids": ["test.payroll-read"]})
    assert list(by_id(one)) == ["test.payroll-read"] and one["summary"]["rules_run"] == 1
    high, _ = call(app, key, "backtest_rules", {"start": "-2h", "severity": ["high"]})
    assert list(by_id(high)) == ["test.key-created"]
    none, _ = call(app, key, "backtest_rules", {"start": "-2h", "status": "staging"})
    assert none["summary"]["rules_run"] == 0 and none["rules"] == []
    unknown, _ = call(app, key, "backtest_rules", {"start": "-2h", "rule_ids": ["no.such"]})
    assert unknown["summary"]["unknown_rule_ids"] == ["no.such"]
    quiet, _ = call(app, key, "backtest_rules", {"start": "2026-12-01T00:00:00Z",
                                                 "end": "2026-12-02T00:00:00Z"})
    assert quiet["summary"]["rules_fired"] == 0 and quiet["rules_quiet"] == 2


def test_open_alerts_is_refused_without_the_permission_and_nothing_runs(app):
    key = role_key(app, "hunter", HUNTER)
    before = api(app, app.admin_key, "GET", "/v1/rules/backtest").json_body()
    out, failed = call(app, key, "backtest_rules", {"start": "-2h", "open_alerts": True})
    assert failed and out["code"] == "forbidden"
    assert "alerts:write" in out["error"] and "Nothing was run" in out["error"]
    assert "without open_alerts" in out["hint"]
    assert api(app, app.admin_key, "GET", "/v1/rules/backtest").json_body() == before
    assert alerts(app) == []


def test_open_alerts_opens_alerts_only_when_the_role_allows_it_and_the_call_asks(app):
    key = role_key(app, "responder", HUNTER + ["alerts:read", "alerts:write"])
    silent, failed = call(app, key, "backtest_rules", {"start": "-2h", "open_alerts": False})
    assert not failed and "alerts_opened" not in silent["summary"]
    assert alerts(app) == [], "the role may open alerts, but this call did not ask"
    out, failed = call(app, key, "backtest_rules", {"start": "-2h", "open_alerts": True,
                                                    "rule_ids": ["test.key-created"]})
    assert not failed, out
    assert out["summary"]["open_alerts"] is True and out["summary"]["alerts_opened"] >= 1
    assert by_id(out)["test.key-created"]["alerts_opened"] == out["summary"]["alerts_opened"]
    assert out["note"].startswith("Alerts were opened")
    opened = alerts(app)
    assert len(opened) == out["summary"]["alerts_opened"]
    assert {alert["rule_id"] for alert in opened} == {"test.key-created"}
    job = api(app, app.admin_key, "GET", "/v1/rules/backtest/" + out["job_id"]).json_body()
    assert job["request"]["open_alerts"] is True and job["request"]["notify"] is False


def test_a_limited_data_scope_cannot_open_alerts_and_sees_only_its_own_data(app):
    key = role_key(app, "cloud-hunter", HUNTER + ["alerts:write"], indexes=["cloudtrail"],
                   masked_fields=["requestParameters.password"])
    refused, failed = call(app, key, "backtest_rules", {"start": "-2h", "open_alerts": True})
    assert failed and refused["code"] == "forbidden" and "part of the data" in refused["error"]
    assert alerts(app) == []
    out, failed = call(app, key, "backtest_rules", {"start": "-2h"})
    assert not failed, out
    rows = by_id(out)
    assert rows["test.key-created"]["would_raise"] >= 1
    hidden = rows.get("test.payroll-read", {"would_raise": 0})
    assert hidden["would_raise"] == 0, "the rule reads an index this role may not"
    text = json.dumps(out)
    for value in SECRETS:
        assert value not in text.replace("test.payroll-read", "").replace("Payroll", ""), value
    # the unrestricted caller's result is not shown to the limited one
    wide = role_key(app, "hunter", HUNTER)
    whole, _ = call(app, wide, "backtest_rules", {"start": "-2h"})
    assert by_id(whole)["test.payroll-read"]["would_raise"] >= 1
    gone, failed = call(app, key, "get_backtest", {"job_id": whole["job_id"]})
    assert failed and gone["code"] == "not_found"


def test_a_long_check_answers_with_a_job_to_ask_for(app):
    key = role_key(app, "hunter", HUNTER)
    started, failed = call(app, key, "backtest_rules", {"start": "-2h", "wait_seconds": 0})
    assert not failed and started["job_id"].startswith("bt_")
    assert started["state"] in ("running", "done")
    if started["state"] == "running":
        assert "get_backtest" in started["next"] and "summary" not in started
    found = started
    for _ in range(100):
        found, failed = call(app, key, "get_backtest", {"job_id": started["job_id"]})
        assert not failed, found
        if found["state"] != "running":
            break
        time.sleep(0.05)
    assert found["state"] == "done" and found["summary"]["rules_fired"] == 2
    assert found["progress"] == {"rules_total": 2, "rules_done": 2, "rules_fired": 2,
                                 "would_raise": found["summary"]["would_raise"]}
    one, _ = call(app, key, "get_backtest", {"job_id": started["job_id"], "limit": 1})
    assert one["rules_listed"] == 1 and one["more_rules"] == 1
    assert one["rules"][0]["rule_id"] == "test.key-created", "the highest severity first"
    missing, failed = call(app, key, "get_backtest", {"job_id": "bt_0000000000000000"})
    assert failed and missing["code"] == "not_found"


def test_bad_arguments_come_back_as_errors_the_agent_can_fix(app):
    key = role_key(app, "hunter", HUNTER)
    swapped, failed = call(app, key, "backtest_rules", {"start": "-1h", "end": "-2h"})
    assert failed and swapped["code"] == "invalid_time"
    long_range, failed = call(app, key, "backtest_rules", {"start": "-800d"})
    assert failed and long_range["code"] == "invalid_backtest" and "days" in long_range["error"]
    index, failed = call(app, key, "backtest_rules", {"start": "-2h", "index": "nope"})
    assert failed and index["code"] == "invalid_backtest" and "`index`" in index["hint"]
    capped, failed = call(app, key, "backtest_rules", {"start": "-2h", "max_rules": 1})
    assert not failed and capped["summary"]["rules_run"] == 1
    assert capped["summary"]["rules_over_limit"] == 1


def test_the_bulk_backtest_needs_rules_write(app):
    reader = role_key(app, "reader-bot", ["agents:use", "query:run", "rules:read"])
    out, failed = call(app, reader, "backtest_rules", {"start": "-2h"})
    assert failed and out["code"] == "forbidden" and "rules:write" in json.dumps(out)


# -- the price quote ---------------------------------------------------------------------


def test_the_price_quote_is_the_api_quote(app):
    key = role_key(app, "buyer", ["agents:use", "usage:read"])
    for arguments, query in [
            ({"gb_per_day": 250}, "gb_per_day=250"),
            ({"gb_per_day": 12.5, "profile": "full", "retention_days": 90},
             "gb_per_day=12.5&profile=full&retention_days=90"),
            ({"gb_per_day": 1000, "profile": "compact", "retention_days": 365,
              "hosted_index": True},
             "gb_per_day=1000&profile=compact&retention_days=365&hosted_index=true"),
            ({"gb_per_day": 1000, "profile": "slim", "retention_days": 365},
             "gb_per_day=1000&profile=slim&retention_days=365")]:
        out, failed = call(app, key, "get_price_quote", arguments)
        assert not failed, out
        served = api(app, app.admin_key, "GET", "/v1/usage/quote?" + query).json_body()
        assert out.pop("source") == "GET /v1/usage/quote"
        assert out == served
        assert out["gb_per_day"] == float(arguments["gb_per_day"])
        assert out["month"]["amount"] >= 0 and out["year"]["amount"] >= out["month"]["amount"]


def test_the_price_quote_offers_every_index_profile(app):
    from trailgrep.engine import PROFILES
    from trailgrep.mcp.registry import get_tool
    definition = get_tool("get_price_quote").definition()
    offered = definition["inputSchema"]["properties"]["profile"]["enum"]
    assert offered == list(PROFILES) == ["full", "lean", "compact", "slim"]
    assert "(full, lean, compact or slim; default lean)" in " ".join(
        definition["description"].split())
    # slim is quoted at the compact rates until it has a price of its own.
    key = role_key(app, "buyer", ["agents:use", "usage:read"])
    slim, failed = call(app, key, "get_price_quote", {"gb_per_day": 250, "profile": "slim"})
    assert not failed, slim
    compact, _ = call(app, key, "get_price_quote", {"gb_per_day": 250, "profile": "compact"})
    assert slim["profile"] == "slim" and dict(slim, profile="compact") == compact


def test_the_price_quote_refuses_what_the_api_refuses(app):
    key = role_key(app, "buyer", ["agents:use", "usage:read"])
    out, failed = call(app, key, "get_price_quote", {"gb_per_day": 250, "profile": "huge"})
    assert failed, "the schema lists the profiles"
    agent = key_for(app, ["agent"], "plain-agent")
    out, failed = call(app, agent, "get_price_quote", {"gb_per_day": 250})
    assert failed and out["code"] == "forbidden" and "usage:read" in json.dumps(out)


# -- a server without the routes ---------------------------------------------------------


def test_the_route_tools_say_so_on_a_server_without_the_routes():
    client = Client(McpServer(make_app()), system_request())
    for name, arguments in [("backtest_rules", {"start": "-2h"}),
                            ("get_backtest", {"job_id": "bt_0000000000000000"}),
                            ("get_price_quote", {"gb_per_day": 1})]:
        out, failed = client.call(name, arguments)
        assert failed and out["code"] == "not_available", (name, out)
        assert out["hint"] == "Continue without this tool."


# -- the plan and the step ---------------------------------------------------------------


def test_backtest_rule_reports_the_step_that_was_used(app):
    key = role_key(app, "hunter", HUNTER)
    out, failed = call(app, key, "backtest_rule", {"rule_id": "test.key-created",
                                                   "start": "-2h"})
    assert not failed, out
    assert out["every"] == "5m" and out["step"] == "5m" and out["window"] == "15m"
    assert out["alerts"] >= 1


def test_explain_query_asks_the_executor_whether_the_engine_takes_the_first_stage():
    app = make_app()
    client = Client(McpServer(app), system_request())

    def plan(query, **more):
        out, failed = client.call("explain_query", dict(more, query=query))
        assert not failed, out
        return out["plan"]

    pushed = plan("_index=cloudtrail | stats count() by ecs.user.name")
    assert pushed["first_stage_in_engine"] is True and "first_stage_note" not in pushed
    assert pushed["executor_plan"] == "engine"
    assert "No event is read" in pushed["executor_plan_means"]
    # `count(f)` has a plan, but the engine's count is the executor's to accept: the
    # field holds text here, so the stage is aggregated in memory, and the tool says so.
    asked = len(app.queries)
    counted = plan("_index=cloudtrail | stats count(userAgent)")
    assert counted["first_stage_in_engine"] is False and counted["executor_plan"] == "rows"
    assert "aggregated in memory" in counted["first_stage_note"]
    # The executor is asked for its plan. The stage itself is not run to find out: the
    # only query of the call is the estimate's count.
    assert [item["query"] for item in app.queries[asked:]] == ["_index=cloudtrail | count"]
    # without the estimate nothing runs, so the answer is not claimed either way
    unknown = plan("_index=cloudtrail | stats count(userAgent)", estimate=False)
    assert unknown["first_stage_in_engine"] is None and "estimate" in unknown["first_stage_note"]
    asked = len(app.queries)
    assert plan("_index=cloudtrail | stats count(userAgent)", estimate=False) == unknown
    assert len(app.queries) == asked, "nothing is run without the estimate"
    # a stage the engine has no plan for is never tried: only the estimate's count runs
    table = plan("_index=cloudtrail | eval a=1")
    assert table["first_stage_in_engine"] is False and "first_stage_note" not in table
    assert [item["query"] for item in app.queries[asked:]] == ["_index=cloudtrail | count"]


def test_explain_query_reports_the_plan_the_executor_decides_for_the_data():
    """The text alone cannot say how a query runs. A prefix term may need a check after
    the engine (a value of 255 bytes or more is not indexed whole), so a plan made from
    the text calls the filter inexact and the stage the server's. The executor asks the
    engine what the field holds: here no value is long, and the engine takes the stage."""
    from trailgrep.query import compile_engine_filter, execute, parse
    app = make_app()
    client = Client(McpServer(app), system_request())
    query = "_index=cloud* eventName=Console* | stats count() by ecs.user.name"
    assert compile_engine_filter(parse(query).filter).exact is False, "the text alone"
    ran = execute(parse(query), app.engine, None, None, now=app.now())
    assert ran.meta["pushdown"] is True and ran.meta["exact"] is True, "what really happens"

    out, failed = client.call("explain_query", {"query": query, "start": "-30d"})
    assert not failed, out
    assert out["indexes"] == ["cloudtrail"], "the indexes the pattern matches"
    assert out["plan"] == {
        "executor_plan": "engine",
        "executor_plan_means": "The search engine aggregates the first stage. No event is read.",
        "filter_exact_in_engine": True, "first_stage_in_engine": True}
    events, failed = client.call("explain_query", {"query": "_index=cloudtrail errorCode:*"})
    assert not failed and events["plan"]["executor_plan"] == "events"
    assert "first_stage_in_engine" not in events["plan"]

    # parsed only: nothing is asked, so what depends on the data is not claimed
    only, failed = client.call("explain_query", {"query": query, "estimate": False})
    assert not failed, only
    assert only["indexes"] == ["cloud*"] and "executor_plan" not in only["plan"]
    assert only["plan"]["filter_exact_in_engine"] is None
    assert only["plan"]["first_stage_in_engine"] is None
    assert any("estimate" in note for note in only["plan"]["notes"])
    # an index nobody has: the executor's own note, not an error
    none, failed = client.call("explain_query", {"query": "_index=nothere* | count"})
    assert not failed, none
    assert none["indexes"] == ["nothere*"]
    assert any("no index matches" in note for note in none["plan"]["notes"]), none["plan"]


@pytest.mark.parametrize("query", [
    "_index=cloudtrail | stats count() by ecs.user.name",
    "_index=cloudtrail eventName=Console* | stats count() by ecs.user.name",
    "_index=cloudtrail | stats count(userAgent)",
    "_index=cloudtrail | eval a=1 | stats count() by a",
    "_index=hr | stats count() by employee",
    "eventName=ConsoleLogin | count",
])
def test_on_the_server_the_plan_is_the_one_a_run_reports(app, query):
    """`explain_query` and a run of the same query, as the same role on the real server,
    agree on whether the engine took the first stage."""
    key = role_key(app, "hunter", HUNTER, indexes=["cloudtrail", "okta"],
                   restriction_filter="ecs.user.name=alice")
    ran = api(app, key, "POST", "/v1/query", {"query": query, "start": "-24h"})
    out, failed = call(app, key, "explain_query", {"query": query})
    assert not failed, out
    if ran.status != 200:  # the hidden index: refused both ways, and nothing is planned
        assert ran.status == 403 and "executor_plan" not in out["plan"]
        assert "cannot read the index hr" in out["cost"]["error"]
        return
    meta = ran.json_body()["meta"]
    plan = out["plan"]
    assert plan["first_stage_in_engine"] is bool(meta["pushdown"]), (plan, meta)
    assert plan["executor_plan"] == ("engine" if meta["pushdown"] else "rows")
    assert plan["filter_exact_in_engine"] is bool(meta["exact"])
    assert out["indexes"] == sorted(meta["indexes"])


def test_the_survey_totals_cover_source_types_that_are_not_listed():
    events = []
    for kind in range(9):
        for number in range(kind + 1):
            events.append({"_time": "2026-12-24T09:%02d:%02d.000Z" % (kind, number),
                           "_id": "%016x" % (kind * 100 + number), "_type": "kind:%d" % kind,
                           "msg": "hello"})
    client = Client(McpServer(make_app({"many": events})), system_request())
    out, failed = client.call("get_context", {})
    assert not failed, out
    entry = out["indexes"][0]
    assert entry["index"] == "many" and len(entry["source_types"]) == 6
    assert sum(item["events"] for item in entry["source_types"]) == 9 + 8 + 7 + 6 + 5 + 4
    assert entry["events"] == 45, "every source type is counted, listed or not"
    assert entry["first_event"].startswith("2026-12-24T09:00:00")
    assert entry["last_event"].startswith("2026-12-24T09:08:08")
