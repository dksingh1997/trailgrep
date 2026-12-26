"""Byte limits on tool results, the schema validator, and the tool definitions as part
of the product: every schema validates its own examples."""

import json
import re

import pytest

from trailgrep.mcp import langdoc, schema
from trailgrep.mcp.registry import WRITES, all_tools, get_tool
from trailgrep.mcp.render import DEFAULT_LIMIT, HARD_LIMIT, clip, event_line, fit, size
from trailgrep.mcp.server import McpServer
from trailgrep.mcp.testing import Client, make_app, system_request
from trailgrep.query import parse

BIG = 3000


def big_events():
    events = []
    for number in range(BIG):
        events.append({
            "_time": "2026-12-24T%02d:%02d:%02d.000Z" % (number // 3600 % 10, number // 60 % 60,
                                                         number % 60),
            "_id": "%016x" % (number + 1), "_type": "aws:cloudtrail",
            "eventName": "Action%d" % (number % 400),
            "sourceIPAddress": "198.51.100.%d" % (number % 250),
            "userAgent": "agent-" + "x" * 900,
            "requestParameters": {"policy": "p" * 3000, "item%d" % (number % 60): "v" * 50},
            "ecs": {"user": {"name": "user-%d" % (number % 500)},
                    "source": {"ip": "198.51.100.%d" % (number % 250)},
                    "event": {"action": "Action%d" % (number % 400), "outcome": "success"}},
        })
    return {"cloudtrail": events}


@pytest.fixture(scope="module")
def big_app():
    app = make_app(big_events())
    for number in range(150):
        app.store.create("alerts", {
            "rule_id": "rule.%d" % number, "severity": "high", "status": "open",
            "title": "Alert %d " % number + "t" * 300, "group": {"user": "u" * 200},
            "created_at": "2026-12-24T09:00:00.000Z",
            "samples": [dict(event, _index="cloudtrail")
                        for event in big_events()["cloudtrail"][:5]],
            "notes": [{"author": "dana", "text": "n" * 5000, "time": "2026-12-24T09:00:00Z"}
                      for _ in range(30)]})
        app.store.create("rules", {
            "id": "rule.number-%d" % number, "name": "Rule %d " % number + "r" * 100,
            "severity": "low", "status": "active", "query": "eventName=Action%d" % number,
            "window": "5m", "tags": ["attack.t1098"], "description": "d" * 4000})
        app.store.create("cases", {
            "title": "Case %d " % number + "c" * 200, "severity": "high", "status": "open",
            "description": "d" * 5000,
            "notes": [{"id": "n%d" % each, "text": "n" * 3000, "author": "dana",
                       "created_at": "2026-12-24T09:00:00.000000Z"} for each in range(40)]})
    return app


def calls_for(app):
    alert_id = app.store.list("alerts").items[0].id
    case_id = app.store.list("cases").items[0].id
    return [
        ("get_context", {}), ("get_docs", {"section": "syntax"}),
        ("get_docs", {"section": "fields:aws:cloudtrail"}), ("list_indexes", {}),
        ("top_fields", {"index": "cloudtrail", "sample": 1000}),
        ("run_query", {"query": "*", "max_rows": 200}),
        ("run_query", {"query": "* | stats count() by ecs.user.name, eventName", "max_rows": 200}),
        ("count_by", {"field": "ecs.user.name", "top": 100}),
        ("explain_query", {"query": " or ".join("eventName=Action%d" % n for n in range(300))}),
        ("get_event", {"id": "0000000000000001"}),
        ("surrounding_events", {"id": "0000000000000100", "before": "1h", "after": "1h",
                                "limit": 200}),
        ("search_entities", {"q": "user", "limit": 100}),
        ("entity_timeline", {"entity": "ip:198.51.100.1", "limit": 200}),
        ("first_last_seen", {"value": "198.51.100.1"}),
        ("list_alerts", {"limit": 200}), ("get_alert", {"id": alert_id}),
        ("list_cases", {"limit": 100}), ("get_case", {"id": case_id}),
        ("list_rules", {"limit": 500}), ("get_rule", {"id": "rule.number-1"}),
        ("backtest_rule", {"rule_id": "rule.number-1", "start": "-12h"}),
    ]


def test_every_tool_result_fits_its_byte_limit(big_app):
    client = Client(McpServer(big_app), system_request())
    seen = set()
    for name, arguments in calls_for(big_app):
        result = client.result("tools/call", {"name": name, "arguments": arguments})
        text = result["content"][0]["text"]
        limit = get_tool(name).limit or DEFAULT_LIMIT
        assert len(text.encode("utf-8")) <= limit <= HARD_LIMIT, (name, len(text))
        assert result["isError"] is False, (name, text[:300])
        seen.add(name)
    assert len(seen) == 19


def test_a_cut_result_says_how_to_get_the_rest(big_app):
    client = Client(McpServer(big_app), system_request())
    out, _ = client.call("run_query", {"query": "*", "max_rows": 200})
    assert out["rows_total"] > len(out["events"])
    assert out["result_id"].startswith("res_")
    assert "fetch_results" in out["next"]
    page, _ = client.call("fetch_results", {"result_id": out["result_id"], "limit": 500})
    assert page["truncated"]["cut"]["events"]["shown"] == len(page["events"])
    assert page["truncated"]["cut"]["events"]["of"] > len(page["events"])
    assert "offset" in page["truncated"]["more"] or "fields" in page["truncated"]["more"]
    assert all(len(line) <= 400 for line in out["events"]), "events are one compact line"
    fetched = 0
    offset = 0
    for _ in range(100):
        page, _ = client.call("fetch_results", {"result_id": out["result_id"],
                                                "offset": offset, "limit": 500,
                                                "fields": ["_time", "eventName"]})
        rows = page.get("rows") or page.get("events") or []
        fetched += len(rows)
        offset += len(rows)
        if offset >= page["rows_total"] or not rows:
            break
    assert fetched == out["rows_total"], "paging reaches every stored row"


def test_a_server_wide_limit_holds_for_every_tool(big_app):
    client = Client(McpServer(big_app, max_result_bytes=1000), system_request())
    cut = 0
    for name, arguments in calls_for(big_app):
        result = client.result("tools/call", {"name": name, "arguments": arguments})
        text = result["content"][0]["text"]
        assert len(text.encode("utf-8")) <= 1000, (name, len(text))
        payload = json.loads(text)
        if "truncated" in payload:
            cut += 1
            assert payload["truncated"]["reason"] and payload["truncated"]["more"], name
    assert cut >= 12


def test_fit_cuts_lists_then_strings_and_always_fits():
    payload = {"result_id": "res_1", "rows_total": 500,
               "events": ["event %d %s" % (number, "x" * 80) for number in range(500)]}
    assert fit(dict(payload), 100000) == payload, "a result that fits is not changed"
    out = fit(dict(payload), 2000, lists=("events",), more="Call fetch_results.")
    assert size(out) <= 2000
    assert out["truncated"]["cut"]["events"] == {"shown": len(out["events"]), "of": 500}
    assert out["truncated"]["more"] == "Call fetch_results."
    assert out["events"] == payload["events"][:len(out["events"])], "cut from the end"
    wide = fit({"text": "y" * 50000, "other": "z" * 50000}, 1500)
    assert size(wide) <= 1500 and "strings" in wide["truncated"]
    tiny = fit({"result_id": "res_1", "rows_total": 9, "blob": {"k%d" % n: "v" * 90
                                                                for n in range(900)}}, 300)
    assert size(tiny) <= 300 and tiny["result_id"] == "res_1"
    for limit in (256, 300, 512, 1000, 4000):
        assert size(fit(dict(payload), limit, lists=("events",))) <= limit


def test_event_lines_are_compact_and_single_line():
    event = big_events()["cloudtrail"][5]
    line = event_line(event)
    assert "\n" not in line and len(line) <= 360
    assert line.startswith("2026-12-24T00:00:05.000Z aws:cloudtrail id=0000000000000006")
    assert "action=Action5" in line and "user=user-5" in line and "src=198.51.100.5" in line
    assert "fields" in line.rsplit("+", 1)[-1], "it says how many fields were left out"
    assert event_line({"_time": "t", "note": "two\nlines"}).count("\n") == 0
    assert clip("abcdef", 4) == "a..." and clip("abc", 4) == "abc"


# -- schemas -----------------------------------------------------------------------------


def test_the_tool_list_is_the_contract():
    names = [tool.name for tool in all_tools()]
    assert names == sorted(names) or len(names) == len(set(names))
    required = {
        # docs/spec/api.md, section 3
        "get_context", "run_query", "fetch_results", "count_by", "top_fields",
        "entity_timeline", "first_last_seen", "list_alerts", "get_alert", "list_rules",
        "get_rule", "propose_rule", "get_docs",
        # the brief
        "list_indexes", "explain_query", "get_event", "surrounding_events", "search_entities",
        "list_cases", "get_case", "add_case_note", "translate_query", "backtest_rule",
        # round 2: the bulk backtest and the price quote, built on the API's routes
        "backtest_rules", "get_backtest", "get_price_quote",
        # round 4: the alert response metrics, on the API's route
        "get_alert_metrics"}
    assert set(names) == required
    writers = sorted(tool.name for tool in all_tools() if not tool.read_only)
    # `backtest_rules` reads unless it is called with open_alerts by a role that may
    # open alerts; a tool that can write is not marked read-only.
    assert writers == sorted(WRITES) == ["add_case_note", "backtest_rules", "propose_rule"]


@pytest.mark.parametrize("tool", all_tools(), ids=lambda tool: tool.name)
def test_each_tool_definition_is_complete_and_its_examples_validate(tool):
    definition = tool.definition()
    assert re.match(r"^[A-Za-z0-9_.-]{1,128}$", definition["name"])
    assert definition["title"] and len(definition["description"]) >= 120
    assert "  " not in definition["description"], "descriptions are single spaced"
    declared = definition["inputSchema"]
    assert declared["type"] == "object" and declared["additionalProperties"] is False
    schema.check_schema(declared)
    for name, prop in declared.get("properties", {}).items():
        assert prop.get("description"), "%s.%s has no description" % (tool.name, name)
        assert re.match(r"^[a-z][a-z0-9_]*$", name)
    for name in declared.get("required", []):
        assert name in declared["properties"]
    assert tool.examples, "every tool has at least one example"
    for example in tool.examples:
        assert schema.validate(example, declared) == [], (tool.name, example)
        assert schema.validate(dict(example, not_an_argument=1), declared) != []
    hints = definition["annotations"]
    assert hints["readOnlyHint"] is tool.read_only and hints["destructiveHint"] is False
    assert hints["openWorldHint"] is False
    assert tool.permission, "every tool names the permission it needs"


def test_example_queries_in_tool_schemas_parse():
    checked = 0
    for tool in all_tools():
        for example in tool.examples:
            for key in ("query", "filter"):
                if key in example and tool.name != "translate_query":
                    parse(example[key])
                    checked += 1
    assert checked >= 5


def test_the_language_summary_examples_parse():
    queries = langdoc.all_queries()
    assert len(queries) >= 20
    for text in queries:
        parse(text)
    assert len(langdoc.MISTAKES) == 10
    assert len(langdoc.SUMMARY.encode("utf-8")) < 4096
    for name in langdoc.section_names():
        if "<" not in name:
            assert langdoc.section(name).strip()


def test_validator_messages_name_the_argument_and_the_fix():
    declared = get_tool("run_query").input_schema
    assert schema.validate({"query": "*"}, declared) == []
    assert schema.validate({}, declared) == ["query: is required"]
    wrong_type = schema.validate({"query": 5}, declared)
    assert wrong_type == ["query: must be a string, not a whole number"]
    extra = schema.validate({"query": "*", "limit": 5}, declared)
    assert extra and extra[0].startswith("limit: is not an argument of this tool (arguments:")
    assert "max_rows" in extra[0]
    assert schema.validate({"query": "*", "max_rows": 0}, declared) \
        == ["max_rows: must be 1 or more"]
    assert schema.validate({"query": "*", "max_rows": True}, declared) != [], \
        "true is not a whole number"
    assert schema.validate({"query": ""}, declared) != []
    assert schema.validate("text", declared) != []


def test_validator_keywords():
    assert schema.validate("b", {"enum": ["a", "c"]}) == ["arguments: must be one of a, c"]
    assert schema.validate([1, "x"], {"type": "array", "items": {"type": "integer"}}) != []
    assert schema.validate([1, 2, 3], {"type": "array", "maxItems": 2}) != []
    assert schema.validate("AB", {"type": "string", "pattern": "^[a-z]+$"}) != []
    assert schema.validate("ab", {"type": "string", "pattern": "^[a-z]+$"}) == []
    assert schema.validate(3, {"anyOf": [{"type": "string"}, {"type": "integer"}]}) == []
    assert schema.validate(3.5, {"anyOf": [{"type": "string"}, {"type": "integer"}]}) != []
    assert schema.validate(1.5, {"type": "number", "maximum": 2}) == []
    assert schema.validate(None, {"type": "null"}) == []
    assert schema.validate({"a": {"b": 1}}, {"type": "object", "properties": {
        "a": {"type": "object", "properties": {"b": {"type": "string"}}}}}) \
        == ["a.b: must be a string, not a whole number"]


def test_check_schema_refuses_what_the_validator_does_not_enforce():
    for unsupported in ({"type": "object", "patternProperties": {}},
                        {"type": "string", "format": "date-time"},
                        {"oneOf": [{"type": "string"}]}, {"$ref": "#/x"},
                        {"type": "object", "properties": {"a": {"allOf": []}}}):
        with pytest.raises(ValueError):
            schema.check_schema(unsupported)
    schema.check_schema({"type": "object", "properties": {"a": {"type": "string"}}})
