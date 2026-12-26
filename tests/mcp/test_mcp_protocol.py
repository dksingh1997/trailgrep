"""Protocol conformance over an in-memory transport: both eras of client, listing,
calling, errors, cancellation and malformed input."""

import json

import pytest

from trailgrep.mcp import jsonrpc
from trailgrep.mcp.registry import all_tools, tool_names
from trailgrep.mcp.server import (FORBIDDEN, INSTRUCTIONS, LEGACY_VERSIONS, META_SERVER_INFO,
                               PROTOCOL_VERSION, SUPPORTED_VERSIONS, McpServer)
from trailgrep.mcp.testing import (Client, agent_request, make_app, modern_meta, system_request)


@pytest.fixture()
def app():
    return make_app()


@pytest.fixture()
def server(app):
    return McpServer(app)


@pytest.fixture()
def client(server):
    return Client(server, system_request())


@pytest.fixture()
def legacy(server):
    return Client(server, system_request(), modern=False)


# -- discovery and handshake -----------------------------------------------------------


def test_discover_describes_the_server(client):
    result = client.result("server/discover")
    assert result["resultType"] == "complete"
    assert result["supportedVersions"][0] == PROTOCOL_VERSION
    assert set(result["supportedVersions"]) == set(SUPPORTED_VERSIONS)
    assert set(result["capabilities"]) == {"tools", "resources", "prompts"}
    assert result["instructions"] == INSTRUCTIONS
    assert result["ttlMs"] >= 0 and result["cacheScope"] == "public"
    info = result["_meta"][META_SERVER_INFO]
    assert info["name"] == "trailgrep" and info["version"]


def test_modern_request_needs_no_handshake_and_carries_result_type(client):
    result = client.result("tools/list")
    assert result["resultType"] == "complete"
    assert result["cacheScope"] in ("public", "private") and result["ttlMs"] >= 0
    assert result["_meta"][META_SERVER_INFO]["name"] == "trailgrep"


def test_unsupported_version_lists_the_supported_ones(client):
    meta = modern_meta()
    meta["io.modelcontextprotocol/protocolVersion"] = "1900-01-01"
    reply = client.send({"jsonrpc": "2.0", "id": 1, "method": "tools/list",
                         "params": {"_meta": meta}})
    assert reply["error"]["code"] == jsonrpc.UNSUPPORTED_VERSION == -32022
    assert reply["error"]["data"]["requested"] == "1900-01-01"
    assert PROTOCOL_VERSION in reply["error"]["data"]["supported"]


def test_modern_request_without_client_capabilities_is_invalid_params(client):
    reply = client.send({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {
        "_meta": {"io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION}}})
    assert reply["error"]["code"] == jsonrpc.INVALID_PARAMS


def test_handshake_initialize_then_operate(legacy):
    result = legacy.result("initialize", {
        "protocolVersion": "2025-11-25", "capabilities": {},
        "clientInfo": {"name": "old-client", "version": "1.0"}})
    assert result["protocolVersion"] == "2025-11-25"
    assert set(result["capabilities"]) == {"tools", "resources", "prompts"}
    assert result["serverInfo"]["name"] == "trailgrep"
    assert "get_context" in result["instructions"]
    assert "resultType" not in result
    legacy.notify("notifications/initialized")
    listed = legacy.result("tools/list")
    assert "resultType" not in listed and "ttlMs" not in listed
    assert [tool["name"] for tool in listed["tools"]] == tool_names()


@pytest.mark.parametrize("version", LEGACY_VERSIONS)
def test_handshake_echoes_each_supported_legacy_version(legacy, version):
    result = legacy.result("initialize", {"protocolVersion": version, "capabilities": {}})
    assert result["protocolVersion"] == version


def test_handshake_with_unknown_version_answers_with_one_the_server_speaks(legacy):
    result = legacy.result("initialize", {"protocolVersion": "2099-01-01",
                                          "capabilities": {}})
    assert result["protocolVersion"] == LEGACY_VERSIONS[0]


def test_initialize_without_version_is_invalid_params(legacy):
    reply = legacy.request("initialize", {"capabilities": {}})
    assert reply["error"]["code"] == jsonrpc.INVALID_PARAMS
    assert "supported" in reply["error"]["data"]


def test_ping_answers_empty_in_both_eras(client, legacy):
    assert legacy.result("ping") == {}
    modern = client.result("ping")
    assert modern.pop("resultType") == "complete"
    modern.pop("_meta")
    assert modern == {}


# -- tools/list -----------------------------------------------------------------------


def test_tools_list_is_complete_deterministic_and_well_formed(client):
    first = client.result("tools/list")["tools"]
    second = client.result("tools/list")["tools"]
    assert first == second
    names = [tool["name"] for tool in first]
    assert len(names) == len(set(names)) == len(all_tools())
    for tool in first:
        assert 1 <= len(tool["name"]) <= 128
        assert set(tool["name"]) <= set("abcdefghijklmnopqrstuvwxyz_")
        assert len(tool["description"]) > 80, tool["name"]
        assert tool["title"]
        schema = tool["inputSchema"]
        assert schema["type"] == "object" and schema["additionalProperties"] is False
        for name, prop in schema.get("properties", {}).items():
            assert prop.get("description"), "%s.%s has no description" % (tool["name"], name)
        hints = tool["annotations"]
        assert hints["destructiveHint"] is False and hints["openWorldHint"] is False


def test_only_three_tools_are_not_read_only(client):
    tools = client.result("tools/list")["tools"]
    writers = sorted(tool["name"] for tool in tools if not tool["annotations"]["readOnlyHint"])
    assert writers == ["add_case_note", "backtest_rules", "propose_rule"]


def test_every_tool_of_the_contract_exists():
    contract = {"get_context", "get_docs", "top_fields", "run_query", "fetch_results",
                "count_by", "entity_timeline", "first_last_seen", "list_alerts", "get_alert",
                "list_rules", "get_rule", "propose_rule"}
    added = {"list_indexes", "explain_query", "get_event", "surrounding_events",
             "search_entities", "list_cases", "get_case", "add_case_note", "translate_query",
             "backtest_rule", "backtest_rules", "get_backtest", "get_price_quote",
             "get_alert_metrics"}
    assert set(tool_names()) == contract | added


def test_tools_list_shows_only_what_the_caller_may_call(app, server):
    request = agent_request(app)  # built-in role `agent`: no cases, no entities
    listed = Client(server, request).result("tools/list")
    names = {tool["name"] for tool in listed["tools"]}
    assert "run_query" in names and "propose_rule" in names and "get_alert" in names
    assert not names & {"list_cases", "get_case", "add_case_note"}
    assert listed["cacheScope"] == "private"


def test_bad_cursor_is_invalid_params(client):
    reply = client.request("tools/list", {"cursor": "not-a-cursor"})
    assert reply["error"]["code"] == jsonrpc.INVALID_PARAMS
    assert "cursor" in reply["error"]["message"]


# -- tools/call ------------------------------------------------------------------------


def test_call_returns_text_and_structured_content(client):
    result = client.result("tools/call", {"name": "count_by",
                                          "arguments": {"field": "ecs.user.name"}})
    assert result["isError"] is False and result["resultType"] == "complete"
    assert [block["type"] for block in result["content"]] == ["text"]
    text = result["content"][0]["text"]
    assert "\n" not in text
    assert json.loads(text) == result["structuredContent"]
    assert result["structuredContent"]["values"] == [["alice", 21], ["bob", 15], ["carol", 2]]


def test_unknown_tool_is_a_protocol_error(client):
    reply = client.request("tools/call", {"name": "delete_everything", "arguments": {}})
    assert reply["error"]["code"] == jsonrpc.INVALID_PARAMS
    assert reply["error"]["message"].startswith("Unknown tool")
    assert "run_query" in reply["error"]["data"]["tools"]


def test_call_without_a_name_or_with_bad_arguments_is_a_protocol_error(client):
    assert client.request("tools/call", {})["error"]["code"] == jsonrpc.INVALID_PARAMS
    reply = client.request("tools/call", {"name": "run_query", "arguments": ["x"]})
    assert reply["error"]["code"] == jsonrpc.INVALID_PARAMS


def test_invalid_arguments_are_a_tool_error_with_an_example(client):
    payload, failed = client.call("run_query", {"query": 5, "limit": 3})
    assert failed is True
    assert payload["code"] == "invalid_arguments"
    assert "query: must be a string" in payload["error"]
    assert "limit: is not an argument of this tool" in payload["error"]
    assert "Example of valid arguments" in payload["hint"]


def test_query_error_passes_the_parser_position_through(client):
    payload, failed = client.call("run_query", {"query": "eventName=("})
    assert failed is True and payload["code"] == "invalid_query"
    assert payload["position"] == 11
    assert payload["near"].endswith("^")
    assert "get_docs" in payload["hint"]


def test_unknown_method_and_bad_params(client):
    reply = client.request("tools/destroy")
    assert reply["error"]["code"] == jsonrpc.METHOD_NOT_FOUND
    assert "tools/call" in reply["error"]["data"]["methods"]
    reply = client.send({"jsonrpc": "2.0", "id": 9, "method": "tools/list", "params": [1]})
    assert reply["error"]["code"] == jsonrpc.INVALID_PARAMS and reply["id"] == 9


# -- malformed input ---------------------------------------------------------------------


@pytest.mark.parametrize("raw", ["{not json", "", "\xff\xfe".encode("latin-1"), b"\xff\xfe{"])
def test_bad_json_is_a_parse_error_with_null_id(client, raw):
    reply = client.send(raw)
    assert reply["error"]["code"] == jsonrpc.PARSE_ERROR == -32700
    assert reply["id"] is None and reply["jsonrpc"] == "2.0"


@pytest.mark.parametrize("message", [
    [], [{"jsonrpc": "2.0", "id": 1, "method": "ping"}], 5, '"text"', None,
    {"id": 1, "method": "ping"}, {"jsonrpc": "1.0", "id": 1, "method": "ping"},
    {"jsonrpc": "2.0", "id": 1}, {"jsonrpc": "2.0", "id": 1, "method": ""},
    {"jsonrpc": "2.0", "id": None, "method": "ping"},
    {"jsonrpc": "2.0", "id": 1.5, "method": "ping"},
    {"jsonrpc": "2.0", "id": True, "method": "ping"},
    {"jsonrpc": "2.0", "id": {"a": 1}, "method": "ping"},
])
def test_invalid_requests(client, message):
    reply = client.send(message)
    assert reply["error"]["code"] == jsonrpc.INVALID_REQUEST == -32600


def test_invalid_request_keeps_a_readable_id(client):
    reply = client.send({"jsonrpc": "1.0", "id": "abc", "method": "ping"})
    assert reply["id"] == "abc"


def test_string_and_number_ids_are_echoed(client):
    assert client.request("ping", request_id="req-7")["id"] == "req-7"
    assert client.request("ping", request_id=0)["id"] == 0


def test_notifications_and_responses_get_no_reply(client):
    assert client.send({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert client.send({"jsonrpc": "2.0", "method": "notifications/whatever"}) is None
    assert client.send({"jsonrpc": "2.0", "id": 4, "result": {}}) is None
    assert client.send({"jsonrpc": "2.0", "id": 4, "error": {"code": 1, "message": "x"}}) is None


def test_internal_failure_never_leaks_a_traceback(app, server, client, monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("secret internal detail /etc/hosts")
    monkeypatch.setattr(app, "query", boom)
    reply = client.request("tools/call", {"name": "count_by",
                                          "arguments": {"field": "ecs.user.name"}})
    assert reply["error"]["code"] == jsonrpc.INTERNAL_ERROR
    assert "secret internal detail" not in json.dumps(reply)
    assert any("RuntimeError" in line for line in app.logs)


# -- authorisation and audit ----------------------------------------------------------


def test_caller_without_agents_use_is_refused_and_audited(app, server):
    request = agent_request(app, role={"name": "no-mcp", "permissions": ["query:run"],
                                       "indexes": ["*"]}, username="no-mcp")
    reply = Client(server, request).request("tools/list")
    assert reply["error"]["code"] == FORBIDDEN
    assert "agents:use" in reply["error"]["message"]
    assert app.audit_log[-1]["action"] == "access.denied"
    assert app.audit_log[-1]["outcome"] == "denied"
    # ping and discovery need no permission: a client can always learn why it is refused
    assert "error" not in Client(server, request).request("ping")


def test_every_tool_call_is_audited_with_its_queries(app, client):
    client.call("count_by", {"field": "ecs.user.name", "filter": "eventName=ConsoleLogin"})
    entry = app.audit_log[-1]
    assert entry["action"] == "mcp.tool.count_by" and entry["outcome"] == "success"
    assert entry["detail"]["arguments"]["field"] == "ecs.user.name"
    assert len(entry["detail"]["queries"]) == 2
    assert entry["detail"]["queries"][0]["query"].startswith("eventName=ConsoleLogin | stats")
    assert all(item["source"] == "mcp" for item in app.queries)
    assert app.usage_log[-1]["metric"] == "mcp_tool_calls"


def test_failed_and_denied_tool_calls_are_audited(app, server, client):
    client.call("run_query", {"query": "eventName=("})
    assert app.audit_log[-1]["outcome"] == "failure"
    assert app.audit_log[-1]["detail"]["error"] == "invalid_query"
    agent = Client(server, agent_request(app))
    payload, failed = agent.call("add_case_note", {"case_id": "case_1", "text": "x"})
    assert failed and payload["code"] == "forbidden" and "cases:write" in payload["error"]
    assert app.audit_log[-1]["action"] == "mcp.tool.add_case_note"
    assert app.audit_log[-1]["outcome"] == "denied"


# -- cancellation ------------------------------------------------------------------------


def test_cancelling_a_request_in_flight_stops_it_and_sends_no_response(app, server):
    client = Client(server, system_request(), connection="conn-1")
    real = app.query
    seen = []

    def cancelling_query(request, text, *args, **kwargs):
        seen.append(text)
        if len(seen) == 1:  # the client cancels while the first query runs
            client.notify("notifications/cancelled",
                          {"requestId": 41, "reason": "user pressed stop"})
        return real(request, text, *args, **kwargs)

    app.query = cancelling_query
    reply = client.send({"jsonrpc": "2.0", "id": 41, "method": "tools/call", "params": {
        "name": "get_context", "arguments": {}, "_meta": modern_meta()}})
    assert reply is None
    assert len(seen) == 1, "work continued after the cancellation"
    assert server.in_flight() == 0
    assert app.audit_log[-1]["detail"]["error"] == "cancelled"


def test_cancellation_is_scoped_to_the_connection(app, server):
    client = Client(server, system_request(), connection="conn-1")
    other = Client(server, system_request(), connection="conn-2")
    real = app.query

    def query(request, text, *args, **kwargs):
        other.notify("notifications/cancelled", {"requestId": 5})
        return real(request, text, *args, **kwargs)

    app.query = query
    reply = client.request("tools/call", {"name": "count_by",
                                          "arguments": {"field": "ecs.user.name"}},
                           request_id=5)
    assert reply["result"]["isError"] is False


@pytest.mark.parametrize("params", [{"requestId": 999}, {"requestId": "nope"}, {},
                                    {"requestId": None}, {"requestId": [1]}])
def test_invalid_or_late_cancellations_are_ignored(client, server, params):
    client.notify("notifications/cancelled", params)
    assert server.cancel(12345) is False
    assert client.result("ping") is not None


# -- resources and prompts -----------------------------------------------------------------


def test_resources_list_and_read(client):
    listed = client.result("resources/list")
    uris = [item["uri"] for item in listed["resources"]]
    assert "trailgrep://docs/syntax" in uris and "trailgrep://docs/mistakes" in uris
    assert listed["cacheScope"] == "public" and listed["ttlMs"] >= 0
    read = client.result("resources/read", {"uri": "trailgrep://docs/stages"})
    content = read["contents"][0]
    assert content["uri"] == "trailgrep://docs/stages" and content["mimeType"] == "text/plain"
    assert "timechart" in content["text"]
    assert read["ttlMs"] >= 0 and read["cacheScope"] == "public"
    assert client.result("resources/templates/list")["resourceTemplates"] == []


def test_missing_resource_error_code_depends_on_the_era(client, legacy):
    modern = client.request("resources/read", {"uri": "trailgrep://docs/nope"})
    assert modern["error"]["code"] == -32602
    assert modern["error"]["data"]["uri"] == "trailgrep://docs/nope"
    old = legacy.request("resources/read", {"uri": "file:///etc/hosts"})
    assert old["error"]["code"] == -32002


def test_prompts_are_the_skills(client):
    listed = client.result("prompts/list")["prompts"]
    names = [prompt["name"] for prompt in listed]
    assert "triage-alert" in names and len(names) == 10
    for prompt in listed:
        assert prompt["description"] and prompt["arguments"][0]["name"] == "input"
    got = client.result("prompts/get", {"name": "triage-alert",
                                        "arguments": {"input": "alr_123"}})
    message = got["messages"][0]
    assert message["role"] == "user" and message["content"]["type"] == "text"
    assert "get_alert" in message["content"]["text"]
    assert message["content"]["text"].endswith("Work on this: alr_123")
    assert "trailgrep://skills/triage-alert" in [
        item["uri"] for item in client.result("resources/list")["resources"]]


def test_unknown_prompt_and_bad_prompt_arguments(client):
    reply = client.request("prompts/get", {"name": "nope"})
    assert reply["error"]["code"] == jsonrpc.INVALID_PARAMS
    reply = client.request("prompts/get", {"name": "triage-alert", "arguments": {"input": 5}})
    assert reply["error"]["code"] == jsonrpc.INVALID_PARAMS
