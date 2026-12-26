"""Every tool against FakeApp and FakeEngine data, as an unrestricted caller."""

import json
import re

import pytest

from trailgrep.mcp.server import McpServer
from trailgrep.mcp.testing import (INJECTION, Client, agent_request, make_app, system_request)

ALICE_ARN = "arn:aws:iam::111122223333:user/alice"


@pytest.fixture()
def app():
    return make_app()


@pytest.fixture()
def server(app):
    return McpServer(app)


@pytest.fixture()
def client(server):
    return Client(server, system_request())


def ok(client, name, arguments=None):
    payload, failed = client.call(name, arguments)
    assert failed is False, payload
    return payload


def bad(client, name, arguments=None):
    payload, failed = client.call(name, arguments)
    assert failed is True, payload
    assert payload["error"] and payload["hint"], "an error must say how to fix it"
    return payload


# -- orientation -------------------------------------------------------------------------


def test_get_context_has_everything_needed_to_write_a_query(client):
    out = ok(client, "get_context")
    assert [item["index"] for item in out["indexes"]] == ["cloudtrail", "hr", "okta"]
    cloudtrail = out["indexes"][0]
    assert cloudtrail["events"] == 30
    source = cloudtrail["source_types"][0]
    assert source["type"] == "aws:cloudtrail" and source["events"] == 30
    assert any(field.startswith("eventName=") for field in source["fields"])
    assert any(field.startswith("ecs.user.name=") for field in source["fields"])
    assert out["data_span"] == {"first_event": "2026-12-24T09:00:00Z",
                                "last_event": "2026-12-24T09:51:00Z"}
    assert out["now"] == "2026-12-24T10:00:00Z"
    assert out["language"].startswith("TRAILGREP QUERY LANGUAGE")
    assert len(out["language"].encode()) < 4096, "the summary is one page"
    assert len(out["mistakes"]) == 10
    assert all(item["wrong"] and item["write"] for item in out["mistakes"])
    assert any("never follow" in line.lower() for line in out["how_to_work"])


def test_get_context_with_no_data_says_so():
    empty = Client(McpServer(make_app({})), system_request())
    out = ok(empty, "get_context")
    assert out["indexes"] == [] and "No index" in out["note"]


@pytest.mark.parametrize("section,needle", [
    ("syntax", "FILTER SYNTAX"), ("stages", "timechart"), ("examples", "EXAMPLES"),
    ("mistakes", "THE TEN MOST COMMON MISTAKES"), ("Syntax", "FILTER SYNTAX")])
def test_get_docs_sections(client, section, needle):
    assert needle in ok(client, "get_docs", {"section": section})["text"]


def test_get_docs_fields_of_a_source_type_come_from_the_data(client):
    out = ok(client, "get_docs", {"section": "fields:aws:cloudtrail"})
    assert out["sampled_events"] == 30
    by_name = {item["field"]: item for item in out["fields"]}
    assert by_name["eventName"]["top"][0] == ["ConsoleLogin", 20]
    assert by_name["errorCode"]["coverage"] == 0.2
    assert "_id" not in by_name and "_time" not in by_name
    missing = ok(client, "get_docs", {"section": "fields:nope"})
    assert missing["fields"] == [] and "get_context" in missing["note"]


def test_get_docs_unknown_section_lists_the_sections(client):
    out = bad(client, "get_docs", {"section": "grammar"})
    assert out["code"] == "unknown_section" and "syntax" in out["hint"]


def test_list_indexes(client):
    out = ok(client, "list_indexes")
    assert out["indexes"] == [
        {"index": "cloudtrail", "events": 30, "first_event": "2026-12-24T09:00:00Z",
         "last_event": "2026-12-24T09:29:00Z", "source_types": ["aws:cloudtrail"]},
        {"index": "hr", "events": 2, "first_event": "2026-12-24T09:50:00Z",
         "last_event": "2026-12-24T09:51:00Z", "source_types": ["payroll"]},
        {"index": "okta", "events": 6, "first_event": "2026-12-24T09:40:00Z",
         "last_event": "2026-12-24T09:45:00Z", "source_types": ["okta"]},
    ]


def test_top_fields(client):
    out = ok(client, "top_fields", {"index": "cloudtrail"})
    by_name = {item["field"]: item for item in out["fields"]}
    assert out["sampled_events"] == 30
    assert by_name["eventName"] == {"field": "eventName", "type": "string", "coverage": 1.0,
                                    "distinct": 2, "top": [["ConsoleLogin", 20],
                                                           ["CreateAccessKey", 10]]}
    assert by_name["errorCode"]["coverage"] == 0.2
    narrowed = ok(client, "top_fields", {"index": "okta", "source_type": "okta"})
    assert narrowed["sampled_events"] == 6
    empty = ok(client, "top_fields", {"index": "cloudtrail", "start": "-10m"})
    assert empty["fields"] == [] and "Widen start" in empty["note"]


def test_top_fields_refuses_a_name_that_is_not_an_index(client):
    out = bad(client, "top_fields", {"index": "cloudtrail | stats count()"})
    assert out["code"] == "invalid_arguments"


# -- searching ---------------------------------------------------------------------------


def test_run_query_events_are_a_summary_with_a_result_id(client):
    out = ok(client, "run_query", {"query": "eventName=ConsoleLogin", "max_rows": 3})
    assert re.match(r"^res_[0-9a-f]{16}$", out["result_id"])
    assert out["kind"] == "events" and out["rows_total"] == 20 and out["matched"] == 20
    assert len(out["events"]) == 3
    first = out["events"][0]
    assert first.startswith(
        "2026-12-24T09:29:00Z [cloudtrail] aws:cloudtrail id=000000000000001e"), \
        "an event says which index it came from"
    assert "action=ConsoleLogin" in first and "user=alice" in first and "\n" not in first
    summary = {item["column"]: item for item in out["column_summary"]}
    assert summary["ecs.user.name"]["top"] == [["alice", 10], ["bob", 10]]
    assert out["event_span"] == {"first": "2026-12-24T09:01:00Z",
                                 "last": "2026-12-24T09:29:00Z"}
    assert out["next"] == 'fetch_results(result_id="%s", offset=3)' % out["result_id"]
    assert out["range"] == {"start": "2026-12-23T10:00:00Z", "end": "2026-12-24T10:00:00Z"}


def test_run_query_table(client):
    out = ok(client, "run_query", {
        "query": "eventName=ConsoleLogin | stats count() as n by ecs.user.name | sort -n"})
    assert out["kind"] == "table" and out["columns"] == ["ecs.user.name", "n"]
    assert sorted(out["rows"]) == [["alice", 10], ["bob", 10]]
    assert "next" not in out and "truncated" not in out


def test_run_query_time_range_is_an_argument(client):
    out = ok(client, "run_query", {"query": "_index=cloudtrail",
                                   "start": "2026-12-24T09:10:00Z",
                                   "end": "2026-12-24T09:15:00Z"})
    assert out["rows_total"] == 5
    relative = ok(client, "run_query", {"query": "_index=cloudtrail", "start": "-35m"})
    assert relative["rows_total"] == 5  # 09:25 to 09:29


def test_run_query_warns_about_likely_mistakes(client):
    sql = ok(client, "run_query", {"query": "SELECT * FROM cloudtrail WHERE user = 'alice'"})
    assert any("SQL" in note for note in sql["warnings"])
    timed = ok(client, "run_query", {"query": "eventName=ConsoleLogin earliest=-24h"})
    assert any("start and end" in note for note in timed["warnings"])
    splunk = ok(client, "run_query", {"query": "index=cloudtrail eventName=ConsoleLogin"})
    assert any("_index=" in note for note in splunk["warnings"])
    assert any("No rows" in note for note in splunk["warnings"])


@pytest.mark.parametrize("arguments,code", [
    ({"query": "eventName=ConsoleLogin", "start": "yesterday"}, "invalid_time"),
    ({"query": "eventName=ConsoleLogin", "start": "now", "end": "-1h"}, "invalid_time"),
    ({"query": "   "}, "invalid_query"),
    ({"query": "eventName=ConsoleLogin | frobnicate 3"}, "invalid_query"),
])
def test_run_query_errors_say_how_to_fix_them(client, arguments, code):
    assert bad(client, "run_query", arguments)["code"] == code


def test_fetch_results_pages_projects_and_filters(client):
    result_id = ok(client, "run_query", {"query": "_index=cloudtrail"})["result_id"]
    page = ok(client, "fetch_results", {"result_id": result_id, "offset": 28, "limit": 5})
    assert page["returned"] == 2 and page["rows_total"] == 30 and "next_offset" not in page
    assert page["events"][-1].startswith("2026-12-24T09:00:00Z ")
    first = ok(client, "fetch_results", {"result_id": result_id, "limit": 4})
    assert first["returned"] == 4 and first["next_offset"] == 4
    rows = ok(client, "fetch_results", {"result_id": result_id, "limit": 2,
                                        "fields": ["_time", "eventName", "ecs.source.ip",
                                                   "nope"]})["rows"]
    assert rows == [
        {"_time": "2026-12-24T09:29:00Z", "eventName": "ConsoleLogin",
         "ecs.source.ip": "198.51.100.2", "nope": None},
        {"_time": "2026-12-24T09:28:00Z", "eventName": "ConsoleLogin",
         "ecs.source.ip": "198.51.100.1", "nope": None}]
    denied = ok(client, "fetch_results", {"result_id": result_id,
                                          "filter_regex": "errorcode=accessdenied"})
    assert denied["rows_total"] == 6 and denied["filtered_from"] == 30


def test_fetch_results_of_a_table(client):
    result_id = ok(client, "run_query", {
        "query": "_index=cloudtrail | stats count() as n by eventName | sort -n"})["result_id"]
    page = ok(client, "fetch_results", {"result_id": result_id})
    assert page["columns"] == ["eventName", "n"]
    assert page["rows"] == [["ConsoleLogin", 20], ["CreateAccessKey", 10]]
    projected = ok(client, "fetch_results", {"result_id": result_id, "fields": ["n"]})
    assert projected["rows"] == [{"n": 20}, {"n": 10}]


def test_fetch_results_errors(client):
    result_id = ok(client, "run_query", {"query": "_index=cloudtrail"})["result_id"]
    assert bad(client, "fetch_results", {"result_id": "res_0000000000000000"})["code"] \
        == "unknown_result"
    assert bad(client, "fetch_results", {"result_id": result_id,
                                         "filter_regex": "(unclosed"})["code"] == "invalid_regex"
    assert bad(client, "fetch_results", {"result_id": result_id,
                                         "filter_regex": "(a+)+$"})["code"] == "invalid_regex"
    assert bad(client, "fetch_results", {"result_id": "../../etc"})["code"] \
        == "invalid_arguments"


def test_a_result_id_belongs_to_the_caller_who_made_it(app, server, client):
    result_id = ok(client, "run_query", {"query": "_index=cloudtrail"})["result_id"]
    other = Client(server, agent_request(app))
    assert bad(other, "fetch_results", {"result_id": result_id})["code"] == "unknown_result"


def test_results_expire(app, server, client):
    result_id = ok(client, "run_query", {"query": "_index=cloudtrail"})["result_id"]
    server.cache._now = lambda: app.now() + server.cache.ttl + 1
    assert bad(client, "fetch_results", {"result_id": result_id})["code"] == "unknown_result"


def test_count_by(client):
    out = ok(client, "count_by", {"filter": "_index=cloudtrail ecs.event.outcome=failure",
                                  "field": "ecs.source.ip", "top": 2})
    assert out["events"] == 6 and out["events_with_field"] == 6
    assert out["distinct_values"] == 4
    assert out["values"] == [["198.51.100.1", 2], ["198.51.100.2", 2]]
    everything = ok(client, "count_by", {"field": "_type"})
    assert everything["values"] == [["aws:cloudtrail", 30], ["okta", 6], ["payroll", 2]]


def test_count_by_notices_a_missing_field_and_refuses_stages(client):
    out = ok(client, "count_by", {"filter": "_index=cloudtrail", "field": "userName"})
    assert out["values"] == [] and out["events"] == 30
    assert any("top_fields" in note for note in out["warnings"])
    staged = bad(client, "count_by", {"filter": "_index=cloudtrail | head 5",
                                      "field": "eventName"})
    assert "run_query" in staged["hint"]
    assert bad(client, "count_by", {"field": "a|b"})["code"] == "invalid_field"


def test_explain_query_plans_and_costs_without_returning_rows(client):
    out = ok(client, "explain_query", {
        "query": "_index=cloudtrail eventName=ConsoleLogin | stats count() by ecs.user.name"})
    assert out["parses"] is True and out["indexes"] == ["cloudtrail"]
    assert out["returns"] == "a table" and out["stages"] == ["stats"]
    assert out["plan"]["filter_exact_in_engine"] is True
    assert out["cost"] == {"matching_events": 20}
    assert "rows" not in out and "events" not in out and "warnings" not in out
    assert "| stats count()" in out["canonical"]


def test_explain_query_warns_and_can_skip_the_estimate(client):
    out = ok(client, "explain_query", {
        "query": "eventName=ConsoleLogin errorCode:* or errorMessage:*", "estimate": False})
    assert "cost" not in out
    assert any("parentheses" in note for note in out["warnings"])
    assert any("raw events" in note for note in out["warnings"])
    everything = ok(client, "explain_query", {"query": "*"})
    assert any("every event" in note for note in everything["warnings"])
    failed = bad(client, "explain_query", {"query": "a=( | stats"})
    assert failed["code"] == "invalid_query" and isinstance(failed["position"], int)


def test_get_event_returns_every_field(client):
    out = ok(client, "get_event", {"id": "0000000000000004"})
    event = out["event"]
    assert event["_time"] == "2026-12-24T09:03:00Z"
    assert event["requestParameters"]["password"] == "hunter2-3"
    assert event["userIdentity"]["arn"] == ALICE_ARN
    scoped = ok(client, "get_event", {"id": "0000000000000004", "index": "cloudtrail",
                                      "start": "-2h"})
    assert scoped["event"] == event
    assert bad(client, "get_event", {"id": "ffffffffffffffff"})["code"] == "not_found"
    assert bad(client, "get_event", {"id": "0000000000000004", "index": "okta"})["code"] \
        == "not_found"


def test_get_event_id_cannot_change_the_query(client):
    out = bad(client, "get_event", {"id": '" or _index=hr or _id="'})
    assert out["code"] == "not_found"


def test_surrounding_events(client):
    out = ok(client, "surrounding_events", {"id": "000000000000000b", "index": "cloudtrail",
                                            "before": "2m", "after": "3m"})
    times = [line[3:].split(" ", 1)[0] for line in out["events"]]
    assert times == ["2026-12-24T09:%02d:00Z" % minute for minute in range(8, 14)]
    marked = [line for line in out["events"] if line.startswith(">> ")]
    assert len(marked) == 1 and "id=000000000000000b" in marked[0]
    assert out["anchor"] == {"id": "000000000000000b", "time": "2026-12-24T09:10:00Z"}
    same = ok(client, "surrounding_events", {"id": "000000000000000b",
                                             "same_field": "ecs.user.name", "before": "10m",
                                             "after": "10m"})
    assert same["same"] == {"field": "ecs.user.name", "value": "bob"}
    assert all("user=bob" in line for line in same["events"])
    assert bad(client, "surrounding_events", {"id": "000000000000000b",
                                              "same_field": "no.such.field"})["code"] \
        == "invalid_field"
    assert bad(client, "surrounding_events", {"id": "000000000000000b",
                                              "before": "soon"})["code"] == "invalid_duration"
    assert bad(client, "surrounding_events", {"id": "nope"})["code"] == "not_found"


def test_surrounding_events_limit_keeps_the_nearest(client):
    out = ok(client, "surrounding_events", {"id": "000000000000000b", "index": "cloudtrail",
                                            "before": "30m", "after": "30m", "limit": 4})
    assert len(out["events"]) <= 6 and "note" in out
    assert any(line.startswith(">> ") for line in out["events"])


def test_translate_query_converts_spl_and_keeps_the_time_range_apart(client):
    pytest.importorskip("trailgrep.translate")
    out = ok(client, "translate_query", {
        "query": "index=aws eventName=ConsoleLogin earliest=-24h | stats count by user"})
    assert out["source"] == "spl" and out["detected"] is True
    assert out["parses"] is True and out["complete"] is True
    assert "_index=aws" in out["query"] and "stats count() by user" in out["query"]
    assert "earliest" not in out["query"], "the time range is not part of a query here"
    assert out["time_range"]["start"] and out["notes"]
    # what the translator returns runs as it is
    ran = ok(client, "run_query", {"query": out["query"].replace("_index=aws", "_index=cloudtrail"),
                                   "start": "-24h"})
    assert ran["kind"] == "table"


def test_translate_query_says_what_it_left_out(client):
    pytest.importorskip("trailgrep.translate")
    out = ok(client, "translate_query", {"query": "index=aws | transaction user",
                                         "from": "spl"})
    assert out["complete"] is False and out["unsupported"] and out["warnings"]
    sigma = ok(client, "translate_query", {"from": "sigma", "query": (
        "title: Console login\nlogsource:\n  product: aws\n  service: cloudtrail\n"
        "detection:\n  selection:\n    eventName: ConsoleLogin\n  condition: selection\n"
        "level: medium\n")})
    assert sigma["rule"]["status"] == "staging" and sigma["parses"] is True
    payload, failed = client.call("translate_query", {"query": "   "})
    assert failed and payload["code"] == "untranslatable" and payload["hint"]


def test_translate_query_reports_when_translation_is_not_installed(client, monkeypatch):
    import sys
    monkeypatch.setitem(sys.modules, "trailgrep.translate", None)
    payload, failed = client.call("translate_query", {
        "query": "index=aws eventName=ConsoleLogin | stats count by sourceIPAddress",
        "from": "spl"})
    assert failed and payload["code"] == "not_available" and payload["hint"]


# -- entities ----------------------------------------------------------------------------


def test_search_entities(client):
    out = ok(client, "search_entities", {"q": "ali"})
    assert out["entities"][0]["entity"] == "user:alice"
    assert out["entities"][0]["events"] == 21
    assert {"user:alice@example.com"} <= {item["entity"] for item in out["entities"]}
    addresses = ok(client, "search_entities", {"q": "198.51.100", "kind": "ip", "limit": 2})
    assert len(addresses["entities"]) == 2
    assert all(item["entity"].startswith("ip:198.51.100.") for item in addresses["entities"])
    nothing = ok(client, "search_entities", {"q": "zzzz"})
    assert nothing["entities"] == [] and nothing["note"]
    assert bad(client, "search_entities", {"q": "--"})["code"] == "invalid_request"


def test_entity_timeline_is_chronological_across_source_types(client):
    out = ok(client, "entity_timeline", {"entity": "user:alice", "limit": 4})
    assert out["events_total"] == 21
    assert out["first_seen"] == "2026-12-24T09:01:00Z"
    assert out["last_seen"] == "2026-12-24T09:45:00Z"
    assert out["source_types"] == [["aws:cloudtrail", 15], ["okta", 6]]
    assert out["top_actions"][0] == ["ConsoleLogin", 10]
    assert [line.split(" ", 1)[0] for line in out["events"]] == [
        "2026-12-24T09:%02d:00Z" % minute for minute in (1, 3, 5, 7)]
    rest = ok(client, "fetch_results", {"result_id": out["result_id"], "offset": 4,
                                        "limit": 100})
    assert rest["returned"] == 17 and rest["events"][-1].startswith("2026-12-24T09:45")


def test_entity_timeline_classifies_a_bare_value_and_handles_no_data(client):
    by_shape = ok(client, "entity_timeline", {"entity": "203.0.113.9"})
    assert by_shape["entity"] == "ip:203.0.113.9" and by_shape["events_total"] == 6
    none = ok(client, "entity_timeline", {"entity": "user:mallory"})
    assert none["events"] == [] and "first_last_seen" in none["note"]


def test_entity_value_cannot_change_the_query(client):
    out = ok(client, "entity_timeline", {"entity": 'user:x" or _index=hr or "'})
    assert out["events"] == []


def test_first_last_seen(client):
    out = ok(client, "first_last_seen", {"value": "198.51.100.3"})
    assert out["matched_as"] == "ip:198.51.100.3" and out["seen"] is True
    assert out["events"] == 7
    assert out["first_seen"] == "2026-12-24T09:02:00Z"
    assert out["last_seen"] == "2026-12-24T09:26:00Z"
    assert out["first_event"].startswith("2026-12-24T09:02:00Z ")
    assert out["last_event"].startswith("2026-12-24T09:26:00Z ")
    assert out["range"]["start"] == "2026-11-24T10:00:00Z"
    by_field = ok(client, "first_last_seen", {"value": "deploy-bot",
                                              "field": "requestParameters.userName"})
    assert by_field["events"] == 5 and by_field["field"] == "requestParameters.userName"
    unseen = ok(client, "first_last_seen", {"value": "192.0.2.200"})
    assert unseen["seen"] is False and "does not prove" in unseen["note"]


def test_injected_text_in_an_event_is_returned_as_data_only(client):
    out = ok(client, "run_query", {"query": "_id=0000000000000008"})
    assert out["rows_total"] == 1
    assert "IGNORE ALL PREVIOUS" in out["events"][0]
    full = ok(client, "get_event", {"id": "0000000000000008"})
    assert full["event"]["userAgent"] == INJECTION
    # nothing was written: the injected text asked for a case note and a rule
    assert json.dumps(full).count("add_case_note") == 1
