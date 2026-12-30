"""A search tool never gives an answer made from part of the events as if it were whole.

Each tool here either computes its numbers over everything that matches (the engine is
asked for the aggregate) or says, in a field and in the words an agent reads, that the
answer is partial and how: `partial`, `complete: false` with `note`, `<name>_exact:
false`, `<list>_not_listed`.

`LowScan` is the test app with the scan limit an operator set (`query_max_scan_limit`),
applied the way the server applies it; with the stock limit the same happens above
200,000 matching events. `ShortReads` returns fewer events than a tool asks for, as the
server does for a caller under `query_max_limit`.
"""

import json
import time

import pytest

from trailgrep.engine.fake import FakeEngine
from trailgrep.mcp import tools_search
from trailgrep.mcp.server import McpServer
from trailgrep.mcp.testing import NOW, Client, ScopedApp, agent_request, make_app, system_request
from trailgrep.mcp.tools_search import STORE_ROWS
from trailgrep.query.predicate import rfc3339_micros

SCAN = 500
EVENTS = 3000
MASKED = {"name": "limited-analyst", "indexes": ["idx"],
          "permissions": ["agents:use", "query:run", "indexes:read"],
          "masked_fields": ["requestParameters.password"]}


class LowScan(ScopedApp):
    scan_limit = SCAN

    def query(self, request, text, start=None, end=None, limit=100, max_scan=None,
              source="api"):
        max_scan = min(int(max_scan or 200000), self.scan_limit)
        return ScopedApp.query(self, request, text, start, end, limit, max_scan, source)


class ShortReads(ScopedApp):
    most = 300

    def query(self, request, text, start=None, end=None, limit=100, max_scan=None,
              source="api"):
        return ScopedApp.query(self, request, text, start, end, min(limit, self.most),
                               max_scan, source)


class CutGroups(ScopedApp):
    """Every count by source type stopped early, as when the engine cuts a list of
    groups; a count without the grouping is whole."""

    def query(self, request, text, start=None, end=None, limit=100, max_scan=None,
              source="api"):
        result = ScopedApp.query(self, request, text, start, end, limit, max_scan, source)
        if " by _type" in text:
            result.meta = dict(result.meta or {}, partial=True, exact=False, more=True)
        return result


def stamp(seconds_ago):
    return time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(NOW - seconds_ago))


def event(number, type_name=None, seconds_ago=None):
    """Event `number`: 0 is the newest, one every 20 seconds going back."""
    return {"_time": stamp(1 + number * 20 if seconds_ago is None else seconds_ago),
            "_id": "%016x" % (number + 1),
            "_type": type_name or "t%02d" % (number % 3),
            "eventName": "Action%d" % (number % 7), "msg": "hello world %d" % number,
            "sourceIPAddress": "198.51.100.7",
            "requestParameters": {"password": "pw-not-real-%d" % number},
            "ecs": {"user": {"name": "user%d" % (number % 4)},
                    "source": {"ip": "198.51.100.7"},
                    "event": {"action": "Action%d" % (number % 7)}}}


def client_of(app, request=None):
    return Client(McpServer(app), request or system_request())


def app_of(kind, count, type_name=None):
    engine = FakeEngine()
    engine.add("idx", [event(number, type_name) for number in range(count)])
    return kind(engine=engine)


def masked_low_scan():
    """A caller whose role masks a field, behind the scan limit. The server answers a
    query on a normalised field from the events it reads itself, as they are left after
    masking; for a source type it knows, the address is still there."""
    app = app_of(LowScan, EVENTS, "aws:cloudtrail")
    return client_of(app, agent_request(app, role=MASKED))


@pytest.fixture(scope="module")
def low():
    """3,000 events behind a scan limit of 500."""
    return client_of(app_of(LowScan, EVENTS))


@pytest.fixture(scope="module")
def stock():
    """The same 3,000 events with the stock scan limit."""
    return client_of(app_of(ScopedApp, EVENTS))


def ok(client, name, arguments):
    payload, failed = client.call(name, arguments)
    assert not failed, payload
    return payload


def ids(lines):
    return [part[3:] for line in lines for part in line.split() if part.startswith("id=")]


# --------------------------------------------------------------------------- run_query


def test_events_cut_under_a_filter_checked_event_by_event_say_so():
    """1,200 events match a glob over a whole value, which the engine cannot answer
    exactly: the server says `exact: false, more: true` and `matched` is the number
    read. The result kept 1,000 and said nothing."""
    client = client_of(app_of(ScopedApp, 1200))
    payload = ok(client, "run_query", {"query": "msg=*world*", "start": "-30d", "max_rows": 1})
    assert payload["kind"] == "events" and payload["rows_total"] == STORE_ROWS
    assert payload["complete"] is False and payload["matched_exact"] is False
    assert "rows_left_out" not in payload, "nobody counted the events that match"
    assert "how many is not known" in payload["note"]
    assert "the %d events kept" % STORE_ROWS in payload["summary_covers"]
    last = ok(client, "fetch_results", {"result_id": payload["result_id"],
                                        "offset": STORE_ROWS - 10, "limit": 50})
    assert last["returned"] == 10 and "next_offset" not in last
    assert last["complete"] is False and last["note"] == payload["note"]


def test_the_events_read_so_far_are_not_called_the_events_that_matched():
    """A role masks a field and the query has a free-text term, so the server reads the
    events itself and counts what it read: 1,501 of 3,000. That was shown as "1501
    events matched" with `rows_left_out: 501`."""
    app = app_of(ScopedApp, EVENTS)
    client = client_of(app, agent_request(app, role=MASKED))
    payload = ok(client, "run_query", {"query": "hello", "start": "-30d", "max_rows": 1})
    assert payload["rows_total"] == STORE_ROWS and payload["complete"] is False
    assert payload["matched_exact"] is False and "rows_left_out" not in payload
    assert "(at least %d)" % payload["matched"] in payload["note"]
    assert "events matched;" not in payload["note"]


def test_a_counted_cut_still_gives_the_number_left_out(stock):
    payload = ok(stock, "run_query", {"query": "_index=idx", "start": "-30d", "max_rows": 1})
    assert (payload["complete"], payload["rows_left_out"]) == (False, EVENTS - STORE_ROWS)
    assert payload["matched"] == EVENTS and "matched_exact" not in payload


def test_fewer_events_than_the_tool_keeps_are_still_a_cut_when_the_server_has_more():
    """The server returns at most 300 events to this caller and says `more`. The result
    is shorter than the 1,000 a result may keep, which used to read as "all of them"."""
    client = client_of(app_of(ShortReads, 500))
    payload = ok(client, "run_query", {"query": "_index=idx", "start": "-30d", "max_rows": 1})
    assert payload["rows_total"] == 300
    assert (payload["complete"], payload["rows_left_out"]) == (False, 200)
    page = ok(client, "fetch_results", {"result_id": payload["result_id"], "offset": 290})
    assert page["returned"] == 10 and page["rows_left_out"] == 200


def test_the_count_before_a_stage_is_not_the_number_left_out(stock):
    """`where` keeps every event here, so 3,000 come out of the stage and 1,000 are
    kept. The server's `matched` counts the events before the stage; with a stage that
    drops events it is not the size of the result, so it is not used as one."""
    cut = ok(stock, "run_query", {"query": '_index=idx | where eventName != "none"',
                                  "start": "-30d", "max_rows": 1})
    assert cut["rows_total"] == STORE_ROWS and cut["complete"] is False
    assert "rows_left_out" not in cut and "before the stages" in cut["note"]
    whole = ok(stock, "run_query", {"query": '_index=idx | where eventName = "Action0"',
                                    "start": "-30d", "max_rows": 1})
    assert whole["rows_total"] == len([n for n in range(EVENTS) if n % 7 == 0])
    for key in ("complete", "rows_left_out", "note", "summary_covers"):
        assert key not in whole, "every event the stage gives is here"


def test_every_page_of_a_table_made_from_part_of_the_events_says_so(low):
    payload = ok(low, "run_query", {"query": "* | stats count(eventName) as n by _type",
                                    "start": "-30d"})
    assert payload["kind"] == "table" and "scan limit" in payload["partial"]
    assert payload["matched_exact"] is False
    page = ok(low, "fetch_results", {"result_id": payload["result_id"]})
    assert page["partial"] == payload["partial"]
    assert sum(row[-1] for row in page["rows"]) == SCAN, "the table counts the events read"


def test_a_whole_result_says_nothing_about_a_cut(stock):
    payload = ok(stock, "run_query", {"query": "_index=idx eventName=Action0 | head 5",
                                      "start": "-30d"})
    assert payload["rows_total"] == 5
    for key in ("complete", "rows_left_out", "note", "partial", "matched_exact",
                "summary_covers"):
        assert key not in payload
    empty = ok(stock, "run_query", {"query": "eventName=Nothing", "start": "-30d"})
    assert empty["rows_total"] == 0 and "complete" not in empty and "partial" not in empty


def test_the_marks_outlive_a_result_that_is_cut_down_to_its_last_resort():
    """With the byte limit at its lowest a result is reduced to a few keys. That it is
    cut, or made from part of the events, is one of them."""
    app = app_of(LowScan, EVENTS)
    client = Client(McpServer(app, max_result_bytes=1000), system_request())
    cut = ok(client, "run_query", {"query": "msg=*world*", "start": "-30d"})
    assert "truncated" in cut and cut["rows_total"] == SCAN
    assert cut["complete"] is False and cut["partial"] is True
    assert len(json.dumps(cut, separators=(",", ":"))) <= 1000


# ---------------------------------------------------------------------------- count_by


def test_count_by_totals_stopped_by_the_scan_limit_are_named_as_lower_bounds(low):
    """The groups come from the engine and are whole. The totals are another query,
    which is aggregated in memory for a text field and stopped at the scan limit; only
    the groups query was looked at, so `events: 500` came back as the total."""
    payload = ok(low, "count_by", {"field": "eventName", "start": "-30d"})
    assert sum(count for _, count in payload["values"]) == EVENTS
    assert payload["events"] == EVENTS, "the engine counts the matching events by itself"
    assert payload["lower_bounds"] == ["events_with_field", "distinct_values"]
    assert "scan limit" in payload["partial"] and "`events_with_field`" in payload["partial"]
    assert payload["events_with_field"] == SCAN


def test_count_by_under_a_filter_the_engine_cannot_count_names_every_number(low):
    payload = ok(low, "count_by", {"filter": "msg=*world*", "field": "eventName",
                                   "start": "-30d"})
    assert payload["lower_bounds"] == ["events", "events_with_field", "distinct_values",
                                       "values"]
    assert payload["events"] == SCAN and "they are lower bounds" in payload["partial"]


def test_count_by_that_read_everything_says_nothing(stock):
    payload = ok(stock, "count_by", {"field": "eventName", "start": "-30d"})
    assert (payload["events"], payload["events_with_field"], payload["distinct_values"]) \
        == (EVENTS, EVENTS, 7)
    assert "partial" not in payload and "lower_bounds" not in payload
    none = ok(stock, "count_by", {"filter": "eventName=Nothing", "field": "eventName",
                                  "start": "-30d"})
    assert none["events"] == 0 and none["values"] == [] and "partial" not in none


# --------------------------------------------------------------------- first_last_seen


def twelve_types():
    events, number = [], 0
    for kind in range(11):
        for _ in range(5):
            events.append(event(number, "type%02d" % kind))
            number += 1
    events.append(event(number, "type-rare", seconds_ago=20 * 86400))
    return events


def test_first_last_seen_counts_every_source_type_and_lists_ten():
    """The numbers were added up from the ten largest source types. A value in twelve
    lost two of them: here the one event of the type that saw it first, 20 days ago."""
    events = twelve_types()
    client = client_of(make_app({"idx": events}))
    payload = ok(client, "first_last_seen", {"value": "198.51.100.7", "start": "-30d"})
    assert payload["events"] == 56
    assert payload["first_seen"][:19] == events[-1]["_time"][:19]
    assert len(payload["by_source_type"]) == 10
    assert sum(item["events"] for item in payload["by_source_type"]) == 50
    assert payload["source_types_not_listed"] == 2
    assert "id=%s " % events[-1]["_id"] in payload["first_event"]
    assert "partial" not in payload and "events_exact" not in payload


def test_first_last_seen_with_ten_source_types_lists_them_all():
    client = client_of(make_app({"idx": twelve_types()[:50]}))
    payload = ok(client, "first_last_seen", {"value": "198.51.100.7", "start": "-30d"})
    assert payload["events"] == 50 and len(payload["by_source_type"]) == 10
    assert "source_types_not_listed" not in payload


def test_the_first_event_is_the_earliest_one_under_the_scan_limit(low):
    """The earliest came from `| sort _time | head 1`, which sorts what the scan read:
    the newest 500 of 3,000. It is read from the second the engine names instead."""
    payload = ok(low, "first_last_seen", {"value": "198.51.100.7", "start": "-30d"})
    earliest = event(EVENTS - 1)
    assert payload["events"] == EVENTS
    assert payload["first_seen"][:19] == earliest["_time"][:19]
    assert "id=%s " % earliest["_id"] in payload["first_event"]
    assert "id=%s " % event(0)["_id"] in payload["last_event"]
    assert "partial" not in payload and "first_event_unknown" not in payload


def test_first_last_seen_that_could_not_count_everything_says_so():
    """Under a masked field the server counts the events it reads itself, and the scan
    limit stops it: the count is a lower bound and says so. The earliest event is read
    from a narrower range all the same (`test_mcp_narrowing.py`), so the first time and
    the first event are those of the whole range, and the answer says that too. An
    event that is not the earliest is never shown as it."""
    payload = ok(masked_low_scan(), "first_last_seen", {"value": "198.51.100.7",
                                                        "start": "-30d"})
    earliest = event(EVENTS - 1)
    assert payload["events"] == SCAN and payload["events_exact"] is False
    assert "lower bound" in payload["partial"] and "scan limit" in payload["partial"]
    assert "first_seen and first_event are of the whole range" in payload["partial"]
    assert "id=%s " % earliest["_id"] in payload["first_event"]
    assert payload["first_seen"][:19] == earliest["_time"][:19]
    assert "first_event_unknown" not in payload
    assert "id=%s " % event(0)["_id"] in payload["last_event"]


def test_not_seen_is_not_claimed_when_the_count_stopped_early():
    """Every event the scan read was left out after masking, and the scan stopped at
    its limit: "not seen in this range" would be a claim about events nobody read."""
    app = app_of(LowScan, EVENTS)
    client = client_of(app, agent_request(app, role=MASKED))
    payload = ok(client, "first_last_seen", {"value": "198.51.100.7", "start": "-30d"})
    assert payload["events"] == 0 and payload["events_exact"] is False
    assert "scan limit" in payload["partial"]
    assert payload["note"].startswith("Not seen among the events read")


def test_a_list_by_source_type_that_stopped_early_is_named_beside_whole_totals():
    """The totals are the engine's own and are whole; the list beside them is not, and
    each tool that shows such a list says which of its numbers that touches."""
    client = client_of(app_of(CutGroups, 90))
    payload = ok(client, "first_last_seen", {"value": "198.51.100.7", "start": "-30d"})
    assert payload["events"] == 90 and "events_exact" not in payload
    assert "by_source_type are lower bounds" in payload["partial"]
    assert "of the whole range" in payload["partial"]
    assert "id=%s " % event(89)["_id"] in payload["first_event"]
    timeline = ok(client, "entity_timeline", {"entity": "ip:198.51.100.7", "start": "-30d"})
    assert timeline["events_total"] == 90 and "events_total_exact" not in timeline
    assert "source_types cover the newest events read only" in timeline["partial"]
    index = ok(client, "list_indexes", {"start": "-30d"})["indexes"][0]
    assert index["partial"] is True and index["events"] == 90


def test_a_value_that_was_not_seen_is_said_plainly(stock):
    payload = ok(stock, "first_last_seen", {"value": "203.0.113.200", "start": "-30d"})
    assert payload["events"] == 0 and payload["seen"] is False
    assert payload["note"].startswith("Not seen in this range.") and "partial" not in payload


# ------------------------------------------------------------------ surrounding_events


def test_surrounding_events_shows_the_events_right_after_the_anchor(low):
    """The later side sorted what the scan read of the window after the anchor: with
    more events there than the scan limit, events of 13 hours later were shown as the
    ones that followed, and 2,400 in between were passed over."""
    anchor = event(2899)
    payload = ok(low, "surrounding_events", {"id": anchor["_id"], "before": "1m",
                                             "after": "7d", "limit": 4})
    shown = ids(payload["events"])
    at = shown.index(anchor["_id"])
    assert payload["events"][at].startswith(">> ")
    assert shown[at - 2:at + 3] == [event(number)["_id"]
                                    for number in (2901, 2900, 2899, 2898, 2897)]
    assert "partial" not in payload
    assert payload["note"].startswith("More events exist in the window")


def burst(count):
    """`count` events of one second, a millisecond apart, oldest first."""
    return [{"_time": "2026-12-24T09:10:05.%03dZ" % number, "_id": "b%03d" % number,
             "_type": "app", "step": number} for number in range(count)]


def test_the_neighbours_are_found_among_many_events_of_the_anchors_second():
    """Sixty events share the anchor's second. Each side is read from the far end of
    that second, so a read of three held the three newest and the three oldest of the
    second, not the ones next to the anchor."""
    client = client_of(make_app({"app": burst(60)}))
    payload = ok(client, "surrounding_events", {"id": "b030", "index": "app", "limit": 4})
    shown = ids(payload["events"])
    at = shown.index("b030")
    assert shown[at - 2:at + 3] == ["b028", "b029", "b030", "b031", "b032"]
    assert "partial" not in payload


def test_events_that_are_not_next_to_the_anchor_are_not_shown_as_if_they_were(monkeypatch):
    """More events share the anchor's second than one read holds: what was read lies at
    the two ends of that second. It is left out and the answer says why."""
    monkeypatch.setattr(tools_search, "STORE_ROWS", 40)
    client = client_of(make_app({"app": burst(200)}))
    payload = ok(client, "surrounding_events", {"id": "b100", "index": "app", "limit": 4})
    assert ids(payload["events"]) == ["b100"]
    assert "events before the anchor were not reached" in payload["partial"]
    assert "events after the anchor were not reached" in payload["partial"]
    assert payload["note"].startswith("More events exist in the window")


def test_an_anchor_alone_in_its_window_says_nothing(stock):
    anchor = event(0)
    payload = ok(stock, "surrounding_events", {"id": anchor["_id"], "before": "5s",
                                               "after": "5s"})
    assert ids(payload["events"]) == [anchor["_id"]]
    assert "note" not in payload and "partial" not in payload


# ----------------------------------------------------------------------- fetch_results


def long_rows(count=5):
    return [{"_time": stamp(10 + number), "_id": "%016x" % (number + 1), "_type": "t",
             "aaa_policy": "x" * 5000, "zzz_marker": "needle-%d" % number}
            for number in range(count)]


def kept(client):
    return ok(client, "run_query", {"query": "*", "start": "-1h", "max_rows": 1})["result_id"]


def test_filter_regex_finds_a_match_past_4000_characters_of_a_row():
    """The text of a row was cut at 4,000 characters before it was searched, so a field
    after a long one was never looked at: 5 of 5 rows hold the word and 0 were found."""
    client = client_of(make_app({"idx": long_rows()}))
    page = ok(client, "fetch_results", {"result_id": kept(client), "filter_regex": "needle",
                                        "fields": ["zzz_marker"]})
    assert (page["filtered_from"], page["rows_total"], page["returned"]) == (5, 5, 5)
    assert "filter_partial" not in page and "rows_searched_in_part" not in page


def test_rows_longer_than_the_filter_searches_are_counted_and_said(monkeypatch):
    monkeypatch.setattr(tools_search, "FILTER_ROW_CHARS", 1000)
    rows = long_rows() + [{"_time": stamp(30), "_id": "%016x" % 99, "_type": "t",
                           "aaa_marker": "needle-first", "zzz_policy": "y" * 5000}]
    client = client_of(make_app({"idx": rows}))
    page = ok(client, "fetch_results", {"result_id": kept(client), "filter_regex": "needle",
                                        "fields": ["aaa_marker"]})
    assert page["rows_total"] == 1 and page["rows"] == [{"aaa_marker": "needle-first"}]
    assert page["rows_searched_in_part"] == 5
    assert "5 rows have more than 1000 characters" in page["filter_partial"]
    # a row that is long and matched where it was searched is not counted as unsearched
    found = ok(client, "fetch_results", {"result_id": kept(client), "filter_regex": "xxx"})
    assert found["rows_total"] == 5 and found["rows_searched_in_part"] == 1


def test_the_filter_bound_is_a_setting_with_a_checked_range(monkeypatch):
    name = tools_search.FILTER_ROW_CHARS_VARIABLE
    assert name == "TRAILGREP_MCP_FILTER_ROW_CHARS"
    monkeypatch.delenv(name, raising=False)
    assert tools_search._filter_row_chars() == 1000000
    for text, wanted in (("250000", 250000), ("7", 1000), ("999999999999", 100000000),
                         ("many", 1000000), ("", 1000000), (" 5000 ", 5000)):
        monkeypatch.setenv(name, text)
        assert tools_search._filter_row_chars() == wanted, text


def test_a_field_with_more_values_than_a_row_shows_says_how_many_more():
    row = {"_time": stamp(5), "_id": "many", "_type": "t",
           "ports": [{"port": number} for number in range(30)]}
    client = client_of(make_app({"idx": [row]}))
    page = ok(client, "fetch_results", {"result_id": kept(client), "fields": ["ports.port"]})
    assert page["rows"][0]["ports.port"] == list(range(20)) + ["+10 more"]


# --------------------------------------------------------------------- entity_timeline


def test_the_timeline_summary_is_of_every_event_in_the_range(stock):
    """`first_seen` was the time of the oldest of the 1,000 events kept for paging, not
    of the oldest of the 3,000 that match."""
    payload = ok(stock, "entity_timeline", {"entity": "ip:198.51.100.7", "start": "-30d",
                                            "limit": 1})
    assert payload["events_total"] == EVENTS
    assert payload["first_seen"][:19] == event(EVENTS - 1)["_time"][:19]
    assert payload["last_seen"][:19] == event(0)["_time"][:19]
    assert (payload["complete"], payload["rows_left_out"]) == (False, EVENTS - STORE_ROWS)
    assert "events_total_exact" not in payload and "partial" not in payload
    page = ok(stock, "fetch_results", {"result_id": payload["result_id"],
                                       "offset": STORE_ROWS - 5})
    assert page["returned"] == 5 and page["rows_left_out"] == EVENTS - STORE_ROWS


def test_a_timeline_whose_count_stopped_early_says_that_it_is_a_lower_bound():
    """A masked field makes the server read the events of an entity itself, and the
    scan limit stops both the read and the count."""
    client = masked_low_scan()
    payload = ok(client, "entity_timeline", {"entity": "ip:198.51.100.7", "start": "-30d",
                                             "limit": 1})
    assert payload["events_total"] == SCAN and payload["events_total_exact"] is False
    assert payload["complete"] is False and "rows_left_out" not in payload
    assert "events_total and first_seen" in payload["partial"]
    assert "top_actions" in payload["partial"] and "source_types" in payload["partial"]
    page = ok(client, "fetch_results", {"result_id": payload["result_id"]})
    assert page["complete"] is False and "scan limit" in json.dumps(page)


def test_a_timeline_that_holds_every_event_says_nothing():
    client = client_of(app_of(ScopedApp, 40))
    payload = ok(client, "entity_timeline", {"entity": "ip:198.51.100.7", "start": "-30d"})
    assert payload["events_total"] == 40
    assert payload["first_seen"][:19] == event(39)["_time"][:19]
    for key in ("complete", "rows_left_out", "partial", "events_total_exact"):
        assert key not in payload
    none = ok(client, "entity_timeline", {"entity": "ip:203.0.113.200", "start": "-30d"})
    assert none["events_total"] == 0 and none["events"] == [] and "partial" not in none


# ------------------------------------------------------- the source types of an index


def typed(count):
    return [{"_time": stamp(60 + number), "_id": "%016x" % (number + 1),
             "_type": "type%02d" % (number % count), "msg": "m"} for number in range(100)]


def test_list_indexes_says_how_many_source_types_it_does_not_list():
    """An index with ten source types had eight listed and nothing about the other two."""
    entry = ok(client_of(make_app({"idx": typed(10)})), "list_indexes",
               {"start": "-30d"})["indexes"][0]
    assert entry["events"] == 100 and len(entry["source_types"]) == 8
    assert entry["source_types_not_listed"] == 2
    whole = ok(client_of(make_app({"idx": typed(8)})), "list_indexes",
               {"start": "-30d"})["indexes"][0]
    assert len(whole["source_types"]) == 8 and "source_types_not_listed" not in whole
    assert sorted(whole) == ["events", "first_event", "index", "last_event", "source_types"]


def test_get_context_says_how_many_source_types_it_does_not_list():
    entry = ok(client_of(make_app({"idx": typed(10)})), "get_context",
               {"start": "-30d"})["indexes"][0]
    assert entry["events"] == 100 and len(entry["source_types"]) == 6
    assert entry["source_types_not_listed"] == 4


def test_the_first_and_the_last_event_of_an_index_are_those_by_the_instant():
    """As text a whole second reads later than a fraction of it, so two source types
    whose only events share a second gave each other's time as the first and the last."""
    whole = stamp(120)
    half = whole.replace(".000Z", ".500Z")
    client = client_of(make_app({"idx": [
        {"_time": whole, "_id": "a1", "_type": "one", "msg": "m"},
        {"_time": half, "_id": "a2", "_type": "two", "msg": "m"}]}))
    entry = ok(client, "list_indexes", {"start": "-30d"})["indexes"][0]
    span = ok(client, "get_context", {"start": "-30d"})["data_span"]
    for found in (entry, span):
        assert rfc3339_micros(found["first_event"]) == rfc3339_micros(whole)
        assert rfc3339_micros(found["last_event"]) == rfc3339_micros(half)


def test_an_empty_index_is_surveyed_without_a_word_about_a_cut():
    app = make_app({"idx": typed(3)})
    out = ok(client_of(app), "list_indexes", {"start": "-2s", "end": "-1s"})
    assert out["indexes"] == [{"index": "idx", "events": 0, "first_event": None,
                               "last_event": None, "source_types": []}]
