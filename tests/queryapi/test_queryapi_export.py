"""POST /v1/query/export: CSV and JSON lines, paging and the row cap."""

import csv
import io
import json

import pytest
from queryapi_testlib import NOW, body_text, data, header, make_events, stamp

from trailgrep.api import Request
from trailgrep.auth import Principal
from trailgrep.queryapi.export import can_slice, export
from trailgrep.query import parse

COLUMNS = ["_time", "_index", "_type", "_id", "bytes", "errorCode", "eventName", "sourceIPAddress",
           "status", "userIdentity.arn", "userIdentity.userName"]


def rows_of(response):
    return list(csv.reader(io.StringIO(body_text(response), newline="")))


def lines_of(response):
    return [json.loads(line) for line in body_text(response).splitlines()]


def system_request():
    request = Request.build("POST", "/v1/query/export")
    request.principal = Principal.system()
    return request


# --------------------------------------------------------------------------- CSV


def test_csv_export_of_events(api):
    response = api("POST", "/v1/query/export", {"query": "_index=prod", "start": "-3h"})
    assert response.status == 200
    assert response.streamed
    assert response.content_type == "text/csv; charset=utf-8"
    assert header(response, "Content-Disposition") == \
        'attachment; filename="trailgrep-export-20261224T120000Z.csv"'
    assert header(response, "X-Trailgrep-Row-Cap") == "100000"
    assert header(response, "X-Trailgrep-More") == "false"          # every matching event is here
    assert header(response, "X-Trailgrep-Note") is None
    rows = rows_of(response)
    assert rows[0] == COLUMNS         # _time, _index and _type first, the rest by name
    assert len(rows) == 121
    assert rows[1] == ["2026-12-24T11:59:59Z", "prod", "aws:cloudtrail", "prod-0000", "0",
                       "AccessDenied", "ConsoleLogin", "198.51.100.1", "500",
                       "arn:aws:iam::111122223333:user/alice", "alice"]
    assert rows[2][5] == ""                       # a field the event does not have
    assert [row[3] for row in rows[1:]] == ["prod-%04d" % number for number in range(120)]


def test_csv_of_several_indexes_says_which_index_each_event_is_from(api):
    rows = rows_of(api("POST", "/v1/query/export", {"query": "", "start": "-3m"}))
    assert rows[0][:3] == ["_time", "_index", "_type"]
    assert sorted(set(row[1] for row in rows[1:])) == ["prod", "secret"]
    assert len(rows) == 1 + 3 + 3                 # an empty query is every event in the range


def test_csv_is_the_default_format_and_lines_end_with_crlf(api):
    text = body_text(api("POST", "/v1/query/export", {"query": "_index=prod", "limit": 2}))
    assert text.count("\r\n") == 3 and text.endswith("\r\n")


def test_csv_export_of_a_table_keeps_its_columns(api):
    rows = rows_of(api("POST", "/v1/query/export", {
        "query": "_index=prod | stats count() as n, sum(bytes) as total by eventName "
                 "| sort eventName", "format": "csv"}))
    assert rows[0] == ["eventName", "n", "total"]
    assert rows[1] == ["AssumeRole", "24", "14040"]
    assert len(rows) == 6


def test_csv_columns_can_be_chosen(api):
    rows = rows_of(api("POST", "/v1/query/export", {
        "query": "_index=prod", "limit": 2,
        "fields": ["userIdentity.userName", "_time", "nosuch"]}))
    assert rows == [["userIdentity.userName", "_time", "nosuch"],
                    ["alice", "2026-12-24T11:59:59Z", ""],
                    ["bob", "2026-12-24T11:58:59Z", ""]]


def test_columns_is_the_web_apps_name_for_fields(api):
    body = {"query": "_index=prod", "limit": 2, "format": "csv",
            "columns": ["_time", "eventName"]}
    rows = rows_of(api("POST", "/v1/query/export", body))
    assert rows == [["_time", "eventName"], ["2026-12-24T11:59:59Z", "ConsoleLogin"],
                    ["2026-12-24T11:58:59Z", "AssumeRole"]]
    # No column chosen yet: every field, as without `columns`.
    every = rows_of(api("POST", "/v1/query/export", dict(body, columns=[])))
    assert every == rows_of(api("POST", "/v1/query/export", {"query": "_index=prod", "limit": 2}))
    assert len(every[0]) > 2
    # `fields` wins when both are sent, and a bad `columns` is refused by that name.
    both = rows_of(api("POST", "/v1/query/export", dict(body, fields=["eventName"])))
    assert both[0] == ["eventName"]
    response = api("POST", "/v1/query/export", dict(body, columns="eventName"))
    assert response.status == 400 and data(response)["error"]["field"] == "columns"


def test_csv_cells_are_quoted_and_lists_are_json(api, app):
    app.engine.add("odd", [{"_time": stamp(NOW - 5), "_type": "test:odd",
                            "message": 'He said "hi", twice\nthen left',
                            "tags": ["a", "b"], "one": ["only"], "flag": True, "ratio": 0.5,
                            "nothing": None}])
    rows = rows_of(api("POST", "/v1/query/export", {"query": "_index=odd"}))
    cells = dict(zip(rows[0], rows[1]))
    assert len(rows) == 2                          # the newline stayed inside one cell
    assert cells["message"] == 'He said "hi", twice\nthen left'
    assert json.loads(cells["tags"]) == ["a", "b"]
    assert cells["one"] == "only"
    assert cells["flag"] == "true" and cells["ratio"] == "0.5"
    assert "nothing" not in cells


def test_csv_guards_cells_a_spreadsheet_would_run_as_a_formula(api, app):
    app.engine.add("odd", [{"_time": stamp(NOW - 5), "_type": "test:odd",
                            "formula": "=HYPERLINK(\"http://example.com\")", "plus": "+1+1",
                            "at": "@SUM(A1)", "negative": "-42", "dash": "-", "plain": "a=b",
                            "number": -7}])
    body = {"query": "_index=odd"}
    cells = dict(zip(*rows_of(api("POST", "/v1/query/export", body))))
    assert cells["formula"] == "'=HYPERLINK(\"http://example.com\")"
    assert cells["plus"] == "'+1+1" and cells["at"] == "'@SUM(A1)"
    assert cells["negative"] == "-42" and cells["number"] == "-7"      # numbers stay numbers
    assert cells["dash"] == "-" and cells["plain"] == "a=b"
    raw = dict(zip(*rows_of(api("POST", "/v1/query/export", dict(body, raw_cells=True)))))
    assert raw["formula"] == "=HYPERLINK(\"http://example.com\")"


def test_an_export_with_no_matches_is_an_empty_file(api):
    assert body_text(api("POST", "/v1/query/export",
                         {"query": "_index=prod eventName=Nope", "format": "jsonl"})) == ""
    assert rows_of(api("POST", "/v1/query/export",
                       {"query": "_index=prod eventName=Nope"})) == [[]]


# --------------------------------------------------------------------------- JSON lines


def test_jsonl_export_of_events(api, app):
    response = api("POST", "/v1/query/export", {"query": "_index=prod", "start": "-3h",
                                                "format": "jsonl"})
    assert response.content_type == "application/x-ndjson"
    assert header(response, "Content-Disposition").endswith('.jsonl"')
    events = lines_of(response)
    assert len(events) == 120
    # Whole events, nesting kept, newest first, each with the index it was read from.
    assert events == [dict(event, _index="prod") for event in make_events()]
    assert body_text(api("POST", "/v1/query/export", {
        "query": "_index=prod", "format": "ndjson", "limit": 1})).count("\n") == 1


def test_jsonl_export_of_a_table_is_one_object_per_row(api):
    found = lines_of(api("POST", "/v1/query/export", {
        "query": "_index=prod | stats count() by eventName | sort eventName",
        "format": "jsonl"}))
    assert found[0] == {"eventName": "AssumeRole", "count": 24} and len(found) == 5


def test_jsonl_fields_cut_each_event_down(api):
    found = lines_of(api("POST", "/v1/query/export", {
        "query": "_index=prod", "format": "jsonl", "limit": 2,
        "fields": ["_time", "userIdentity.userName", "nosuch"]}))
    assert found == [{"_time": "2026-12-24T11:59:59Z", "userIdentity.userName": "alice"},
                     {"_time": "2026-12-24T11:58:59Z", "userIdentity.userName": "bob"}]


def test_a_query_with_stages_that_returns_events_is_exported_whole(api):
    found = lines_of(api("POST", "/v1/query/export", {
        "query": "_index=prod | where bytes < 30", "format": "jsonl"}))
    assert [event["_id"] for event in found] == ["prod-0000", "prod-0001", "prod-0002"]


# --------------------------------------------------------------------------- paging


def test_events_are_read_a_page_at_a_time_each_exactly_once(api, app, monkeypatch):
    app.config["query_max_limit"] = 10             # the server's cap on one query: page of 10
    limits = []
    real = app.query

    def spy(request, text, start=None, end=None, limit=100, max_scan=None, source="api"):
        limits.append(limit)
        return real(request, text, start, end, limit=limit, max_scan=max_scan, source=source)

    monkeypatch.setattr(app, "query", spy)
    events = lines_of(api("POST", "/v1/query/export", {"query": "_index=prod", "start": "-3h",
                                                       "format": "jsonl"}))
    assert [event["_id"] for event in events] == ["prod-%04d" % number for number in range(120)]
    assert len(limits) > 12                        # paged, not one read
    assert set(limits) == {10}                     # no page asks for more than the cap allows


def test_paging_stops_at_the_start_of_the_range(api, app):
    app.config["query_max_limit"] = 10
    events = lines_of(api("POST", "/v1/query/export", {
        "query": "_index=prod", "start": "-25m", "end": "-5m", "format": "jsonl"}))
    assert [event["_id"] for event in events] == ["prod-%04d" % number for number in range(5, 25)]


def test_events_sharing_a_second_are_not_lost_or_repeated_at_a_page_edge(app):
    burst = [{"_time": stamp(NOW - 600), "_type": "test:burst", "_id": "burst-%02d" % number}
             for number in range(7)]
    app.engine.add("prod", burst)
    request = system_request()
    for page in (3, 5, 10, 13, 50):
        found = export(app, request, "_index=prod", NOW - 7200, NOW, "jsonl", 100000, page=page)
        assert found.more is False and found.note is None, page
        ids = [json.loads(line)["_id"] for line in b"".join(found.chunks).decode().splitlines()]
        assert len(ids) == 127, page
        assert len(set(ids)) == 127, page


def test_a_second_fuller_than_a_page_is_read_with_a_larger_page(app):
    burst = [{"_time": stamp(NOW - 600), "_type": "test:burst", "_id": "burst-%02d" % number}
             for number in range(25)]
    app.engine.add("prod", burst)
    chunks = export(app, system_request(), "_index=prod", NOW - 7200, NOW, "jsonl",
                    100000, page=10).chunks
    ids = [json.loads(line)["_id"] for line in b"".join(chunks).decode().splitlines()]
    assert len(ids) == 145 and len(set(ids)) == 145


def test_only_a_plain_filter_is_paged_by_time():
    assert can_slice(parse("_index=prod eventName=ConsoleLogin"), "x") is True
    for text in ("x | stats count()", "x | where a > 1", "x | head 5",
                 "user in {{ y | fields user }}"):
        assert can_slice(parse(text), text) is False, text


# --------------------------------------------------------------------------- the row cap


def test_limit_caps_the_rows(api, app):
    app.config["query_max_limit"] = 10
    for limit in (1, 9, 10, 11, 25, 119):
        events = lines_of(api("POST", "/v1/query/export", {
            "query": "_index=prod", "format": "jsonl", "limit": limit}))
        assert [event["_id"] for event in events] == [
            "prod-%04d" % number for number in range(limit)], limit
    rows = rows_of(api("POST", "/v1/query/export", {
        "query": "_index=prod | stats count() by bytes", "limit": 7}))
    assert len(rows) == 8                          # the header and seven rows


def test_the_cap_from_settings_bounds_every_export(api, app):
    app.store.set_setting("query", {"export_max_rows": 25})
    response = api("POST", "/v1/query/export", {"query": "_index=prod", "limit": 1000})
    assert header(response, "X-Trailgrep-Row-Cap") == "25"
    assert len(rows_of(response)) == 26
    assert len(rows_of(api("POST", "/v1/query/export", {"query": "_index=prod"}))) == 26
    table = api("POST", "/v1/query/export", {"query": "_index=prod | stats count() by bytes",
                                             "format": "jsonl"})
    assert len(lines_of(table)) == 25
    assert len(lines_of(api("POST", "/v1/query/export", {
        "query": "_index=prod | where bytes >= 0", "format": "jsonl"}))) == 25


# --------------------------------------------------------------------------- is the file cut?


def cut(response):
    return header(response, "X-Trailgrep-More"), header(response, "X-Trailgrep-Note")


def test_an_export_cut_by_the_row_cap_says_so_before_the_first_byte(api, app):
    response = api("POST", "/v1/query/export", {"query": "_index=prod", "limit": 50})
    assert cut(response) == ("true", "Only the first 50 events are in the file; narrow the time "
                                     "range or add a filter.")
    assert len(rows_of(response)) == 51
    # The whole result fits: nothing is cut, and nothing says it is.
    assert cut(api("POST", "/v1/query/export", {"query": "_index=prod", "limit": 120})) == (
        "false", None)
    assert cut(api("POST", "/v1/query/export", {"query": "_index=prod", "limit": 121})) == (
        "false", None)
    assert cut(api("POST", "/v1/query/export", {"query": "_index=prod", "limit": 119}))[0] == "true"
    # The cap from the settings cuts in the same way.
    app.store.set_setting("query", {"export_max_rows": 25})
    assert cut(api("POST", "/v1/query/export", {"query": "_index=prod"}))[0] == "true"
    assert cut(api("POST", "/v1/query/export", {"query": "_index=secret"})) == ("false", None)


def test_the_verdict_comes_from_the_query_not_from_counting_rows(app):
    # 120 events, read 50 at a time. The engine counts the matches itself, so the first
    # page already says whether 120 fit under the cap.
    request = system_request()
    whole = export(app, request, "_index=prod", None, None, "jsonl", 120, page=50)
    assert whole.more is False and whole.note is None
    assert b"".join(whole.chunks).count(b"\n") == 120
    short = export(app, request, "_index=prod", None, None, "jsonl", 119, page=50)
    assert short.more is True and "first 119 events" in short.note
    assert b"".join(short.chunks).count(b"\n") == 119


def test_a_table_longer_than_the_cap_is_cut_and_says_so(api):
    response = api("POST", "/v1/query/export", {
        "query": "_index=prod | stats count() by bytes", "limit": 7})
    assert cut(response) == ("true", "Only the first 7 rows are in the file; narrow the time "
                                     "range or add a filter.")
    assert cut(api("POST", "/v1/query/export", {
        "query": "_index=prod | stats count() by eventName"})) == ("false", None)


def test_events_of_a_query_with_stages_are_cut_at_what_one_query_returns(api, app):
    app.config["query_max_limit"] = 10       # FakeApp does not apply it; the real server does
    response = api("POST", "/v1/query/export", {
        "query": "_index=prod | where bytes >= 0", "format": "jsonl", "limit": 30})
    assert cut(response)[0] == "true" and "first 30 events" in cut(response)[1]
    assert len(lines_of(response)) == 30
    assert cut(api("POST", "/v1/query/export", {
        "query": "_index=prod | where bytes >= 0", "format": "jsonl"})) == ("false", None)


def test_a_paged_read_the_engine_cannot_count_says_the_cut_is_not_known_yet(app):
    from trailgrep.query.result import Result

    class Uncounted(object):
        """An app whose filter is checked row by row: `matched` is only what was read."""
        def __init__(self, inner):
            self.inner, self.config, self.now = inner, inner.config, inner.now

        def query(self, request, text, start=None, end=None, limit=100, **options):
            found = self.inner.query(request, text, start, end, limit=limit, **options)
            meta = dict(found.meta, exact=False, matched=len(found.events or []))
            return Result(events=found.events, meta=meta)

    request = system_request()
    unknown = export(Uncounted(app), request, "_index=prod", None, None, "jsonl", 1000, page=50)
    assert unknown.more is None
    assert unknown.note == ("The file holds at most 1000 events. If it has that many, more may "
                            "match; narrow the time range or add a filter.")
    assert b"".join(unknown.chunks).count(b"\n") == 120
    # One page holds everything, or the cap is reached in the first page: both are known.
    assert export(Uncounted(app), request, "_index=prod", None, None, "jsonl", 1000,
                  page=500).more is False
    assert export(Uncounted(app), request, "_index=prod", None, None, "jsonl", 40,
                  page=50).more is True


def test_a_scan_limit_on_the_first_page_cuts_the_export(app):
    from trailgrep.query.result import Result

    class Stopped(object):
        def __init__(self, inner):
            self.inner, self.config, self.now = inner, inner.config, inner.now

        def query(self, request, text, start=None, end=None, limit=100, **options):
            found = self.inner.query(request, text, start, end, limit=7, **options)
            meta = dict(found.meta, exact=False, partial=True, more=True, matched=7)
            return Result(events=found.events, meta=meta)

    found = export(Stopped(app), system_request(), "_index=prod", None, None, "csv", 1000)
    assert found.more is True
    assert found.note == ("Only the first 7 events are in the file; narrow the time range or "
                          "add a filter.")


def test_a_real_scan_limit_cuts_an_export_and_the_headers_say_so(api):
    some = api("POST", "/v1/query/export", {"query": "_index=prod | where bytes >= 0",
                                            "max_scan": 10, "format": "jsonl"})
    assert cut(some) == ("true", "Only the first 10 events are in the file; narrow the time "
                                 "range or add a filter.")
    assert len(lines_of(some)) == 10
    none = api("POST", "/v1/query/export", {"query": "_index=prod | where bytes < 0",
                                            "max_scan": 10, "format": "jsonl"})
    assert cut(none) == ("true", "The query stopped before it had read every matching event; "
                                 "narrow the time range or add a filter.")
    assert lines_of(none) == []
    table = api("POST", "/v1/query/export", {
        "query": "_index=prod userIdentity.*:alice | stats count()", "max_scan": 10})
    assert cut(table) == ("true", "The query stopped before it had read every matching event, "
                                  "so the table is built from part of them; narrow the time "
                                  "range or add a filter.")


def test_a_bad_cap_setting_keeps_the_default(api, app):
    app.store.set_setting("query", {"export_max_rows": "lots"})
    response = api("POST", "/v1/query/export", {"query": "_index=prod"})
    assert header(response, "X-Trailgrep-Row-Cap") == "100000"


# --------------------------------------------------------------------------- refusals


@pytest.mark.parametrize("body, field", [
    ({"query": "_index=prod", "format": "xml"}, "format"),
    ({"query": "_index=prod", "format": 5}, "format"),
    ({"query": "_index=prod", "fields": "eventName"}, "fields"),
    ({"query": "_index=prod", "fields": []}, "fields"),
    ({"query": "_index=prod", "fields": ["a", 5]}, "fields"),
    ({"query": "_index=prod", "limit": 0}, "limit"),
    ({"query": 7, "format": "csv"}, "query"),
    ({"query": "_index=prod", "start": "never"}, "start"),
    ({"query": "_index=prod", "end": "all"}, "end"),
    ({"query": "_index=prod", "colums": ["eventName"]}, "colums"),
    ({"query": "_index=prod", "index": "secret"}, "index"),
])
def test_bad_export_requests_are_json_errors_not_downloads(api, app, body, field):
    before = len(app.engine.calls)
    response = api("POST", "/v1/query/export", body)
    assert response.status == 400 and not response.streamed
    assert data(response)["error"]["field"] == field
    assert len(app.engine.calls) == before


def test_a_query_that_does_not_parse_fails_before_the_download_starts(api):
    response = api("POST", "/v1/query/export", {"query": "eventName:("})
    assert response.status == 400 and not response.streamed
    assert data(response)["error"]["code"] == "invalid_query"


def test_an_engine_failure_on_the_first_page_is_an_error_response(api, app, monkeypatch):
    from trailgrep.engine import EngineError

    def down(*args, **kwargs):
        raise EngineError("connection refused")

    monkeypatch.setattr(app.engine, "search", down)
    response = api("POST", "/v1/query/export", {"query": "_index=prod"})
    assert response.status == 502 and not response.streamed


def test_an_export_is_remembered_in_history(api, user):
    ann = user("ann", "analyst")
    body_text(api("POST", "/v1/query/export", {"query": "_index=prod status=500",
                                               "start": "-1h"}, principal=ann))
    items = data(api("GET", "/v1/query/history", principal=ann))["items"]
    assert [(item["query"], item["how"]) for item in items] == [("_index=prod status=500",
                                                                 "export")]
