"""The mock backend's filter matcher and query runner (web/mock_matcher.py, web/mock_query.py)."""

import json
import os
import sys
from datetime import datetime, timezone

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
WEB = os.path.join(ROOT, "web")
if WEB not in sys.path:
    sys.path.insert(0, WEB)

import mock_matcher as matcher  # noqa: E402
import mock_query as mq  # noqa: E402

NOW = datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc)  # the fixtures' anchor


@pytest.fixture(scope="module")
def events():
    with open(os.path.join(WEB, "mock", "_events.json"), "r", encoding="utf-8") as handle:
        return json.load(handle)


def count(events, text):
    keep = matcher.compile_filter(text)
    return sum(1 for e in events if keep(e))


EVENT = {
    "_time": "2026-12-24T09:00:00.000Z", "_type": "aws:cloudtrail", "_index": "main",
    "eventName": "ConsoleLogin", "sourceIPAddress": "203.0.113.66", "errorCode": "AccessDenied",
    "userAgent": "aws-cli/2.15.30 Python/3.11.8", "bytes": 4200, "mfa": False,
    "userIdentity": {"arn": "arn:aws:iam::111122223333:user/alice", "userName": "alice"},
    "resources": [{"ARN": "arn:aws:s3:::example-a"}, {"ARN": "arn:aws:s3:::example-b"}],
}


@pytest.mark.parametrize("text,expected", [
    ("", True),
    ("alice", True),
    ("ALICE", True),
    ("mallory", False),
    ("eventName=ConsoleLogin", True),
    ("eventName=consolelogin", False),          # = is exact and case-sensitive
    ("eventName:consolelogin", True),           # : matches tokens, case-insensitive
    ("eventName!=ConsoleLogin", False),
    ("eventName!=GetObject", True),
    ("userIdentity.userName=alice", True),
    ("resources.ARN=arn:aws:s3:::example-b", True),   # arrays add no path segment
    ("errorCode:*", True),
    ("missingField:*", False),
    ("not errorCode:*", False),
    ("bytes>4000", True),
    ("bytes>=4200 bytes<4201", True),
    ("bytes<100", False),
    ("mfa=false", True),
    ("sourceIPAddress=203.0.113.0/24", True),
    ("sourceIPAddress=198.51.100.0/24", False),
    ("eventName=(GetObject, ConsoleLogin)", True),
    ("eventName=(GetObject, PutObject)", False),
    ("eventName=Console*", True),
    ("eventName=*Login", True),
    ("eventName=Get*", False),
    ('userAgent="aws-cli/2.15.30 Python/3.11.8"', True),
    ('userAgent:"python 3"', True),              # consecutive tokens in one leaf
    ('userAgent:"python cli"', False),
    ("alice and eventName=ConsoleLogin", True),
    ("mallory or eventName=ConsoleLogin", True),
    ("mallory or (alice and not errorCode=AccessDenied)", False),
    ("_type=aws:cloudtrail", True),
    ("@index=main", True),
    ("userIdentity.*=alice", True),
])
def test_filter_matches(text, expected):
    assert matcher.compile_filter(text)(EVENT) is expected


@pytest.mark.parametrize("text,position", [
    ("eventName=(", 10),
    ("(alice", 0),
    ("alice)", 5),
    ("let x = 1; alice", 0),
    ('eventName="unclosed', 10),
])
def test_filter_errors_carry_a_position(text, position):
    with pytest.raises(matcher.QueryError) as caught:
        matcher.parse_filter(text)
    assert caught.value.position == position
    assert caught.value.message


def test_split_stages_respects_quotes_and_parentheses():
    text = 'a="x|y" (b or c) | stats count() by d | sort -count'
    filter_text, stages = matcher.split_stages(text)
    assert filter_text == 'a="x|y" (b or c) '
    assert [s.strip() for s, _ in stages] == ["stats count() by d", "sort -count"]
    assert all(text[offset:offset + len(s)] == s for s, offset in stages)


def test_fixture_event_counts(events):
    assert len(events) == 435
    assert count(events, "_type=aws:cloudtrail") == 289
    assert count(events, "_type=okta:system or _type=github:audit") == 146
    assert count(events, "not _type=aws:cloudtrail") == 146
    assert count(events, "svc-backup") == 35
    assert count(events, "eventName=ConsoleLogin") == 10
    assert count(events, "eventName=StopLogging and (ecs.user.name=svc-backup or ecs.user.name=bob)") == 1


def run(events, query, **body):
    request = {"query": query, "start": "-7d", "end": "now"}
    request.update(body)
    return mq.run_query(events, request, NOW)


def test_event_query_returns_events_newest_first(events):
    result = run(events, "svc-backup", limit=10)
    assert result["columns"] is None and result["rows"] is None
    assert len(result["events"]) == 10
    times = [e["_time"] for e in result["events"]]
    assert times == sorted(times, reverse=True)
    meta = result["meta"]
    assert meta["matched"] == 35 and meta["exact"] is True and meta["partial"] is False
    assert set(meta) == {"exact", "pushdown", "approximate", "partial", "matched", "scanned", "engine_ms", "total_ms", "notes"}
    assert "10 of 35" in meta["notes"][0]


def test_time_range_limits_events(events):
    assert run(events, "", start="-1h")["meta"]["matched"] < run(events, "", start="-24h")["meta"]["matched"] < 435
    with pytest.raises(mq.QueryError):
        run(events, "", start="now", end="-1h")
    with pytest.raises(mq.QueryError):
        run(events, "", start="yesterday")


def test_stats_sort_head(events):
    result = run(events, "_type=aws:cloudtrail | stats count() by ecs.user.name | sort -count | head 3")
    assert result["events"] is None
    assert result["columns"] == ["ecs.user.name", "count"]
    counts = [row[1] for row in result["rows"]]
    assert len(counts) == 3 and counts == sorted(counts, reverse=True)
    assert result["meta"]["pushdown"] is True and result["meta"]["scanned"] == 0


def test_stats_aliases_and_several_aggregates(events):
    result = run(events, "errorCode:* | stats count() as failures, dc(eventName) by ecs.user.name")
    assert result["columns"] == ["ecs.user.name", "failures", "dc_eventName"]
    assert sum(row[1] for row in result["rows"]) == 9
    assert result["meta"]["approximate"] is True


def test_count_top_rare(events):
    assert run(events, "| count")["rows"] == [[435]]
    top = run(events, "| top 3 eventName")
    assert top["columns"] == ["eventName", "count"] and len(top["rows"]) == 3
    assert top["rows"][0][1] >= top["rows"][1][1] >= top["rows"][2][1]
    rare = run(events, "| rare 2 eventName")
    assert rare["rows"][0][1] <= rare["rows"][1][1]


def test_timechart_fills_empty_buckets(events):
    result = run(events, "svc-backup | timechart span=1h count()", start="-24h")
    assert result["columns"] == ["_time", "count"]
    assert len(result["rows"]) == 24
    assert sum(row[1] for row in result["rows"]) == run(events, "svc-backup", start="-24h")["meta"]["matched"]
    by = run(events, "| timechart span=1d count() by _type")
    assert by["columns"][0] == "_time" and set(by["columns"][1:]) == {"aws:cloudtrail", "okta:system", "github:audit"}


def test_table_where_dedup_rename(events):
    table = run(events, "| table _time, eventName | head 2")
    assert table["columns"] == ["_time", "eventName"] and len(table["rows"]) == 2
    assert table["meta"]["pushdown"] is False
    where = run(events, "| stats count() by eventName | where count > 20")
    assert where["rows"] and all(row[1] > 20 for row in where["rows"])
    dedup = run(events, "| dedup eventName | fields eventName")
    names = [row[0] for row in dedup["rows"]]
    assert len(names) == len(set(names))
    renamed = run(events, "| stats count() by eventName | rename count as n")
    assert renamed["columns"] == ["eventName", "n"]


@pytest.mark.parametrize("query,position", [
    ("alice | bogus", 8),
    ("alice | eval x=1", 8),
    ("alice |", 6),
    ("alice | stats nope(x)", 8),
    ("alice | stats count() | sort -missing", 24),
])
def test_stage_errors_carry_a_position(events, query, position):
    with pytest.raises(mq.QueryError) as caught:
        run(events, query)
    assert caught.value.position == position


def test_histogram_buckets_sum_to_total(events):
    result = mq.histogram(events, {"query": "svc-backup | stats count()", "start": "-24h", "end": "now"}, NOW)
    assert result["span_seconds"] == 1800 and len(result["buckets"]) == 48
    assert sum(b["count"] for b in result["buckets"]) == result["total"] > 0
    assert result["buckets"][0]["t"] == "2026-12-23T12:00:00.000Z"
    assert mq.choose_span(7 * 86400) == 10800


def test_field_stats(events):
    fields = mq.field_stats(events)
    by_name = dict((f["name"], f) for f in fields)
    assert by_name["_type"]["count"] == 435 and by_name["_type"]["coverage"] == 1.0
    assert by_name["_type"]["top"][0] == {"value": "aws:cloudtrail", "count": 289}
    assert by_name["_time"]["type"] == "timestamp"
    assert 0 < by_name["eventName"]["coverage"] < 1


@pytest.mark.parametrize("text,context,first", [
    ("eve", "field", "eventType:"),
    ("eventName=Con", "value", "ConsoleLogin"),
    ("ecs.user.name=svc", "value", "svc-backup"),
    ("x | st", "stage", "stats "),
    ("x | stats co", "aggregate", "count("),
    ("x | stats count() by ecs.user.n", "field", "ecs.user.name"),
])
def test_suggest(events, text, context, first):
    result = mq.suggest(events, {"query": text, "cursor": len(text)})
    assert result["context"] == context
    assert result["items"][0]["insert"] == first
    assert result["replace"]["end"] == len(text)
    assert text[:result["replace"]["start"]] + result["items"][0]["insert"]  # a usable splice


def test_suggest_quotes_values_that_need_it(events):
    result = mq.suggest(events, {"query": "userAgent=aws", "cursor": 13})
    assert result["items"][0]["insert"].startswith('"aws-cli/') and result["items"][0]["insert"].endswith('"')
    assert mq.suggest(events, {"query": "x", "cursor": "not a number"})["context"] == "field"


def test_context_returns_neighbours_that_share_the_field(events):
    anchor = next(e for e in events if e.get("ecs", {}).get("user", {}).get("name") == "svc-backup")
    result = mq.context(events, {"event_id": anchor["_id"], "fields": "ecs.user.name", "before": "30m", "after": "30m"})
    assert anchor["_id"] in [e["_id"] for e in result["events"]]
    assert all(e["ecs"]["user"]["name"] == "svc-backup" for e in result["events"])
    assert mq.context(events, {"event_id": "nope"}) is None


def test_export_csv_and_jsonl(events):
    kind, name, text = mq.export(events, {"query": "svc-backup | top 2 eventName", "start": "-7d", "end": "now"}, NOW)
    assert kind == "text/csv" and name.endswith(".csv")
    assert text.splitlines()[0] == "eventName,count" and len(text.splitlines()) == 3
    kind, _name, text = mq.export(events, {"query": "svc-backup", "start": "-7d", "end": "now", "format": "jsonl", "limit": 3}, NOW)
    assert kind == "application/x-ndjson"
    assert [json.loads(line)["_index"] for line in text.splitlines()] == ["main"] * 3
    with pytest.raises(mq.QueryError):
        mq.export(events, {"query": "x", "format": "xlsx"}, NOW)


def test_export_csv_defuses_formulas():
    rows = [{"_time": "2026-12-24T11:00:00.000Z", "_type": "t", "_index": "main", "note": "=HYPERLINK(\"http://example.com\")"}]
    _kind, _name, text = mq.export(rows, {"query": "", "start": "-7d", "end": "now", "columns": ["note"]}, NOW)
    assert text.splitlines()[1].startswith("\"'=HYPERLINK")


def test_validate_and_translate():
    plan = mq.validate({"query": "_index=main alice | stats count() by a | sort -count"})
    assert plan == {"valid": True, "plan": {"exact": True, "pushdown": True, "notes": []}, "stages": ["stats", "sort"], "indexes": ["main"]}
    with pytest.raises(mq.QueryError) as caught:
        mq.validate({"query": "alice | nope"})
    assert caught.value.position == 8
    out = mq.translate({"from": "spl", "query": "search index=main sourcetype=aws:cloudtrail NOT bob | stats count by user"})
    assert out["query"] == "_index=main _type=aws:cloudtrail not bob | stats count() by user"
    assert len(out["notes"]) == 4 and out["warnings"] == []
    assert mq.translate({"from": "sigma", "query": "x"})["warnings"]
