"""POST /v1/query/histogram and the choice of bucket size."""

import math
import random

import pytest
from queryapi_testlib import NOW, data, make_events, stamp

from trailgrep.core.timeutil import parse_rfc3339
from trailgrep.queryapi.histogram import NICE_SPANS, choose_span, span_text

MINUTE, HOUR, DAY = 60, 3600, 86400


@pytest.mark.parametrize("length, span, bars", [
    (30, 1, 30),                      # under a minute: one second each
    (15 * MINUTE, 15, 60),
    (HOUR, MINUTE, 60),
    (3 * HOUR, 5 * MINUTE, 36),
    (24 * HOUR, 30 * MINUTE, 48),
    (7 * DAY, 3 * HOUR, 56),
    (30 * DAY, 12 * HOUR, 60),
    (90 * DAY, 2 * DAY, 45),
    (365 * DAY, 7 * DAY, 53),
    (10 * 365 * DAY, 90 * DAY, 41),
])
def test_choose_span_gives_about_sixty_easy_buckets(length, span, bars):
    assert choose_span(NOW - length, NOW) == span
    assert int(math.ceil(length / float(span))) == bars


def test_choose_span_follows_the_number_of_bars_asked_for():
    assert choose_span(NOW - DAY, NOW, bars=24) == HOUR
    assert choose_span(NOW - DAY, NOW, bars=12) == 2 * HOUR
    assert choose_span(NOW - DAY, NOW, bars=500) == 5 * MINUTE
    assert choose_span(NOW - DAY, NOW, bars=1) == DAY


def test_choose_span_past_the_list_uses_whole_days():
    span = choose_span(0, 200 * 365 * DAY)
    assert span % DAY == 0 and span > NICE_SPANS[-1]
    assert math.ceil(200 * 365 * DAY / float(span)) <= 60


def test_choose_span_never_gives_more_bars_than_asked_and_seldom_far_fewer():
    rng = random.Random(7)
    for _ in range(2000):
        bars = rng.choice([10, 30, 60, 120, 500])
        length = int(10 ** rng.uniform(0, 9.5))
        span = choose_span(1000, 1000 + length, bars)
        count = int(math.ceil(length / float(span)))
        assert count <= bars, (length, bars, span)
        if length >= bars and span <= NICE_SPANS[-1]:
            assert count >= 0.4 * bars - 1, (length, bars, span)


def test_choose_span_survives_a_degenerate_range():
    assert choose_span(NOW, NOW) == 1
    assert choose_span(NOW, NOW - 50) == 1
    assert choose_span(NOW - 100, NOW, bars=0) >= 100


@pytest.mark.parametrize("seconds, text", [(1, "1s"), (15, "15s"), (60, "1m"), (90, "90s"),
                                           (1800, "30m"), (3600, "1h"), (10800, "3h"),
                                           (86400, "1d"), (14 * 86400, "14d")])
def test_span_text(seconds, text):
    assert span_text(seconds) == text


# --------------------------------------------------------------------------- endpoint


def test_histogram_counts_events_per_bucket(api, app):
    before = len(app.engine.calls)
    response = api("POST", "/v1/query/histogram", {"query": "_index=prod", "start": "-2h",
                                                   "end": "now"})
    assert response.status == 200
    found = data(response)
    assert len(app.engine.calls) - before == 1          # one search: the engine aggregates
    assert sorted(found) == ["buckets", "end", "exact", "meta", "more", "span_seconds",
                             "span_text", "start", "total"]
    assert found["more"] is False and found["meta"]["more"] is False
    assert found["meta"]["engine_queries"] >= 1
    assert found["start"] == stamp(NOW - 7200) and found["end"] == stamp(NOW)
    assert found["span_seconds"] == 120 and found["span_text"] == "2m"
    assert len(found["buckets"]) == 60
    assert found["buckets"][0] == {"t": stamp(NOW - 7200), "count": 2}
    assert [bucket["count"] for bucket in found["buckets"]] == [2] * 60      # one a minute
    assert found["total"] == 120
    assert found["exact"] is True
    assert found["meta"]["pushdown"] is True


def test_the_answer_has_the_shape_of_the_web_fixture(api):
    import io
    import json
    import os
    path = os.path.join(os.path.dirname(__file__), "..", "..", "web", "mock",
                        "POST_v1_query_histogram.json")
    if not os.path.exists(path):
        pytest.skip("no web fixture in this tree")
    with io.open(path, encoding="utf-8") as handle:
        fixture = json.load(handle)
    found = data(api("POST", "/v1/query/histogram", {"query": "_index=prod", "start": "-2h"}))
    assert set(fixture) <= set(found)
    assert set(fixture["buckets"][0]) == set(found["buckets"][0])
    for name in fixture:
        assert type(found[name]) is type(fixture[name]), name


def test_buckets_are_in_time_order_on_whole_multiples_of_the_span(api):
    found = data(api("POST", "/v1/query/histogram", {
        "query": "_index=prod", "start": "2026-12-24T10:07:13Z", "end": "2026-12-24T11:58:00Z"}))
    starts = [int(parse_rfc3339(bucket["t"]).timestamp()) for bucket in found["buckets"]]
    span = found["span_seconds"]
    assert span == 120
    assert starts == sorted(starts)
    assert all(moment % span == 0 for moment in starts)
    assert [later - earlier for earlier, later in zip(starts, starts[1:])] == [span] * (len(starts) - 1)
    assert starts[0] <= int(parse_rfc3339(found["start"]).timestamp()) < starts[0] + span
    assert starts[-1] < int(parse_rfc3339(found["end"]).timestamp()) <= starts[-1] + span


def test_empty_buckets_are_returned_as_zero(api):
    found = data(api("POST", "/v1/query/histogram", {
        "query": "_index=prod status=500", "start": "-2h", "end": "now"}))
    counts = [bucket["count"] for bucket in found["buckets"]]
    assert len(counts) == 60 and found["total"] == 12        # every tenth minute
    assert sorted(set(counts)) == [0, 1]
    assert counts.count(1) == 12
    nothing = data(api("POST", "/v1/query/histogram", {
        "query": "_index=prod eventName=NoSuchAction", "start": "-2h"}))
    assert nothing["total"] == 0
    assert [bucket["count"] for bucket in nothing["buckets"]] == [0] * 60


def test_the_range_outside_the_data_is_still_charted(api):
    found = data(api("POST", "/v1/query/histogram", {"query": "_index=prod", "start": "-24h"}))
    assert found["span_seconds"] == 1800 and len(found["buckets"]) == 48
    assert found["total"] == 120
    assert [bucket["count"] for bucket in found["buckets"][-4:]] == [30, 30, 30, 30]
    assert [bucket["count"] for bucket in found["buckets"][:44]] == [0] * 44


def test_the_stages_of_the_query_are_left_out(api):
    plain = data(api("POST", "/v1/query/histogram", {
        "query": "_index=prod eventName=ConsoleLogin", "start": "-2h"}))
    piped = data(api("POST", "/v1/query/histogram", {
        "query": "_index=prod eventName=ConsoleLogin | stats count() by sourceIPAddress "
                 "| sort -count | head 1", "start": "-2h"}))
    assert plain["total"] == 24
    assert piped["buckets"] == plain["buckets"]


def test_the_number_of_buckets_asked_for_changes_the_bucket_size(api, name="buckets"):
    coarse = data(api("POST", "/v1/query/histogram", {"query": "_index=prod", "start": "-2h",
                                                      name: 12}))
    assert coarse["span_seconds"] == 600 and len(coarse["buckets"]) == 12
    assert [bucket["count"] for bucket in coarse["buckets"]] == [10] * 12
    fine = data(api("POST", "/v1/query/histogram", {"query": "_index=prod", "start": "-2h",
                                                    name: 100000}))
    assert fine["span_seconds"] == 15 and len(fine["buckets"]) == 480       # 500 bars at most
    assert fine["total"] == 120


def test_a_bucket_size_the_caller_names_is_used_as_given(api):
    found = data(api("POST", "/v1/query/histogram", {"query": "_index=prod", "start": "-2h",
                                                     "span_seconds": 1800, "buckets": 60}))
    assert found["span_seconds"] == 1800 and found["span_text"] == "30m"
    assert [bucket["count"] for bucket in found["buckets"]] == [30, 30, 30, 30]
    odd = data(api("POST", "/v1/query/histogram", {"query": "_index=prod", "start": "-2h",
                                                   "span_seconds": 420}))
    assert odd["span_seconds"] == 420 and odd["total"] == 120
    assert all(int(parse_rfc3339(bucket["t"]).timestamp()) % 420 == 0 for bucket in odd["buckets"])


def test_a_bucket_size_that_gives_too_many_buckets_is_refused(api):
    response = api("POST", "/v1/query/histogram", {"query": "_index=prod", "start": "-2h",
                                                   "span_seconds": 1})
    assert response.status == 400
    assert data(response)["error"]["field"] == "span_seconds"
    assert "2000" in data(response)["error"]["message"]
    fine = api("POST", "/v1/query/histogram", {"query": "_index=prod", "start": "-30m",
                                               "span_seconds": 1})
    assert fine.status == 200 and len(data(fine)["buckets"]) == 1800


def test_end_defaults_to_now_and_start_to_the_last_day(api):
    found = data(api("POST", "/v1/query/histogram", {"query": "_index=prod", "start": "-1h"}))
    assert found["end"] == stamp(NOW) and found["total"] == 60
    whole = data(api("POST", "/v1/query/histogram", {"query": "_index=prod"}))
    assert whole["start"] == stamp(NOW - 86400) and whole["end"] == stamp(NOW)
    assert whole["span_seconds"] == 1800 and whole["total"] == 120


def test_counts_cut_short_by_a_scan_limit_say_so(api, app):
    real = app.query

    def partial(*args, **kwargs):
        result = real(*args, **kwargs)
        result.meta["partial"] = True
        return result
    app.query = partial
    found = data(api("POST", "/v1/query/histogram", {"query": "_index=prod", "start": "-2h"}))
    assert found["exact"] is False and found["meta"]["partial"] is True
    # A timechart is a table, so the executor leaves `more` false; the chart sets it.
    assert found["more"] is True and found["meta"]["more"] is True
    assert found["meta"]["notes"][-1] == (
        "The query stopped before it had read every matching event, so the counts are a "
        "floor; narrow the time range or add a filter.")


def test_a_real_scan_limit_is_reported_once_by_the_executors_note(api):
    found = data(api("POST", "/v1/query/histogram", {
        "query": "_index=prod userIdentity.*:alice", "start": "-2h", "max_scan": 10}))
    assert found["more"] is True and found["exact"] is False and found["total"] == 10
    notes = found["meta"]["notes"]
    assert [note for note in notes if "scan limit is 10" in note]
    assert not [note for note in notes if note.startswith("The query stopped")]


def test_an_empty_query_charts_every_event_in_the_range(api):
    for text in ("", "   ", "*"):
        found = data(api("POST", "/v1/query/histogram", {"query": text, "start": "-10m"}))
        assert found["total"] == 20, text             # ten in prod and ten in secret
    assert data(api("POST", "/v1/query/histogram", {"start": "-10m"}))["total"] == 20
    assert data(api("POST", "/v1/query/histogram", {
        "query": "", "index": "secret", "start": "-10m"}))["total"] == 10


# --------------------------------------------------------------------------- start: all


def test_start_all_begins_the_chart_at_the_first_event(api, app):
    # Two hours of events: a month-wide look finds the month, a half-day look the half-day.
    before = len(app.engine.calls)
    found = data(api("POST", "/v1/query/histogram", {"query": "_index=prod", "start": "all"}))
    assert len(app.engine.calls) - before == 3        # two looks for the start, then the chart
    assert found["start"] == "2026-12-24T00:00:00Z" and found["end"] == stamp(NOW)
    assert found["span_seconds"] == 900 and len(found["buckets"]) == 48
    assert found["total"] == 120 and found["exact"] is True and found["more"] is False
    assert found["meta"]["engine_queries"] >= 3       # the looks count towards the cost
    assert [bucket["count"] for bucket in found["buckets"][:40]] == [0] * 40


def test_start_all_over_years_of_history(api, app):
    old = [{"_time": stamp(NOW - 3 * 365 * 86400 - day * 86400), "_id": "old-%02d" % day,
            "_type": "test:old"} for day in range(40)]
    app.engine.add("history", old + make_events(30, index_tag="history"))
    before = len(app.engine.calls)
    found = data(api("POST", "/v1/query/histogram", {"query": "", "index": "history",
                                                     "start": "all", "end": "now"}))
    # A bar is a month here, so the month-wide look is exact enough: one look, one chart.
    assert len(app.engine.calls) - before == 2
    assert found["span_seconds"] == 30 * 86400 and found["span_text"] == "30d"
    assert found["total"] == 70 and found["buckets"][0]["count"] > 0
    assert found["buckets"][-1]["count"] == 30
    first = int(parse_rfc3339(found["start"]).timestamp())
    assert first % (30 * 86400) == 0
    assert first <= NOW - 3 * 365 * 86400 - 39 * 86400 < first + 30 * 86400
    assert len(found["buckets"]) <= 60
    # A bucket size the caller names is checked against the range that was found.
    named = api("POST", "/v1/query/histogram", {"query": "", "index": "history", "start": "all",
                                                "span_seconds": 3600})
    assert named.status == 400 and data(named)["error"]["field"] == "span_seconds"


def test_start_all_with_nothing_matching_is_an_empty_day(api, app):
    before = len(app.engine.calls)
    found = data(api("POST", "/v1/query/histogram", {"query": "eventName=Nothing",
                                                     "start": "ALL"}))
    assert len(app.engine.calls) - before <= 3
    assert found["total"] == 0 and found["start"] == stamp(NOW - 86400)
    assert found["exact"] is True and found["more"] is False


def test_start_all_stays_inside_the_time_range_before_end(api):
    found = data(api("POST", "/v1/query/histogram", {"query": "_index=prod", "start": "all",
                                                     "end": "-1h"}))
    assert found["end"] == stamp(NOW - 3600) and found["total"] == 60


@pytest.mark.parametrize("body, field", [
    ({"query": ["x"], "start": "-1h"}, "query"),
    ({"query": "x", "start": "-1h", "bars": 12}, "bars"),
    ({"query": "x", "start": "-1h", "span": "5m"}, "span"),
    ({"query": "x", "start": "-1h", "index": ""}, "index"),
    ({"query": "x", "start": "-1h", "end": "all"}, "end"),
    ({"query": "x", "start": "-100y"}, "start"),
    ({"query": "x", "start": "-1h", "buckets": 0}, "buckets"),
    ({"query": "x", "start": "-1h", "buckets": "many"}, "buckets"),
    ({"query": "x", "start": "-1h", "span_seconds": 0}, "span_seconds"),
    ({"query": "x", "start": "-1h", "span_seconds": "hour"}, "span_seconds"),
    ({"query": "x", "start": "now", "end": "-1h"}, "start"),
    ({"query": "x", "start": "-1h", "end": "whenever"}, "end"),
])
def test_histogram_refuses_bad_requests(api, body, field):
    response = api("POST", "/v1/query/histogram", body)
    assert response.status == 400
    assert data(response)["error"]["field"] == field


def test_histogram_of_a_query_that_does_not_parse(api):
    response = api("POST", "/v1/query/histogram", {"query": "eventName:(", "start": "-1h"})
    assert response.status == 400
    assert data(response)["error"]["code"] == "invalid_query"
