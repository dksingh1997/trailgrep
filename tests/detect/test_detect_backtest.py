"""Backtest: what a rule would have raised over a past range, per day, writing nothing."""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import (T0, arn, bulk_rule, comparable, correlation_rule, engine_with,  # noqa: E402
                             key_event, read_event, spec_rule)

from trailgrep.detect import DetectionStore, Evaluator, backtest  # noqa: E402
from trailgrep.detect.alerting import iso  # noqa: E402
from trailgrep.detect.backtesting import BacktestError  # noqa: E402
from trailgrep.detect.rules import validate_rule  # noqa: E402

DAY = 86400
KEY_RULE = "aws.iam.access-key-created-for-another-user"
READ_RULE = "aws.s3.bulk-object-read"


def _history():
    """Three days of events: T0 is 10:00 on 20 December."""
    events = [
        key_event(-2 * DAY + 60, actor="alice", _id="a1"),
        key_event(-2 * DAY + 90, actor="alice", _id="a2"),        # same window: one alert
        key_event(-2 * DAY + 7200, actor="alice", _id="a3"),      # two hours later: dedup is over
        key_event(-DAY + 300, actor="bob", _id="b1"),
        key_event(-DAY + 310, actor="carol", _id="c1"),
        key_event(-DAY + 320, actor="carol", target="carol", _id="c2"),   # own key: no match
        key_event(600, actor="alice", _id="a4"),
    ]
    events += [read_event(-DAY + 1000 + n, actor="dave", key="k%d" % n, _id="r%d" % n)
               for n in range(4)]
    return events


def test_backtest_reports_alerts_per_day():
    engine = engine_with(_history())
    report = backtest(spec_rule(), engine, T0 - 3 * DAY, T0 + 3600)
    assert report["rule_id"] == KEY_RULE and report["mode"] == "replay"
    assert report["start"] == iso(T0 - 3 * DAY) and report["end"] == iso(T0 + 3600)
    assert [(day["day"], day["alerts"]) for day in report["days"]] == [
        ("2026-12-17", 0), ("2026-12-18", 2), ("2026-12-19", 2), ("2026-12-20", 1)]
    assert report["alerts"] == 5 and report["suppressed"] > 0
    assert report["events_read"] == 7 and report["queries"] == 1      # every CreateAccessKey
    assert report["group_count"] == 3
    assert report["groups"][0] == {"group": {"userIdentity.arn": arn("alice")}, "alerts": 3,
                                   "suppressed": report["groups"][0]["suppressed"]}
    first = report["detections"][0]
    assert first["title"] == "Access key created for deploy-bot by " + arn("alice")
    assert first["window_end"] == iso(T0 - 2 * DAY + 120)
    assert [sample["_id"] for sample in first["samples"]] == ["a2", "a1"]
    assert first["count"] == 2 and "alert_id" not in first
    assert not report["truncated"] and not report["approximate"] and report["warnings"] == []
    # Far fewer evaluations than minutes in the range: empty windows are skipped.
    assert report["evaluations"] < 40


def test_backtest_agrees_with_the_live_evaluator():
    events = _history()
    for rule in (spec_rule(), bulk_rule()):
        store = DetectionStore()
        live = Evaluator([rule], store, engine_with(events), mode="scheduled")
        expected = []
        for moment in range(int(T0 - 3 * DAY), int(T0 + 3600) + 1, 60):
            expected.extend(live.tick(float(moment)))
        expected = [d for d in expected if not d["suppressed"]]
        for detection in expected:
            detection.pop("alert_id", None)
        report = backtest(rule, engine_with(events), T0 - 3 * DAY - 1, T0 + 3600)
        assert report["alerts"] == len(expected) > 0
        assert comparable(report["detections"]) == comparable(expected)


def test_backtest_writes_nothing():
    engine = engine_with(_history())
    store = DetectionStore()
    indexes = sorted(engine.list_indexes(), key=str)
    report = backtest(spec_rule(), engine, T0 - 3 * DAY, T0 + 3600, store=store)
    assert report["alerts"] == 5
    assert store.list_detections() == [] and store.all_alerts() == []
    assert store.list_deliveries() == []
    assert sorted(engine.list_indexes(), key=str) == indexes       # no detections index made


def test_backtest_of_a_stats_rule():
    report = backtest(bulk_rule(), engine_with(_history()), T0 - 2 * DAY, T0)
    assert report["alerts"] == 1
    assert report["detections"][0]["group"] == {"userIdentity.arn": arn("dave")}
    assert report["detections"][0]["count"] == 4
    assert [day["alerts"] for day in report["days"]] == [0, 1, 0]


def test_backtest_respects_exceptions():
    exception = {"id": "exc_1", "rule_id": KEY_RULE, "filter": "userIdentity.userName=alice",
                 "reason": "pipeline", "author": "bob"}
    report = backtest(spec_rule(), engine_with(_history()), T0 - 3 * DAY, T0 + 3600,
                      exceptions=[exception])
    assert report["alerts"] == 2
    assert {tuple(item["group"].values()) for item in report["groups"]} == {
        (arn("bob"),), (arn("carol"),)}


def test_a_paused_rule_can_still_be_backtested():
    report = backtest(spec_rule(status="paused"), engine_with(_history()), T0 - 3 * DAY, T0)
    assert report["alerts"] == 4


def test_a_rule_that_fires_on_silence_is_evaluated_for_every_window():
    rule = validate_rule({"id": "test.heartbeat-missing", "name": "No heartbeat",
                          "severity": "medium", "window": "10m", "every": "10m", "dedup": "10m",
                          "query": "_type=app:heartbeat | stats count() as n | where n = 0"})
    beats = [{"_time": iso(T0 + offset), "_type": "app:heartbeat", "_id": "h%d" % offset}
             for offset in (30, 700, 1300)]                 # then nothing from 10:30 to 11:00
    report = backtest(rule, engine_with(beats), T0, T0 + 3600)
    assert report["evaluations"] == 6
    assert [d["window_end"] for d in report["detections"]] == [
        iso(T0 + offset) for offset in (2400, 3000, 3600)]


def test_let_rules_are_run_through_the_engine():
    rule = validate_rule({
        "id": "test.read-by-key-creator", "name": "Reads by a principal that made a key",
        "severity": "high", "window": "30m", "every": "10m", "dedup": "10m",
        "group_by": ["userIdentity.arn"],
        "query": "let makers = {{ _type=aws:cloudtrail eventName=CreateAccessKey "
                 "| stats count() by userIdentity.arn | fields userIdentity.arn }};\n"
                 "_type=aws:cloudtrail eventName=GetObject userIdentity.arn in $makers"})
    events = [key_event(60, actor="alice", _id="k"), read_event(400, actor="alice", _id="r1"),
              read_event(500, actor="bob", _id="r2")]
    report = backtest(rule, engine_with(events), T0, T0 + 3600)
    assert report["mode"] == "query" and report["events_read"] is None
    assert report["evaluations"] == 6 and report["queries"] >= 6
    assert report["alerts"] == 3                                  # 10:10, 10:20 and 10:30
    assert {tuple(d["group"].values()) for d in report["detections"]} == {(arn("alice"),)}
    # A long range is spread more thinly, and says so.
    thin = backtest(rule, engine_with(events), T0, T0 + 3600, max_evaluations=3)
    assert thin["approximate"] and thin["evaluations"] == 3 and thin["warnings"]
    with pytest.raises(BacktestError) as caught:
        backtest(rule, engine_with(events), T0 - 10 * DAY, T0, max_evaluations=3)
    assert caught.value.field == "start"


def test_backtest_of_a_correlation_rule_reads_stored_detections():
    store = DetectionStore()
    events = [key_event(60, _id="k")] + [read_event(600 + n, key="k%d" % n, _id="r%d" % n)
                                         for n in range(3)]
    live = Evaluator([spec_rule(), bulk_rule()], store, None)
    for event in events:
        live.observe(event)
    for offset in range(0, 1800, 60):
        live.tick(T0 + offset)
    stored = len(store.list_detections())
    alerts = len(store.all_alerts())
    report = backtest(correlation_rule(), None, T0, T0 + 3600, store=store)
    assert report["mode"] == "correlation"
    assert report["alerts"] == 1
    assert report["detections"][0]["group"] == {"userIdentity.arn": arn("alice")}
    assert len(store.list_detections()) == stored and len(store.all_alerts()) == alerts
    with pytest.raises(BacktestError):
        backtest(correlation_rule(), None, T0, T0 + 3600)


def test_too_many_events_is_reported():
    events = [key_event(60 + n, actor="user%d" % n, _id="k%d" % n) for n in range(30)]
    report = backtest(spec_rule(), engine_with(events), T0, T0 + 600, max_events=10,
                      max_returned=5)
    assert report["events_read"] == 10 and report["warnings"]
    assert report["truncated"] and len(report["detections"]) == 5


@pytest.mark.parametrize("start, end, field", [
    (T0, T0, "end"), (T0, T0 - 60, "end"), (T0 - 400 * DAY, T0, "start")])
def test_bad_ranges(start, end, field):
    with pytest.raises(BacktestError) as caught:
        backtest(spec_rule(), engine_with([]), start, end)
    assert caught.value.field == field


def test_run_lets_the_caller_search_as_someone():
    calls = []
    engine = engine_with(_history())

    def run(query, start, end, limit):
        from trailgrep.query import execute, format_query
        calls.append((format_query(query), start, end, limit))
        return execute(query, engine, start, end, limit=limit, now=end)

    report = backtest(spec_rule(), None, T0 - 3 * DAY, T0 + 3600, run=run)
    assert report["alerts"] == 5 and len(calls) == 1
    text, start, end, _ = calls[0]
    assert "CreateAccessKey" in text and "|" not in text       # the filter only, read once
    assert start == T0 - 3 * DAY - 300 and end == T0 + 3600


# --------------------------------------------------------------------------- partial reads


def _capped(engine, most, seen=None):
    """`run` as the server gives it: one query returns at most `most` events, whatever
    limit is asked for, and the result says in `meta["more"]` whether more match."""
    def run(query, start, end, limit):
        from trailgrep.query import execute
        if seen is not None:
            seen.append(limit)
        return execute(query, engine, start, end, limit=min(limit, most), now=end)
    return run


def test_a_read_that_stops_at_the_servers_limit_is_reported_as_partial():
    # 30 keys made by 30 people over two days, and a search that returns 10 at most:
    # far below `max_events`, which therefore never notices.
    events = [key_event(-2 * DAY + n * 3600, actor="user%d" % n, _id="k%d" % n)
              for n in range(30)]
    engine, asked = engine_with(events), []
    report = backtest(spec_rule(), None, T0 - 3 * DAY, T0, run=_capped(engine, 10, asked))
    # A first small read, which says that there is more; then the full one.
    assert asked == [1000, 50000]
    assert report["partial"] is True and report["lower_bound"] is True
    assert report["events_read"] == 10 and report["events_matched"] == 30
    assert report["complete_from"] == iso(T0 - 2 * DAY + 20 * 3600)       # the oldest read
    # Every event read is a match: ten alerts, and the rule would have raised at least ten.
    assert report["alerts"] == 10
    note = report["warnings"][-1]
    assert "the newest 10 of 30" in note and "lower bound" in note
    assert iso(T0 - 2 * DAY + 20 * 3600) in note
    assert [(day["day"], day.get("partial", False), day["alerts"]) for day in report["days"]] == [
        ("2026-12-17", True, 0), ("2026-12-18", True, 0), ("2026-12-19", True, 10),
        ("2026-12-20", False, 0)]
    # The same range read in full: not partial, and no fewer alerts than the lower bound.
    whole = backtest(spec_rule(), engine, T0 - 3 * DAY, T0)
    assert whole["partial"] is False and whole["lower_bound"] is False
    assert whole["complete_from"] is None and whole["events_matched"] is None
    assert whole["alerts"] == 30 >= report["alerts"] and whole["events_read"] == 30
    assert not any("lower bound" in text for text in whole["warnings"])
    assert all("partial" not in day for day in whole["days"])


def test_exactly_as_many_events_as_the_limit_is_not_partial():
    events = [key_event(60 + n, actor="user%d" % n, _id="k%d" % n) for n in range(10)]
    report = backtest(spec_rule(), None, T0, T0 + 600, run=_capped(engine_with(events), 10))
    assert report["events_read"] == 10 and report["partial"] is False and report["alerts"] == 10
    assert report["warnings"] == []
    # ... also when the limit is the backtest's own.
    report = backtest(spec_rule(), engine_with(events), T0, T0 + 600, max_events=10)
    assert report["partial"] is False and report["warnings"] == []


def test_a_count_is_not_capped_by_how_many_rows_a_search_returns():
    """A rule that counts gets its counts from the engine, window by window, when its
    filter matches more events than one read returns."""
    events = [read_event(n * 10, key="k%d" % n, _id="a%d" % n) for n in range(30)]
    events += [read_event(n * 10, actor="bob", key="k%d" % n, _id="b%d" % n) for n in range(2)]
    engine, asked = engine_with(events), []
    whole = backtest(bulk_rule(), engine, T0 - 600, T0 + 3600)
    assert whole["mode"] == "replay" and whole["alerts"] == 2
    cut = backtest(bulk_rule(), None, T0 - 600, T0 + 3600, run=_capped(engine, 10, asked))
    assert cut["mode"] == "aggregate" and cut["partial"] is False and cut["lower_bound"] is False
    assert cut["events_matched"] == 32 and cut["alerts"] == 2
    # The same alerts with the same counts as the read in full: 24 reads, not 10.
    assert [(d["window_end"], d["count"], d["title"]) for d in cut["detections"]] == [
        (d["window_end"], d["count"], d["title"]) for d in whole["detections"]]
    assert [d["title"] for d in cut["detections"]] == [
        "6 object reads by " + arn("alice"), "24 object reads by " + arn("alice")]
    assert cut["suppressed"] == whole["suppressed"]
    assert "matches 32 events" in cut["warnings"][-1]
    assert "computed by the engine" in cut["warnings"][-1]
    assert all("partial" not in day for day in cut["days"])
    # Only the times that hold events were evaluated: no query for the quiet 45 minutes.
    assert cut["evaluations"] == whole["evaluations"] == 14 and cut["queries"] < 40


def test_a_partial_read_never_raises_what_the_whole_read_would_not():
    """A count made from a part of the events can cross a threshold the whole count does
    not: a rule that fires on few events is computed by the engine as well."""
    quiet = validate_rule({
        "id": "test.few-reads", "name": "Few reads", "severity": "low",
        "query": "_type=aws:cloudtrail eventName=GetObject "
                 "| stats count() as n by userIdentity.arn | where n < 3",
        "window": "10m", "every": "5m", "group_by": ["userIdentity.arn"], "dedup": "5m"})
    # Six reads in six minutes, then two an hour later.
    events = [read_event(n * 60, key="k%d" % n, _id="a%d" % n) for n in range(6)]
    events += [read_event(3600 + n * 60, key="k%d" % n, _id="b%d" % n) for n in range(2)]
    engine = engine_with(events)
    whole = backtest(quiet, engine, T0 - 600, T0 + 2 * 3600)
    assert whole["partial"] is False
    assert [d["window_end"] for d in whole["detections"]] == [
        iso(T0 + 900), iso(T0 + 3900), iso(T0 + 4200)]
    # With the newest four rows only, the window ending at 10:10 would count 2 of its 6
    # and raise an alert that never was.
    cut = backtest(quiet, None, T0 - 600, T0 + 2 * 3600, run=_capped(engine, 4))
    assert cut["mode"] == "aggregate" and cut["partial"] is False
    assert [d["window_end"] for d in cut["detections"]] == [
        iso(T0 + 900), iso(T0 + 3900), iso(T0 + 4200)]


def test_an_aggregate_backtest_keeps_to_the_limit_of_evaluations():
    events = [read_event(n * 60, key="k%d" % n, _id="a%d" % n) for n in range(600)]
    engine = engine_with(events)
    whole = backtest(bulk_rule(), engine, T0 - 600, T0 + 36000)
    # 610 evaluations of a ten-minute window, in at most 100: one every six minutes.
    wide = backtest(bulk_rule(), None, T0 - 600, T0 + 36000, run=_capped(engine, 50),
                    max_evaluations=100)
    assert wide["mode"] == "aggregate" and wide["approximate"] is True
    assert wide["step"] == "6m" and wide["evaluations"] <= 100 and wide["partial"] is False
    # Approximate: with a dedup of ten minutes, one alert per twelve instead of per ten.
    assert (whole["alerts"], wide["alerts"]) == (60, 50)
    # At most one per window; beyond that the newest are run and the report is partial.
    few = backtest(bulk_rule(), None, T0 - 600, T0 + 36000, run=_capped(engine, 50),
                   max_evaluations=20)
    assert few["step"] == "10m" and few["evaluations"] == 20 and few["partial"] is True
    assert few["lower_bound"] is True and few["complete_from"] == iso(T0 + 36000 - 20 * 600)
    assert "only the newest were run" in " ".join(few["warnings"])
    assert [day.get("partial") for day in few["days"]] == [True]


def test_a_run_that_says_nothing_about_more_falls_back_to_the_count():
    class Plain(object):
        is_table = False

        def __init__(self, events):
            self._events = events

        def records(self):
            return list(self._events)

    events = [key_event(60 + n, actor="user%d" % n, _id="k%d" % n) for n in range(30)]
    report = backtest(spec_rule(), None, T0, T0 + 600, max_events=10,
                      run=lambda query, start, end, limit: Plain(events[-limit:]))
    assert report["partial"] is True and report["events_read"] == 10
    assert report["events_matched"] is None and report["alerts"] == 10


def test_an_evaluation_cut_short_by_the_scan_limit_makes_a_query_backtest_partial():
    rule = validate_rule({
        "id": "test.many-keys", "name": "Many keys", "severity": "low",
        "query": "let makers = {{ _type=aws:cloudtrail eventName=CreateAccessKey "
                 "| stats count() by userIdentity.arn | fields userIdentity.arn }};\n"
                 "_type=aws:cloudtrail eventName=GetObject userIdentity.arn in $makers",
        "window": "10m", "every": "5m", "group_by": ["userIdentity.arn"], "dedup": "1h"})
    events = [key_event(30, actor="alice", _id="k")]
    events += [read_event(60 + n, actor="alice", key="k%d" % n, _id="r%d" % n) for n in range(6)]
    engine = engine_with(events)
    whole = backtest(rule, engine, T0, T0 + 900)
    assert whole["mode"] == "query" and whole["partial"] is False and whole["alerts"] == 1
    assert whole["lower_bound"] is False and whole["warnings"] == []
    cut = backtest(rule, engine, T0, T0 + 900, max_scan=3)
    assert cut["partial"] is True and cut["lower_bound"] is True
    assert "could not read every matching event" in cut["warnings"][-1]
