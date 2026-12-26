"""Where the figures of an entity page come from, and what the page says when a figure
is less than the whole truth: counts from aggregations, first and last seen with their
precision, the look back before the window, alert figures, and the flags of a cut read."""

import sys
import time

import pytest

from trailgrep.api.testing import FakeApp
from trailgrep.auth import Principal
from trailgrep.entities import service as entity_service
from trailgrep.entities import manager
from trailgrep.entities.manager import RELATED_RECORDS, RELATED_SAMPLE
from trailgrep.query.result import Result

NOW = 1797854400.0   # 2026-12-21T12:00:00Z
DAY = 86400
ADDRESS = "198.51.100.7"


def stamp(epoch):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def busy_app(count=1500, kinds=("zeek:conn", "aws:vpcflow")):
    """An address with `count` events over the 15 days before NOW, one every 14.4 minutes,
    alternating between two sources, each event with a peer address of its own."""
    app = FakeApp(now=lambda: NOW)
    step = 15 * DAY // count
    events = []
    for number in range(count):
        events.append({"_time": stamp(NOW - 1 - number * step), "_type": kinds[number % 2],
                       "_id": "b%05d" % number,
                       "ecs": {"source": {"ip": ADDRESS},
                               "destination": {"ip": "203.0.113.%d" % (number % 200)}}})
    app.engine.add("main", events)
    app.services["entities"] = entity_service.create(app)
    return app


def run_for(app, cap=None, seen=None):
    """`app.query` as the system principal. `cap` forces a scan limit on every read, as
    a small `query_max_scan` would; `seen` collects what was asked."""
    def run(text, start, end, limit, max_scan=None):
        if seen is not None:
            seen.append((text, start, end, limit, max_scan))
        return app.query(Principal.system(), text, start=start, end=end, limit=limit,
                         max_scan=cap if cap is not None else max_scan)
    return run


def no_pushdown(monkeypatch):
    """An executor that aggregates in memory over the events it reads."""
    # `trailgrep.query.execute` is the module and, as an attribute, the function.
    monkeypatch.setattr(sys.modules["trailgrep.query.execute"], "plan_pushdown",
                        lambda *args, **kwargs: None)


# -- counts ----------------------------------------------------------------------------


def test_counts_are_aggregations_so_a_scan_limit_does_not_cap_them():
    app = busy_app()
    page = app.services["entities"].summary(run_for(app, cap=50), "ip", ADDRESS)
    assert page["events"] == 1500 and page["partial"] is False and page["partial_notes"] == {}
    assert [(item["type"], item["events"]) for item in page["sources"]] == [
        ("aws:vpcflow", 750), ("zeek:conn", 750)]
    assert sum(point["events"] for point in page["activity"]) == 1500
    assert page["events_7d"] == 700


def test_the_related_sample_says_how_much_of_the_window_it_covers():
    app = busy_app()
    page = app.services["entities"].summary(run_for(app), "ip", ADDRESS)
    sample = page["related_sample"]
    assert sample["events"] == RELATED_SAMPLE and sample["matched"] == 1500
    assert sample["partial"] is True
    assert sample["note"] == ("Related entities are ranked from the newest 500 events of 1,500. "
                              "An entity's count there is its count among those events.")
    assert all(item["events"] <= RELATED_SAMPLE for item in page["related"])
    # The sample is a sample; the counts of the page are not, so the page is not partial.
    assert page["partial"] is False and page["events"] == 1500


def test_a_capped_read_is_never_presented_as_the_total(monkeypatch):
    app = busy_app()
    no_pushdown(monkeypatch)
    page = app.services["entities"].summary(run_for(app, cap=200), "ip", ADDRESS)
    assert page["events"] == 200 and page["partial"] is True
    notes = page["partial_notes"]
    assert set(notes) == {"events", "sources", "activity", "events_7d", "first_seen_at"}
    assert notes["events"] == ("Counted from the newest 200 events read: the read stopped at "
                               "the scan limit, so the real number is higher.")
    assert notes["sources"] == notes["events"]
    assert "at or before this time" in notes["first_seen_at"]
    # The newest event was read, so last seen is exact; first seen is only as good as
    # the days the read reached.
    assert page["last_seen_at"] == stamp(NOW - 1) and page["last_seen_precision"] == "exact"
    assert page["first_seen_precision"] == "day"
    assert page["related_sample"]["partial"] is True
    assert page["related_sample"]["matched"] is None


def test_an_uncapped_read_without_pushdown_is_whole(monkeypatch):
    app = busy_app(count=40)
    no_pushdown(monkeypatch)
    page = app.services["entities"].summary(run_for(app), "ip", ADDRESS)
    assert page["events"] == 40 and page["partial"] is False and page["partial_notes"] == {}
    assert page["first_seen_precision"] == "exact"      # the sample holds every event


# -- first and last seen ---------------------------------------------------------------


def test_first_and_last_seen_are_the_engine_s_min_and_max_of_time():
    app = busy_app()
    page = app.services["entities"].summary(run_for(app), "ip", ADDRESS)
    step = 15 * DAY // 1500
    assert page["last_seen_at"] == stamp(NOW - 1) and page["last_seen_precision"] == "exact"
    assert page["first_seen_at"] == stamp(NOW - 1 - 1499 * step)
    assert page["first_seen_precision"] == "exact"
    by_type = {item["type"]: item for item in page["sources"]}
    assert by_type["zeek:conn"]["last_seen_at"] == stamp(NOW - 1)
    assert by_type["aws:vpcflow"]["last_seen_at"] == stamp(NOW - 1 - step)
    assert by_type["aws:vpcflow"]["first_seen_at"] == stamp(NOW - 1 - 1499 * step)
    assert all(item["first_seen_precision"] == "exact" and item["last_seen_precision"] == "exact"
               for item in page["sources"])


def test_without_min_and_max_of_time_first_seen_is_read_from_the_buckets():
    app = busy_app()
    service = app.services["entities"]
    service.seen_times_pushdown = False
    seen = []
    page = service.summary(run_for(app, seen=seen), "ip", ADDRESS)
    assert seen[0][0].endswith(" | stats count() as events by _type")
    assert page["events"] == 1500 and page["partial"] is False
    # 1,500 events and a sample of 500: the oldest event was not read, so first seen is
    # the first day with events; the newest event was read, so last seen is exact.
    assert page["first_seen_at"] == "2026-12-06T00:00:00Z"
    assert page["first_seen_precision"] == "day"
    assert page["last_seen_at"] == stamp(NOW - 1) and page["last_seen_precision"] == "exact"
    assert all(item["first_seen_precision"] == "day" and item["last_seen_precision"] == "exact"
               for item in page["sources"])
    short = service.summary(run_for(app), "ip", ADDRESS, start="-36h")
    assert short["activity_span_seconds"] == 3600
    assert short["first_seen_precision"] in ("hour", "exact")
    small = busy_app(count=30)
    small.services["entities"].seen_times_pushdown = False
    whole = small.services["entities"].summary(run_for(small), "ip", ADDRESS)
    assert whole["first_seen_precision"] == "exact" and whole["first_seen_at"] == stamp(
        NOW - 1 - 29 * (15 * DAY // 30))


def test_an_aggregate_that_was_not_the_engine_s_is_not_trusted_for_seen_times():
    app = busy_app(count=20)
    real = run_for(app)

    def run(text, start, end, limit, max_scan=None):
        result = real(text, start, end, limit, max_scan)
        if "min(_time)" in text:
            result.meta["pushdown"] = False         # computed in memory over a read
            result.rows = [row[:-2] + ["2031-01-01T00:00:00Z", "1999-01-01T00:00:00Z"]
                           for row in result.rows]
        return result

    page = app.services["entities"].summary(run, "ip", ADDRESS)
    assert page["first_seen_at"] == stamp(NOW - 1 - 19 * (15 * DAY // 20))
    assert page["last_seen_at"] == stamp(NOW - 1)


def test_times_are_compared_as_instants_not_as_text():
    app = FakeApp(now=lambda: NOW)
    app.engine.add("main", [
        {"_time": "2026-12-20T10:00:00.250Z", "_type": "t", "_id": "late",
         "ecs": {"source": {"ip": ADDRESS}, "user": {"name": "alice"}}},
        {"_time": "2026-12-20T10:00:00.000Z", "_type": "t", "_id": "early",
         "ecs": {"source": {"ip": ADDRESS}, "user": {"name": "alice"}}},
    ])
    service = entity_service.create(app)
    # As text "…00.25Z" sorts before "…00Z"; as instants it is the later one.
    for exact in (True, False):
        service.seen_times_pushdown = exact
        page = service.summary(run_for(app), "ip", ADDRESS)
        assert (page["first_seen_at"], page["last_seen_at"]) == (
            "2026-12-20T10:00:00Z", "2026-12-20T10:00:00.25Z")
        assert page["related"][0]["last_seen_at"] == "2026-12-20T10:00:00.25Z"
    found = service.search(run_for(app), kind="ip", q=ADDRESS)["items"][0]
    assert (found["first_seen_at"], found["last_seen_at"]) == (
        "2026-12-20T10:00:00Z", "2026-12-20T10:00:00.25Z")


# -- the time before the window ----------------------------------------------------------


def old_app():
    """An address last seen in March 2012 and never since."""
    app = FakeApp(now=lambda: NOW)
    app.engine.add("main", [
        {"_time": "2012-03-16T08:30:00.000Z", "_type": "zeek:conn", "_id": "o1",
         "ecs": {"source": {"ip": "192.168.203.63"}}},
        {"_time": "2012-03-17T21:15:42.000Z", "_type": "zeek:conn", "_id": "o2",
         "ecs": {"source": {"ip": "192.168.203.63"}}},
        {"_time": "2012-03-17T09:00:00.000Z", "_type": "zeek:http", "_id": "o3",
         "ecs": {"source": {"ip": "192.168.203.63"}}},
    ])
    app.services["entities"] = entity_service.create(app)
    return app


def test_an_empty_window_says_when_the_entity_was_last_seen_before_it():
    app = old_app()
    service = app.services["entities"]
    page = service.summary(run_for(app), "ip", "192.168.203.63")
    assert page["events"] == 0 and page["first_seen_at"] is None and page["sources"] == []
    assert page["last_seen_before_window"] == "2012-03-17T21:15:42Z"
    assert page["last_seen_before_window_precision"] == "exact"
    assert page["first_seen_ever"] == "2012-03-16T08:30:00Z"
    assert page["first_seen_ever_precision"] == "exact" and page["first_seen_ever_note"] is None
    # The period to show instead: as long as the window asked for, ending just after
    # the last event.
    assert page["earlier_window"] == {"start": "2012-02-16T21:15:43Z",
                                      "end": "2012-03-17T21:15:43Z"}
    assert page["partial"] is False
    there = service.summary(run_for(app), "ip", "192.168.203.63",
                            start=page["earlier_window"]["start"],
                            end=page["earlier_window"]["end"])
    assert there["events"] == 3 and there["last_seen_before_window"] is None
    assert there["earlier_window"] is None and there["first_seen_ever"] == "2012-03-16T08:30:00Z"


def test_the_look_back_is_to_the_day_without_min_and_max_of_time():
    app = old_app()
    service = app.services["entities"]
    service.seen_times_pushdown = False
    seen = []
    page = service.summary(run_for(app, seen=seen), "ip", "192.168.203.63")
    text, start, end, _, max_scan = seen[-1]
    assert text.endswith(" | timechart span=1d count() as events") and start is None
    assert end == int(NOW) + 1 - 30 * DAY and max_scan == manager.HISTORY_MAX_SCAN
    assert page["last_seen_before_window"] == "2012-03-17T00:00:00Z"
    assert page["last_seen_before_window_precision"] == "day"
    assert page["first_seen_ever"] == "2012-03-16T00:00:00Z"
    assert page["first_seen_ever_precision"] == "day"
    assert page["earlier_window"] == {"start": "2012-02-17T00:00:00Z",
                                      "end": "2012-03-18T00:00:00Z"}


def test_first_seen_ever_reaches_behind_a_window_that_has_events():
    app = old_app()
    app.engine.add("main", [{"_time": "2026-12-20T10:00:00.000Z", "_type": "zeek:conn",
                             "_id": "n1", "ecs": {"source": {"ip": "192.168.203.63"}}}])
    page = app.services["entities"].summary(run_for(app), "ip", "192.168.203.63")
    assert page["events"] == 1 and page["first_seen_at"] == "2026-12-20T10:00:00Z"
    assert page["first_seen_ever"] == "2012-03-16T08:30:00Z"
    assert page["last_seen_before_window"] is None and page["earlier_window"] is None
    whole = app.services["entities"].summary(run_for(app), "ip", "192.168.203.63", start="all")
    assert whole["events"] == 4 and whole["first_seen_ever"] == "2012-03-16T08:30:00Z"
    assert whole["window"]["start"] == "1970-01-01T00:00:00Z"
    never = app.services["entities"].summary(run_for(app), "ip", "203.0.113.250")
    assert never["first_seen_ever"] is None and never["first_seen_ever_note"] is None
    assert never["last_seen_before_window"] is None and never["partial"] is False


def test_the_look_back_has_a_time_limit_and_the_page_goes_out_without_it():
    app = old_app()
    service = app.services["entities"]
    service.history_seconds = 0.05
    real = run_for(app)

    def slow(text, start, end, limit, max_scan=None):
        if start is None:
            time.sleep(0.6)
        return real(text, start, end, limit, max_scan)

    began = time.time()
    page = service.summary(slow, "ip", "192.168.203.63")
    assert time.time() - began < 0.5
    assert page["events"] == 0 and page["last_seen_before_window"] is None
    assert page["first_seen_ever"] is None and page["earlier_window"] is None
    assert page["first_seen_ever_note"] == (
        "The look back over the time before the window took longer than 0.05 seconds and "
        "was left out, so what happened before the window is not known.")
    assert page["partial"] is False


def test_a_look_back_that_fails_is_said_and_a_bug_is_not_hidden():
    app = old_app()
    service = app.services["entities"]
    real = run_for(app)

    def broken(error):
        def run(text, start, end, limit, max_scan=None):
            if start is None:
                raise error
            return real(text, start, end, limit, max_scan)
        return run

    page = service.summary(broken(RuntimeError("engine away")), "ip", "192.168.203.63")
    assert page["first_seen_ever"] is None and "failed (RuntimeError)" in page[
        "first_seen_ever_note"]
    with pytest.raises(TypeError):
        service.summary(broken(TypeError("wrong call")), "ip", "192.168.203.63")


def test_a_look_back_that_had_to_read_events_says_what_it_does_not_know(monkeypatch):
    app = old_app()
    no_pushdown(monkeypatch)
    monkeypatch.setattr(manager, "HISTORY_MAX_SCAN", 2)
    page = app.services["entities"].summary(run_for(app), "ip", "192.168.203.63")
    # The newest two earlier events were read: last seen is known to the day, the
    # first time ever is not.
    assert page["last_seen_before_window"] == "2012-03-17T00:00:00Z"
    assert page["last_seen_before_window_precision"] == "day"
    assert page["first_seen_ever"] is None
    assert page["first_seen_ever_note"] == ("Only the newest 2 events before the window were "
                                            "read, so when this was first seen is not known.")


# -- alerts and cases at a glance --------------------------------------------------------


def alert_app():
    clock = [NOW - 20 * DAY]
    app = FakeApp(now=lambda: clock[0])
    app.store.clock = lambda: clock[0]
    app.services["entities"] = entity_service.create(app)
    group = {"ecs.source.ip": ADDRESS}
    made = {}
    made["old"] = app.store.create("alerts", {"rule_id": "r", "title": "Old", "group": group,
                                              "severity": "critical", "status": "open"})
    clock[0] = NOW - 2 * DAY
    made["high"] = app.store.create("alerts", {"rule_id": "r", "title": "High", "group": group,
                                               "severity": "high", "status": "open"})
    made["closed"] = app.store.create("alerts", {"rule_id": "r", "title": "Closed",
                                                 "group": group, "severity": "high",
                                                 "status": "closed"})
    made["acked"] = app.store.create("alerts", {"rule_id": "r", "title": "Acked", "group": group,
                                                "severity": "low", "status": "acknowledged"})
    made["bare"] = app.store.create("alerts", {"rule_id": "r", "title": "No severity",
                                               "group": group})
    made["other"] = app.store.create("alerts", {"rule_id": "r", "title": "Someone else",
                                                "severity": "critical",
                                                "group": {"ecs.source.ip": "203.0.113.9"}})
    clock[0] = NOW
    return app, made


def test_alert_figures_at_a_glance():
    app, made = alert_app()
    page = app.services["entities"].summary(run_for(app), "ip", ADDRESS)
    assert page["alerts_7d"] == 4
    assert page["alerts_7d_by_severity"] == {"critical": 0, "high": 2, "medium": 0, "low": 1,
                                             "info": 0, "unknown": 1}
    assert sum(page["alerts_7d_by_severity"].values()) == page["alerts_7d"]
    # Open means the status `open`: the old one, the high one and the one without a status.
    assert page["alerts_open"] == 3
    assert {item["id"] for item in page["alerts"]} == {
        made[name].id for name in ("old", "high", "closed", "acked", "bare")}
    hidden = app.services["entities"].summary(run_for(app), "ip", ADDRESS, with_alerts=False)
    assert hidden["alerts_7d"] is None and hidden["alerts_7d_by_severity"] is None
    assert hidden["alerts_open"] is None and hidden["alerts"] is None


class OnlySome(object):
    """A caller's view that hides some alerts and some cases, like a data scope does."""

    unrestricted = False

    def __init__(self, alert_ids, case_ids):
        self.alert_ids = set(alert_ids)
        self.case_ids = set(case_ids)

    def alert(self, body):
        return dict(body) if body.get("id") in self.alert_ids else None

    def case(self, store, record):
        return record.id in self.case_ids


def test_alert_and_case_figures_count_only_what_the_caller_may_see():
    app, made = alert_app()
    seen_case = app.store.create("cases", {"title": "Mine", "alerts": [made["high"].id]})
    hidden_case = app.store.create("cases", {"title": "Not mine", "alerts": [made["high"].id]})
    view = OnlySome([made["high"].id, made["other"].id], [seen_case.id])
    page = app.services["entities"].summary(run_for(app), "ip", ADDRESS, view=view)
    assert page["alerts_7d"] == 1 and page["alerts_open"] == 1
    assert page["alerts_7d_by_severity"]["high"] == 1
    assert sum(page["alerts_7d_by_severity"].values()) == 1
    assert [item["id"] for item in page["alerts"]] == [made["high"].id]
    assert [(item["id"], item["title"]) for item in page["cases"]] == [(seen_case.id, "Mine")]
    assert hidden_case.id not in str(page)
    everything = app.services["entities"].summary(run_for(app), "ip", ADDRESS)
    assert {item["id"] for item in everything["cases"]} == {seen_case.id, hidden_case.id}


def test_alerts_and_cases_beyond_the_newest_are_said_not_to_be_counted():
    app = FakeApp(now=lambda: NOW)
    app.services["entities"] = entity_service.create(app)
    group = {"ecs.source.ip": ADDRESS}
    for number in range(RELATED_RECORDS + 1):
        app.store.create("alerts", {"rule_id": "r", "title": "A%d" % number, "group": group,
                                    "severity": "medium"})
    page = app.services["entities"].summary(run_for(app), "ip", ADDRESS)
    assert page["alerts_7d"] == RELATED_RECORDS and page["alerts_open"] == RELATED_RECORDS
    assert page["partial"] is True and set(page["partial_notes"]) == {"alerts"}
    assert page["partial_notes"]["alerts"] == (
        "Only the newest 500 alerts were looked through; older alerts that name this entity "
        "are not listed or counted.")
    # The page's own figures are not qualified by the risk score: it read every alert.
    assert page["risk"]["partial"] is False and page["risk"]["alerts"] == RELATED_RECORDS + 1
    # The list reads more alerts in its one pass (`risk_alerts`), and says so when cut.
    app.services["entities"].risk_alerts = RELATED_RECORDS
    found = app.services["entities"].search(run_for(app), kind="ip", q="")
    assert found["notes"] == []          # no items, so no alert counts to qualify
    app.engine.add("main", [{"_time": stamp(NOW - 60), "_type": "t", "_id": "x",
                             "ecs": {"source": {"ip": ADDRESS}}}])
    found = app.services["entities"].search(run_for(app), kind="ip", q="")
    assert found["items"][0]["alerts_7d"] == RELATED_RECORDS
    assert found["notes"] == [
        "alerts_7d counts the newest 500 alerts of the week only; the week holds more.",
        "The risk scores are made from the newest 500 alerts of the last 7 days; there are "
        "more, so a score may be too low."]
    assert found["items"][0]["risk"]["partial"] is True


# -- the timeline and search -------------------------------------------------------------


def test_timeline_total_is_the_engine_s_count_or_nothing():
    app = busy_app(count=120)
    service = app.services["entities"]
    page = service.timeline(run_for(app), "ip", ADDRESS, limit=50)
    assert page["total"] == 120 and len(page["items"]) == 50 and page["next"]
    assert page["partial"] is False and page["note"] is None
    events = [{"_time": stamp(NOW - 1 - number), "_type": "t", "_id": "s%d" % number,
               "ecs": {"source": {"ip": ADDRESS}}} for number in range(11)]

    def read_so_far(text, start, end, limit, max_scan=None):
        # An executor that had to check events itself: `matched` is what it read.
        meta = {"exact": False, "more": True, "partial": False, "matched": 11, "scanned": 11}
        return Result(events=list(events), meta=meta)

    page = service.timeline(read_so_far, "ip", ADDRESS, limit=10)
    assert len(page["items"]) == 10 and page["next"] and page["total"] is None

    def stopped(text, start, end, limit, max_scan=None):
        meta = {"exact": True, "more": True, "partial": True, "matched": 11, "scanned": 200000}
        return Result(events=list(events), meta=meta)

    page = service.timeline(stopped, "ip", ADDRESS, limit=10)
    assert page["total"] is None and page["partial"] is True
    assert page["note"] == ("The read stopped at the scan limit after 200,000 events, so "
                            "events may be missing from this page and the ones after it.")


def test_the_list_counts_every_event_and_not_a_sample():
    app = busy_app(count=2600)
    found = app.services["entities"].search(run_for(app), kind="ip", q=ADDRESS, start="-20d")
    assert found["partial"] is False and found["capped"] == [] and found["notes"] == []
    assert found["sampled_events"] == 0
    item = found["items"][0]
    assert item["value"] == ADDRESS and item["events"] == 2600 and item["events_exact"] is True
    assert item["sources"] == ["aws:vpcflow", "zeek:conn"]
    # the first and the last event of the whole range, not of the newest thousand
    assert item["last_seen_at"].startswith(stamp(NOW - 1)[:19])
    assert item["first_seen_at"].startswith(stamp(NOW - 1 - 2599 * (15 * DAY // 2600))[:19])