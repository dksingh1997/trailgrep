"""An alert does not keep the count of a part of its window.

A rule whose query is a filter reads its window in several reads. When a later read
fails once (the engine is away for a moment), or the window is over the scan limit,
what was read is raised and the window is tried again. The detection and its alert were
recorded with the count of the events read so far, and nothing on them said so. When
the window was then read to its end, the group had "fired already" and the record was
left as it was: the alert said 4 events for a window in which 8 matched, the rule had
no error any more, and no field said that the number was a lower bound.

Now a detection that is made from a window that was not read whole says so
(`partial: true`), and so do its alert, what the API shows of it and the default text a
destination gets. The evaluation that reads the window whole writes the count and takes
the mark away. A window over the scan limit is never read whole: its alert keeps the
mark, as the docs say ("What was read is raised").
"""

import os
import sys
import time

import pytest
import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from detect_fixtures import T0, engine_with, stamp  # noqa: E402
from test_detect_routes import Env  # noqa: E402

from trailgrep.detect import DetectionStore, Evaluator, StoreDetectionStore, backtest  # noqa: E402
from trailgrep.detect.rules import validate_rule  # noqa: E402
from trailgrep.detect.state import DetectState  # noqa: E402

FAILED = "test.failed-login"
EVERY = 300
END = T0 + EVERY
DOC = {"id": FAILED, "name": "Failed login", "severity": "low", "status": "active",
       "query": "_index=test _type=app:auth outcome=failure", "window": "5m", "every": "5m",
       "group_by": []}
# Every name a mark could have: the tests below ask for `partial`.
MARKS = ("partial", "lower_bound", "at_least", "incomplete", "more", "count_is_lower_bound")


class Sent(object):
    """Stands where the deliverer stands: what would go to the destinations."""

    def __init__(self):
        self.alerts = []

    def submit(self, detection, rule=None, alert_id=None):
        self.alerts.append(dict(detection))
        return True


def rule(**more):
    return validate_rule(dict(DOC, **more))


def events(count, host="a", first=10):
    return [{"_time": stamp(first + i), "_type": "app:auth", "outcome": "failure", "host": host,
             "n": i} for i in range(count)]


def failing(evaluator, fail_reads=()):
    """Make the reads of `evaluator` with these numbers fail. Returns the list of reads."""
    real, reads = evaluator._execute, []

    def execute(query, start, end, limit, after=None):
        reads.append(limit)
        if len(reads) in fail_reads:
            raise RuntimeError("the engine is away")
        return real(query, start, end, limit) if after is None \
            else real(query, start, end, limit, after=after)

    evaluator._execute = execute
    return reads


def evaluator_for(happened, store=None, state=None, fail_reads=(), made=None, **limits):
    sent = Sent()
    limits.setdefault("max_events", 4)
    evaluator = Evaluator([made or rule()], store if store is not None else DetectionStore(),
                          engine_with(happened), state=state, mode="scheduled",
                          deliverer=sent, **limits)
    failing(evaluator, fail_reads)
    return evaluator, sent


def evaluate(count, fail_read=None, **limits):
    """Two evaluation times over one window of `count` matching events, read four at a
    time. `fail_read`: the number of the read that fails, once. Returns the evaluator,
    the state, the stored detections of the rule and what was handed to the deliverer."""
    state = DetectState()
    evaluator, sent = evaluator_for(events(count), state=state,
                                    fail_reads=() if fail_read is None else (fail_read,),
                                    **limits)
    evaluator.tick(END)
    evaluator.tick(END + EVERY)
    return evaluator, state, evaluator.store.list_detections(rule_id=FAILED), sent.alerts


def marked(record):
    return any(record.get(name) for name in MARKS)


def stored(store):
    """The one detection and the one alert of the rule, as the store holds them."""
    detections, alerts = store.list_detections(rule_id=FAILED), store.all_alerts()
    assert len(detections) == 1 and len(alerts) == 1
    assert alerts[0]["detection_id"] == detections[0]["detection_id"]
    return detections[0], alerts[0]


# --------------------------------------------------------------------------- the defect


def test_control_a_window_read_without_a_failure_has_the_count_of_all_its_events():
    evaluator, state, found, sent = evaluate(8, max_scan=100)
    assert FAILED not in evaluator.errors and state.last_slots() == {FAILED: END + EVERY}
    assert [d["count"] for d in found] == [8] and [d["count"] for d in sent] == [8]
    assert not marked(found[0]) and not marked(sent[0])
    assert "partial" not in found[0] and "partial" not in evaluator.store.all_alerts()[0]


def test_a_read_that_failed_once_leaves_no_count_of_a_part_on_the_alert():
    """Eight events match. The second read fails once; the next evaluation time reads the
    window to its end and the rule is healthy again. The alert said 4 for good."""
    evaluator, state, found, sent = evaluate(8, fail_read=2, max_scan=100)
    assert FAILED not in evaluator.errors                           # the rule is healthy
    assert state.last_slots() == {FAILED: END + EVERY}              # and the window is done
    assert len(found) == 1 and len(sent) == 1
    for name, record in (("the stored detection", found[0]), ("the alert that was sent",
                                                              sent[0])):
        assert record["count"] == 8 or marked(record), (
            "%s says count=%r for a window in which 8 events matched, and no field says "
            "that it counts a part: %r" % (name, record["count"], sorted(record)))
    # What is stored has the count of the whole window and no mark any more. What was
    # sent when only four were read said that it was a part.
    detection, alert = stored(evaluator.store)
    assert detection["count"] == 8 and alert["count"] == 8
    assert "partial" not in detection and "partial" not in alert
    assert sent[0]["count"] == 4 and sent[0]["partial"] is True


def test_a_window_over_the_scan_limit_leaves_no_count_of_a_part_on_the_alert():
    """Nine events match and the scan limit is eight: the rule says so while it lasts.
    The alert that is raised says 8, and it says that this is not all."""
    evaluator, state, found, sent = evaluate(9, max_scan=8)
    assert "more than 8 events match" in evaluator.errors[FAILED]["error"]
    assert len(found) == 1 and len(sent) == 1
    for name, record in (("the stored detection", found[0]), ("the alert that was sent",
                                                              sent[0])):
        assert record["count"] >= 9 or marked(record), (
            "%s says count=%r for a window in which 9 events matched, and no field says "
            "that it counts a part: %r" % (name, record["count"], sorted(record)))
    detection, alert = stored(evaluator.store)
    assert detection["count"] == 8 and detection["partial"] is True
    assert alert["count"] == 8 and alert["partial"] is True and sent[0]["partial"] is True


# --------------------------------------------------------------------------- further shapes


def test_the_alert_carries_the_mark_from_the_failed_read_until_the_window_is_read_whole():
    evaluator, sent = evaluator_for(events(8), fail_reads=(2,), max_scan=100)
    evaluator.tick(END)
    assert "reading on failed" in evaluator.errors[FAILED]["error"]
    detection, alert = stored(evaluator.store)
    assert detection["count"] == 4 and detection["partial"] is True
    assert alert["count"] == 4 and alert["partial"] is True
    evaluator.tick(END + EVERY)
    detection, alert = stored(evaluator.store)
    assert detection["count"] == 8 and alert["count"] == 8
    assert "partial" not in detection and "partial" not in alert
    assert len(sent.alerts) == 1                    # nobody is told a second time


def test_a_read_that_fails_at_two_evaluations_keeps_the_mark_and_the_larger_count():
    """Twelve events. The first evaluation reads four, the second eight, the third all."""
    evaluator, sent = evaluator_for(events(12), fail_reads=(2, 5), max_scan=100)
    seen = []
    for number in range(3):
        evaluator.tick(END + number * EVERY)
        detection, alert = stored(evaluator.store)
        seen.append((detection["count"], detection.get("partial"), alert["count"],
                     alert.get("partial"), FAILED in evaluator.errors))
    assert seen == [(4, True, 4, True, True), (8, True, 8, True, True),
                    (12, None, 12, None, False)]
    assert [item["count"] for item in sent.alerts] == [4]


def test_a_restart_between_the_failed_read_and_the_next_evaluation_writes_the_count(tmp_path):
    path, store = str(tmp_path / "detect.db"), DetectionStore()
    state = DetectState(path)
    before, _ = evaluator_for(events(8), store, state, fail_reads=(2,), max_scan=100)
    before.tick(END)
    assert stored(store)[0]["partial"] is True and stored(store)[0]["count"] == 4
    state.close()                               # the process ends here
    state = DetectState(path)
    try:
        after, _ = evaluator_for(events(8), store, state, max_scan=100)
        after.tick(END + EVERY)
        detection, alert = stored(store)
        assert detection["count"] == 8 and alert["count"] == 8
        assert "partial" not in detection and "partial" not in alert
        assert FAILED not in after.errors
    finally:
        state.close()


def test_a_group_whose_count_was_whole_loses_the_mark_and_the_group_behind_it_is_raised():
    """Host a has the four newest events and host b the four before them. The first
    read holds all of a, the second fails: a is raised as a part of the window. The
    next evaluation finds four for a, which it had, and raises b."""
    happened = events(4, "b", first=10) + events(4, "a", first=100)
    evaluator, sent = evaluator_for(happened, fail_reads=(2,), max_scan=100,
                                    made=rule(group_by=["host"]))
    evaluator.tick(END)
    first = evaluator.store.list_detections(rule_id=FAILED)
    assert [(d["group"], d["count"], d.get("partial")) for d in first] == [
        ({"host": "a"}, 4, True)]
    evaluator.tick(END + EVERY)
    found = sorted(evaluator.store.list_detections(rule_id=FAILED),
                   key=lambda item: item["group"]["host"])
    assert [(d["group"], d["count"], d.get("partial")) for d in found] == [
        ({"host": "a"}, 4, None), ({"host": "b"}, 4, None)]
    assert sorted(alert.get("partial") is None for alert in evaluator.store.all_alerts()) == [
        True, True]
    assert [(item["group"]["host"], item.get("partial")) for item in sent.alerts] == [
        ("a", True), ("b", None)]


def test_a_count_of_a_whole_window_is_not_written_again_by_a_later_evaluation():
    """The same window evaluated twice with nothing failing: the record of the first
    stands, as it did (a detection of a whole window is never recounted)."""
    evaluator, sent = evaluator_for(events(8), max_scan=100)
    evaluator.tick(END)
    detection, alert = stored(evaluator.store)
    recount = evaluator.store.recount_detection
    assert recount(dict(detection, count=99)) is False
    assert recount(dict(detection, count=99, partial=True)) is False
    assert stored(evaluator.store) == (detection, alert)
    assert recount({"detection_id": "d_none", "rule_id": FAILED, "count": 1}) is False


@pytest.mark.parametrize("kind", ["in memory", "in the metadata store"])
def test_the_store_writes_the_count_of_the_detection_and_of_its_alert(kind):
    if kind == "in memory":
        store = DetectionStore()
    else:
        from trailgrep.store import Store
        store = StoreDetectionStore(Store(":memory:",
                                          secret_key="test-secret-key-for-detect-0001"))
    evaluator, _ = evaluator_for(events(8), store, fail_reads=(2,), max_scan=100)
    evaluator.tick(END)
    detection, alert = stored(store)
    assert (detection["count"], detection["partial"]) == (4, True)
    assert (alert["count"], alert["partial"]) == (4, True)
    was = alert["updated_at"]
    # A triage change in between is kept by the write of the count.
    store.update_alert(alert["id"], {"status": "acknowledged", "note": "looking"})
    evaluator.tick(END + EVERY)
    detection, alert = stored(store)
    assert detection["count"] == 8 and "partial" not in detection
    assert alert["count"] == 8 and "partial" not in alert
    assert alert["status"] == "acknowledged" and len(alert["notes"]) == 1
    assert alert["updated_at"] >= was and len(store.get_alert(alert["id"])["samples"]) >= 1


def test_a_table_whose_search_was_cut_short_once_is_marked_and_then_counted():
    """A rule that counts: the search behind its table is cut short once (the scan
    limit of that moment). The alert says so, and the next evaluation writes its row."""
    counting = rule(query="_index=test _type=app:auth outcome=failure "
                          "| stats count() as n by host | where n >= 2",
                    group_by=["host"])
    evaluator, sent = evaluator_for(events(8), made=counting, max_scan=100)
    real, calls = evaluator._execute, []

    def execute(query, start, end, limit, after=None):
        calls.append(1)
        result = real(query, start, end, limit)
        if len(calls) == 1:
            result.meta["partial"] = True       # the engine stopped before the end
        return result

    evaluator._execute = execute
    evaluator.tick(END)
    assert FAILED in evaluator.errors
    detection, alert = stored(evaluator.store)
    assert detection["partial"] is True and alert["partial"] is True
    assert sent.alerts[0]["partial"] is True
    evaluator.tick(END + EVERY)
    detection, alert = stored(evaluator.store)
    assert "partial" not in detection and "partial" not in alert
    assert FAILED not in evaluator.errors


def test_a_backtest_marks_the_detections_of_a_window_it_did_not_read_whole():
    """The report says how many evaluations could not read every event. The detections
    of those windows say it themselves."""
    from trailgrep.query import execute
    engine = engine_with(events(8))
    readers = validate_rule({
        "id": "test.failed-login-of-a-known-host", "name": "Failed login of a known host",
        "severity": "low", "window": "5m", "every": "5m", "group_by": [],
        "query": "let hosts = {{ _index=test _type=app:auth | stats count() by host "
                 "| fields host }};\n_index=test _type=app:auth outcome=failure host in $hosts"})

    def run(query, low, high, limit):       # takes no `after`: a window is one read
        return execute(query, engine, low, high, limit=min(limit, 4), now=high)

    report = backtest(readers, None, T0, END, run=run)
    assert report["mode"] == "query" and report["partial"] is True
    assert [(item["count"], item.get("partial")) for item in report["detections"]] == [
        (4, True)]
    whole = backtest(readers, engine, T0, END)
    assert [(item["count"], item.get("partial")) for item in whole["detections"]] == [
        (8, None)]


def test_a_first_read_that_fails_records_nothing_and_marks_nothing():
    """The fault one step earlier: nothing was read, so nothing is raised from a part."""
    evaluator, sent = evaluator_for(events(8), fail_reads=(1,), max_scan=100)
    evaluator.tick(END)
    assert "the engine is away" in evaluator.errors[FAILED]["error"]
    assert evaluator.store.list_detections(rule_id=FAILED) == [] and sent.alerts == []
    evaluator.tick(END + EVERY)
    detection, alert = stored(evaluator.store)
    assert detection["count"] == 8 and "partial" not in detection and "partial" not in alert
    assert "partial" not in sent.alerts[0] and FAILED not in evaluator.errors


def test_a_window_of_exactly_the_scan_limit_is_whole_and_an_empty_one_raises_nothing():
    evaluator, sent = evaluator_for(events(8), max_scan=8)
    evaluator.tick(END)
    detection, alert = stored(evaluator.store)
    assert detection["count"] == 8 and "partial" not in detection and "partial" not in alert
    assert FAILED not in evaluator.errors
    empty, told = evaluator_for([], max_scan=8)
    empty.tick(END)
    assert empty.store.list_detections(rule_id=FAILED) == [] and told.alerts == []
    assert FAILED not in empty.errors


class RefusesTheCount(DetectionStore):
    """A store that cannot write the count for a moment."""

    def __init__(self, times):
        DetectionStore.__init__(self)
        self.refusals = times

    def recount_detection(self, detection):
        if self.refusals:
            self.refusals -= 1
            raise RuntimeError("the store is locked")
        return DetectionStore.recount_detection(self, detection)


def test_a_count_that_could_not_be_written_is_written_by_the_next_evaluation():
    """The fault one step later: the window is read whole and the store refuses the
    write. The rule says so, the window is not done, and it is evaluated again."""
    state, store = DetectState(), RefusesTheCount(1)
    evaluator, sent = evaluator_for(events(8), store, state, fail_reads=(2,), max_scan=100)
    evaluator.tick(END)
    evaluator.tick(END + EVERY)
    assert "the store is locked" in evaluator.errors[FAILED]["error"]
    assert state.last_slots().get(FAILED) != END + EVERY
    detection, alert = stored(store)
    assert (detection["count"], detection["partial"]) == (4, True) and alert["partial"] is True
    evaluator.tick(END + 2 * EVERY)
    detection, alert = stored(store)
    assert detection["count"] == 8 and alert["count"] == 8
    assert "partial" not in detection and "partial" not in alert
    assert FAILED not in evaluator.errors and state.last_slots() == {FAILED: END + 2 * EVERY}
    assert len(sent.alerts) == 1


def test_a_staging_rule_has_no_alert_and_its_detection_is_marked_and_counted():
    evaluator, sent = evaluator_for(events(8), fail_reads=(2,), max_scan=100,
                                    made=rule(status="staging"))
    evaluator.tick(END)
    found = evaluator.store.list_detections(rule_id=FAILED)
    assert [(item["count"], item.get("partial")) for item in found] == [(4, True)]
    evaluator.tick(END + EVERY)
    found = evaluator.store.list_detections(rule_id=FAILED)
    assert [(item["count"], item.get("partial")) for item in found] == [(8, None)]
    assert evaluator.store.all_alerts() == [] and sent.alerts == []


def test_the_copy_for_the_detections_index_says_that_it_counts_a_part():
    """A detection is written to the detections index once, when it is recorded. That
    copy carries the mark; the count is written into the record and the alert."""
    indexed = []
    evaluator, _ = evaluator_for(events(8), fail_reads=(2,), max_scan=100,
                                 on_detection=lambda found: indexed.append(dict(found)))
    evaluator.tick(END)
    evaluator.tick(END + EVERY)
    assert [(item["count"], item.get("partial")) for item in indexed] == [(4, True)]
    assert stored(evaluator.store)[0]["count"] == 8


def test_an_alert_that_a_check_of_past_data_opened_from_a_part_is_counted_by_the_live_rule(
        tmp_path):
    """A backtest that could not read a window whole opens its alert with the mark.
    The live rule then reads the window whole: the count is written, and the alert
    still says where it came from."""
    from trailgrep.query import execute
    env = Env(tmp_path)
    known = dict(DOC, sinks=[], query=(
        "let hosts = {{ _index=test _type=app:auth | stats count() by host | fields host }};\n"
        "_index=test _type=app:auth outcome=failure host in $hosts"))
    env.ok("POST", "/v1/rules", known, status=201)
    env.app.engine.create_index("test")
    env.app.engine.add("test", events(8))
    made = [item for item in env.service.rules() if item.id == FAILED][0]

    def run(query, low, high, limit):       # takes no `after`: a window is one read
        return execute(query, env.app.engine, low, high, limit=min(limit, 4), now=high)

    env.clock.time = END + 1
    report = backtest(made, None, T0, END, run=run)
    assert report["partial"] is True
    assert env.service.open_backtest_alerts(made, report)["opened"] == 1
    before = env.ok("GET", "/v1/alerts?rule_id=%s" % FAILED)["items"]
    assert [(item["count"], item.get("partial"), item["origin"]) for item in before] == [
        (4, True, "backtest")]
    env.service.tick(END)
    after = env.ok("GET", "/v1/alerts?rule_id=%s" % FAILED)["items"]
    assert [(item["count"], "partial" in item, item["origin"], item["id"])
            for item in after] == [(8, False, "backtest", before[0]["id"])]
    kept = env.service.detections.get_detection(before[0]["detection_id"])
    assert kept["count"] == 8 and kept["provenance"]["origin"] == "backtest"
    assert kept["origin"] == "backtest" and "partial" not in kept


# --------------------------------------------------------------------------- what is shown


def test_the_api_says_at_least_until_the_window_is_read_whole(tmp_path):
    env = Env(tmp_path)
    env.ok("POST", "/v1/rules", dict(DOC, sinks=[]), status=201)
    env.app.engine.create_index("test")
    env.app.engine.add("test", events(8))
    env.service.evaluator.max_events = 4
    failing(env.service.evaluator, (2,))
    env.clock.time = END + 1
    env.service.tick(END)
    listed = env.ok("GET", "/v1/alerts?rule_id=%s" % FAILED)["items"]
    assert [(item["count"], item.get("partial")) for item in listed] == [(4, True)]
    shown = env.ok("GET", "/v1/alerts/" + listed[0]["id"])
    assert shown["partial"] is True and shown["why"]["count"] == 4
    assert shown["why"]["text"].startswith("At least 4 matching events")
    env.clock.time = END + EVERY + 1
    env.service.tick(END + EVERY)
    listed = env.ok("GET", "/v1/alerts?rule_id=%s" % FAILED)["items"]
    assert [(item["count"], "partial" in item) for item in listed] == [(8, False)]
    shown = env.ok("GET", "/v1/alerts/" + listed[0]["id"])
    assert "partial" not in shown and shown["why"]["text"].startswith("8 matching events")


def test_the_default_text_for_a_destination_says_at_least():
    from trailgrep.sinks.render import render_alert
    from trailgrep.sinks.types_chat import context_line
    from trailgrep.sinks.types_incident import detail_map
    evaluator, sent = evaluator_for(events(8), fail_reads=(2,), max_scan=100)
    evaluator.tick(END)
    part, made = sent.alerts[0], yaml.safe_load(yaml.safe_dump(DOC))
    rendered = render_alert(part, "slack", rule=made)
    assert rendered.rich.to_plain() == "At least 4 matching events in 5m."
    assert "Events: at least 4" in context_line(part, rendered)
    assert detail_map(part, rendered)["partial"] is True
    # A whole count reads as it did.
    whole = dict(part, count=8)
    del whole["partial"]
    rendered = render_alert(whole, "slack", rule=made)
    assert rendered.rich.to_plain() == "8 matching events in 5m."
    assert "Events: 8" in context_line(whole, rendered)
    assert "partial" not in detail_map(whole, rendered)
    one = dict(whole, count=1)
    assert render_alert(one, "slack", rule=made).rich.to_plain() == "1 matching event in 5m."
    # A rule's own template can say it too.
    own = dict(made, alert={"body": "{% if detection.partial %}not all of {% endif %}"
                                    "{{ count }} events"})
    assert render_alert(part, "slack", rule=own).rich.to_plain() == "not all of 4 events"
    assert render_alert(whole, "slack", rule=own).rich.to_plain() == "8 events"


def test_the_command_line_says_at_least(tmp_path):
    there = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "cli")
    if there not in sys.path:
        sys.path.append(there)
    from cli_testlib import RULE, Cli, session
    cli = Cli(tmp_path)
    with session(cli) as client:
        client.rules.create(RULE.replace("status: staging", "status: active"))
        service = client.app.service("detect")
        service.evaluator.max_events = 2          # three events of team a match
        failing(service.evaluator, (2,))
        service.tick(client.app.now())
        ident = client.alerts.list()["items"][0]["id"]
    listed = cli.ok("alerts", "list").out.splitlines()
    assert listed[0].split()[-1] == "EVENTS" and listed[1].endswith("at least 2")
    text = cli.ok("alerts", "show", ident).out
    assert "events       at least 2" in text
    assert "why          At least 2 matching events in 15m." in text
    assert cli.ok("alerts", "show", ident, "--json").json()["partial"] is True
    # The next evaluation reads the window whole: the commands say the number alone.
    with session(cli) as client:
        service = client.app.service("detect")
        service.tick(client.app.now())
    text = cli.ok("alerts", "show", ident).out
    assert "events       3\n" in text and "why          3 matching events in 15m." in text
    assert cli.ok("alerts", "list").out.splitlines()[1].split()[-1] == "3"
    assert "partial" not in cli.ok("alerts", "show", ident, "--json").json()


def test_the_mcp_tools_say_that_a_count_is_of_a_part():
    from trailgrep.mcp.server import McpServer
    from trailgrep.mcp.testing import NOW, Client, make_app, system_request
    app = make_app({})
    evaluator, _ = evaluator_for(events(8), fail_reads=(2,), max_scan=100)
    evaluator.tick(END)
    part = stored(evaluator.store)[1]
    moment = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(NOW - 60))
    part.pop("id")
    one = app.store.create("alerts", dict(part, time=moment, created_at=moment))
    evaluator.tick(END + EVERY)
    whole = stored(evaluator.store)[1]
    whole.pop("id")
    two = app.store.create("alerts", dict(whole, time=moment, created_at=moment))
    client = Client(McpServer(app), system_request())
    out, refused = client.call("list_alerts", {})
    assert not refused, out
    rows = dict((item["id"], item) for item in out["alerts"])
    assert rows[one.id]["count"] == 4 and rows[one.id]["partial"] is True
    assert rows[two.id]["count"] == 8 and "partial" not in rows[two.id]
    out, refused = client.call("get_alert", {"id": one.id})
    assert not refused and out["count"] == 4 and out["partial"] is True
    out, refused = client.call("get_alert", {"id": two.id})
    assert not refused and out["count"] == 8 and "partial" not in out
