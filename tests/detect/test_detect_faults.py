"""What must never happen when something fails around a rule evaluation.

- A search that was cut short, or that failed, is never recorded as "this window was
  evaluated and nothing matched": the rule has an error, its position stays before the
  window and the window is evaluated when the search works again.
- A detection is never stored without its alert.
- A stop never drops a delivery that was accepted.
- A stream rule never answers "nothing" from its buckets for events its matcher was
  never fed (another process wrote them into the index).
"""

import os
import sys
import threading
import time

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import (T0, Transport, arn, engine_with, key_event, read_event,  # noqa: E402
                             spec_rule)

from trailgrep.detect import DetectionStore, Deliverer, Evaluator  # noqa: E402
from trailgrep.detect import StoreDetectionStore, StreamMatcher  # noqa: E402
from trailgrep.detect.alerting import iso  # noqa: E402
from trailgrep.detect.rules import validate_rule  # noqa: E402
from trailgrep.detect.state import DetectState  # noqa: E402
from trailgrep.query import execute  # noqa: E402

MEAN = "test.mean-bytes"
KEY_RULE = "aws.iam.access-key-created-for-another-user"
END = T0 + 120          # the evaluation time of the window that holds the events below


def mean_rule(**changes):
    """A scheduled rule (`eval` and `avg` cannot be counted in buckets): window 1m."""
    doc = {"id": MEAN, "name": "Mean bytes", "severity": "low",
           "query": "_index=test _type=aws:cloudtrail | eval n=bytes+0 "
                    "| stats avg(n) as mean | where mean > 10",
           "window": "1m", "every": "1m"}
    doc.update(changes)
    return validate_rule(doc)


def reads():
    """Two reads in the window that ends at END; their mean is far above 10, the newest
    one alone is below it."""
    return engine_with([read_event(60, bytes=1000, _id="older"),
                        read_event(70, bytes=1, _id="newer")])


class Counting(object):
    """An engine double that counts what it is asked and can be made to fail."""

    def __init__(self, engine):
        self.engine = engine
        self.down = False
        self.calls = 0
        self.searches = []          # (index names, the body) of every search
        self.spans = []             # how many minutes each of them covered

    def __getattr__(self, name):
        return getattr(self.engine, name)

    def list_indexes(self):
        self.calls += 1
        if self.down:
            raise RuntimeError("the engine is down")
        return self.engine.list_indexes()

    def search(self, indexes, body, start=None, end=None):
        self.calls += 1
        if self.down:
            raise RuntimeError("the engine is down")
        self.searches.append((list(indexes), body))
        if start is not None and end is not None:
            self.spans.append(int(end - start) // 60)
        return self.engine.search(indexes, body, start, end)


def ends(detections):
    return [d["window_end"] for d in detections]


# --------------------------------------------------------------------------- a cut-short search


def test_a_search_that_was_cut_short_is_not_an_evaluated_window():
    """A window whose search stopped at the scan limit must never be recorded as
    evaluated with nothing found: the rule has an error, its position stays before the
    window, and the window is evaluated when the search can read all of it."""
    rule, engine = mean_rule(), reads()
    cut = execute(rule.parsed, engine, END - 60, END, max_scan=1)
    assert cut.meta["partial"] and cut.records() == []     # what the evaluator is handed
    state = DetectState()
    evaluator = Evaluator([rule], DetectionStore(), engine, max_scan=1, state=state)
    assert evaluator.tick(END) == []
    assert "stopped before it had read every matching event" in evaluator.errors[MEAN]["error"]
    assert evaluator.errors[MEAN]["time"] == iso(END)
    assert state.last_slots() == {MEAN: END - 60}          # not END: that window is open
    # The limit is raised (or the data shrinks): the same window is evaluated then.
    evaluator.max_scan = 200000
    found = evaluator.tick(END + 60)
    assert ends(found) == [iso(END)] and found[0]["mode"] == "scheduled"
    assert MEAN not in evaluator.errors and state.last_slots() == {MEAN: END + 60}


def test_what_a_cut_short_search_did_find_is_raised_and_the_window_stays_open():
    """Matches among the events that were read must not be thrown away with the
    window, and must not make the window count as done either."""
    rule = mean_rule(query="_index=test _type=aws:cloudtrail | eval n=bytes+0 | where n > 0")
    store = DetectionStore()
    evaluator = Evaluator([rule], store, reads(), max_scan=1)
    found = evaluator.tick(END)
    assert ends(found) == [iso(END)] and found[0]["alert_id"]
    assert MEAN in evaluator.errors                         # incomplete, and it says so
    evaluator.max_scan = 200000
    again = evaluator.tick(END + 60)
    # The window ran again, whole this time. Its detection has the id of the first one,
    # so nothing is recorded twice.
    assert again == [] and MEAN not in evaluator.errors
    assert len(store.list_detections()) == 1 and len(store.all_alerts()) == 1


def test_a_cut_short_window_of_a_catch_up_is_not_counted_as_evaluated():
    """In a catch-up after downtime too: an incomplete window is a failure of that
    window, it is tried again and never reported as one of the windows evaluated."""
    state = DetectState()
    state.save_slots({MEAN: END - 60 * 20})
    evaluator = Evaluator([mean_rule()], DetectionStore(), reads(), state=state,
                          catch_up_seconds=86400)
    real = evaluator._execute

    def capped(query, start, end, limit):
        result = real(query, start, end, limit)
        if end == END and evaluator.max_scan == 1:
            result.meta["partial"] = True
        return result

    evaluator._execute = capped
    evaluator.max_scan = 1
    assert evaluator.tick(END + 600) == []
    report = evaluator.caught_up[MEAN]
    assert report["pending"] and report["failures"] == 1 and "stopped before" in report["error"]
    assert state.last_slots()[MEAN] == END - 60            # stopped in front of that window
    evaluator.max_scan = 200000
    found = evaluator.tick(END + 600)
    assert ends(found) == [iso(END)] and found[0]["catch_up"] is True
    assert not evaluator.caught_up[MEAN]["pending"]


# --------------------------------------------------------------------------- a search that fails


def test_a_window_whose_search_failed_is_evaluated_when_the_engine_is_back():
    """A failed search must never move the rule past its window: after the engine
    recovers the window is evaluated and its alert is raised."""
    engine = Counting(reads())
    state = DetectState()
    store = DetectionStore()
    evaluator = Evaluator([mean_rule()], store, engine, state=state, catch_up_seconds=3600)
    engine.down = True
    assert evaluator.tick(END) == [] and "the engine is down" in evaluator.errors[MEAN]["error"]
    assert state.last_slots() == {MEAN: END - 60}
    engine.down = False
    found = evaluator.tick(END + 60)
    assert ends(found) == [iso(END)] and len(store.all_alerts()) == 1
    assert MEAN not in evaluator.errors and state.last_slots() == {MEAN: END + 60}


def test_a_restart_begins_at_the_window_that_failed():
    """The saved position must not be past a failed window, or a restart would start
    after it and the window would be lost."""
    engine = Counting(reads())
    state = DetectState()
    first = Evaluator([mean_rule()], DetectionStore(), engine, state=state,
                      catch_up_seconds=3600)
    engine.down = True
    first.tick(END)
    first.tick(END + 60)
    engine.down = False
    second = Evaluator([mean_rule()], DetectionStore(), engine, state=state,
                       catch_up_seconds=3600)
    assert ends(second.tick(END + 120)) == [iso(END)]


def test_a_rule_that_fails_is_tried_once_for_each_evaluation_time():
    """Trying a failed window again must not turn into a search on every tick."""
    engine = Counting(reads())
    evaluator = Evaluator([mean_rule()], DetectionStore(), engine)
    engine.down = True
    evaluator.tick(END)
    once = engine.calls
    assert once >= 1
    for seconds in (15, 30, 45):
        assert evaluator.tick(END + seconds) == []
    assert engine.calls == once                             # the same evaluation time
    evaluator.tick(END + 60)
    assert engine.calls == 2 * once                         # the failed window, and no more
    engine.down = False
    assert ends(evaluator.tick(END + 75)) == []             # not before the next time
    assert ends(evaluator.tick(END + 120)) == [iso(END)]


def test_windows_that_are_given_up_while_a_rule_fails_are_recorded():
    """A failed window that falls out of what is evaluated again must be said in the
    rule's catch-up report, with the error; it is never dropped in silence."""
    engine = Counting(reads())
    evaluator = Evaluator([mean_rule()], DetectionStore(), engine)     # no catch-up
    engine.down = True
    for minute in range(0, 12):
        evaluator.tick(END + 60 * minute)
    assert MEAN in evaluator.errors
    report = evaluator.caught_up[MEAN]
    assert report["windows_missed"] >= 1 and "the engine is down" in report["error"]
    assert report["missed_from"] == iso(END - 60)
    engine.down = False
    evaluator.tick(END + 60 * 12)
    assert MEAN not in evaluator.errors
    assert evaluator.caught_up[MEAN]["windows_missed"] >= 6     # still said afterwards


def test_a_rule_that_keeps_failing_with_catch_up_gives_up_and_says_so():
    """With catch-up on, a rule that cannot run is tried a bounded number of times, and
    what it gave up is in its report."""
    engine = Counting(reads())
    evaluator = Evaluator([mean_rule()], DetectionStore(), engine, catch_up_seconds=3600,
                          state=DetectState())
    engine.down = True
    ticks = 0
    for seconds in range(0, 60 * 12, 15):
        evaluator.tick(END + seconds)
        ticks += 1
    report = evaluator.caught_up[MEAN]
    assert report["gave_up"] is True and "the engine is down" in report["error"]
    assert report["gave_up_at"] == iso(END)
    assert engine.calls <= ticks // 2                       # far fewer tries than ticks


def test_a_detection_that_could_not_be_recorded_leaves_its_window_open():
    """When the store refuses a detection the window is not done: it runs again and
    the detection and its alert are recorded then, without a restart."""
    store = DetectionStore()
    real = store.open_alert
    failing = [True]

    def open_alert(detection):
        if failing[0]:
            raise OSError("the disk is full")
        return real(detection)

    store.open_alert = open_alert
    evaluator = Evaluator([mean_rule()], store, reads())
    assert evaluator.tick(END) == [] and "the disk is full" in evaluator.errors[MEAN]["error"]
    assert store.list_detections() == []
    failing[0] = False
    found = evaluator.tick(END + 60)
    assert ends(found) == [iso(END)] and found[0]["alert_id"]
    assert len(store.all_alerts()) == 1 and MEAN not in evaluator.errors


# --------------------------------------------------------------------------- detection and alert


def _metadata_store(path=":memory:"):
    from trailgrep.store import Store
    return Store(str(path), secret_key="test-secret-key-for-detect-0001")


def test_a_detection_is_never_stored_without_its_alert(tmp_path):
    """An alert write that fails must not leave the detection behind: a stored
    detection passes for "this group fired in this window", so the alert would never
    be opened, not even after a restart."""
    path = tmp_path / "trailgrep.db"
    engine = engine_with([key_event(60)])
    first = _metadata_store(path)
    try:
        records = StoreDetectionStore(first)
        records.open_alert = lambda detection: (_ for _ in ()).throw(OSError("write failed"))
        evaluator = Evaluator([spec_rule()], records, engine, mode="scheduled")
        assert evaluator.tick(END) == [] and "write failed" in evaluator.errors[KEY_RULE]["error"]
        assert first.count("detections") == 0 and first.count("alerts") == 0
    finally:
        first.close()
    second = _metadata_store(path)                          # the server starts again
    try:
        records = StoreDetectionStore(second)
        evaluator = Evaluator([spec_rule()], records, engine, mode="scheduled")
        found = evaluator.tick(END) + evaluator.tick(END + 60)
        assert [d["suppressed"] for d in found] == [False, True]
        alerts = records.all_alerts()
        assert len(alerts) == 1 and alerts[0]["detection_id"] == found[0]["detection_id"]
        assert found[0]["alert_id"] == alerts[0]["id"]
    finally:
        second.close()


@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_add_alerted_writes_both_records_or_neither(kind):
    """`add_alerted` is the one write for a detection that alerts: both records, or
    none and the error; a second call for the same detection writes nothing."""
    store = DetectionStore() if kind == "memory" else StoreDetectionStore(_metadata_store())
    detection = {"detection_id": "d_one", "rule_id": "r", "_time": iso(T0), "suppressed": False,
                 "dedup_key": "r", "window_end": iso(T0), "status": "active"}
    real = store.open_alert
    store.open_alert = lambda found: (_ for _ in ()).throw(OSError("write failed"))
    with pytest.raises(OSError):
        store.add_alerted(detection)
    assert not store.has_detection("d_one") and store.all_alerts() == []
    store.open_alert = real
    alert = store.add_alerted(detection)
    assert alert["detection_id"] == "d_one" and store.has_detection("d_one")
    assert store.add_alerted(detection) is None             # recorded before: nothing new
    assert len(store.all_alerts()) == 1 and len(store.list_detections()) == 1


def test_a_system_detection_is_recorded_with_its_alert_or_not_at_all(tmp_path):
    """The same for the detections the server raises about itself: a failed alert
    write must not turn the next report of the condition into "recorded before"."""
    from trailgrep.api.testing import FakeApp
    from trailgrep.detect import service as detect_service
    app = FakeApp(tmp_path, now=lambda: T0)
    service = detect_service.DetectService(app, transport=Transport(), sleep=lambda s: None)
    detection = {"detection_id": "sys-quiet-1", "rule_id": "system.source.quiet",
                 "rule_name": "Source went quiet", "severity": "medium", "status": "active",
                 "window_start": iso(T0), "window_end": iso(T0), "group": {"c": "1"},
                 "count": 1, "title": "Quiet.", "mode": "system", "samples": []}
    real = service.detections.open_alert
    service.detections.open_alert = lambda found: (_ for _ in ()).throw(OSError("write failed"))
    with pytest.raises(OSError):
        service.raise_system(detection)
    service.detections.open_alert = real
    raised = service.raise_system(detection)
    assert raised is not None and raised["alert_id"]
    assert len(service.detections.all_alerts(rule_id="system.source.quiet")) == 1


# --------------------------------------------------------------------------- delivery on stop


def _blocking(deliverer):
    """Make `deliverer` send by appending to a list, after waiting for `release`."""
    started, release, sent = threading.Event(), threading.Event(), []

    def send(item):
        started.set()
        release.wait(10)
        sent.append(item[0]["detection_id"])
        return []

    deliverer._send = send
    return started, release, sent


def test_stop_sends_what_was_accepted():
    """A clean stop must not drop a delivery that `submit` accepted: what is queued
    behind the one being sent goes out before the worker ends."""
    deliverer = Deliverer(DetectionStore())
    started, release, sent = _blocking(deliverer)
    deliverer.start()
    try:
        assert deliverer.submit({"detection_id": "first"}) and started.wait(5)
        assert deliverer.submit({"detection_id": "second"})
        assert deliverer.submit({"detection_id": "third"})
        stopper = threading.Thread(target=deliverer.stop)
        stopper.start()
        assert deliverer._stop.wait(2)
    finally:
        release.set()
    stopper.join(10)
    assert not stopper.is_alive()
    assert sent == ["first", "second", "third"] and deliverer.pending == 0
    assert deliverer.dropped == 0 and not deliverer.running


def test_stop_is_bounded_and_records_what_it_could_not_send():
    """A destination that hangs must not hold a stop for ever, and what the stop could
    not send must be on record as a failed delivery, not gone."""
    store = DetectionStore()
    lines = []
    deliverer = Deliverer(store, log=lines.append)
    started, release, sent = _blocking(deliverer)
    deliverer.start()
    try:
        assert deliverer.submit({"detection_id": "first", "rule_id": "r"}) and started.wait(5)
        deliverer.submit({"detection_id": "second", "rule_id": "r"}, None, "alr_2")
        deliverer.submit({"detection_id": "third", "rule_id": "r"}, None, "alr_3")
        begin = time.monotonic()
        deliverer.stop(timeout=0.2)
        assert time.monotonic() - begin < 5
        left = store.list_deliveries()
        assert [(d["detection_id"], d["alert_id"], d["status"], d["reason"]) for d in left] == [
            ("second", "alr_2", "failed", "shutdown"), ("third", "alr_3", "failed", "shutdown")]
        assert deliverer.pending == 0 and deliverer.dropped == 2
        assert any("2 alert(s) not sent" in line for line in lines)
    finally:
        release.set()


def test_a_deliverer_can_be_started_again_after_a_stop():
    deliverer = Deliverer(DetectionStore())
    sent = []
    deliverer._send = lambda item: sent.append(item[0]["detection_id"]) or []
    for name in ("one", "two"):
        deliverer.start()
        deliverer.submit({"detection_id": name})
        deliverer.stop()
    assert sent == ["one", "two"]


def test_stop_without_a_worker_leaves_the_queue_to_the_caller():
    """Without `start` nothing is sent from `stop`: the queue is kept for `drain`."""
    deliverer = Deliverer(DetectionStore())
    sent = []
    deliverer._send = lambda item: sent.append(item[0]["detection_id"]) or []
    deliverer.submit({"detection_id": "one"})
    deliverer.stop()
    assert sent == [] and deliverer.pending == 1
    deliverer.drain()
    assert sent == ["one"]


# --------------------------------------------------------------------------- unfed events


def started(rule, engine, since=T0 - 600, **options):
    """An evaluator whose matcher has been running since `since`, as in a server."""
    matcher = StreamMatcher([rule], since=since)
    store = DetectionStore()
    return Evaluator([rule], store, engine, matcher=matcher, **options), matcher, store


def test_events_another_process_wrote_are_not_answered_from_the_buckets():
    """An event that something else wrote into the index never reached the matcher. A
    stream rule must not report "nothing" for its window: the window is evaluated by
    search, and the index is named where an operator looks."""
    engine = engine_with([key_event(60, _id="k1")])         # written past the matcher
    evaluator, matcher, store = started(spec_rule(), engine)
    found = evaluator.tick(END)
    assert ends(found) == [iso(END)] and found[0]["mode"] == "scheduled"
    assert found[0]["group"] == {"userIdentity.arn": arn("alice")} and found[0]["alert_id"]
    gap = evaluator.stream_gaps["test"]
    assert gap["events"] == 1 and gap["minutes"] == 1 and gap["since"] == iso(END)
    assert not evaluator.errors and matcher.stats()["unfed_minutes"] == 1
    # Every window that holds the minute is read by search, the next ones too.
    later = evaluator.tick(END + 60)
    assert [d["mode"] for d in later] == ["scheduled"] and later[0]["suppressed"]


def test_events_this_process_fed_are_read_from_the_buckets():
    """The comparison is one-sided: the same events in the engine, or fewer of them
    (not searchable yet, deleted, refused), leave the rule on its buckets."""
    events = [key_event(60, _id="k1"), key_event(70, actor="bob", _id="k2")]
    engine = engine_with(events[:1])                        # the second is not searchable yet
    evaluator, matcher, _ = started(spec_rule(), engine)
    for event in events:
        matcher.observe(event, "test")
    found = evaluator.tick(END)
    assert [d["mode"] for d in found] == ["stream", "stream"]
    assert evaluator.stream_gaps == {} and not evaluator.errors
    assert matcher.stats()["unfed_minutes"] == 0


def test_events_fed_without_the_name_of_their_index_count_for_any_index():
    engine = engine_with([key_event(60, _id="k1")])
    evaluator, matcher, _ = started(spec_rule(), engine)
    matcher.observe(key_event(60, _id="k1"))                # the caller did not say where to
    assert [d["mode"] for d in evaluator.tick(END)] == ["stream"]
    assert evaluator.stream_gaps == {}


def test_the_comparison_costs_one_search_for_each_index_and_minute():
    """What the guard costs: for every minute, the names of the indexes and one search
    without hits per index, whatever the number of stream rules; nothing more on the
    other ticks of that minute."""
    inner = engine_with([key_event(60, _id="k1")], index="one")
    inner.add("two", [read_event(70, _id="r1")])
    engine = Counting(inner)
    rules = [spec_rule(),
             spec_rule(id="test.second", name="Second"),
             spec_rule(id="test.third", name="Third", window="10m")]
    matcher = StreamMatcher(rules, since=T0 - 600)
    matcher.observe(key_event(60, _id="k1"), "one")
    matcher.observe(read_event(70, _id="r1"), "two")
    evaluator = Evaluator(rules, DetectionStore(), engine, matcher=matcher)
    found = evaluator.tick(END)
    assert len(found) == 3 and all(d["mode"] == "stream" for d in found)
    assert engine.calls == 3 and evaluator.fed_checks == 3  # the names, and two indexes
    assert sorted(names for names, _ in engine.searches) == [["one"], ["two"]]
    for _, body in engine.searches:
        assert body["size"] == 0 and list(body["aggs"]) == ["minutes"]
    for seconds in (15, 30, 45):
        evaluator.tick(END + seconds)
    assert engine.calls == 3                                # the same minute: no request
    evaluator.tick(END + 60)
    assert engine.calls == 6 and evaluator.stream_gaps == {}


def test_an_event_that_shows_up_after_its_window_was_read_runs_the_window_again():
    """An engine may make an event searchable a few seconds late, and the other writer
    may be late itself. A window that was read from the buckets before the event could
    be seen is evaluated again, by search: with a window as long as `every` no later
    window would hold the event."""
    engine = engine_with([])
    rule = spec_rule(window="1m")
    evaluator, matcher, store = started(rule, engine)
    assert evaluator.tick(END) == []                        # nothing there yet
    engine.add("test", [key_event(90, _id="late")])         # the minute before END
    found = evaluator.tick(END + 60)
    assert ends(found) == [iso(END)] and found[0]["mode"] == "scheduled"
    assert len(store.all_alerts()) == 1
    assert evaluator.tick(END + 120) == []                  # once


def test_a_gap_that_closes_puts_the_rule_back_on_its_buckets():
    """Events that were indexed first and fed a moment later (the worker processes of a
    backfill pass them on afterwards) are a gap only until the numbers are level."""
    engine = engine_with([key_event(60, _id="k1")])
    evaluator, matcher, _ = started(spec_rule(dedup="1m"), engine)
    assert [d["mode"] for d in evaluator.tick(END)] == ["scheduled"]
    matcher.observe(key_event(60, _id="k1"), "test")        # passed on now
    later = evaluator.tick(END + 60)
    assert [d["mode"] for d in later] == ["stream"] and matcher.stats()["unfed_minutes"] == 0


def test_built_in_indexes_are_not_held_against_the_matcher():
    """The server writes its own indexes without the matcher, and a rule reads them
    only by name: their events are no gap."""
    engine = engine_with([key_event(60, _id="k1")])
    engine.add("detections", [key_event(61, _id="own")])
    counting = Counting(engine)
    evaluator, matcher, _ = started(spec_rule(), counting, builtin_indexes=("detections",))
    matcher.observe(key_event(60, _id="k1"), "test")
    assert [d["mode"] for d in evaluator.tick(END)] == ["stream"]
    assert [names for names, _ in counting.searches] == [["test"]]
    assert evaluator.stream_gaps == {}


def test_when_the_index_cannot_be_asked_the_stream_rules_go_on_and_say_so():
    """Without the comparison a stream rule still answers from its buckets (it needs
    no engine), but never without a word: the error names what is unchecked."""
    engine = Counting(engine_with([]))
    evaluator, matcher, _ = started(spec_rule(), engine)
    matcher.observe(key_event(60, _id="k1"), "test")
    engine.down = True
    found = evaluator.tick(END)
    assert [d["mode"] for d in found] == ["stream"]
    assert "go on unchecked" in evaluator.errors["_stream_check"]["error"]
    engine.down = False
    evaluator.tick(END + 15)                                # again at the next tick
    assert "_stream_check" not in evaluator.errors


def test_an_evaluator_without_an_engine_trusts_its_matcher():
    evaluator = Evaluator([spec_rule()], DetectionStore(), None)
    evaluator.observe(key_event(60))
    assert [d["mode"] for d in evaluator.tick(END)] == ["stream"]
    assert evaluator.fed_checks == 0 and not evaluator.errors


def test_the_counts_and_the_gaps_survive_a_restart():
    """Stored buckets are taken up after a restart and answer for the time before it.
    They must not answer for events they never held: what was written into the index
    while the server was down is found by the same comparison, which needs the counts
    of the matcher that stopped."""
    state = DetectState()
    engine = engine_with([key_event(60, _id="k1")])
    rule = spec_rule(dedup="1m")
    first, matcher, _ = started(rule, engine, state=state)
    matcher.observe(key_event(60, _id="k1"), "test")
    assert [d["mode"] for d in first.tick(END)] == ["stream"]
    # The server stops and starts. Its new matcher has seen nothing itself.
    second, matcher, _ = started(rule, engine, since=END + 100, state=state)
    found = second.tick(END + 120)
    assert second.stream_restore["restored"] == 1
    assert [d["mode"] for d in found] == ["stream"]         # the event it was fed before
    assert second.stream_gaps == {} and matcher.fed_since == T0 - 600
    # While it was down, another process wrote an event of that time into the index.
    engine.add("test", [key_event(150, actor="bob", _id="k2")])
    third, matcher, _ = started(rule, engine, since=END + 130, state=state)
    found = third.tick(END + 180)
    assert sorted((d["mode"], d["group"]["userIdentity.arn"]) for d in found) == [
        ("scheduled", arn("alice")), ("scheduled", arn("bob"))]
    assert third.stream_gaps["test"]["events"] == 1
    # The minute stays marked across the next restart, also when it is no longer compared.
    fourth, matcher, _ = started(rule, engine, since=END + 190, state=state)
    fourth.take_up_stream(END + 200)
    assert matcher.unfed(["test"], int((T0 + 150) // 60), int((T0 + 150) // 60) + 1)


def test_the_matcher_counts_what_it_is_fed_for_the_minutes_that_can_take_an_event():
    matcher = StreamMatcher([spec_rule()], since=T0)
    minute = int(T0 // 60)
    matcher.advance(T0 + 7200)
    for event in (key_event(7100, _id="a"), read_event(7110, _id="b"),     # not only matches
                  key_event(100, _id="old"),                # too late to be counted
                  key_event(7200 + 2 * 3600, _id="ahead"),  # stamped too far ahead
                  {"_type": "aws:cloudtrail", "_id": "no-time"}):
        matcher.observe(event, "main")
    matcher.observe(key_event(7130, _id="c"))               # the index was not said
    assert matcher.fed("main", minute, minute + 400) == {minute + 118: 3}
    assert matcher.fed("other", minute, minute + 400) == {minute + 118: 1}
    first, last = matcher.fed_span(T0 + 7200)
    assert last == minute + 121 and first == minute + 61    # inside the late allowance
    # `since` bounds the span: before it the counts are not whole.
    assert StreamMatcher([spec_rule()], since=T0 + 7150).fed_span(T0 + 7200) == (
        minute + 120, minute + 121)
    # What a comparison found is held until no window can reach it.
    assert matcher.mark_unfed("main", first, last, {minute + 118: 2}) == [minute + 118]
    assert matcher.mark_unfed("main", first, last, {minute + 118: 2}) == []
    assert matcher.mark_unfed("main", first, last, {minute + 118: 5}) == [minute + 118]
    assert matcher.unfed(["main"], minute + 118, minute + 119)
    assert not matcher.unfed(["other"], minute, minute + 400)
    assert not matcher.unfed(["main"], minute + 119, minute + 400)
    matcher.advance(T0 + 7200 + 3 * 3600)
    assert matcher.fed("main", minute, minute + 400) == {}
    assert not matcher.unfed(["main"], minute, minute + 400)


def test_the_service_says_which_index_holds_events_it_was_not_fed(tmp_path):
    """In the server: the alert is raised by search, and the index is in the log, in
    `stream_state()` and counted in `status()`, once."""
    from trailgrep.api.testing import FakeApp
    from trailgrep.detect import service as detect_service
    from trailgrep.detect.rules import storage_doc
    moment = [T0]
    app = FakeApp(tmp_path, now=lambda: moment[0])
    rule = spec_rule()
    app.store.create("rules", storage_doc(rule), id=rule.id)
    app.engine.create_index("main")
    service = detect_service.DetectService(app, transport=Transport(), sleep=lambda s: None,
                                           lag=0)
    app.services["detect"] = service
    moment[0] = T0 + 700
    service.observe(key_event(650, _id="fed"), "main")      # this server's own ingest
    app.engine.add("main", [key_event(650, _id="fed"),
                            key_event(660, actor="bob", _id="not-fed")])
    found = service.tick(T0 + 720)
    assert sorted((d["mode"], d["group"]["userIdentity.arn"]) for d in found) == [
        ("scheduled", arn("alice")), ("scheduled", arn("bob"))]
    assert app.store.count("alerts") == 2
    assert service.status()["stream_gaps"] == 1
    state = service.stream_state()
    assert state["gaps"]["main"]["events"] == 1 and state["unfed_minutes"] == 1
    service.tick(T0 + 780)
    said = [line for line in app.logs if "were not fed" in line]
    assert len(said) == 1 and "the index main" in said[0]


def test_an_event_written_long_after_its_time_is_found_by_the_whole_comparison():
    """The comparison of every minute looks at the newest minutes only. An event that
    another writer adds later than that must still be found: the comparison over all
    the minutes that can take an event runs every ten minutes, and the window that
    held the event is then evaluated by search."""
    engine = Counting(engine_with([]))
    evaluator, matcher, store = started(spec_rule(), engine, since=T0 - 7200)
    assert evaluator.tick(END) == []                        # the first one is whole
    for minute in range(1, 8):
        assert evaluator.tick(END + 60 * minute) == []
    engine.add("test", [key_event(130, _id="late")])        # seven minutes after its time
    assert evaluator.tick(END + 480) == [] and evaluator.tick(END + 540) == []
    assert engine.spans == [60] + [5] * 9                   # what the comparisons read
    found = evaluator.tick(END + 600)
    assert engine.spans[10] == 60
    assert ends(found) == [iso(T0 + 420)]                   # the last window that held it
    assert found[0]["mode"] == "scheduled" and len(store.all_alerts()) == 1
    assert evaluator.stream_gaps["test"]["events"] == 1
