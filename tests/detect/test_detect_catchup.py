"""Catch-up after downtime: missed windows of scheduled rules are evaluated, in order,
once, within limits; the rule's health says what was done; stream rules say they cannot."""

import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import T0, Transport, arn, key_event, read_event, spec_rule  # noqa: E402

from trailgrep.api.testing import FakeApp  # noqa: E402
from trailgrep.detect import service as detect_service  # noqa: E402
from trailgrep.detect.alerting import iso  # noqa: E402
from trailgrep.detect.evaluator import (DEFAULT_CATCH_UP_WINDOWS, Evaluator,  # noqa: E402
                                     catch_up_slots)
from trailgrep.detect.rules import storage_doc, validate_rule  # noqa: E402
from trailgrep.detect.state import DetectState  # noqa: E402
from trailgrep.detect.store import DetectionStore  # noqa: E402

RULE = "test.large-reads"


def large_reads(**changes):
    """A scheduled rule (avg cannot be merged from buckets): window 5m, every 1m."""
    doc = {"id": RULE, "name": "Large reads", "severity": "low",
           "query": "_type=aws:cloudtrail eventName=GetObject "
                    "| stats avg(bytes) as mean by userIdentity.arn | where mean > 100",
           "group_by": ["userIdentity.arn"]}
    doc.update(changes)
    return validate_rule(doc)


class Clock(object):
    def __init__(self, start=T0):
        self.time = float(start)

    def __call__(self):
        return self.time


def start(app, **options):
    """Start a detect service on the app, as a server start does."""
    options.setdefault("lag", 0)
    service = detect_service.DetectService(app, transport=Transport(), sleep=lambda s: None,
                                           **options)
    app.services["detect"] = service
    return service


def make(tmp_path, rules, **options):
    clock = Clock()
    app = FakeApp(tmp_path, now=clock)
    for rule in rules:
        app.store.create("rules", storage_doc(rule), id=rule.id)
    app.engine.create_index("main")
    return app, start(app, **options), clock


def ends(detections):
    return [d["window_end"] for d in detections]


# --------------------------------------------------------------------------- the plan


def test_every_missed_time_is_run_when_they_fit():
    assert catch_up_slots(600, 900, 60, 300) == ([660, 720, 780, 840, 900], 60)
    assert catch_up_slots(600, 660, 60, 300) == ([660], 60)
    assert catch_up_slots(600, 600, 60, 300) == ([600], 60)        # nothing missed: only due


def test_the_step_widens_up_to_the_window_so_that_no_event_is_left_out():
    # A day of one-minute evaluations of a 5m window, in at most 288: every five minutes.
    slots, step = catch_up_slots(0, 86400, 60, 300, cap=288)
    assert step == 300 and len(slots) == 288 and slots[-1] == 86400
    assert all(later - earlier == 300 for earlier, later in zip(slots, slots[1:]))
    assert slots[0] - 300 <= 0                                      # the windows reach the start
    # An hour-long window, every 5m: a step of half an hour is enough for 48 evaluations.
    slots, step = catch_up_slots(0, 86400, 300, 3600, cap=48)
    assert step == 1800 and len(slots) == 48 and slots[-1] == 86400


def test_when_even_whole_windows_are_too_many_the_newest_are_kept():
    slots, step = catch_up_slots(0, 86400, 60, 300, cap=10)
    assert step == 300 and slots == list(range(86400 - 9 * 300, 86400 + 1, 300))


def test_nothing_older_than_the_horizon_is_run():
    slots, step = catch_up_slots(0, 86400, 60, 300, earliest=86400 - 600)
    assert step == 60 and slots[0] == 86400 - 600 and slots[-1] == 86400 and len(slots) == 11
    # A horizon between two evaluation times starts at the next one.
    assert catch_up_slots(0, 600, 60, 300, earliest=421)[0][0] == 480


# --------------------------------------------------------------------------- after a restart


def test_missed_windows_are_evaluated_in_order_after_a_restart(tmp_path):
    app, service, clock = make(tmp_path, [large_reads()])
    assert service.tick(T0 + 130) == []                    # the 10:02 window ran, quietly
    assert service.state.last_slots() == {RULE: T0 + 120}
    # The server is down for an hour. Collection goes on: two principals read large objects.
    app.engine.add("main", [read_event(900, bytes=5000, _id="r1"),
                            read_event(2000, actor="bob", bytes=7000, _id="r2")])
    clock.time = T0 + 3600
    service = start(app)
    found = service.tick(T0 + 3630)
    # Every window that holds an event, oldest first; each principal alerts once and the
    # repeats inside the dedup period are suppressed.
    assert ends(found) == [iso(T0 + slot) for slot in
                           (960, 1020, 1080, 1140, 1200, 2040, 2100, 2160, 2220, 2280)]
    assert [d["group"]["userIdentity.arn"] for d in found if not d["suppressed"]] == [
        arn("alice"), arn("bob")]
    assert all(d["catch_up"] is True and d["mode"] == "scheduled" for d in found)
    assert app.store.count("alerts") == 2
    report = service.health_of(RULE)["catch_up"]
    assert report["supported"] and report["reason"] == "restart" and not report["pending"]
    assert report["missed_from"] == iso(T0 + 120) and report["missed_to"] == iso(T0 + 3600)
    assert report["windows_missed"] == 58 and report["windows_evaluated"] == 58
    assert report["detections"] == 10 and report["alerts"] == 2 and report["not_covered"] is None
    # Nothing is left to do, now or after another restart.
    assert service.tick(T0 + 3630) == []
    clock.time = T0 + 3700
    again = start(app)
    assert again.tick(T0 + 3700) == [] and app.store.count("alerts") == 2
    assert again.health_of(RULE)["catch_up"]["windows_evaluated"] == 58     # the report is kept


def test_a_window_that_did_run_raises_nothing_a_second_time(tmp_path):
    app, service, clock = make(tmp_path, [large_reads()])
    app.engine.add("main", [read_event(100, bytes=5000, _id="r1")])
    first = service.tick(T0 + 130)
    assert ends(first) == [iso(T0 + 120)] and app.store.count("alerts") == 1
    # The process died before the evaluation time was written: it is still the old one.
    service.state.save_slots({RULE: T0 - 600})
    clock.time = T0 + 1800
    service = start(app)
    found = service.tick(T0 + 1800)
    # The windows 10:02 to 10:06 hold the event. 10:02 was recorded before; the others are
    # new and inside the dedup period of that alert.
    assert ends(found) == [iso(T0 + slot) for slot in (180, 240, 300, 360)]
    assert all(d["suppressed"] for d in found)
    assert app.store.count("alerts") == 1 and app.store.count("detections") == 5


def test_catch_up_goes_back_no_further_than_the_setting(tmp_path):
    app, service, clock = make(tmp_path, [large_reads()], catch_up_seconds=600)
    service.tick(T0 + 130)
    app.engine.add("main", [read_event(900, bytes=5000, _id="old"),
                            read_event(3400, actor="bob", bytes=5000, _id="new")])
    clock.time = T0 + 3600
    service = start(app, catch_up_seconds=600)
    found = service.tick(T0 + 3600)
    assert set(d["group"]["userIdentity.arn"] for d in found) == {arn("bob")}
    report = service.health_of(RULE)["catch_up"]
    assert report["windows_missed"] == 58 and report["windows_evaluated"] == 11
    assert report["not_covered"] == {"from": iso(T0 + 120), "to": iso(T0 + 3000 - 300)}


def test_the_number_of_windows_per_rule_is_capped(tmp_path):
    app, service, clock = make(tmp_path, [large_reads()], catch_up_windows=4)
    service.tick(T0 + 130)
    app.engine.add("main", [read_event(3000, bytes=5000, _id="r1")])
    clock.time = T0 + 3600
    service = start(app, catch_up_windows=4)
    found = service.tick(T0 + 3600)
    # Four evaluations, a whole window apart: 10:45, 10:50, 10:55 and 11:00.
    report = service.health_of(RULE)["catch_up"]
    assert report["windows_evaluated"] == 4 and report["step"] == "5m"
    assert report["not_covered"] == {"from": iso(T0 + 120), "to": iso(T0 + 3600 - 4 * 300)}
    assert ends(found) == [iso(T0 + 3300)]                 # the window 10:50 to 10:55


def test_catch_up_can_be_turned_off(tmp_path):
    app, service, clock = make(tmp_path, [large_reads()], catch_up_seconds=0)
    service.tick(T0 + 130)
    app.engine.add("main", [read_event(900, bytes=5000, _id="r1")])
    clock.time = T0 + 3600
    service = start(app, catch_up_seconds=0)
    assert service.tick(T0 + 3600) == []
    report = service.health_of(RULE)["catch_up"]
    assert report["windows_missed"] == 57 and report["windows_evaluated"] == 0
    assert report["note"] == "Catch-up is turned off."


def test_the_settings_come_from_the_config(tmp_path):
    app = FakeApp(tmp_path, config={"detect_catch_up_seconds": 7200,
                                    "detect_catch_up_max_windows": 12,
                                    "detect_catch_up_budget_seconds": 3})
    service = start(app)
    evaluator = service.evaluator
    assert (evaluator.catch_up_seconds, evaluator.catch_up_windows,
            evaluator.catch_up_budget) == (7200.0, 12, 3.0)
    plain = start(FakeApp(tmp_path / "other"))
    assert plain.evaluator.catch_up_seconds == detect_service.DEFAULT_CATCH_UP_SECONDS == 86400
    assert plain.evaluator.catch_up_windows == DEFAULT_CATCH_UP_WINDOWS == 288
    assert plain.status()["catch_up"]["seconds"] == 86400 and plain.status()["state_persistent"]


# --------------------------------------------------------------------------- stream rules


def test_a_stream_rule_cannot_catch_up_and_says_so(tmp_path):
    app, service, clock = make(tmp_path, [spec_rule()])
    clock.time = T0 + 700
    service.observe(key_event(650, _id="k1"))
    assert len(service.tick(T0 + 720)) == 1
    app.engine.add("main", [key_event(1500, actor="bob", _id="k2")])   # while it was down
    clock.time = T0 + 3600
    service = start(app)
    assert service.tick(T0 + 3600) == []                   # only the newest window is read
    report = service.health_of(spec_rule().id)["catch_up"]
    assert report["supported"] is False and report["windows_missed"] == 47
    assert report["windows_evaluated"] == 0 and "backtest" in report["note"]
    # A stream rule that missed nothing still says that it could not.
    fresh = make(tmp_path / "fresh", [spec_rule()])[1]
    assert fresh.health_of(spec_rule().id)["catch_up"] == {
        "supported": False, "pending": False, "windows_missed": 0,
        "note": detect_service.STREAM_NOTE}


# --------------------------------------------------------------------------- resume


def test_a_resumed_rule_evaluates_the_windows_it_was_paused_for(tmp_path):
    app, service, clock = make(tmp_path, [large_reads()])
    service.tick(T0 + 130)
    service.rulebook.update(RULE, dict(large_reads().to_dict(), status="paused"),
                            can_promote=True)
    app.engine.add("main", [read_event(900, bytes=5000, _id="r1")])
    clock.time = T0 + 1800
    assert service.tick(T0 + 1800) == []                   # paused: not evaluated
    service.rulebook.update(RULE, dict(large_reads().to_dict(), status="active"),
                            can_promote=True)
    clock.time = T0 + 1860
    found = service.tick(T0 + 1860)
    assert ends(found) == [iso(T0 + slot) for slot in (960, 1020, 1080, 1140, 1200)]
    assert [d["suppressed"] for d in found] == [False, True, True, True, True]
    report = service.health_of(RULE)["catch_up"]
    assert report["reason"] == "resume" and report["windows_missed"] == 29
    assert app.store.count("alerts") == 1


# --------------------------------------------------------------------------- staying fast


class Engine(object):
    """An engine double that counts searches and can be made to fail."""

    def __init__(self, engine):
        self.engine = engine
        self.down = False
        self.searches = 0

    def __getattr__(self, name):
        return getattr(self.engine, name)

    def search(self, *args, **kwargs):
        self.searches += 1
        if self.down:
            raise RuntimeError("the engine is down")
        return self.engine.search(*args, **kwargs)


def evaluator_after_downtime(events, budget=None, clock=None, engine=None):
    from trailgrep.engine.fake import FakeEngine
    if engine is None:
        engine = FakeEngine()
        engine.create_index("main")
        engine.add("main", events)
    state = DetectState()
    state.save_slots({RULE: T0})
    return Evaluator([large_reads()], DetectionStore(), engine, state=state,
                     catch_up_seconds=86400, catch_up_budget=budget, clock=clock), state


def test_a_tick_spends_only_its_budget_and_the_next_one_goes_on(tmp_path):
    moments = iter(range(0, 100000))

    def clock():                 # one "second" per look at the clock
        return float(next(moments))

    evaluator, state = evaluator_after_downtime(
        [read_event(900, bytes=5000, _id="r1"), read_event(2990, bytes=5000, _id="r2")],
        budget=20, clock=clock)
    first = evaluator.tick(T0 + 3000)
    report = evaluator.caught_up[RULE]
    assert report["pending"] and 0 < report["windows_evaluated"] < 50
    done = report["windows_evaluated"]
    assert state.last_slots()[RULE] == T0 + 60 * done         # progress survives a restart
    found = list(first)
    for _ in range(10):
        found.extend(evaluator.tick(T0 + 3000))
        if not evaluator.caught_up[RULE]["pending"]:
            break
    report = evaluator.caught_up[RULE]
    assert not report["pending"] and report["windows_evaluated"] == 50
    assert state.last_slots()[RULE] == T0 + 3000
    # In order across the ticks, and each window once.
    assert ends(found) == sorted(ends(found)) and len(set(ends(found))) == len(found)
    assert ends(found)[0] == iso(T0 + 960) and ends(found)[-1] == iso(T0 + 3000)


def test_a_window_that_fails_is_tried_again_until_the_engine_is_back(tmp_path):
    from trailgrep.engine.fake import FakeEngine
    inner = FakeEngine()
    inner.create_index("main")
    inner.add("main", [read_event(900, bytes=5000, _id="r1")])
    engine = Engine(inner)
    engine.down = True
    evaluator, state = evaluator_after_downtime([], engine=engine)
    assert evaluator.tick(T0 + 3000) == []
    report = evaluator.caught_up[RULE]
    assert report["pending"] and report["windows_evaluated"] == 0 and report["failures"] == 1
    assert "the engine is down" in report["error"] and engine.searches == 1   # one try a tick
    assert RULE not in state.last_slots() or state.last_slots()[RULE] == T0
    engine.down = False
    found = evaluator.tick(T0 + 3000)
    assert ends(found)[0] == iso(T0 + 960) and len(found) == 5
    report = evaluator.caught_up[RULE]
    assert not report["pending"] and report["windows_evaluated"] == 50 and "error" not in report


def test_a_rule_that_keeps_failing_gives_the_gap_up(tmp_path):
    from trailgrep.engine.fake import FakeEngine
    inner = FakeEngine()
    inner.create_index("main")
    engine = Engine(inner)
    engine.down = True
    evaluator, state = evaluator_after_downtime([], engine=engine)
    for _ in range(5):
        evaluator.tick(T0 + 3000)
    report = evaluator.caught_up[RULE]
    assert report["gave_up"] is True and not report["pending"]
    assert state.last_slots()[RULE] == T0 + 3000 and engine.searches == 5
    evaluator.tick(T0 + 3060)                              # from here on: one window a minute
    assert engine.searches == 6


def test_a_few_late_ticks_are_not_a_catch_up(tmp_path):
    app, service, clock = make(tmp_path, [large_reads()])
    service.tick(T0 + 130)
    app.engine.add("main", [read_event(200, bytes=5000, _id="r1")])
    found = service.tick(T0 + 430)                         # five evaluation times behind
    assert ends(found) == [iso(T0 + slot) for slot in (240, 300, 360, 420)]
    assert not any(d.get("catch_up") for d in found)
    assert service.health_of(RULE)["catch_up"]["windows_missed"] == 0


def test_a_deleted_rule_leaves_no_run_state_behind(tmp_path):
    app, service, clock = make(tmp_path, [large_reads()])
    service.tick(T0 + 130)
    assert RULE in service.state.last_slots()
    service.rulebook.delete(RULE, can_promote=True)
    assert service.state.last_slots() == {} and service.state.rule_ids() == []
    # The same id again is a new rule: nothing to catch up.
    app.store.create("rules", storage_doc(large_reads()), id=RULE)
    app.engine.add("main", [read_event(900, bytes=5000, _id="r1")])
    clock.time = T0 + 3600
    assert service.tick(T0 + 3600) == []
    assert service.health_of(RULE)["catch_up"]["windows_missed"] == 0
