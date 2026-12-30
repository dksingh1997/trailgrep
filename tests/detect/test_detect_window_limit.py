"""A window is read up to the scan limit, to the event, and one that ends there is whole.

A rule whose query is a filter reads its window in several reads when one read does not
hold it (`Evaluator._whole`), up to the scan limit. Two things were wrong at that limit:

- a window that held exactly as many matching events as the limit was taken to hold
  more. The read that returned its last events was full, and a full read says "more"
  whenever it cannot tell. The rule then had an error at every evaluation time, its
  position stayed before the window, and the windows after it waited behind it;
- every read asked for a whole read's worth, so a limit that the size of a read does
  not divide was passed: a limit of 6, read four at a time, evaluated 8 events.

Now the last read asks for what is left of the limit. Whether a window goes on past the
limit is asked of the engine: its count from the first read or, where it gave none, one
more event, which is looked at and not evaluated.
"""

import os
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import T0, engine_with, key_event, read_event, stamp  # noqa: E402

from trailgrep.detect import DetectionStore, Evaluator  # noqa: E402
from trailgrep.detect import evaluator as evaluator_module  # noqa: E402
from trailgrep.detect.alerting import MAX_SAMPLES, iso  # noqa: E402
from trailgrep.detect.rules import validate_rule  # noqa: E402
from trailgrep.detect.state import DetectState  # noqa: E402

FAILED = "test.failed-login"
EVERY = 300
END = T0 + EVERY            # the evaluation time of the first window

PAGES = range(1, 6)         # the sizes of one read
LIMITS = range(1, 13)       # the scan limits
ONE_MORE = 1                # the event that is looked at past the limit, and not evaluated


def failed_rule(**changes):
    """A rule whose query is a filter: its result is the matching events themselves."""
    doc = {"id": FAILED, "name": "Failed login", "severity": "low",
           "query": "_index=test _type=app:auth outcome=failure",
           "window": "5m", "every": "5m", "group_by": []}
    doc.update(changes)
    return validate_rule(doc)


def failure(seconds, n=0, host="a"):
    return {"_time": stamp(seconds), "_type": "app:auth", "outcome": "failure",
            "host": host, "n": n}


def window_events(count, window=0, spread=True, host="a"):
    """`count` failures in the window that ends at `END + window * EVERY`: one a second
    or, without `spread`, all of them at one timestamp."""
    base = window * EVERY
    return [failure(base + (10 + i if spread else 150), i, host) for i in range(count)]


def evaluator_of(events, rule=None, **options):
    state = DetectState()
    options.setdefault("mode", "scheduled")
    return Evaluator([rule or failed_rule()], DetectionStore(), engine_with(events),
                     state=state, **options), state


class Reads(object):
    """The reads an evaluator makes: what each asked for and what came back. `before`
    is called ahead of every read with the number of reads made so far; `seen` with
    every result."""

    def __init__(self, evaluator, before=None, seen=None):
        self.calls = []
        self.before = before
        self.seen = seen
        self._real = evaluator._execute
        evaluator._execute = self

    def __call__(self, query, start, end, limit, after=None):
        if self.before is not None:
            self.before(len(self.calls))
        result = self._real(query, start, end, limit) if after is None \
            else self._real(query, start, end, limit, after=after)
        if self.seen is not None:
            self.seen(result)
        self.calls.append({"limit": limit, "on": after is not None,
                           "events": len(result.records())})
        return result

    @property
    def returned(self):
        return sum(call["events"] for call in self.calls)


def uncounted(result):
    """A result as an engine gives it that has no true count of its hits."""
    result.meta["matched"] = len(result.records())


def by_host(found):
    return dict((d["group"]["host"], d["count"]) for d in found)


# --------------------------------------------------------------------------- the two reports


def test_a_window_of_exactly_the_scan_limit_is_whole_and_the_position_moves():
    """Reads of four and a limit of eight, with exactly eight matching events."""
    evaluator, state = evaluator_of(window_events(8), max_events=4, max_scan=8)
    found = evaluator.tick(END)
    assert [d["count"] for d in found] == [8]
    assert FAILED not in evaluator.errors
    assert state.last_slots() == {FAILED: END}


@pytest.mark.parametrize("limit", [5, 6, 7, 9, 10, 11])
def test_a_limit_that_the_size_of_a_read_does_not_divide_is_not_passed(limit):
    evaluator, state = evaluator_of(window_events(14), max_events=4, max_scan=limit)
    reads = Reads(evaluator)
    found = evaluator.tick(END)
    assert [d["count"] for d in found] == [limit]                  # and not 8 or 12
    assert reads.returned == limit
    assert "more than %d events match" % limit in evaluator.errors[FAILED]["error"]
    assert state.last_slots() == {FAILED: END - EVERY}


# --------------------------------------------------------------------------- every size


def check(page, limit, count, spread, seen=None, spare=0):
    evaluator, state = evaluator_of(window_events(count, spread=spread), max_events=page,
                                    max_scan=limit)
    reads = Reads(evaluator, seen=seen)
    found = evaluator.tick(END)
    where = "reads of %d, a limit of %d, %d events" % (page, limit, count)
    assert sum(d["count"] for d in found) == min(count, limit), where
    assert len(found) == (1 if count else 0), where
    # Nothing past the limit comes back (`spare`: but the one event that is looked at
    # where the engine did not count), and no read asks for more than one read holds.
    assert reads.returned <= limit + spare, (where, reads.calls)
    assert all(call["limit"] <= page for call in reads.calls), (where, reads.calls)
    error = evaluator.errors.get(FAILED)
    if count <= limit:
        assert error is None, (where, error)
        assert state.last_slots() == {FAILED: END}, where
        assert reads.returned == count, (where, reads.calls)
    else:
        assert error is not None, where
        assert "more than %d events match" % limit in error["error"] \
            or "scan limit" in error["error"], (where, error)
        assert error["time"] == iso(END), where
        assert state.last_slots() == {FAILED: END - EVERY}, where


@pytest.mark.parametrize("spread", [True, False], ids=["one a second", "one timestamp"])
@pytest.mark.parametrize("limit", LIMITS)
@pytest.mark.parametrize("page", PAGES)
def test_every_size_of_read_and_of_limit_and_of_window(page, limit, spread):
    for count in range(0, limit + 3):
        check(page, limit, count, spread)


@pytest.mark.parametrize("limit", LIMITS)
@pytest.mark.parametrize("page", PAGES)
def test_the_same_where_the_engine_gives_no_count_of_its_hits(page, limit):
    """Then nothing but one more event can tell a window that ends at the limit from
    one that goes on. It is asked for, looked at and not evaluated."""
    for count in range(0, limit + 3):
        check(page, limit, count, True, seen=uncounted, spare=ONE_MORE)


def test_groups_are_counted_to_the_event_at_the_limit():
    events = [failure(10 + i, i, host="abc"[i % 3]) for i in range(9)]
    rule = failed_rule(group_by=["host"])
    whole, state = evaluator_of(events, rule=rule, max_events=4, max_scan=9)
    assert by_host(whole.tick(END)) == {"a": 3, "b": 3, "c": 3}
    assert FAILED not in whole.errors and state.last_slots() == {FAILED: END}
    short, state = evaluator_of(events, rule=rule, max_events=4, max_scan=7)
    assert by_host(short.tick(END)) == {"a": 2, "b": 2, "c": 3}   # the newest seven
    assert "more than 7 events match" in short.errors[FAILED]["error"]
    assert state.last_slots() == {FAILED: END - EVERY}


# --------------------------------------------------------------------------- window after window


def test_window_after_window_of_exactly_the_limit_moves_on():
    events = [event for window in range(5) for event in window_events(8, window=window)]
    evaluator, state = evaluator_of(events, max_events=4, max_scan=8)
    for window in range(5):
        moment = END + window * EVERY
        found = evaluator.tick(moment)
        assert [(d["count"], d["window_end"]) for d in found] == [(8, iso(moment))]
        assert FAILED not in evaluator.errors
        assert state.last_slots() == {FAILED: moment}


def test_a_window_over_the_limit_is_said_and_does_not_hold_the_later_ones_for_ever():
    """The first window holds nine events, one more than the limit. The rule says so
    and tries it again before the newer windows, once per evaluation time, as any
    window that was cut short. When it has fallen further behind than it may, the
    window is left out, which is said too, and the windows after it are evaluated."""
    events = window_events(9) + [event for window in range(1, 8)
                                 for event in window_events(3, window=window)]
    evaluator, state = evaluator_of(events, max_events=4, max_scan=8)
    first = evaluator.tick(END)
    assert [d["count"] for d in first] == [8]                      # what was read is raised
    assert "more than 8 events match" in evaluator.errors[FAILED]["error"]
    behind = evaluator.catch_up + 1
    for step in range(1, behind):
        assert evaluator.tick(END + step * EVERY) == []            # the same window, again
        assert "more than 8 events match" in evaluator.errors[FAILED]["error"]
        assert state.last_slots() == {FAILED: END - EVERY}
    moment = END + behind * EVERY
    later = evaluator.tick(moment)
    assert [(d["count"], d["window_end"]) for d in later] == [
        (3, iso(END + window * EVERY)) for window in range(1, behind + 1)]
    assert FAILED not in evaluator.errors
    assert state.last_slots() == {FAILED: moment}
    left_out = evaluator.caught_up[FAILED]
    assert left_out["windows_missed"] == 1 and "more than 8 events match" in left_out["error"]


def test_with_catch_up_on_a_window_over_the_limit_is_given_up_and_the_rule_goes_on():
    """A rule that is run through the engine and has fallen far behind is caught up
    window by window. One over the limit is tried once a tick, five times; then the
    rule says that it gave the stretch up, and why, and goes on from now."""
    rule = validate_rule({
        "id": "test.read-by-key-maker", "name": "Reads by a principal that made a key",
        "severity": "low", "window": "10m", "every": "5m", "dedup": "1h",
        "group_by": ["userIdentity.arn"],
        "query": "let makers = {{ _type=aws:cloudtrail eventName=CreateAccessKey "
                 "| stats count() by userIdentity.arn | fields userIdentity.arn }};\n"
                 "_type=aws:cloudtrail eventName=GetObject userIdentity.arn in $makers"})
    events = [key_event(30, actor="alice", _id="k1")]
    events += [read_event(400 + n, actor="alice", key="a%d" % n, _id="r%d" % n)
               for n in range(9)]
    state = DetectState()
    state.save_slots({rule.id: T0})
    evaluator = Evaluator([rule], DetectionStore(), engine_with(events), state=state,
                          catch_up_seconds=86400, max_events=4, max_scan=8)
    now = T0 + 3000
    for _ in range(evaluator_module.MAX_CATCH_UP_FAILURES):
        assert state.last_slots()[rule.id] < T0 + 600              # before that window
        evaluator.tick(now)
    report = evaluator.caught_up[rule.id]
    assert report["gave_up"] is True and not report["pending"]
    assert "more than 8 events match" in report["error"]
    assert state.last_slots()[rule.id] == now
    evaluator.tick(now + 300)
    assert rule.id not in evaluator.errors and state.last_slots()[rule.id] == now + 300


def test_raising_the_limit_evaluates_the_window_that_was_over_it():
    evaluator, state = evaluator_of(window_events(9), max_events=4, max_scan=8)
    evaluator.tick(END)
    assert state.last_slots() == {FAILED: END - EVERY}
    evaluator.max_scan = 9
    evaluator.tick(END + EVERY)
    assert FAILED not in evaluator.errors and state.last_slots() == {FAILED: END + EVERY}


# --------------------------------------------------------------------------- while it is read


def test_an_older_event_that_arrives_during_the_read_is_not_passed_over():
    """Exactly the limit when the read began. One more event, older than all of them,
    is stored between two reads: the window now goes on past the limit, and the count
    of the first read no longer says so."""
    evaluator, state = evaluator_of(window_events(8), max_events=4, max_scan=8)

    def arrive(done):
        if done == 1:
            evaluator.engine.add("test", [failure(1, 99)])

    Reads(evaluator, before=arrive)
    found = evaluator.tick(END)
    assert [d["count"] for d in found] == [8]
    assert "more than 8 events match" in evaluator.errors[FAILED]["error"]
    assert state.last_slots() == {FAILED: END - EVERY}


def test_a_newer_event_that_arrives_during_the_read_repeats_and_loses_nothing():
    evaluator, state = evaluator_of(window_events(8), max_events=4, max_scan=8)

    def arrive(done):
        if done == 1:
            evaluator.engine.add("test", [failure(200, 99)])

    reads = Reads(evaluator, before=arrive)
    found = evaluator.tick(END)
    assert [d["count"] for d in found] == [8] and reads.returned == 8
    assert FAILED not in evaluator.errors and state.last_slots() == {FAILED: END}


class Killed(BaseException):
    """The process is gone: nothing after this line runs."""


def stop_before(read, error):
    def before(done):
        if done == read - 1:
            raise error
    return before


def two_hosts():
    """Eight failures: the newest four on host a, then two on a and two on b."""
    return [failure(10, 1, "b"), failure(11, 2, "b"), failure(12, 3, "a"), failure(13, 4, "a")] \
        + [failure(100 + i, 5 + i, "a") for i in range(4)]


def test_a_read_that_fails_half_way_leaves_the_window_open_and_nothing_is_raised_twice():
    rule = failed_rule(group_by=["host"])
    evaluator, state = evaluator_of(two_hosts(), rule=rule, max_events=4, max_scan=8)
    reads = Reads(evaluator, before=stop_before(2, RuntimeError("the engine is away")))
    first = evaluator.tick(END)
    assert by_host(first) == {"a": 4}                              # what the first read held
    assert "reading on failed with RuntimeError" in evaluator.errors[FAILED]["error"]
    assert state.last_slots() == {FAILED: END - EVERY}
    reads.before = None
    again = evaluator.tick(END + EVERY)
    assert [(d["group"]["host"], d["count"], d["window_end"]) for d in again] == [
        ("b", 2, iso(END))]                                        # a was raised already
    assert FAILED not in evaluator.errors and state.last_slots() == {FAILED: END + EVERY}
    assert len(evaluator.store.list_detections(rule_id=FAILED)) == 2


def test_a_restart_between_two_reads_evaluates_the_window_from_its_start():
    rule, engine, store, state = failed_rule(group_by=["host"]), engine_with(two_hosts()), \
        DetectionStore(), DetectState()

    def fresh():
        return Evaluator([rule], store, engine, state=state, mode="scheduled", max_events=4,
                         max_scan=8)

    first = fresh()
    Reads(first, before=stop_before(2, Killed()))
    with pytest.raises(Killed):
        first.tick(END)
    assert state.last_slots() == {} and store.list_detections(rule_id=FAILED) == []
    second = fresh()
    assert by_host(second.tick(END)) == {"a": 6, "b": 2}
    assert FAILED not in second.errors and state.last_slots() == {FAILED: END}
    third = fresh()                                                # and a restart after it
    assert third.tick(END) == [] and len(store.list_detections(rule_id=FAILED)) == 2


def test_a_look_past_the_limit_that_fails_or_is_cut_short_leaves_the_window_open():
    for flaw, said in ((RuntimeError("the engine is away"), "reading on failed with RuntimeError"),
                       (None, "a later read stopped before")):
        evaluator, state = evaluator_of(window_events(8), max_events=4, max_scan=8)

        def cut(result):
            if len(reads.calls) == 2:                              # the look past the limit
                result.meta["partial"] = True

        reads = Reads(evaluator, before=stop_before(3, flaw) if flaw else None,
                      seen=None if flaw else cut)
        evaluator.tick(END)
        assert said in evaluator.errors[FAILED]["error"]
        assert state.last_slots() == {FAILED: END - EVERY}


# --------------------------------------------------------------------------- the numbers


def test_the_limits_of_an_evaluator_are_the_ones_of_the_module_unless_given():
    evaluator, _ = evaluator_of([])
    assert evaluator.max_events == evaluator_module.MAX_RULE_EVENTS
    assert evaluator.max_scan == evaluator_module.MAX_RULE_SCAN
    assert (evaluator_module.DEFAULT_RULE_EVENTS, evaluator_module.DEFAULT_RULE_SCAN,
            evaluator_module.DEFAULT_WHOLE_KEEP) == (10000, 200000, 64)
    assert evaluator_module.LOOK_AHEAD == ONE_MORE


@pytest.mark.parametrize("text, found", [
    ("", 64), ("128", 128), (" 200 ", 200), ("3", MAX_SAMPLES + 1), ("-4", MAX_SAMPLES + 1),
    ("999999999", 65536), ("many", 64), ("12.5", 64)])
def test_a_number_from_the_environment_is_kept_inside_its_range(monkeypatch, text, found):
    name = evaluator_module.WHOLE_KEEP_VARIABLE
    monkeypatch.setenv(name, text)
    assert evaluator_module._whole_number(
        name, evaluator_module.DEFAULT_WHOLE_KEEP, MAX_SAMPLES + 1,
        evaluator_module.MOST_WHOLE_KEEP) == found


def test_the_three_numbers_are_read_from_the_environment_when_the_program_starts():
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(path for path in sys.path if path),
               TRAILGREP_DETECT_RULE_EVENTS="250", TRAILGREP_DETECT_RULE_SCAN="7000",
               TRAILGREP_DETECT_WHOLE_KEEP="32")
    shown = subprocess.run(
        [sys.executable, "-B", "-c",
         "from trailgrep.detect import evaluator as e, Evaluator, DetectionStore\n"
         "made = Evaluator([], DetectionStore())\n"
         "print(e.MAX_RULE_EVENTS, e.MAX_RULE_SCAN, e.WHOLE_KEEP, made.max_events, made.max_scan)"],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
        timeout=120)
    assert shown.returncode == 0, shown.stderr
    assert shown.stdout.split() == ["250", "7000", "32", "250", "7000"]


@pytest.mark.parametrize("keep", [MAX_SAMPLES + 1, 8, 64, 1000])
def test_how_many_events_of_a_group_are_held_changes_no_result(monkeypatch, keep):
    """A busy group and two quiet ones, read four at a time: the counts and the newest
    events of every group are the same whatever is held between two sorts."""
    monkeypatch.setattr(evaluator_module, "WHOLE_KEEP", keep)
    events = [failure(100 + i, i + 1, "a") for i in range(23)] + [failure(10, 0, "b")] \
        + [failure(20 + i, i, "c") for i in range(7)]
    evaluator, _ = evaluator_of(events, rule=failed_rule(group_by=["host"]), max_events=4)
    found = dict((d["group"]["host"], d) for d in evaluator.tick(END))
    assert dict((host, d["count"]) for host, d in found.items()) == {"a": 23, "b": 1, "c": 7}
    assert [sample["n"] for sample in found["a"]["samples"]] == [23, 22, 21, 20, 19]
    assert [sample["n"] for sample in found["c"]["samples"]] == [6, 5, 4, 3, 2]
