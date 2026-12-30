"""A scheduled rule evaluates its whole window, or says that it did not.

A rule whose query returns events is read with a limit (10,000 events by default). A
window that holds more matching events than that used to be evaluated on the newest
ones alone: a group whose events all lay past the limit was never raised, no error
was recorded and the rule's position moved on, so the window was never looked at
again. Now the read goes on from where it stopped until no hit is left. Where it
cannot go on, the rule has an error, what was found is raised, and the window stays
open and is tried again.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import T0, engine_with, stamp  # noqa: E402

from test_detect_pending_deletions import RULE, Env, login  # noqa: E402
from test_detect_pending_deletions import rule as sign_in_rule  # noqa: E402

from trailgrep.detect import DetectionStore, Evaluator  # noqa: E402
from trailgrep.detect.alerting import MAX_SAMPLES, iso  # noqa: E402
from trailgrep.detect.rules import validate_rule  # noqa: E402
from trailgrep.detect.state import DetectState  # noqa: E402
from trailgrep.query import execute  # noqa: E402

FAILED = "test.failed-login"
END = T0 + 300          # the evaluation time of the window that holds the events below


def failed_rule(**changes):
    """A rule whose query is a filter: its result is the matching events themselves."""
    doc = {"id": FAILED, "name": "Failed login", "severity": "low",
           "query": "_index=test _type=app:auth outcome=failure",
           "window": "5m", "every": "5m", "group_by": ["host"]}
    doc.update(changes)
    return validate_rule(doc)


def failure(seconds, host, n=0):
    return {"_time": stamp(seconds), "_type": "app:auth", "outcome": "failure",
            "host": host, "n": n}


def busy_and_quiet(busy=5):
    """`busy` failures on host a, and one on host b that is older than all of them."""
    return [failure(10, "b")] + [failure(100 + i, "a", i + 1) for i in range(busy)]


def evaluator_of(rule, events, **options):
    state = DetectState()
    options.setdefault("mode", "scheduled")
    return Evaluator([rule], DetectionStore(), engine_with(events), state=state,
                     **options), state


def by_host(found):
    return dict((d["group"]["host"], d) for d in found)


# --------------------------------------------------------------------------- the whole window


def test_a_group_whose_events_lie_past_the_first_read_is_raised():
    """The reported miss, at a limit of 5 in place of 10,000: six matching events, the
    one of host b older than the five of host a."""
    rule, events = failed_rule(), busy_and_quiet()
    first = execute(rule.parsed, engine_with(events), END - 300, END, limit=5)
    assert len(first.events) == 5 and first.meta["more"] and not first.meta["partial"]
    assert {event["host"] for event in first.events} == {"a"}     # what one read holds
    evaluator, state = evaluator_of(rule, events, max_events=5)
    found = by_host(evaluator.tick(END))
    assert sorted(found) == ["a", "b"]
    assert found["a"]["count"] == 5 and found["b"]["count"] == 1
    assert FAILED not in evaluator.errors
    assert state.last_slots() == {FAILED: END}                    # evaluated, and whole


def test_a_window_read_in_parts_gives_what_one_read_of_it_gives():
    rule = failed_rule()
    events = busy_and_quiet(busy=23) + [failure(20 + i, "c", i) for i in range(7)]
    whole, _ = evaluator_of(rule, events)                          # 10,000: one read
    parts, _ = evaluator_of(rule, events, max_events=4)            # eight reads
    one, many = by_host(whole.tick(END)), by_host(parts.tick(END))
    assert sorted(many) == sorted(one) == ["a", "b", "c"]
    for host in one:
        for name in ("count", "samples", "event_time", "title", "detection_id",
                     "window_start", "window_end", "dedup_key"):
            assert many[host][name] == one[host][name], (host, name)
    assert many["a"]["count"] == 23 and len(many["a"]["samples"]) == MAX_SAMPLES
    assert [sample["n"] for sample in many["a"]["samples"]] == [23, 22, 21, 20, 19]


def test_a_rule_without_groups_counts_every_event_of_the_window():
    evaluator, _ = evaluator_of(failed_rule(group_by=[]), busy_and_quiet(), max_events=5)
    found = evaluator.tick(END)
    assert [d["count"] for d in found] == [6] and FAILED not in evaluator.errors


def test_a_window_that_one_read_holds_is_read_once():
    rule, events = failed_rule(), busy_and_quiet()
    evaluator, _ = evaluator_of(rule, events, max_events=6)
    asked = []
    real = evaluator._execute

    def counting(*args, **more):
        asked.append(more)
        return real(*args, **more)

    evaluator._execute = counting
    assert sorted(by_host(evaluator.tick(END))) == ["a", "b"]
    assert asked == [{}]                                           # no second read


# --------------------------------------------------------------------------- or it says so


def test_a_window_that_cannot_be_read_on_is_not_evaluated_and_says_so():
    """A query with a stage gives no place to read on from. The window is then not
    passed off as evaluated: what the read held is raised, the rule has an error and
    its position stays before the window."""
    rule = failed_rule(query="_index=test _type=app:auth outcome=failure | where n >= 0")
    evaluator, state = evaluator_of(rule, busy_and_quiet(), max_events=5)
    found = evaluator.tick(END)
    assert sorted(by_host(found)) == ["a"]
    error = evaluator.errors[FAILED]
    assert "more matching events than one read returns (5)" in error["error"]
    assert "no place to read on from" in error["error"] and error["time"] == iso(END)
    assert state.last_slots() == {FAILED: END - 300}               # not END: still open
    # The limit is raised: the same window is evaluated then, and host b is raised.
    evaluator.max_events = 100
    again = evaluator.tick(END + 300)
    assert [d["group"]["host"] for d in again if d["window_end"] == iso(END)] == ["b"]
    assert FAILED not in evaluator.errors and state.last_slots() == {FAILED: END + 300}


def test_a_window_with_more_events_than_the_scan_limit_stays_open():
    evaluator, state = evaluator_of(failed_rule(), busy_and_quiet(busy=8), max_events=2,
                                    max_scan=4)
    found = evaluator.tick(END)
    assert sorted(by_host(found)) == ["a"]                         # of the four it read
    assert "more than 4 events match" in evaluator.errors[FAILED]["error"]
    assert state.last_slots() == {FAILED: END - 300}


def test_a_runner_that_cannot_read_on_fails_the_window_and_not_the_tick():
    """A `run_query` of an older shape takes no cursor. The rule says so and the window
    stays open; nothing is raised out of the tick."""
    rule, events = failed_rule(), busy_and_quiet()
    engine = engine_with(events)

    def run(query, engine, start, end, limit, max_scan=200000, lookups=None, now=None):
        return execute(query, engine, start, end, limit=limit, max_scan=max_scan,
                       lookups=lookups, now=now)

    state = DetectState()
    evaluator = Evaluator([rule], DetectionStore(), engine, state=state, mode="scheduled",
                          max_events=5, run_query=run)
    assert sorted(by_host(evaluator.tick(END))) == ["a"]
    assert "reading on failed with TypeError" in evaluator.errors[FAILED]["error"]
    assert state.last_slots() == {FAILED: END - 300}


def test_a_later_read_that_is_cut_short_leaves_the_window_open():
    rule, events = failed_rule(), busy_and_quiet()
    evaluator, state = evaluator_of(rule, events, max_events=5)
    real = evaluator._execute

    def cut(*args, **more):
        result = real(*args, **more)
        if more.get("after") is not None:
            result.meta["partial"] = True
        return result

    evaluator._execute = cut
    evaluator.tick(END)
    assert "a later read stopped before" in evaluator.errors[FAILED]["error"]
    assert state.last_slots() == {FAILED: END - 300}


# --------------------------------------------------------------------------- in the server


def test_the_service_reads_a_window_on_through_its_own_runner(tmp_path):
    """The detection service searches through `system_runner`, inside the system's data
    scope. Five sign-ins of three users over two indexes, read two at a time: bob's is
    the second oldest and is raised like the others."""
    env = Env(tmp_path, [sign_in_rule()])
    env.start()
    env.service.evaluator.max_events = 2
    found = env.tick()                                              # asserts: no error
    assert env.titles(found) == ["alice signed in", "bob signed in", "carol signed in"]
    assert sorted((d["group"]["user.name"], d["count"]) for d in found) == [
        ("alice", 3), ("bob", 1), ("carol", 1)]


def test_the_service_never_passes_a_part_of_a_window_off_as_the_window(tmp_path):
    """With a deletion pending the search is put together from several, and may have no
    place to read on from. Either way no group is missed without a word."""
    env = Env(tmp_path, [sign_in_rule()])
    env.app.engine.add("main", [login(45, "dave", "m4")])
    env.delete("user.name=bob")
    env.start()
    env.service.evaluator.max_events = 2
    found = env.service.tick(T0 + 300)
    env.service.drain()
    titles = sorted(d["title"] for d in found)
    error = env.service.evaluator.errors.get(RULE)
    if error is None:
        assert titles == ["alice signed in", "carol signed in", "dave signed in"]
    else:
        assert "more matching events than one read returns (2)" in error["error"]
        assert "bob signed in" not in titles
