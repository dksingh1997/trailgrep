"""A first-seen rule keeps its alert when the window that found the new value has to be
evaluated a second time.

What a user lost: the alert "alice signed in from Brazil for the first time". The rule
remembered the value as known the moment it judged it, before the detection and its
alert were recorded. When the record then failed once (the metadata store is busy), or
the read of the sample events failed once (the search engine does not answer), the
window was evaluated again as promised, and found the value "known": no detection, no
alert, no error. The memory was written to the state file at the end of the same tick,
so a restart lost it the same way.

The promise, `docs/site/detections/rule-health.md`: "A rule that fails is tried again
at its next evaluation time. Nothing has to be reset. A window whose evaluation failed
is not done. The same holds for [...] one whose detection could not be recorded."

Now a value counts as seen only once its detection is recorded. The other kinds of rule
(an ordinary rule with its dedup period, a correlation rule) are held to the same: a
run with one fault comes to the same alerts as a run in which nothing failed.
"""

import os
import sqlite3
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from detect_fixtures import (T0, bulk_rule, correlation_rule, engine_with, key_event,  # noqa: E402
                             read_event, spec_rule, stamp)

from trailgrep.detect import DetectionStore, Evaluator  # noqa: E402
from trailgrep.detect.rules import validate_rule  # noqa: E402
from trailgrep.detect.state import DetectState  # noqa: E402

DAY = 86400
FIRST_SEEN = "test.sign-in-from-a-new-country"
PLAIN = "test.sign-in-from-brazil"
TITLE = "alice signed in from BR"


def first_seen():
    return validate_rule({
        "id": FIRST_SEEN, "name": "Sign-in from a new country", "severity": "medium",
        "status": "active", "type": "new_value", "query": "_type=okta:system action=login",
        "fields": ["country"], "scope": ["user"], "baseline": "30d", "learning": "7d",
        "window": "10m", "every": "5m",
        "alert": {"title": "{{ group.user }} signed in from {{ new_value }}"}})


def plain(**more):
    return validate_rule(dict({
        "id": PLAIN, "name": "Sign-in from Brazil", "severity": "medium", "status": "active",
        "query": "_type=okta:system action=login country=BR", "group_by": ["user"],
        "window": "10m", "every": "5m",
        "alert": {"title": "{{ group.user }} signed in from BR"}}, **more))


def login(offset, country, number, user="alice"):
    return {"_time": stamp(offset), "_type": "okta:system", "_id": "%s%s" % (user[0], number),
            "action": "login", "user": user, "country": country}


def events(*new):
    """alice signed in from DE and FR for twenty days, and from BR 100 seconds after T0.
    `new`: further sign-ins of the present, as `(offset, country)`."""
    out, number = [], 0
    for day in range(20, 0, -1):
        for offset, country in ((-day * DAY, "DE"), (-day * DAY + 60, "FR" if day % 2 else "DE")):
            number += 1
            out.append(login(offset, country, "h%d" % number))
    out.append(dict(login(100, "BR", "new"), _id="new1"))
    for count, (offset, country) in enumerate(new):
        out.append(login(offset, country, "more%d" % count))
    return out


class RefusesOnce(DetectionStore):
    """A store that cannot write one record, once: a metadata store that is busy."""

    def __init__(self):
        super().__init__()
        self.refused = 0

    def add_alerted(self, detection):
        if not self.refused:
            self.refused += 1
            raise sqlite3.OperationalError("database is locked")
        return super().add_alerted(detection)


class Refuses(DetectionStore):
    """A store that cannot write the records of one rule (and, with `title`, of one
    alert) the first `times` times."""

    def __init__(self, rule_id, times=1, title=None):
        super().__init__()
        self.rule_id, self.times, self.title, self.refused = rule_id, times, title, 0

    def _refuse(self, detection):
        if detection.get("rule_id") == self.rule_id and self.refused < self.times \
                and (self.title is None or detection.get("title") == self.title):
            self.refused += 1
            raise sqlite3.OperationalError("database is locked")

    def add_alerted(self, detection):
        self._refuse(detection)
        return super().add_alerted(detection)


def engine_that_does_not_answer_once(which=None):
    """How the evaluator searches, with one search failing once, as when the search
    engine does not answer: the first read of events (a query without stages), or the
    search number `which`."""
    from trailgrep.query import execute
    failed, calls = [], []

    def run(query, engine, start, end, limit, **options):
        calls.append(1)
        if not failed and (not query.stages if which is None else len(calls) == which):
            failed.append(len(calls))
            raise ConnectionError("the search engine did not answer")
        return execute(query, engine, start, end, limit=limit, **options)

    return run, failed


def evaluator_for(rule, store, mode="scheduled", happened=None, **options):
    happened = events() if happened is None else happened
    evaluator = Evaluator([rule], store, engine_with(happened), mode=mode, **options)
    if mode is None:
        for event in happened:
            if event["_time"] >= stamp(0):
                evaluator.observe(event, "test")
    return evaluator


def known(evaluator, rule):
    return sorted(" / ".join(entry.shown) for entry in evaluator.seen.of(rule).entries.values())


def titles(store):
    return sorted(alert["title"] for alert in store.all_alerts())


def lost(what, store, evaluator, rule, said):
    return ("alice signed in from BR for the first time at %s. %s; the rule said %r, and the "
            "window that ends at %s was evaluated again at the next evaluation time "
            "(last_run=%r). Now %d alert(s) and %d detection(s) exist, the rule has no error "
            "(errors=%r), and its memory holds the value as known: %r"
            % (stamp(100), what, said, stamp(300), evaluator.last_run.get(rule.id),
               len(store.all_alerts()), len(store.list_detections()), evaluator.errors,
               known(evaluator, rule)))


MODES = pytest.mark.parametrize("mode", ["scheduled", None], ids=["scheduled", "stream"])


# --------------------------------------------------------------------------- controls


@MODES
def test_control_the_first_seen_rule_opens_the_alert_when_nothing_fails(mode):
    store = DetectionStore()
    evaluator = evaluator_for(first_seen(), store, mode)
    evaluator.tick(T0 + 300)
    evaluator.tick(T0 + 600)
    assert titles(store) == [TITLE]
    assert not evaluator.errors


def test_control_an_ordinary_rule_opens_its_alert_after_the_record_was_refused_once():
    store = RefusesOnce()
    evaluator = evaluator_for(plain(), store)
    evaluator.tick(T0 + 300)
    assert store.refused == 1 and PLAIN in evaluator.errors and store.all_alerts() == []
    evaluator.tick(T0 + 600)
    assert titles(store) == [TITLE]
    assert not evaluator.errors


def test_control_an_ordinary_rule_opens_its_alert_after_the_engine_did_not_answer_once():
    store = DetectionStore()
    run, failed = engine_that_does_not_answer_once()
    evaluator = evaluator_for(plain(), store, run_query=run)
    evaluator.tick(T0 + 300)
    assert failed and PLAIN in evaluator.errors and store.all_alerts() == []
    evaluator.tick(T0 + 600)
    assert titles(store) == [TITLE]
    assert not evaluator.errors


# --------------------------------------------------------------------------- the loss


@MODES
def test_a_first_seen_alert_whose_record_was_refused_once_is_opened_by_the_next_evaluation(mode):
    """The store refuses the detection once. The window is evaluated again, as the docs
    say, and the alert must be opened then."""
    rule, store = first_seen(), RefusesOnce()
    evaluator = evaluator_for(rule, store, mode)
    evaluator.tick(T0 + 300)
    said = dict(evaluator.errors)
    assert store.refused == 1 and FIRST_SEEN in said and store.all_alerts() == [], \
        "precondition: the record was refused once and the rule says so"
    assert "alice / BR" not in known(evaluator, rule)   # not seen: nothing was recorded
    evaluator.tick(T0 + 600)
    assert titles(store) == [TITLE], lost(
        "The store refused the record of that detection once", store, evaluator, rule, said)
    assert not evaluator.errors and "alice / BR" in known(evaluator, rule)
    # And once only: the later windows that hold the sign-in find the value known.
    evaluator.tick(T0 + 900)
    evaluator.tick(T0 + 1200)
    assert titles(store) == [TITLE] and not evaluator.errors


def test_a_first_seen_alert_is_opened_after_the_engine_did_not_answer_for_its_events():
    """The search engine does not answer once, when the rule reads the events of the new
    value. "What happened during an outage of the search engine is evaluated when the
    engine is back.\""""
    rule, store = first_seen(), DetectionStore()
    run, failed = engine_that_does_not_answer_once()
    evaluator = evaluator_for(rule, store, run_query=run)
    evaluator.tick(T0 + 300)
    said = dict(evaluator.errors)
    assert failed and FIRST_SEEN in said and store.all_alerts() == [], \
        "precondition: one read failed and the rule says so"
    evaluator.tick(T0 + 600)
    assert titles(store) == [TITLE], lost(
        "The search engine did not answer once when the rule read the events of the new "
        "value", store, evaluator, rule, said)


def test_a_restart_that_begins_at_the_failed_window_opens_the_first_seen_alert(tmp_path):
    """The process is stopped after the failed evaluation. "A restart begins at the
    window that failed": it does, and must not find the value known in the state file."""
    path = str(tmp_path / "detect.db")
    rule, store = first_seen(), RefusesOnce()
    state = DetectState(path)
    before = evaluator_for(rule, store, state=state)
    before.tick(T0 + 300)
    said = dict(before.errors)
    assert store.refused == 1 and FIRST_SEEN in said and store.all_alerts() == [], \
        "precondition: the record was refused once and the rule says so"
    state.close()                               # the process ends here
    state = DetectState(path)
    try:
        assert state.last_slots().get(FIRST_SEEN) == T0, \
            "precondition: the rule's position is before the window that failed"
        after = evaluator_for(rule, store, state=state)
        after.tick(T0 + 600)
        assert titles(store) == [TITLE], lost(
            "The store refused the record of that detection once and the process was "
            "restarted", store, after, rule, said)
    finally:
        state.close()


# --------------------------------------------------------------------------- further shapes


@pytest.mark.parametrize("times", [2, 3])
def test_a_record_that_is_refused_several_times_in_a_row_is_opened_when_it_is_taken(times):
    rule, store = first_seen(), Refuses(FIRST_SEEN, times)
    evaluator = evaluator_for(rule, store)
    for number in range(times):
        evaluator.tick(T0 + 300 * (number + 1))
        assert FIRST_SEEN in evaluator.errors and store.all_alerts() == []
    evaluator.tick(T0 + 300 * (times + 1))
    assert store.refused == times and titles(store) == [TITLE] and not evaluator.errors


@MODES
def test_of_two_new_values_in_one_window_the_one_that_was_recorded_is_not_raised_twice(mode):
    """alice signs in from BR and from JP in one window, and the record of BR is refused
    once. JP was recorded: it stays known. BR is raised by the next evaluation."""
    happened = events((130, "JP"))
    rule, store = first_seen(), Refuses(FIRST_SEEN, title=TITLE)
    evaluator = evaluator_for(rule, store, mode, happened)
    evaluator.tick(T0 + 300)
    assert store.refused == 1 and FIRST_SEEN in evaluator.errors
    assert titles(store) == ["alice signed in from JP"]
    assert "alice / JP" in known(evaluator, rule) and "alice / BR" not in known(evaluator, rule)
    for offset in (600, 900, 1200):
        evaluator.tick(T0 + offset)
    assert titles(store) == [TITLE, "alice signed in from JP"] and not evaluator.errors


def test_a_value_that_was_recorded_stays_known_when_a_later_window_fails():
    """The search of the next window fails before anything is judged. What the window
    before it found and recorded is not taken back: it is not raised a second time."""
    rule, store = first_seen(), DetectionStore()
    run, failed = engine_that_does_not_answer_once(which=4)
    evaluator = evaluator_for(rule, store, run_query=run)
    evaluator.tick(T0 + 300)
    assert titles(store) == [TITLE] and not failed
    evaluator.tick(T0 + 600)
    assert failed and FIRST_SEEN in evaluator.errors
    assert "alice / BR" in known(evaluator, rule)
    for offset in (900, 1200):
        evaluator.tick(T0 + offset)
    assert titles(store) == [TITLE] and not evaluator.errors


def test_a_value_with_too_little_history_stays_remembered_and_raises_nothing():
    """bob has no history: his first country is learned, not raised. That was decided
    for good, also when the window is evaluated again because alice's record failed."""
    happened = events() + [login(120, "BR", "first", user="bob")]
    rule, store = first_seen(), RefusesOnce()
    evaluator = evaluator_for(rule, store, happened=happened)
    evaluator.tick(T0 + 300)
    assert store.refused == 1 and "bob / BR" in known(evaluator, rule)
    assert "alice / BR" not in known(evaluator, rule)
    for offset in (600, 900):
        evaluator.tick(T0 + offset)
    assert titles(store) == [TITLE] and not evaluator.errors


def test_a_restart_after_the_alert_was_recorded_does_not_raise_it_again(tmp_path):
    path = str(tmp_path / "detect.db")
    rule, store = first_seen(), DetectionStore()
    state = DetectState(path)
    evaluator_for(rule, store, state=state).tick(T0 + 300)
    assert titles(store) == [TITLE]
    state.close()
    state = DetectState(path)
    try:
        after = evaluator_for(rule, store, state=state)
        after.tick(T0 + 600)
        after.tick(T0 + 900)
        assert titles(store) == [TITLE] and "alice / BR" in known(after, rule)
    finally:
        state.close()


def test_a_state_file_that_cannot_be_read_fails_the_rule_and_not_the_tick(tmp_path):
    """The memory of a rule is read from the state file when the rule is first judged.
    While that read fails the evaluation fails as any other does: the rule says so and
    the tick goes on. Taking back what a failed window found must not read the file
    again, or its failure would end the tick for every rule."""
    state = DetectState(str(tmp_path / "detect.db"))
    real, failed = state.seen, []

    def seen(rule_id):
        if len(failed) < 2:
            failed.append(rule_id)
            raise sqlite3.OperationalError("database is locked")
        return real(rule_id)

    state.seen = seen
    try:
        rule, store = first_seen(), DetectionStore()
        evaluator = evaluator_for(rule, store, state=state)
        for number in (1, 2):
            evaluator.tick(T0 + 300 * number)
            assert failed == [FIRST_SEEN] * number and FIRST_SEEN in evaluator.errors
            assert store.all_alerts() == []
        evaluator.tick(T0 + 900)
        assert titles(store) == [TITLE] and FIRST_SEEN not in evaluator.errors
    finally:
        state.close()


# --------------------------------------------------------------------------- other state


def key_and_reads():
    """alice makes a key and reads three objects: the two member rules of the
    correlation rule fire, and then the correlation rule."""
    return [key_event(60, actor="alice", _id="k1")] + [
        read_event(120 + 10 * number, actor="alice", key="k%d" % number, _id="r%d" % number)
        for number in range(3)]


KINDS = {
    # The dedup period: a group that fired is not raised again for an hour.
    "an ordinary rule with a dedup period": (lambda: [plain(dedup="1h")], events, PLAIN),
    # What a correlation rule has seen of its member rules so far.
    "a correlation rule": (lambda: [spec_rule(sinks=[]), bulk_rule(status="active"),
                                    correlation_rule(status="active")], key_and_reads,
                           "aws.correlation.new-key-then-data-access"),
    "a first-seen rule": (lambda: [first_seen()], events, FIRST_SEEN),
}


def run_of(kind, store, tmp_path, run_query=None, restart=False):
    """Twenty minutes of the rules of `kind`, one tick a minute. With `restart` the
    process ends after the first tick that left an error, and a new one goes on from
    the state file. Returns the alerts as `(rule id, title)`."""
    make, happened, _ = KINDS[kind]
    path = str(tmp_path / ("state-%d.db" % len(list(tmp_path.iterdir()))))   # its own
    state = DetectState(path)
    options = {} if run_query is None else {"run_query": run_query}
    evaluator = Evaluator(make(), store, engine_with(happened()), mode="scheduled",
                          state=state, **options)
    try:
        for minute in range(1, 21):
            evaluator.tick(T0 + 60 * minute)
            if restart and any(not name.startswith("_") for name in evaluator.errors):
                restart = False
                state.close()
                state = DetectState(path)
                evaluator = Evaluator(make(), store, engine_with(happened()), mode="scheduled",
                                      state=state, **options)
        assert not [name for name in evaluator.errors if not name.startswith("_")]
    finally:
        state.close()
    return sorted((alert["rule_id"], alert["title"]) for alert in store.all_alerts())


@pytest.mark.parametrize("restart", [False, True], ids=["goes on", "restarts"])
@pytest.mark.parametrize("kind", sorted(KINDS))
def test_a_refused_record_leaves_the_same_alerts_as_a_run_without_a_fault(
        kind, restart, tmp_path):
    rule_id = KINDS[kind][2]
    whole = run_of(kind, DetectionStore(), tmp_path)
    assert [name for name, _ in whole].count(rule_id) == 1
    store = Refuses(rule_id)
    assert run_of(kind, store, tmp_path, restart=restart) == whole and store.refused == 1


@pytest.mark.parametrize("restart", [False, True], ids=["goes on", "restarts"])
@pytest.mark.parametrize("which", [1, 2, 3])     # each is followed by a later search
@pytest.mark.parametrize("kind", sorted(KINDS))
def test_a_search_that_fails_once_leaves_the_same_alerts_as_a_run_without_a_fault(
        kind, which, restart, tmp_path):
    whole = run_of(kind, DetectionStore(), tmp_path)
    run, failed = engine_that_does_not_answer_once(which=which)
    assert run_of(kind, DetectionStore(), tmp_path, run_query=run, restart=restart) == whole
    assert failed == [which]
