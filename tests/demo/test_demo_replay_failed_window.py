"""The demo replay names every evaluation that failed, wherever in the period it is.

The replay runs the rules over the seeded period once. It looked for an error of a rule
only after the rule's last evaluation, and the evaluator forgets the error of a window
as soon as a later window works. So a window in the middle that could not be evaluated,
or whose detection the store did not take, left no trace: the alert was missing, the
rule was listed as run, and `errors` was empty.

Now `errors` names the rule with how many of its evaluations failed, the windows and
the error, for the three ways a rule is replayed: at ingest (stream), over its held
events (scheduled) and from the detections of other rules (correlation). What the other
windows raised is kept, and the rule is not in `runs`.
"""

import pytest

from trailgrep.demo.replay import Replay
from trailgrep.detect import DetectionStore, backtesting
from trailgrep.detect.alerting import iso
from trailgrep.detect.rules import validate_rule

T0 = 1797760800.0           # 2026-12-20T10:00:00Z
HOUR = 3600
END = T0 + 12 * HOUR
AWAY = "the metadata store did not answer"
ACTORS = ("alice", "bob", "carol")
KEY = {"id": "test.key-made", "name": "Key made", "severity": "high", "status": "active",
       "query": "_type=aws:cloudtrail eventName=CreateAccessKey", "window": "5m",
       "every": "1m", "group_by": ["userIdentity.arn"], "dedup": "1h"}
TRAIL = dict(KEY, id="test.trail-deleted", name="Trail deleted",
             query="_type=aws:cloudtrail eventName=DeleteTrail")
BOTH = {"id": "test.key-and-trail", "type": "correlation", "name": "Key and trail",
        "severity": "critical", "status": "active", "entity": "userIdentity.arn",
        "within": "30m", "all_of": [KEY["id"], TRAIL["id"]]}
# The `fields` stage keeps this rule out of the stream path: it is evaluated over the
# events held for it, with the backtest replay.
READS = {"id": "test.many-reads", "name": "Many reads", "severity": "medium",
         "status": "active", "window": "10m", "every": "10m", "dedup": "10m",
         "group_by": ["userIdentity.arn"],
         "query": "_type=aws:cloudtrail eventName=GetObject | stats count() as n "
                  "by userIdentity.arn | where n >= 3 | fields userIdentity.arn, n"}
ALL = (KEY["id"], TRAIL["id"], BOTH["id"], READS["id"])


def began(actor):
    """When the events of `actor` begin: one, five and nine hours into the period."""
    return T0 + (1 + 4 * ACTORS.index(actor)) * HOUR


def correlated(actor):
    """The end of the window in which the key and the trail of `actor` are both seen."""
    return began(actor) + 180


def event(moment, name, actor):
    return {"_time": iso(moment), "_type": "aws:cloudtrail", "eventName": name,
            "userIdentity": {"arn": "arn:aws:iam::111122223333:user/%s" % actor}}


def actor_of(detection):
    return str((detection.get("group") or {}).get("userIdentity.arn")).rsplit("/", 1)[-1]


class Store(DetectionStore):
    """A detection store in memory in which chosen calls fail: `fails` holds
    `(method, rule id, actor)`."""

    def __init__(self, *fails):
        DetectionStore.__init__(self)
        self.fails = set(fails)
        self.failed = []
        self.asked = {}

    def _call(self, method, rule_id, actor):
        if (method, rule_id, actor) in self.fails:
            self.failed.append((method, rule_id, actor))
            raise OSError(AWAY)

    def add_detection(self, detection):
        self._call("add_detection", detection["rule_id"], actor_of(detection))
        return DetectionStore.add_detection(self, detection)

    def open_alert(self, detection):
        self._call("open_alert", detection["rule_id"], actor_of(detection))
        return DetectionStore.open_alert(self, detection)

    def fired_times(self, rule_id, dedup_key, *args, **options):
        # A rule asks once for each of its groups, in the order of their windows.
        asked = self.asked.setdefault(rule_id, [])
        if dedup_key not in asked:
            asked.append(dedup_key)
        self._call("fired_times", rule_id, ACTORS[asked.index(dedup_key) % len(ACTORS)])
        return DetectionStore.fired_times(self, rule_id, dedup_key, *args, **options)


def replayed(store, actors=ACTORS, docs=(KEY, TRAIL, BOTH, READS), on_detection=None):
    """The outcome of a replay in which each of `actors` makes a key, deletes a trail a
    minute later and reads four objects: one alert of every rule for each of them."""
    replay = Replay([validate_rule(dict(doc)) for doc in docs], store, T0, END,
                    on_detection=on_detection)
    for actor in actors:
        start = began(actor)
        replay.observe(event(start + 60, "CreateAccessKey", actor), "main")
        replay.observe(event(start + 120, "DeleteTrail", actor), "main")
        for number in range(4):
            replay.observe(event(start + 200 + number, "GetObject", actor), "main")
    return replay.finish()


def alerted(outcome, rule_id):
    return sorted(actor_of(alert) for alert in outcome["alerts"] if alert["rule_id"] == rule_id)


def named(text, count, of, ends):
    """`text` says that `count` of `of` evaluations failed and names the windows (the
    first three) and the error."""
    assert "%d of %d evaluations failed" % (count, of) in text
    assert all(iso(end) in text for end in ends[:3])
    assert ("and %d more" % (count - 3) in text) is (count > 3)
    assert "OSError: " + AWAY in text


# --------------------------------------------------------------------------- nothing fails


def test_a_replay_in_which_nothing_fails_has_no_error():
    outcome = replayed(Store())
    assert outcome["errors"] == {} and sorted(outcome["runs"]) == sorted(ALL)
    for rule_id in ALL:
        assert alerted(outcome, rule_id) == list(ACTORS)
    assert outcome["runs"][BOTH["id"]] == {"mode": "correlation", "time": END, "detections": 3}


def test_a_replay_without_events_has_no_error_and_no_detection():
    outcome = replayed(Store(), actors=())
    assert outcome["errors"] == {} and outcome["detections"] == [] and outcome["alerts"] == []
    assert sorted(outcome["runs"]) == sorted(ALL)


# --------------------------------------------------------------------------- correlation


def test_a_correlation_window_that_fails_in_the_middle_is_named():
    """It was: no error, the rule listed as run with two detections, bob's alert gone."""
    store = Store(("add_detection", BOTH["id"], "bob"))
    outcome = replayed(store)
    assert store.failed == [("add_detection", BOTH["id"], "bob")]
    assert alerted(outcome, BOTH["id"]) == ["alice", "carol"]
    assert sorted(outcome["errors"]) == [BOTH["id"]]
    named(outcome["errors"][BOTH["id"]], 1, 6, [correlated("bob")])
    # The rule is not listed as run; the rules that were evaluated whole are.
    assert sorted(outcome["runs"]) == sorted(set(ALL) - {BOTH["id"]})
    assert outcome["fired"][BOTH["id"]] == 2


@pytest.mark.parametrize("gone", [
    pytest.param(("alice",), id="the first"),
    pytest.param(("carol",), id="the last"),
    pytest.param(("alice", "carol"), id="the first and the last"),
    pytest.param(("alice", "bob"), id="two in a row"),
    pytest.param(ACTORS, id="every one"),
])
def test_wherever_a_correlation_window_fails_it_is_named(gone):
    store = Store(*[("add_detection", BOTH["id"], actor) for actor in gone])
    outcome = replayed(store)
    assert alerted(outcome, BOTH["id"]) == sorted(set(ACTORS) - set(gone))
    assert sorted(outcome["errors"]) == [BOTH["id"]] and BOTH["id"] not in outcome["runs"]
    named(outcome["errors"][BOTH["id"]], len(gone), 6, [correlated(actor) for actor in gone])


@pytest.mark.parametrize("method", ["fired_times", "open_alert"])
def test_a_read_or_an_alert_that_fails_in_the_middle_is_named_as_well(method):
    """Not only the record of the detection: the read of when the group fired before,
    and the opening of its alert."""
    store = Store((method, BOTH["id"], "bob"))
    outcome = replayed(store)
    assert store.failed == [(method, BOTH["id"], "bob")]
    assert alerted(outcome, BOTH["id"]) == ["alice", "carol"]
    assert sorted(outcome["errors"]) == [BOTH["id"]] and BOTH["id"] not in outcome["runs"]
    named(outcome["errors"][BOTH["id"]], 1, 6, [correlated("bob")])


def test_a_correlation_detection_that_is_not_written_to_the_index_is_said():
    """`on_detection` writes each detection to the detections index. The replay read
    what failed there for the rules it evaluates at ingest only."""
    written = []

    def write(detection):
        if detection["rule_id"] == BOTH["id"] and actor_of(detection) == "bob":
            raise OSError("the detections index did not take it")
        written.append((detection["rule_id"], actor_of(detection)))

    outcome = replayed(Store(), on_detection=write)
    assert (BOTH["id"], "bob") not in written and (BOTH["id"], "carol") in written
    assert outcome["errors"] == {
        "_on_detection": "OSError: the detections index did not take it"}
    assert alerted(outcome, BOTH["id"]) == list(ACTORS)


def test_members_that_do_not_belong_together_are_no_error():
    """Each principal did one of the two things: nothing to correlate, nothing failed."""
    replay = Replay([validate_rule(dict(doc)) for doc in (KEY, TRAIL, BOTH)], Store(), T0, END)
    replay.observe(event(began("alice") + 60, "CreateAccessKey", "alice"), "main")
    replay.observe(event(began("bob") + 60, "DeleteTrail", "bob"), "main")
    outcome = replay.finish()
    assert outcome["errors"] == {} and alerted(outcome, BOTH["id"]) == []
    assert outcome["runs"][BOTH["id"]]["detections"] == 0


# --------------------------------------------------------------------------- stream


def test_windows_of_a_rule_evaluated_at_ingest_that_fail_in_the_middle_are_named():
    """The five windows that hold bob's key. It was: no error, the rule listed as run."""
    store = Store(("add_detection", KEY["id"], "bob"))
    outcome = replayed(store)
    ends = [began("bob") + 60 * number for number in range(2, 7)]
    assert len(store.failed) == 5 and alerted(outcome, KEY["id"]) == ["alice", "carol"]
    assert sorted(outcome["errors"]) == [KEY["id"]] and KEY["id"] not in outcome["runs"]
    named(outcome["errors"][KEY["id"]], 5, 16, ends)
    # The other rule at ingest was evaluated whole.
    assert alerted(outcome, TRAIL["id"]) == list(ACTORS) and TRAIL["id"] in outcome["runs"]


def test_the_last_window_of_a_rule_evaluated_at_ingest_failing_is_named_too():
    store = Store(("add_detection", KEY["id"], "carol"))
    outcome = replayed(store)
    assert alerted(outcome, KEY["id"]) == ["alice", "bob"]
    assert sorted(outcome["errors"]) == [KEY["id"]] and KEY["id"] not in outcome["runs"]
    named(outcome["errors"][KEY["id"]], 5, 16,
          [began("carol") + 60 * number for number in range(2, 7)])


# --------------------------------------------------------------------------- scheduled


@pytest.mark.parametrize("gone", [
    pytest.param(("bob",), id="the middle"),
    pytest.param(("alice",), id="the first"),
    pytest.param(("carol",), id="the last"),
    pytest.param(("alice", "carol"), id="the first and the last"),
])
def test_a_window_of_a_rule_over_its_held_events_that_fails_is_named(monkeypatch, gone):
    """The backtest behind it goes on after an evaluation that failed and lists it; the
    replay took its report as a whole one."""
    real, ends = backtesting.run_stages, [began(actor) + 600 for actor in gone]

    def stages(events, wanted, lookups, moment):
        if moment in ends:
            raise OSError(AWAY)
        return real(events, wanted, lookups, moment)

    monkeypatch.setattr(backtesting, "run_stages", stages)
    outcome = replayed(Store())
    assert alerted(outcome, READS["id"]) == sorted(set(ACTORS) - set(gone))
    assert sorted(outcome["errors"]) == [READS["id"]] and READS["id"] not in outcome["runs"]
    # Of the three evaluations that hold events: the backtest makes no other.
    named(outcome["errors"][READS["id"]], len(gone), 3, ends)
    assert sorted(outcome["runs"]) == sorted(set(ALL) - {READS["id"]})


def test_a_rule_over_its_held_events_that_can_never_be_evaluated_is_an_error(monkeypatch):
    def stages(events, wanted, lookups, moment):
        raise OSError(AWAY)

    monkeypatch.setattr(backtesting, "run_stages", stages)
    outcome = replayed(Store())
    assert sorted(outcome["errors"]) == [READS["id"]] and READS["id"] not in outcome["runs"]
    assert "OSError: " + AWAY in outcome["errors"][READS["id"]]
    assert alerted(outcome, READS["id"]) == []


# --------------------------------------------------------------------------- made up for


def test_a_window_that_is_evaluated_again_and_works_is_not_listed():
    """The evaluator tries a window that failed again at the next evaluation time when
    that is the very next one. What worked then is no failure."""
    from trailgrep.demo.replay import _Kept
    rule = validate_rule(dict(BOTH))

    class Once(DetectionStore):
        refuse = 1

        def list_detections(self, *args, **options):
            if self.refuse:
                self.refuse -= 1
                raise OSError(AWAY)
            return DetectionStore.list_detections(self, *args, **options)

    evaluator = _Kept([rule], Once(), None)
    evaluator.tick(T0 + 60)
    assert evaluator.failed == {BOTH["id"]: {int(T0 + 60): "OSError: " + AWAY}}
    evaluator.tick(T0 + 120)
    assert evaluator.failed == {BOTH["id"]: {}} and BOTH["id"] not in evaluator.errors
    assert evaluator.windows[BOTH["id"]] == {int(T0 + 60), int(T0 + 120)}
