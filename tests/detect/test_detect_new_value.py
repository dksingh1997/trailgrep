"""`type: new_value`: an alert the first time a value is seen, in its three shapes (new at
all, new for a key, a new combination), live from the stream and from scheduled queries,
with learning, the baseline, a bounded seen-set that survives a restart, and a backtest
that reads the history with one aggregation."""

import os
import random
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import T0, engine_with, stamp  # noqa: E402

from trailgrep.detect import DetectionStore, Evaluator  # noqa: E402
from trailgrep.detect import newvalue  # noqa: E402
from trailgrep.detect.alerting import epoch, iso  # noqa: E402
from trailgrep.detect.backtesting import backtest  # noqa: E402
from trailgrep.detect.exceptions import ExceptionSet  # noqa: E402
from trailgrep.detect.rules import rule_problems, validate_rule  # noqa: E402
from trailgrep.detect.state import DetectState  # noqa: E402
from trailgrep.detect.testing import run_rule_test  # noqa: E402
from trailgrep.detect.views import rule_kind, rule_yaml  # noqa: E402
from trailgrep.query import format_query  # noqa: E402

DAY = 86400
RULE = "test.sign-in-from-a-new-country"


def rule(**changes):
    doc = {"id": RULE, "name": "Sign-in from a new country", "severity": "medium",
           "type": "new_value", "query": "_type=okta:system action=login",
           "fields": ["country"], "scope": ["user"], "baseline": "30d", "learning": "7d",
           "window": "10m", "every": "5m",
           "alert": {"title": "{{ group.user }} signed in from {{ new_value }}",
                     "fields": [{"label": "Seen before", "value": "{{ known_before }}"},
                                {"label": "Known", "value": "{{ known_count }}"}]}}
    doc.update(changes)
    for key in [key for key, value in doc.items() if value is None]:
        del doc[key]
    return validate_rule(doc)


_ids = [0]


def login(offset, user, country, **more):
    _ids[0] += 1
    event = {"_time": stamp(offset), "_type": "okta:system", "_id": "e%d" % _ids[0],
             "action": "login", "user": user, "country": country}
    event.update(more)
    return event


def history():
    """alice signed in from DE and FR for twenty days; bob appeared two days ago."""
    events = []
    for day in range(20, 0, -1):
        events.append(login(-day * DAY, "alice", "DE"))
        events.append(login(-day * DAY + 60, "alice", "FR" if day % 2 else "DE"))
    events.append(login(-2 * DAY, "bob", "US"))
    return events


def live(rules, events, ticks, mode=None, **options):
    store = options.pop("store", None) or DetectionStore()
    evaluator = Evaluator(rules, store, engine_with(events), mode=mode, **options)
    if mode is None:
        for event in events:
            if epoch(event["_time"]) >= T0:
                evaluator.observe(event, "test")
    out = []
    for offset in ticks:
        out.extend(evaluator.tick(T0 + offset))
    assert not evaluator.errors, evaluator.errors
    return out, evaluator


def titles(detections):
    return sorted(detection["title"] for detection in detections)


MODES = pytest.mark.parametrize("mode", [None, "scheduled"], ids=["stream", "scheduled"])


# --------------------------------------------------------------------------- the rule


def test_the_rule_is_its_query_grouped_by_scope_and_fields():
    made = rule()
    assert made.is_new_value and made.type == "new_value"
    assert made.group_by == ("user", "country") and made.scope == ("user",)
    assert (made.baseline, made.learning) == (30 * DAY, 7 * DAY)
    assert format_query(made.parsed) == (
        "_type=okta:system action=login | stats count() as events, min(_time) as first_seen, "
        "max(_time) as last_seen by user, country")
    assert rule_kind(made) == "new_value"
    # It is written back as it was given, and reads the same again.
    doc = made.to_dict()
    assert doc["type"] == "new_value" and doc["query"] == "_type=okta:system action=login"
    assert (doc["fields"], doc["scope"]) == (["country"], ["user"])
    assert (doc["baseline"], doc["learning"]) == ("30d", "7d")
    again = validate_rule(doc)
    assert again.group_by == made.group_by and again.name == made.name
    text = rule_yaml(made)
    assert text.index("query:") < text.index("fields:") < text.index("scope:") \
        < text.index("baseline:") < text.index("window:")
    # Defaults: 30 days of baseline, 7 of learning, new at all.
    plain = rule(scope=None, baseline=None, learning=None)
    assert (plain.baseline, plain.learning, plain.scope) == (30 * DAY, 7 * DAY, ())
    assert rule(learning=0).learning == 0


@pytest.mark.parametrize("changes, field", [
    ({"fields": None}, "fields"),
    ({"fields": []}, "fields"),
    ({"scope": ["country"]}, "scope"),
    ({"query": "_type=okta:system | stats count() by user"}, "query"),
    ({"learning": "40d"}, "learning"),
    ({"baseline": "5m"}, "baseline"),
    ({"baseline": "400d"}, "baseline"),
    ({"fields": ["a", "b", "c", "d"]}, "fields"),
    ({"fields": ["_time"]}, "fields"),
    ({"group_by": ["user"]}, "group_by"),
])
def test_what_the_checker_refuses(changes, field):
    doc = rule().to_dict()
    doc.pop("group_by", None)
    doc.update(changes)
    for key in [key for key, value in doc.items() if value is None]:
        del doc[key]
    found, problems, _ = rule_problems(doc)
    assert found is None and any(item[0] == field for item in problems), problems


def test_the_keys_belong_to_a_new_value_rule_only():
    doc = {"id": "t.plain", "name": "plain", "severity": "low", "query": "_type=okta:system",
           "scope": ["user"], "baseline": "30d"}
    found, problems, _ = rule_problems(doc)
    assert found is None
    assert sorted(item[0] for item in problems) == ["baseline", "scope"]
    found, problems, _ = rule_problems({
        "id": "t.corr", "name": "c", "severity": "low", "type": "correlation",
        "entity": "user", "within": "1h", "all_of": ["a.b", "c.d"], "fields": ["user"]})
    assert found is None and [item[0] for item in problems] == ["fields"]


def test_the_type_may_be_left_out_and_is_stored():
    """A rule is kept with `type: new_value`. A rule that was stored without it, as
    earlier versions did, is the same rule: `fields` says what it is."""
    from trailgrep.detect.rules import storage_doc
    made = rule()
    stored = storage_doc(made, updated_by="alice")
    assert stored["type"] == "new_value" and stored["fields"] == ["country"]
    assert stored["updated_by"] == "alice" and "group_by" not in stored
    again = validate_rule(stored)
    assert again.is_new_value and again.to_dict() == made.to_dict()
    earlier = dict((key, value) for key, value in stored.items() if key != "type")
    assert validate_rule(earlier).is_new_value
    assert validate_rule(earlier).to_dict() == made.to_dict()
    assert storage_doc(validate_rule(earlier), updated_by="alice") == stored
    assert validate_rule(dict(stored, type="query")).is_new_value


# --------------------------------------------------------------------------- the three shapes


@MODES
def test_new_for_a_key(mode):
    events = history() + [
        login(100, "alice", "BR"),          # new for alice, who has twenty days of history
        login(110, "alice", "DE"),          # known
        login(120, "bob", "CN"),            # bob has two days of history: still learning
        login(130, "carol", "US"),          # carol's first sign-in is not a new country
        login(700, "alice", "BR"),          # seen by now
    ]
    out, evaluator = live([rule()], events, [300, 600, 900, 1200], mode)
    assert titles(out) == ["alice signed in from BR"]
    found = out[0]
    assert found["group"] == {"user": "alice", "country": "BR"}
    assert found["window_end"] == iso(T0 + 300) and found["count"] == 1
    assert sorted(found["fields"][0]["value"].split(", ")) == ["DE", "FR"]
    assert found["fields"][1] == {"label": "Known", "value": "2"}
    assert [sample["country"] for sample in found["samples"]] == ["BR"]
    assert found["mode"] == ("stream" if mode is None else "scheduled")
    status = evaluator.seen.status(rule())
    assert status["entries"] == 6 and status["seeded"] and status["complete"]
    assert status["since"] == iso(T0 - 20 * DAY) and status["notes"] == []


@MODES
def test_new_at_all(mode):
    made = rule(fields=["user"], scope=None,
                alert={"title": "First sign-in by {{ new_value }}"})
    events = history() + [login(100, "alice", "BR"), login(130, "carol", "US")]
    out, _ = live([made], events, [300, 600], mode)
    assert titles(out) == ["First sign-in by carol"]
    assert out[0]["group"] == {"user": "carol"}
    # With no history at all there is nothing to compare with: nothing is raised.
    out, _ = live([made], [login(100, "alice", "BR")], [300], mode)
    assert out == []
    # `learning: 0` asks for the alert all the same.
    out, _ = live([rule(fields=["user"], scope=None, learning=0)],
                  [login(100, "alice", "BR")], [300], mode)
    assert [item["group"] for item in out] == [{"user": "alice"}]


@MODES
def test_a_new_combination(mode):
    made = rule(fields=["user", "country"], scope=None,
                alert={"title": "New pair {{ new_value }}"})
    events = history() + [login(100, "alice", "DE"), login(110, "bob", "DE"),
                          login(120, "carol", "FR")]
    out, _ = live([made], events, [300], mode)
    # alice/DE is known; bob and DE are both known, the pair is not.
    assert titles(out) == ["New pair bob / DE", "New pair carol / FR"]


@MODES
def test_events_without_one_of_the_fields_are_not_judged(mode):
    events = history() + [login(100, "alice", None), login(110, None, "BR")]
    out, _ = live([rule()], events, [300], mode)
    assert out == []


# --------------------------------------------------------------------------- learning, baseline


def test_learning_is_counted_for_each_key():
    events = [login(-9 * DAY, "alice", "DE"), login(-3 * DAY, "bob", "US"),
              login(100, "alice", "BR"), login(110, "bob", "CN")]
    out, _ = live([rule()], events, [300], "scheduled")
    assert titles(out) == ["alice signed in from BR"]
    # bob's new country five days later, when he has a week of history, is an alert.
    events.append(login(5 * DAY + 100, "bob", "JP"))
    out, _ = live([rule()], events, [300, 5 * DAY + 300], "scheduled")
    assert titles(out) == ["alice signed in from BR", "bob signed in from JP"]
    assert out[1]["fields"][0]["value"] == "CN, US"          # newest first


def test_a_value_not_seen_for_the_baseline_is_new_again():
    made = rule(baseline="10d", learning="2d")
    events = [login(-9 * DAY, "alice", "DE"), login(-12 * DAY, "alice", "BR"),
              login(-DAY, "alice", "DE"), login(100, "alice", "BR")]
    out, _ = live([made], events, [300], "scheduled")
    assert titles(out) == ["alice signed in from BR"]
    # In memory too: seen once, not again for eleven days, then new.
    seen = newvalue.SeenSet()
    row = {"user": "alice", "country": "DE", "first_seen": iso(T0), "last_seen": iso(T0)}
    other = dict(row, country="FR")
    seen.seed(made, [dict(row, first_seen=iso(T0 - 5 * DAY))], True)
    assert seen.judge(made, [other], T0) != []
    assert seen.judge(made, [dict(other, first_seen=iso(T0 + DAY))], T0 + DAY) == []
    late = dict(other, first_seen=iso(T0 + 12 * DAY), last_seen=iso(T0 + 12 * DAY))
    for day in (5, 11):                 # DE goes on being seen; FR is not
        assert seen.judge(made, [dict(row, first_seen=iso(T0 + day * DAY))], T0 + day * DAY) == []
    assert [item["new_value"] for item in seen.judge(made, [late], T0 + 12 * DAY)] == ["FR"]


def test_the_seen_set_is_bounded_and_says_when_it_is_full():
    made = rule(fields=["user"], scope=None, learning=0)
    seen = newvalue.SeenSet(cap=20)
    rows = [{"user": "u%02d" % n, "first_seen": iso(T0 + n), "last_seen": iso(T0 + n)}
            for n in range(30)]
    assert len(seen.judge(made, rows, T0 + 60)) == 30
    status = seen.status(made)
    assert status["entries"] <= 20 and status["full"] and status["evicted"] >= 10
    assert "more than 20 combinations" in status["notes"][0]
    # The ones not seen for the longest went: the first looks new again, the last does not.
    assert seen.judge(made, [dict(rows[0])], T0 + 120) != []
    assert seen.judge(made, [dict(rows[29])], T0 + 120) == []


def test_a_history_that_cannot_be_listed_in_full_keeps_the_rule_quiet_while_it_learns():
    made = rule()
    seen = newvalue.SeenSet()
    old = {"user": "alice", "country": "DE", "first_seen": iso(T0 - 20 * DAY),
           "last_seen": iso(T0 - DAY)}
    seen.seed(made, [old], False, T0)
    new = {"user": "alice", "country": "BR", "first_seen": iso(T0 + 60), "last_seen": iso(T0 + 60)}
    assert seen.judge(made, [new], T0 + 300) == []
    status = seen.status(made)
    assert status["complete"] is False and status["quiet_until"] == iso(T0 + 7 * DAY)
    assert "holds more combinations than could be listed" in status["notes"][0]
    later = dict(new, country="JP", first_seen=iso(T0 + 8 * DAY), last_seen=iso(T0 + 8 * DAY))
    assert [row["new_value"] for row in seen.judge(made, [later], T0 + 8 * DAY + 300)] == ["JP"]


# --------------------------------------------------------------------------- kept over a restart


class Counting(object):
    """An engine that counts the searches it is asked for."""

    def __init__(self, engine):
        self._engine = engine
        self.searches = 0

    def search(self, *args, **options):
        self.searches += 1
        return self._engine.search(*args, **options)

    def __getattr__(self, name):
        return getattr(self._engine, name)


def test_what_was_seen_is_kept_in_the_state_file_and_a_gap_is_read_once(tmp_path):
    path = str(tmp_path / "detect.db")
    events = history() + [login(100, "alice", "BR")]
    state = DetectState(path)
    first = Evaluator([rule()], DetectionStore(), engine_with(events), mode="scheduled",
                      state=state)
    assert titles(first.tick(T0 + 300)) == ["alice signed in from BR"]
    head, rows = state.seen(RULE)
    assert head["seeded"] and head["covered_to"] == T0 + 300 and len(rows) == 4
    assert sorted(tuple(row[4]) for row in rows) == [("alice", "BR"), ("alice", "DE"),
                                                     ("alice", "FR"), ("bob", "US")]
    state.close()
    # A day later, after a restart. While it was down alice signed in from JP: that is
    # history now, read with one aggregation over the gap, and not an alert. Her
    # sign-in from BR is known from before the restart.
    events += [login(DAY // 2, "alice", "JP"), login(DAY + 100, "alice", "BR"),
               login(DAY + 110, "alice", "JP"), login(DAY + 120, "alice", "MX")]
    state = DetectState(path)
    engine = Counting(engine_with(events))
    second = Evaluator([rule()], DetectionStore(), engine, mode="scheduled", state=state)
    assert second.seen.gap(rule(), T0 + DAY + 300) == (T0 + 300, T0 + DAY + 300 - 600)
    out = second.tick(T0 + DAY + 300)
    assert titles(out) == ["alice signed in from MX"] and not second.errors
    assert sorted(out[0]["fields"][0]["value"].split(", ")) == ["BR", "DE", "FR", "JP"]
    before = engine.searches
    assert second.tick(T0 + DAY + 600) == [] and second.seen.gap(rule(), T0 + DAY + 900) is None
    used = engine.searches - before
    assert second.tick(T0 + DAY + 900) == [] and engine.searches - before == 2 * used, \
        "an evaluation with no gap costs the rule's own query and nothing else"
    state.close()


def test_the_seen_set_starts_again_when_the_rule_asks_something_else(tmp_path):
    state = DetectState(str(tmp_path / "detect.db"))
    events = history() + [login(100, "alice", "BR")]
    evaluator = Evaluator([rule()], DetectionStore(), engine_with(events), mode="scheduled",
                          state=state)
    evaluator.tick(T0 + 300)
    assert len(state.seen(RULE)[1]) == 4
    # Another filter: what was seen under the old one says nothing about it.
    changed = rule(query="_type=okta:system action=login country=DE")
    assert newvalue.definition_of(changed) != newvalue.definition_of(rule())
    evaluator.set_rules([changed])
    evaluator.tick(T0 + 600)
    assert sorted(tuple(row[4]) for row in state.seen(RULE)[1]) == [("alice", "DE")]
    # `learning` alone changes nothing that was seen.
    assert newvalue.definition_of(rule(learning="1d")) == newvalue.definition_of(rule())
    # A deleted rule leaves nothing behind.
    evaluator.forget(RULE)
    assert state.seen(RULE) == (None, [])
    state.close()


# --------------------------------------------------------------------------- past data


def test_a_backtest_reads_the_history_with_one_aggregation():
    events = history() + [login(100, "alice", "BR"), login(110, "alice", "DE"),
                          login(120, "bob", "CN"), login(130, "carol", "US"),
                          login(700, "alice", "BR")]
    asked = []

    def run(query, low, high, limit):
        from trailgrep.query import execute
        asked.append((format_query(query), low, high, limit))
        return execute(query, engine_with(events), low, high, limit=limit)

    report = backtest(rule(), None, T0, T0 + 1200, run=run)
    assert report["mode"] == "new_value" and report["alerts"] == 1 and not report["partial"]
    assert report["new_value"] == {
        "partial": False, "combinations": 6, "candidates": 3, "still_learning": 2,
        "history_from": iso(T0 - 30 * DAY), "indexes": ["test"], "baseline": "30d",
        "learning": "7d"}
    assert report["evaluations"] == 3 and report["queries"] == 2 and report["events_read"] is None
    # One aggregation over the baseline and the range; then the sample events of the alert.
    assert asked[0] == (format_query(rule().parsed), int(T0 - 30 * DAY), int(T0 + 1200),
                        newvalue.SEED_ROWS)
    assert asked[1][0] == "_type=okta:system action=login user=\"alice\" country=\"BR\"" \
        and asked[1][1:] == (int(T0 - 300), int(T0 + 300), 5)
    found = report["detections"][0]
    assert found["title"] == "alice signed in from BR" and found["window_end"] == iso(T0 + 300)
    assert [sample["country"] for sample in found["samples"]] == ["BR"]
    assert found["provenance"]["indexes"] == ["test"]
    assert report["groups"] == [{"group": {"user": "alice", "country": "BR"}, "alerts": 1,
                                 "suppressed": 0}]
    assert "6 combination(s) of user, country" in report["warnings"][0]
    assert backtest(rule(), engine_with(history()), T0, T0 + 1200)["alerts"] == 0


@pytest.mark.parametrize("seed", [1, 2, 3])
@pytest.mark.parametrize("shape", ["per key", "at all", "combination"])
def test_a_backtest_raises_what_the_live_rule_raises(seed, shape):
    """Random sign-ins over twenty days of history and two days of range: evaluating
    every window as they come and one aggregation afterwards give the same alerts."""
    rng = random.Random(seed)
    users = ["u%d" % n for n in range(12)]
    places = ["DE", "FR", "US", "BR", "JP", "IN", "MX", "CN"]
    events = []
    for user in users:
        began = rng.randint(-20 * DAY, DAY)
        home = rng.sample(places, 2)
        for _ in range(rng.randint(3, 25)):
            where = rng.choice(home) if rng.random() < 0.85 else rng.choice(places)
            events.append(login(rng.randint(began, 2 * DAY - 1), user, where))
    made = {"per key": rule(), "at all": rule(fields=["country"], scope=None, learning="1d"),
            "combination": rule(fields=["user", "country"], scope=None, learning="3d")}[shape]
    ticks = list(range(300, 2 * DAY + 1, 300))
    out, _ = live([made], events, ticks, "scheduled")
    report = backtest(made, engine_with(events), T0, T0 + 2 * DAY, max_returned=10000)
    assert report["mode"] == "new_value" and not report["partial"]
    assert sorted((item["window_end"], sorted(item["group"].items())) for item in out) == \
        sorted((item["window_end"], sorted(item["group"].items()))
               for item in report["detections"])
    assert report["alerts"] == len(out) and report["suppressed"] == 0
    if shape == "per key":
        assert out, "the data holds new countries for users with a week of history"
        by_group = dict((tuple(sorted(item["group"].items())), item) for item in out)
        for item in report["detections"]:
            same = by_group[tuple(sorted(item["group"].items()))]
            assert sorted(item["fields"][0]["value"].split(", ")) == \
                sorted(same["fields"][0]["value"].split(", "))


def test_a_history_with_more_groups_than_one_aggregation_lists_is_read_in_pieces():
    made = rule()
    calls = []

    class Result(object):
        def __init__(self, rows, partial):
            self._rows, self.meta = rows, {"partial": partial, "indexes": ["prod"]}

        def records(self):
            return list(self._rows)

    def run(query, low, high, limit):
        calls.append((low, high))
        day = int((low - T0) // DAY)
        rows = [{"user": "alice", "country": "C%d" % day, "events": 2,
                 "first_seen": iso(low + 10), "last_seen": iso(high - 10)},
                {"user": "alice", "country": "DE", "events": 1,
                 "first_seen": iso(low + 20), "last_seen": iso(low + 20)}]
        return Result(rows, partial=high - low > DAY)

    rows, complete, indexes = newvalue.history(run, made, T0, T0 + 4 * DAY)
    assert complete and indexes == ("prod",)
    assert sorted(calls) == sorted([(T0, T0 + 4 * DAY), (T0, T0 + 2 * DAY),
                                    (T0 + 2 * DAY, T0 + 4 * DAY)]
                                   + [(T0 + n * DAY, T0 + (n + 1) * DAY) for n in range(4)])
    found = dict(((row["user"], row["country"]), row) for row in rows)
    assert sorted(found) == [("alice", "C0"), ("alice", "C1"), ("alice", "C2"),
                             ("alice", "C3"), ("alice", "DE")]
    assert found[("alice", "DE")]["events"] == 4
    assert found[("alice", "DE")]["first_seen"] == T0 + 20
    assert found[("alice", "DE")]["last_seen"] == T0 + 3 * DAY + 20
    # With no aggregations left to split with, it says that the list is not whole.
    del calls[:]
    rows, complete, _ = newvalue.history(run, made, T0, T0 + 4 * DAY, budget=2)
    assert not complete and len(calls) == 1


def test_an_exception_takes_a_value_out_live_and_in_a_backtest():
    events = history() + [login(100, "alice", "BR"), login(110, "alice", "JP")]
    exceptions = ExceptionSet([{"id": "x1", "rule_id": RULE, "filter": "country=BR",
                                "reason": "the office in Brazil"}])
    assert not exceptions.errors
    for mode in (None, "scheduled"):
        out, _ = live([rule()], events, [300], mode, exceptions=exceptions)
        assert titles(out) == ["alice signed in from JP"], mode
    report = backtest(rule(), engine_with(events), T0, T0 + 600, exceptions=exceptions)
    assert [item["title"] for item in report["detections"]] == ["alice signed in from JP"]
    assert report["new_value"]["combinations"] == 4       # BR was never counted


def test_a_staging_rule_records_what_it_finds_and_opens_no_alert():
    events = history() + [login(100, "alice", "BR")]
    store = DetectionStore()
    out, _ = live([rule(status="staging")], events, [300], "scheduled", store=store)
    assert titles(out) == ["alice signed in from BR"] and out[0]["status"] == "staging"
    assert "alert_id" not in out[0] and store.list_alerts()[0] == []


# --------------------------------------------------------------------------- rule tests


def test_a_rule_test_gives_the_history_and_the_window():
    test = {"name": "new country", "now": stamp(600),
            "events": history() + [login(100, "alice", "BR"), login(120, "bob", "CN")],
            "expect": {"alerts": 1, "groups": ["alice|BR"]}}
    made = rule(tests=[test])
    result = run_rule_test(made, made.tests[0])
    assert result.passed, result.message
    quiet = dict(test, events=history() + [login(100, "alice", "DE")], expect={"alerts": 0})
    assert run_rule_test(made, quiet).passed
    wrong = run_rule_test(made, dict(test, expect={"alerts": 2}))
    assert not wrong.passed and wrong.message == "expected 2 alert(s), got 1"


# --------------------------------------------------------------------------- through the routes


READ = ["alerts:read", "alerts:write"]


@pytest.fixture
def served(tmp_path):
    """The rule is stored through the API. alice's history and her new country are in
    the index `prod`."""
    import json

    from test_detect_hunt import scoped
    from test_detect_routes import Env
    env = Env(tmp_path)
    scoped(env)
    for role in ({"name": "no-country", "permissions": READ, "indexes": ["*"],
                  "masked_fields": ["country"]},
                 {"name": "lab-only", "permissions": READ, "indexes": ["lab"]},
                 {"name": "everything", "permissions": READ, "indexes": ["*"]}):
        env.app.store.create("roles", dict(role))
    env.made = env.ok("POST", "/v1/rules", rule().to_dict(), status=201)
    env.app.engine.create_index("prod")
    env.app.engine.add("prod", history() + [login(100, "alice", "BR"), login(120, "bob", "CN")])
    env.clock.time = T0 + 300
    env.service.tick(T0 + 300)
    env.service.drain()
    env.json = json
    return env


def test_the_rule_is_stored_versioned_and_shown_as_a_first_seen_rule(served):
    made = served.made
    assert made["type"] == "new_value" and made["fields"] == ["country"]
    assert (made["scope"], made["baseline"], made["learning"]) == (["user"], "30d", "7d")
    assert made["group_by"] == ["user", "country"] and made["mode"] == "stream"
    assert served.app.store.get("rules", RULE).body["type"] == "new_value"
    shown = served.ok("GET", "/v1/rules/" + RULE)
    assert shown["type"] == "new_value" and "type: new_value" in shown["yaml"]
    assert shown["seen"]["entries"] == 5 and shown["seen"]["seeded"] and not shown["seen"]["full"]
    assert shown["seen"]["covered_to"] == iso(T0 + 300)
    listed = [item for item in served.ok("GET", "/v1/rules")["items"] if item["id"] == RULE]
    assert listed[0]["type"] == "new_value"
    # A change is a new version; the page sends the document back as it got it.
    changed = dict((key, shown[key]) for key in ("id", "name", "severity", "type", "query",
                                                 "fields", "scope", "baseline", "window",
                                                 "every", "alert"))
    served.ok("PUT", "/v1/rules/" + RULE, dict(changed, learning="3d"))
    versions = served.ok("GET", "/v1/rules/%s/versions" % RULE)["items"]
    assert [item["version"] for item in versions] == [2, 1]
    assert served.ok("GET", "/v1/rules/" + RULE)["learning"] == "3d"
    health = [row for row in served.service.rule_health() if row["rule_id"] == RULE]
    assert health[0]["seen"]["entries"] == 5 and health[0]["seen"]["notes"] == []
    # What is refused says which key.
    error = served.refused("POST", "/v1/rules", dict(changed, id="t.other", scope=["country"]),
                           status=400)
    assert error["field"] == "scope"


def test_the_rule_list_finds_first_seen_rules_however_they_were_stored(served):
    """`?type=new_value` is the filter. It reads what the rule is, not the stored key, so
    a rule that an earlier version stored without `type` is found too."""
    earlier = dict(served.app.store.get("rules", RULE).body, id="t.stored-without-type",
                   name="Stored by an earlier version")
    del earlier["type"]
    served.app.store.create("rules", earlier, id=earlier["id"])
    served.ok("POST", "/v1/rules", {
        "id": "t.event", "name": "Any login", "severity": "low", "status": "staging",
        "query": "_type=okta:system action=login", "window": "10m", "every": "5m"}, status=201)
    served.service.rules_changed()
    assert "type" not in served.app.store.get("rules", "t.stored-without-type").body

    def ids(query):
        page = served.ok("GET", "/v1/rules" + query)
        assert page["total"] == len(page["items"])
        return sorted(item["id"] for item in page["items"])

    assert ids("?type=new_value") == sorted([RULE, "t.stored-without-type"])
    assert ids("?type=event") == ["t.event"]
    assert ids("?type=threshold") == ids("?type=correlation") == []
    assert ids("?type=new_value,event") == ids("")
    assert all(item["type"] == "new_value"
               for item in served.ok("GET", "/v1/rules?type=new_value")["items"])


def test_the_alert_says_what_is_new_and_what_was_known(served):
    alerts = served.ok("GET", "/v1/alerts")["items"]
    assert [item["title"] for item in alerts] == ["alice signed in from BR"]
    page = served.ok("GET", "/v1/alerts/" + alerts[0]["id"])
    assert page["group"] == {"user": "alice", "country": "BR"}
    fields = dict((item["label"], item["value"]) for item in page["fields"])
    assert sorted(fields["Seen before"].split(", ")) == ["DE", "FR"] and fields["Known"] == "2"
    assert [event["country"] for event in page["sample_events"]] == ["BR"]


def test_a_reader_who_may_not_see_the_field_is_not_told_what_was_known(served):
    stored = served.app.store.list_all("alerts")[0].body
    assert stored["provenance"]["indexes"] == ["prod"]
    assert stored["provenance"]["title"] == ["country", "user"]
    assert stored["provenance"]["fields"] == [["country", "user"], ["country", "user"]]
    listed = served.ok("GET", "/v1/alerts", role="no-country")["items"]
    assert len(listed) == 1 and listed[0]["title"] == "Sign-in from a new country"
    page = served.ok("GET", "/v1/alerts/" + listed[0]["id"], role="no-country")
    text = served.json.dumps(page)
    assert page["fields"] == [] and page["group"] == {"user": "alice"}, "who is not hidden"
    for country in ("BR", "DE", "FR"):
        assert '"%s"' % country not in text and "from %s" % country not in text, country
    assert "country" not in page["sample_events"][0]
    assert {"title", "fields", "group"} <= set(page["redacted"])
    # From another index: not there at all.
    assert served.ok("GET", "/v1/alerts", role="lab-only")["items"] == []
    assert len(served.ok("GET", "/v1/alerts", role="everything")["items"]) == 1


def test_one_rule_and_a_check_of_all_rules_over_past_data(served):
    body = {"start": stamp(-DAY), "end": stamp(600)}
    one = served.ok("POST", "/v1/rules/%s/backtest" % RULE, body)
    assert one["mode"] == "new_value" and one["alerts"] == 1 and one["queries"] == 2
    assert one["new_value"]["candidates"] == 2 and one["new_value"]["still_learning"] == 1
    assert one["detections"][0]["title"] == "alice signed in from BR"
    found = served.ok("POST", "/v1/rules/backtest", body)
    row = [item for item in found["rules"] if item["rule_id"] == RULE][0]
    assert found["state"] == "done" and row["mode"] == "new_value" and row["would_raise"] == 1
    assert row["queries"] == 2


def arrive(env, *events):
    """Events as ingest delivers them: indexed in `prod` and shown to the stream rules."""
    env.app.engine.add("prod", list(events))
    seen = env.service.observer("prod")
    for event in events:
        seen(event)


def test_tuning_applies_and_does_not_make_the_rule_forget(served):
    """A severity override and a maintenance window work as for any rule, and neither
    changes what the rule has seen: the override is not part of what the rule asks."""
    before = served.ok("GET", "/v1/rules/" + RULE)["seen"]
    assert before["entries"] >= 4 and before["seeded"] is True
    put = served.ok("PUT", "/v1/rules/%s/overrides" % RULE, {"severity": "critical"})
    assert put["effective_severity"] == "critical"
    arrive(served, login(400, "alice", "JP"))
    served.clock.time = T0 + 600
    served.service.tick(T0 + 600)
    served.service.drain()
    alerts = dict((item["title"], item) for item in served.ok("GET", "/v1/alerts")["items"])
    assert sorted(alerts) == ["alice signed in from BR", "alice signed in from JP"]
    assert alerts["alice signed in from JP"]["severity"] == "critical"
    assert alerts["alice signed in from BR"]["severity"] == "medium"
    page = served.ok("GET", "/v1/alerts/" + alerts["alice signed in from JP"]["id"])
    fields = dict((item["label"], item["value"]) for item in page["fields"])
    assert sorted(fields["Seen before"].split(", ")) == ["BR", "DE", "FR"]
    after = served.ok("GET", "/v1/rules/" + RULE)["seen"]
    assert after["entries"] == before["entries"] + 1 and after["since"] == before["since"]
    # Inside a maintenance window the new value raises no alert, and is still remembered.
    served.ok("POST", "/v1/rules/%s/maintenance-windows" % RULE,
              {"start": stamp(600), "end": stamp(3600), "reason": "migration"}, status=201)
    arrive(served, login(700, "alice", "KR"))
    served.clock.time = T0 + 900
    served.service.tick(T0 + 900)
    served.service.drain()
    assert len(served.ok("GET", "/v1/alerts")["items"]) == 2
    assert served.ok("GET", "/v1/rules/" + RULE)["seen"]["entries"] == after["entries"] + 1


def test_history_that_arrives_after_the_rule_covered_its_time_is_not_read(served):
    """A limit the documentation states: the rule reads a stretch of the past once. An
    old event that is indexed later does not become history, so its key is still new."""
    arrive(served, login(-10 * DAY, "carol", "DE"), login(400, "carol", "JP"),
           login(410, "alice", "JP"))
    served.clock.time = T0 + 600
    served.service.tick(T0 + 600)
    served.service.drain()
    assert sorted(item["title"] for item in served.ok("GET", "/v1/alerts")["items"]) \
        == ["alice signed in from BR", "alice signed in from JP"]
