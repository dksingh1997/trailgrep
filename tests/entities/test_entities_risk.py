"""The entity risk score: a sum of lines made from the alerts a caller may see.

The formula is in `trailgrep.entities.risk` and in docs/site/triage/entities.md. These tests
hold it to its word: every line, that the lines add up to the score, that an alert the
caller may not see gives nothing, that the setting changes the weights, and that the
list orders and filters by it."""

import random

import pytest

from trailgrep.api import Router
from trailgrep.api.routes import entities as routes
from trailgrep.api.testing import FakeApp, call
from trailgrep.auth import Principal
from trailgrep.entities import risk
from trailgrep.entities import service as entity_service
from trailgrep.entities.risk import Config, Fact, score
from trailgrep.store.errors import ValidationError

NOW = 1797854400.0   # 2026-12-21T12:00:00Z
DAY = 86400
WINDOW = {"start": "2026-12-14T12:00:00Z", "end": "2026-12-21T12:00:00Z", "days": 7}


def stamp(epoch):
    from trailgrep.store.records import timestamp
    return timestamp(epoch)


def fact(number, rule="r1", severity="critical", state="open", tactics=(), at=None):
    return Fact("alr_%03d" % number, rule, "Rule %s" % rule, severity, state, tuple(tactics),
                stamp(NOW - 3600 - number if at is None else at))


def points(found):
    return [(line["what"], line.get("rule_id"), line["points"]) for line in found["reasons"]]


# -- the formula --------------------------------------------------------------------------


def test_no_alert_and_no_watch_flag_is_no_risk():
    assert score([]) == {"score": 0, "level": "none", "reasons": [], "alerts": 0,
                         "window": None, "partial": False}


@pytest.mark.parametrize("severity, state, expected", [
    ("critical", "open", 40), ("high", "open", 20), ("medium", "open", 8), ("low", "open", 2),
    ("info", "open", 0),
    ("critical", "acknowledged", 20), ("high", "acknowledged", 10),
    ("medium", "acknowledged", 4), ("low", "acknowledged", 1),
    ("critical", "true_positive", 10), ("high", "true_positive", 5),
    ("medium", "true_positive", 2),
    ("low", "true_positive", 1),            # 0.5: a line is rounded to a whole number, halves up
    ("critical", "closed", 10),             # closed without a verdict: like a true positive
    ("critical", "false_positive", 0), ("critical", "benign", 0), ("critical", "duplicate", 0),
    ("unheard-of", "open", 0), ("", "open", 0),
])
def test_one_alert_is_worth_its_severity_times_its_state(severity, state, expected):
    found = score([fact(1, severity=severity, state=state)])
    assert found["score"] == expected and found["alerts"] == 1
    assert points(found) == [("rule", "r1", expected)]
    part = found["reasons"][0]["parts"][0]
    assert part["share"] == 1 and part["alert_id"] == "alr_001" and part["state"] == state
    assert part["weight"] * part["factor"] == part["value"]


@pytest.mark.parametrize("body, state", [
    ({}, "open"), ({"status": "open"}, "open"), ({"status": "acknowledged"}, "acknowledged"),
    ({"status": "closed"}, "closed"),
    ({"status": "closed", "resolution": "true_positive"}, "true_positive"),
    ({"status": "closed", "resolution": "false_positive"}, "false_positive"),
    ({"status": "closed", "resolution": "benign"}, "benign"),
    ({"status": "closed", "resolution": "duplicate"}, "duplicate"),
    # a verdict that dismisses the alert wins whatever the status says
    ({"status": "open", "resolution": "false_positive"}, "false_positive"),
    ({"status": "acknowledged", "resolution": "duplicate"}, "duplicate"),
    # a true positive that is still being worked on counts as what it is: open
    ({"status": "open", "resolution": "true_positive"}, "open"),
    ({"status": "acknowledged", "resolution": "true_positive"}, "acknowledged"),
    ({"status": None, "resolution": None}, "open"),
])
def test_the_state_of_an_alert(body, state):
    assert risk.state_of(body) == state
    assert state in risk.STATES


def test_repeats_of_one_rule_add_a_quarter_and_only_four_of_them():
    one = score([fact(1)])
    two = score([fact(1), fact(2)])
    five = score([fact(number) for number in range(5)])
    nine = score([fact(number) for number in range(9)])
    assert [one["score"], two["score"], five["score"], nine["score"]] == [40, 50, 80, 80]
    line = nine["reasons"][0]
    assert line["alerts"] == 9 and line["counted"] == 5 and len(line["parts"]) == 5
    assert [part["share"] for part in line["parts"]] == [1, 0.25, 0.25, 0.25, 0.25]
    assert [part["value"] for part in line["parts"]] == [40, 10, 10, 10, 10]
    assert line["text"] == ("9 alerts of rule Rule r1. The one worth most counts in full: "
                            "critical, open, 40 x 1 = 40. The next 4 count at 0.25 of their "
                            "worth: +40. 4 more add nothing.")
    assert two["reasons"][0]["text"].endswith("The next 1 counts at 0.25 of its worth: +10.")


def test_two_rules_say_more_than_two_alerts_of_one_rule():
    same = score([fact(1, "r1", "high"), fact(2, "r1", "high")])
    apart = score([fact(1, "r1", "high"), fact(2, "r2", "high")])
    assert same["score"] == 25 and apart["score"] == 40
    assert points(apart) == [("rule", "r1", 20), ("rule", "r2", 20)]


def test_the_alert_worth_most_leads_its_rule_whatever_the_order():
    # an acknowledged critical (20) leads; the open low (2) is the repeat: 20 + 0.5 = 20.5
    facts = [fact(1, severity="low", state="open"), fact(2, severity="critical",
                                                         state="acknowledged")]
    found = score(facts)
    assert found["score"] == 21          # halves round up
    assert [part["alert_id"] for part in found["reasons"][0]["parts"]] == ["alr_002", "alr_001"]
    assert score(list(reversed(facts))) == found
    # among alerts worth the same, the newest leads, then the id decides
    equal = [fact(3, at=NOW - 50), fact(1, at=NOW - 10), fact(2, at=NOW - 10)]
    order = [part["alert_id"] for part in score(equal)["reasons"][0]["parts"]]
    assert order == ["alr_001", "alr_002", "alr_003"]


def test_a_dismissed_alert_adds_nothing_but_is_still_shown():
    found = score([fact(1, "r1", "critical", "false_positive"), fact(2, "r2", "high")])
    assert found["score"] == 20 and found["alerts"] == 2
    assert points(found) == [("rule", "r2", 20), ("rule", "r1", 0)]


def test_tactics_add_ten_each_after_the_first_up_to_thirty():
    def with_tactics(*names):
        return score([fact(number, "r%d" % number, "low", tactics=[name])
                      for number, name in enumerate(names)])

    def bonus(found):
        return [line["points"] for line in found["reasons"] if line["what"] == "tactics"]

    assert bonus(with_tactics("persistence")) == []
    assert bonus(with_tactics("persistence", "persistence")) == []
    assert bonus(with_tactics("persistence", "discovery")) == [10]
    assert bonus(with_tactics("persistence", "discovery", "impact")) == [20]
    assert bonus(with_tactics("persistence", "discovery", "impact", "execution")) == [30]
    five = with_tactics("persistence", "discovery", "impact", "execution", "collection")
    assert bonus(five) == [30] and five["score"] == 5 * 2 + 30
    line = [line for line in five["reasons"] if line["what"] == "tactics"][0]
    # in the order of the matrix, whatever order the alerts came in
    assert line["tactics"] == ["execution", "persistence", "discovery", "collection", "impact"]
    # the tactic of an alert that is worth nothing is not counted
    dismissed = score([fact(1, "r1", "high", tactics=["persistence"]),
                       fact(2, "r2", "high", "false_positive", tactics=["impact"]),
                       fact(3, "r3", "info", tactics=["discovery"])])
    assert bonus(dismissed) == [] and dismissed["score"] == 20


def test_tactics_are_read_from_the_tags_of_an_alert():
    tags = ["attack.persistence", "attack.t1098", "attack.T1098.001", "attack.Initial-Access",
            "attack.privilege_escalation", "tactic:impact", "team.blue", "attack.nonsense", 7]
    assert risk.tactics_of({"tags": tags}) == ("initial-access", "persistence",
                                               "privilege-escalation", "impact")
    assert risk.tactics_of({}) == () and risk.tactics_of({"tags": "attack.impact"}) == ()


def test_the_tactic_names_are_the_ones_the_rules_use():
    try:
        from trailgrep.detect.rules import TACTICS
    except Exception as err:  # noqa: BLE001 - the detect package belongs to someone else
        pytest.skip("the detect package could not be read here: %s" % err)
    assert tuple(TACTICS) == risk.TACTICS


def test_the_watchlist_adds_ten_with_or_without_alerts():
    alone = score([], watched=True)
    assert alone["score"] == 10 and alone["level"] == "low"
    assert alone["reasons"] == [{"what": "watchlist", "points": 10,
                                 "text": "It is on the watchlist."}]
    assert score([fact(1, severity="high")], watched=True)["score"] == 30


def test_the_score_stops_at_100_and_the_lines_still_add_up():
    facts = [fact(number, "r%d" % number, "critical", tactics=[risk.TACTICS[number]])
             for number in range(4)]
    found = score(facts, watched=True)
    assert found["score"] == 100 and found["level"] == "critical"
    assert points(found)[-1] == ("cap", None, -100)        # 4 x 40 + 30 + 10 = 200
    assert found["reasons"][-1]["text"] == "The lines add up to 200; the score stops at 100."
    assert sum(line["points"] for line in found["reasons"]) == 100


def test_the_lines_add_up_to_the_score_for_any_mix_of_alerts():
    rng = random.Random(20261221)
    configs = [Config(), Config({"severity": {"critical": 33.3, "low": 0.7},
                                 "state": {"acknowledged": 0.35, "closed": 0.15},
                                 "repeat": {"factor": 0.1, "limit": 7},
                                 "watchlist": 7.5, "tactics": {"each": 2.5, "max": 9}})]
    for round_number in range(400):
        facts = [fact(number, "r%d" % rng.randrange(6), rng.choice(risk.SEVERITIES),
                      rng.choice(risk.STATES),
                      rng.sample(risk.TACTICS, rng.randrange(3)), at=NOW - rng.randrange(1000))
                 for number in range(rng.randrange(25))]
        watched = rng.random() < 0.3
        config = configs[round_number % 2]
        found = score(facts, watched, config)
        assert sum(line["points"] for line in found["reasons"]) == found["score"]
        assert 0 <= found["score"] <= 100 and isinstance(found["score"], int)
        assert all(isinstance(line["points"], int) and line["text"]
                   for line in found["reasons"])
        assert found["level"] == risk.level_of(found["score"])
        assert found["alerts"] == len(facts)
        shuffled = list(facts)
        rng.shuffle(shuffled)
        assert score(shuffled, watched, config) == found      # no hidden state, no order


def test_the_worked_example_of_the_documentation():
    """docs/site/triage/entities.md, "A worked example": the same alerts, the same lines."""
    def example(critical_state="open"):
        return score([
            fact(1, "okta-mfa-factor-change", "critical", critical_state, ["persistence"]),
            fact(2, "okta-password-guessing", "high", "open", ["credential-access"]),
            fact(3, "okta-password-guessing", "high", "acknowledged", ["credential-access"]),
            fact(4, "okta-password-guessing", "high", "acknowledged", ["credential-access"]),
            fact(5, "okta-sign-in-new-country", "medium", "false_positive", ["initial-access"]),
        ], watched=True)

    found = example()
    assert points(found) == [("rule", "okta-mfa-factor-change", 40),
                             ("rule", "okta-password-guessing", 25),
                             ("rule", "okta-sign-in-new-country", 0),
                             ("tactics", None, 10), ("watchlist", None, 10)]
    assert (found["score"], found["level"], found["alerts"]) == (85, "critical", 5)
    assert [part["value"] for part in found["reasons"][1]["parts"]] == [20, 2.5, 2.5]
    closed = example("true_positive")
    assert (closed["score"], closed["level"]) == (55, "high")
    dismissed = example("false_positive")
    assert (dismissed["score"], dismissed["level"]) == (35, "medium")
    assert [line["what"] for line in dismissed["reasons"]] == ["rule", "rule", "rule",
                                                               "watchlist"]


@pytest.mark.parametrize("number, level", [
    (0, "none"), (1, "low"), (24, "low"), (25, "medium"), (49, "medium"), (50, "high"),
    (74, "high"), (75, "critical"), (100, "critical")])
def test_levels_are_fixed_thresholds(number, level):
    assert risk.level_of(number) == level


# -- the setting --------------------------------------------------------------------------


def test_the_defaults_are_the_documented_weights():
    assert risk.DEFAULTS == {
        "window_days": 7,
        "severity": {"critical": 40, "high": 20, "medium": 8, "low": 2, "info": 0},
        "state": {"open": 1, "acknowledged": 0.5, "true_positive": 0.25, "closed": 0.25,
                  "false_positive": 0, "benign": 0, "duplicate": 0},
        "repeat": {"factor": 0.25, "limit": 4},
        "watchlist": 10,
        "tactics": {"each": 10, "max": 30}}
    assert risk.LEVELS == (("critical", 75), ("high", 50), ("medium", 25), ("low", 1))
    assert risk.problem(risk.DEFAULTS) is None and risk.problem({}) is None


def test_an_override_names_only_what_it_changes():
    config = Config({"severity": {"critical": 60}, "repeat": {"limit": 0}, "watchlist": 0})
    assert config.values["severity"] == {"critical": 60, "high": 20, "medium": 8, "low": 2,
                                         "info": 0}
    assert config.values["repeat"] == {"factor": 0.25, "limit": 0}
    assert config.values["state"] == risk.DEFAULTS["state"]
    found = score([fact(1), fact(2), fact(3, "r2", "high")], watched=True, config=config)
    assert points(found) == [("rule", "r1", 60), ("rule", "r2", 20)]      # no repeats, no bonus
    assert found["reasons"][0]["counted"] == 1 and found["reasons"][0]["alerts"] == 2


@pytest.mark.parametrize("value, field", [
    ([], ""), ("high", ""), (None, ""),
    ({"weights": {}}, "weights"),
    ({"window_days": 0}, "window_days"), ({"window_days": 91}, "window_days"),
    ({"window_days": 1.5}, "window_days"), ({"window_days": "7"}, "window_days"),
    ({"severity": 40}, "severity"), ({"severity": {"urgent": 5}}, "severity.urgent"),
    ({"severity": {"critical": 101}}, "severity.critical"),
    ({"severity": {"critical": -1}}, "severity.critical"),
    ({"severity": {"critical": True}}, "severity.critical"),
    ({"severity": {"critical": float("nan")}}, "severity.critical"),
    ({"state": {"open": 1.5}}, "state.open"), ({"state": {"snoozed": 0.5}}, "state.snoozed"),
    ({"repeat": {"factor": 2}}, "repeat.factor"), ({"repeat": {"limit": 2.5}}, "repeat.limit"),
    ({"repeat": {"limit": 51}}, "repeat.limit"), ({"repeat": {"every": 1}}, "repeat.every"),
    ({"watchlist": 101}, "watchlist"), ({"watchlist": None}, "watchlist"),
    ({"tactics": {"each": -1}}, "tactics.each"), ({"tactics": {"max": 1000}}, "tactics.max"),
])
def test_an_override_that_the_score_could_not_use_is_refused(value, field):
    found = risk.problem(value)
    assert found is not None and found[0] == field and found[1]
    if isinstance(value, dict):
        with pytest.raises(ValidationError) as refused:
            Config(value)
        assert refused.value.field == (field or None)
    # and the store refuses to keep it
    app = FakeApp(now=lambda: NOW)
    with pytest.raises(ValidationError) as refused:
        app.store.set_setting("entity_risk", value)
    assert refused.value.field == ("value.%s" % field if field else "value")
    assert app.store.get_setting("entity_risk") is None


def test_the_setting_is_read_from_the_store_and_other_settings_are_left_alone():
    app = FakeApp(now=lambda: NOW)
    assert risk.load(app.store).values == risk.DEFAULTS
    app.store.set_setting("something_else", {"severity": {"critical": 5000}})   # not ours
    app.store.set_setting("entity_risk", {"severity": {"high": 50}, "window_days": 30})
    config = risk.load(app.store)
    assert config.values["severity"]["high"] == 50 and config.window_days == 30
    assert config.values["severity"]["critical"] == 40
    assert score([fact(1, severity="high")], config=config)["score"] == 50
    app.store.set_setting("entity_risk", {})
    assert risk.load(app.store).values == risk.DEFAULTS


def test_a_stored_value_that_is_not_valid_is_not_half_applied():
    class Odd(object):
        @staticmethod
        def get_setting(name, default=None):
            return {"severity": {"critical": 90, "high": "a lot"}}
    assert risk.load(Odd()).values == risk.DEFAULTS

    class Broken(object):
        @staticmethod
        def get_setting(name, default=None):
            raise RuntimeError("no settings table")
    assert risk.load(Broken()).values == risk.DEFAULTS


# -- the pass over the alert store --------------------------------------------------------


def alert(app, address, rule="r1", severity="critical", status="open", at=None, **more):
    clock = app.store.clock
    if at is not None:
        app.store.clock = lambda: at
    try:
        body = {"rule_id": rule, "rule_name": "Rule %s" % rule, "title": "T", "status": status,
                "severity": severity, "group": {"ecs.source.ip": address}}
        body.update(more)
        return app.store.create("alerts", body)
    finally:
        app.store.clock = clock


def conn(number, source, destination="203.0.113.80", at=None):
    return {"_time": stamp(NOW - 60 - number if at is None else at), "_type": "zeek:conn",
            "_id": "c%06d" % number,
            "ecs": {"source": {"ip": source}, "destination": {"ip": destination}}}


def make(events=()):
    app = FakeApp(now=lambda: NOW)
    app.store.clock = lambda: NOW - 3600
    app.engine.add("main", list(events))
    app.services["entities"] = entity_service.create(app)
    return app


def run_for(app, seen=None):
    def run(text, start, end, limit, max_scan=None):
        if seen is not None:
            seen.append(text)
        return app.query(Principal.system(), text, start=start, end=end, limit=limit,
                         max_scan=max_scan)
    return run


def by_value(found):
    return {item["value"]: item for item in found["items"]}


def counting(app, monkeypatch):
    """How many times the alert store is listed from here on."""
    calls = []
    real = app.store.list

    def listing(kind, *args, **kwargs):
        if kind == "alerts":
            calls.append((args, kwargs))
        return real(kind, *args, **kwargs)
    monkeypatch.setattr(app.store, "list", listing)
    return calls


def test_the_window_is_the_last_seven_days_and_a_setting():
    app = make()
    alert(app, "192.0.2.1", at=NOW - 2 * DAY)
    alert(app, "192.0.2.1", "r2", "high", at=NOW - 10 * DAY)
    seen = risk.gather(app.store, NOW)
    assert seen.window() == WINDOW and seen.read == 1 and not seen.cut
    found = seen.of("ip", "192.0.2.1")
    assert found["score"] == 40 and found["alerts"] == 1 and found["window"] == WINDOW
    app.store.set_setting("entity_risk", {"window_days": 30})
    wide = risk.gather(app.store, NOW)
    assert wide.read == 2 and wide.of("ip", "192.0.2.1")["score"] == 60
    assert wide.window() == {"start": "2026-11-21T12:00:00Z", "end": "2026-12-21T12:00:00Z",
                             "days": 30}
    assert wide.week == {("ip", "192.0.2.1"): 1}          # alerts_7d stays seven days
    app.store.set_setting("entity_risk", {"window_days": 1})
    short = risk.gather(app.store, NOW)
    assert short.of("ip", "192.0.2.1")["score"] == 0 and short.week == {("ip", "192.0.2.1"): 1}


def test_a_pass_that_is_cut_short_says_so():
    app = make()
    for number in range(7):
        alert(app, "192.0.2.1", "r%d" % number, "low", at=NOW - 3600 - number)
    whole = risk.gather(app.store, NOW, limit=7)
    assert whole.read == 7 and not whole.cut and not whole.week_cut
    assert whole.of("ip", "192.0.2.1")["partial"] is False
    cut = risk.gather(app.store, NOW, limit=5)
    assert cut.read == 5 and cut.cut and cut.week_cut
    found = cut.of("ip", "192.0.2.1")
    assert found["partial"] is True and found["alerts"] == 5 and found["score"] == 10
    # alerts older than the risk window that were not read do not make the score partial
    app = make()
    app.store.set_setting("entity_risk", {"window_days": 1})
    for days in (5, 4, 3):
        alert(app, "192.0.2.9", at=NOW - days * DAY)
    for number in range(3):
        alert(app, "192.0.2.1", "r%d" % number, "low", at=NOW - 3600 + number)
    again = risk.gather(app.store, NOW, limit=4)
    assert again.read == 4 and not again.cut and again.week_cut
    assert again.of("ip", "192.0.2.1")["partial"] is False
    assert again.of("ip", "192.0.2.1")["alerts"] == 3 and again.of("ip", "192.0.2.9")["alerts"] == 0


def test_one_list_call_makes_one_pass_over_the_alert_store(monkeypatch):
    app = make([conn(number, "192.0.2.%d" % (number % 40 + 1)) for number in range(400)])
    for number in range(40):
        alert(app, "192.0.2.%d" % (number + 1), "r%d" % (number % 3), "high")
    calls = counting(app, monkeypatch)
    found = app.services["entities"].search(run_for(app), kind="ip", limit=100)
    assert len(found["items"]) == 41 and len(calls) == 1
    assert all(item["risk"]["score"] == 20 for item in found["items"]
               if item["value"] != "203.0.113.80")
    del calls[:]
    app.services["entities"].search(run_for(app), kind="ip", sort="risk", min_risk=5)
    assert len(calls) == 1
    del calls[:]
    without = app.services["entities"].search(run_for(app), kind="ip", with_alerts=False)
    assert calls == [] and all(item["risk"] is None for item in without["items"])


# -- the same score wherever the entity is shown ------------------------------------------


def story():
    """Three addresses with events and alerts, one with alerts and no event, one watched."""
    app = make([conn(number, "192.0.2.1") for number in range(30)]
               + [conn(100 + number, "192.0.2.2") for number in range(20)]
               + [conn(200 + number, "192.0.2.3") for number in range(10)]
               + [conn(300 + number, "192.0.2.4") for number in range(5)])
    alert(app, "192.0.2.2", "guessing", "critical", tags=["attack.credential-access"])
    alert(app, "192.0.2.2", "guessing", "critical", "acknowledged",
          tags=["attack.credential-access"])
    alert(app, "192.0.2.2", "factor-change", "high", tags=["attack.persistence", "attack.t1098"])
    alert(app, "192.0.2.3", "scan", "medium")
    alert(app, "192.0.2.3", "noise", "critical", "closed", resolution="false_positive")
    alert(app, "198.51.100.99", "beacon", "high")                  # no event in the range
    app.services["entities"].update("ip", "192.0.2.4", {"watched": True})
    return app


def test_the_list_the_page_and_the_watchlist_give_the_same_score():
    app = story()
    service = app.services["entities"]
    found = by_value(service.search(run_for(app), kind="ip"))
    assert [(value, item["risk"]["score"], item["risk"]["level"])
            for value, item in sorted(found.items())] == [
        ("192.0.2.1", 0, "none"), ("192.0.2.2", 75, "critical"), ("192.0.2.3", 8, "low"),
        ("192.0.2.4", 10, "low"), ("203.0.113.80", 0, "none")]
    loud = found["192.0.2.2"]["risk"]
    assert points(loud) == [("rule", "guessing", 45), ("rule", "factor-change", 20),
                            ("tactics", None, 10)]
    assert loud["alerts"] == 3 and loud["window"] == WINDOW and loud["partial"] is False
    for value in ("192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"):
        page = service.summary(run_for(app), "ip", value)
        assert page["risk"] == found[value]["risk"], value
        assert service.risk("ip", value, watched=bool(page["watched"])) == page["risk"]
    watched = service.watchlist("ip", with_alerts=True)
    assert [(item["value"], item["risk"]) for item in watched] == [
        ("192.0.2.4", found["192.0.2.4"]["risk"])]
    assert watched[0]["alerts_7d"] == 0
    assert service.watchlist("ip")[0]["risk"] is None       # not asked for: no alert is read


def test_the_watch_flag_counts_only_for_a_caller_who_may_know_it():
    app = story()
    service = app.services["entities"]
    listed = by_value(service.search(run_for(app), kind="ip", with_stored=False))
    assert listed["192.0.2.4"]["risk"]["score"] == 0 and listed["192.0.2.4"]["watched"] is False
    page = service.summary(run_for(app), "ip", "192.0.2.4", with_cases=False)
    assert page["watched"] is None and page["risk"]["score"] == 0
    assert "watchlist" not in str(page["risk"])
    without = service.summary(run_for(app), "ip", "192.0.2.2", with_alerts=False)
    assert without["risk"] is None and without["alerts"] is None


# -- sort and filter ----------------------------------------------------------------------


def test_sort_by_risk_lists_the_entities_that_can_score_and_no_others():
    app = story()
    seen = []
    found = app.services["entities"].search(run_for(app, seen), kind="ip", sort="risk")
    assert found["sort"] == "risk" and found["partial"] is False and found["min_risk"] == 0
    assert [(item["value"], item["risk"]["score"], item["events"]) for item in found["items"]] == [
        ("192.0.2.2", 75, 20), ("198.51.100.99", 20, 0), ("192.0.2.4", 10, 5),
        ("192.0.2.3", 8, 10)]
    assert found["total"] == 4
    # read by name: one query for each field of the kind, and no ranking of every value
    assert found["queries"]["run"] == 3 and len(seen) == 3
    assert all("192.0.2.2" in text and "198.51.100.99" in text for text in seen)
    quiet = found["items"][1]
    assert quiet["first_seen_at"] is None and quiet["sources"] == [] and quiet["alerts_7d"] == 1


def test_the_risk_order_reads_events_for_the_page_only():
    app = story()
    seen = []
    found = app.services["entities"].search(run_for(app, seen), kind="ip", sort="risk", limit=2)
    assert [item["value"] for item in found["items"]] == ["192.0.2.2", "198.51.100.99"]
    assert found["total"] == 4 and found["next"] is not None
    assert len(seen) == 3
    assert all("192.0.2.2" in text and "198.51.100.99" in text for text in seen)
    assert not any("192.0.2.3" in text or "192.0.2.4" in text for text in seen)
    del seen[:]
    rest = app.services["entities"].search(run_for(app, seen), kind="ip", sort="risk", limit=2,
                                           cursor=found["next"])
    assert [item["value"] for item in rest["items"]] == ["192.0.2.4", "192.0.2.3"]
    assert rest["total"] == 4 and rest["next"] is None
    assert not any("192.0.2.2" in text for text in seen)
    # more alerts break a tie of scores, before any event is read
    alert(app, "198.51.100.50", "beacon", "high")
    alert(app, "198.51.100.50", "noise", "low", "closed", resolution="benign")
    order = app.services["entities"].search(run_for(app), kind="ip", sort="risk")["items"]
    assert [(item["value"], item["risk"]["score"], item["risk"]["alerts"])
            for item in order][1:3] == [("198.51.100.50", 20, 2), ("198.51.100.99", 20, 1)]


def test_a_risk_filter_in_another_order_reads_a_bounded_number_of_entities(monkeypatch):
    from trailgrep.entities import manager
    app = story()
    monkeypatch.setattr(manager, "LIST_NAMED", 2)
    found = app.services["entities"].search(run_for(app), kind="ip", min_risk=1)
    assert [item["value"] for item in found["items"]] == ["192.0.2.2", "198.51.100.99"]
    assert found["partial"] is True
    assert found["capped"] == [{"what": "min_risk", "kind": None, "field": None, "limit": 2}]
    assert found["notes"] == ["More than 2 entities have a risk score of at least 1; the 2 "
                              "with the highest scores are listed. Raise min_risk or use "
                              "sort=risk to page through all of them."]
    by_risk = app.services["entities"].search(run_for(app), kind="ip", min_risk=1, sort="risk")
    assert by_risk["partial"] is False and by_risk["total"] == 4


def test_sort_by_risk_finds_an_entity_however_rare_it_is():
    events = [conn(number, "192.0.2.%d" % (number % 200 + 1), "203.0.113.%d" % (number % 250))
              for number in range(3000)]
    events.append(conn(5000, "198.51.100.200", at=NOW - 6 * DAY))
    app = make(events)
    app.services["entities"].list_workers = 1
    alert(app, "198.51.100.200", "beacon", "medium")
    by_events = app.services["entities"].search(run_for(app), kind="ip", limit=10)
    assert "198.51.100.200" not in by_value(by_events)
    found = app.services["entities"].search(run_for(app), kind="ip", sort="risk", limit=10)
    assert [(item["value"], item["events"], item["risk"]["score"]) for item in found["items"]] \
        == [("198.51.100.200", 1, 8)]


def test_min_risk_keeps_the_rows_at_or_above_it_in_any_order():
    app = story()
    service = app.services["entities"]

    def values(**asked):
        found = service.search(run_for(app), kind="ip", **asked)
        return [item["value"] for item in found["items"]], found
    assert values(sort="risk", min_risk=10)[0] == ["192.0.2.2", "198.51.100.99", "192.0.2.4"]
    assert values(sort="risk", min_risk=11)[0] == ["192.0.2.2", "198.51.100.99"]
    assert values(sort="risk", min_risk=75)[0] == ["192.0.2.2"]
    assert values(sort="risk", min_risk=76)[0] == []
    listed, found = values(min_risk=8)                       # by events, filtered by risk
    assert listed == ["192.0.2.2", "192.0.2.3", "192.0.2.4", "198.51.100.99"]
    assert found["sort"] == "events" and found["min_risk"] == 8 and found["total"] == 4
    listed, found = values(sort="alerts", min_risk=1)
    assert listed == ["192.0.2.2", "192.0.2.3", "198.51.100.99", "192.0.2.4"]
    assert len(values(min_risk=0)[0]) == 5 and len(values()[0]) == 5
    for wrong in (-1, 101, "high", 2.5, True):
        with pytest.raises(ValidationError) as refused:
            service.search(run_for(app), kind="ip", min_risk=wrong)
        assert refused.value.field == "min_risk"


def test_the_search_text_and_the_kind_narrow_the_risk_order_too():
    app = story()
    app.engine.add("main", [{"_time": stamp(NOW - 90), "_type": "okta:system", "_id": "u1",
                             "ecs": {"user": {"name": "mallory"}}}])
    app.store.create("alerts", {"rule_id": "r9", "title": "T", "severity": "high",
                                "group": {"ecs.user.name": "mallory"}})
    service = app.services["entities"]
    found = service.search(run_for(app), sort="risk", q="192.0.2")
    assert [item["value"] for item in found["items"]] == ["192.0.2.2", "192.0.2.4", "192.0.2.3"]
    found = service.search(run_for(app), sort="risk")
    # two entities at 20 with one alert each: by kind, then by value. Events do not decide.
    assert [(item["kind"], item["value"]) for item in found["items"]][:3] == [
        ("ip", "192.0.2.2"), ("ip", "198.51.100.99"), ("user", "mallory")]
    found = service.search(run_for(app), sort="risk", kind="user")
    assert [item["value"] for item in found["items"]] == ["mallory"]
    assert service.search(run_for(app), sort="risk", q="nobody")["items"] == []


def test_pages_in_risk_order_follow_one_another():
    app = make([conn(number, "192.0.2.%d" % (number % 12 + 1)) for number in range(120)])
    for number in range(12):
        for repeat in range(number % 4 + 1):
            alert(app, "192.0.2.%d" % (number + 1), "r%d" % repeat, "medium")
    service = app.services["entities"]
    whole = service.search(run_for(app), kind="ip", sort="risk", limit=100)
    assert whole["total"] == 12 and whole["next"] is None
    scores = [item["risk"]["score"] for item in whole["items"]]
    assert scores == sorted(scores, reverse=True) and len(set(scores)) == 4
    paged, cursor = [], None
    while True:
        page = service.search(run_for(app), kind="ip", sort="risk", limit=5, cursor=cursor)
        paged.extend(item["value"] for item in page["items"])
        cursor = page["next"]
        if cursor is None:
            break
    assert paged == [item["value"] for item in whole["items"]]
    by_events = service.search(run_for(app), kind="ip", limit=5)
    with pytest.raises(ValidationError):                    # a cursor is good for one order
        service.search(run_for(app), kind="ip", sort="risk", limit=5, cursor=by_events["next"])


def test_risk_needs_alerts_to_be_readable():
    app = story()
    with pytest.raises(ValidationError) as refused:
        app.services["entities"].search(run_for(app), sort="risk", with_alerts=False)
    assert refused.value.field == "sort"
    with pytest.raises(ValidationError) as refused:
        app.services["entities"].search(run_for(app), min_risk=5, with_alerts=False)
    assert refused.value.field == "min_risk"


# -- the routes ---------------------------------------------------------------------------


def routed():
    app = story()
    router = Router()
    routes.register(router)
    return app, router


def person(app, name, permissions, indexes=None):
    role = {"name": "role-" + name, "permissions": permissions}
    if indexes is not None:
        role["indexes"] = indexes
    app.store.create("roles", role)
    record = app.auth.create_user(name, roles=["role-" + name])
    return Principal("user", user_id=record.id, username=name)


def test_the_routes_carry_the_score_and_take_sort_and_min_risk():
    app, router = routed()
    body = call(app, router, "GET", "/v1/entities?kind=ip&sort=risk&min_risk=10").json_body()
    assert [item["value"] for item in body["items"]] == ["192.0.2.2", "198.51.100.99",
                                                         "192.0.2.4"]
    assert body["sort"] == "risk" and body["min_risk"] == 10
    row = body["items"][0]["risk"]
    assert set(row) == {"score", "level", "reasons", "alerts", "window", "partial"}
    assert set(row["reasons"][0]) == {"what", "points", "text", "rule_id", "rule_name",
                                      "alerts", "counted", "parts"}
    assert set(row["reasons"][0]["parts"][0]) == {"alert_id", "severity", "state", "weight",
                                                  "factor", "share", "value"}
    page = call(app, router, "GET", "/v1/entities/ip/192.0.2.2").json_body()
    assert page["risk"] == row
    watched = call(app, router, "GET", "/v1/entities?watched=true").json_body()
    assert [(item["value"], item["risk"]["score"]) for item in watched["items"]] == [
        ("192.0.2.4", 10)]
    listed = [entry for entry in app.audit_log if entry["action"] == "entity.list"]
    assert listed and listed[0]["detail"]["sort"] == "risk"
    assert listed[0]["detail"]["min_risk"] == 10
    for query in ("?min_risk=many", "?min_risk=-1", "?min_risk=1.5"):
        assert call(app, router, "GET", "/v1/entities" + query).status == 400, query
    assert call(app, router, "GET", "/v1/entities?min_risk=250").json_body()["min_risk"] == 100


def test_a_caller_without_alerts_read_gets_no_score_and_cannot_sort_by_it():
    app, router = routed()
    reader = person(app, "nat", ["entities:read", "cases:read"])
    body = call(app, router, "GET", "/v1/entities?kind=ip", principal=reader).json_body()
    assert body["items"] and all(item["risk"] is None and item["alerts_7d"] is None
                                 for item in body["items"])
    page = call(app, router, "GET", "/v1/entities/ip/192.0.2.2", principal=reader).json_body()
    assert page["risk"] is None and page["alerts"] is None
    watched = call(app, router, "GET", "/v1/entities?watched=true", principal=reader).json_body()
    assert watched["items"][0]["risk"] is None
    for query in ("?sort=risk", "?min_risk=1"):
        refused = call(app, router, "GET", "/v1/entities" + query, principal=reader)
        assert refused.status == 403, query
        assert "alerts:read" in str(refused.json_body()), query
    assert call(app, router, "GET", "/v1/entities?min_risk=0", principal=reader).status == 200
    # no cases:read: the alerts count, the watch flag does not
    analyst = person(app, "ana", ["entities:read", "alerts:read"], indexes=["*"])
    body = call(app, router, "GET", "/v1/entities?kind=ip&sort=risk", principal=analyst).json_body()
    assert [(item["value"], item["risk"]["score"]) for item in body["items"]] == [
        ("192.0.2.2", 75), ("198.51.100.99", 20), ("192.0.2.3", 8)]


# -- visibility ---------------------------------------------------------------------------


def test_an_alert_the_caller_may_not_see_gives_no_points(tmp_path):
    try:
        from trailgrep.engine.fake import FakeEngine
        from trailgrep.server.app import App
        app = App({"data_dir": str(tmp_path)}, engine=FakeEngine(), clock=lambda: NOW, env={},
                  log=lambda message: None)
        app.store.create("indexes", {"name": "main"})
        app.store.create("indexes", {"name": "secret"})
    except Exception as err:  # noqa: BLE001 - the server package belongs to someone else
        pytest.skip("the server app could not be built here: %s" % err)
    if "entities" not in app.services:
        pytest.skip("the server app runs without the entities service")
    app.engine.add("main", [dict(conn(number, "198.51.100.7"), _index="main")
                            for number in range(4)])
    hidden_ids, seen_ids = [], []
    for index, rule, severity, count, ids in (("secret", "hidden-rule", "critical", 3, hidden_ids),
                                              ("main", "seen-rule", "high", 2, seen_ids)):
        event = {"_time": stamp(NOW - 500), "_index": index, "_type": "t",
                 "ecs": {"source": {"ip": "198.51.100.7"}}}
        for number in range(count):
            ids.append(app.store.create("alerts", {
                "rule_id": rule, "rule_name": "Name of %s" % rule,
                "title": "%s %d" % (index, number), "severity": severity,
                "time": stamp(NOW - 400), "group": {"ecs.source.ip": "198.51.100.7"},
                "tags": ["attack.impact" if index == "secret" else "attack.discovery"],
                "indexes": [index], "events": [event], "samples": [event],
                "provenance": {"indexes": [index], "group": ["ecs.source.ip"]}}).id)
    app.store.create("roles", {"name": "main-only", "indexes": ["main"],
                               "permissions": ["entities:read", "alerts:read", "cases:read"]})
    root = app.auth.create_user("root4", roles=["admin"])
    admin = Principal("user", user_id=root.id, username="root4")
    lee = app.auth.create_user("lee", roles=["main-only"])
    limited = Principal("user", user_id=lee.id, username="lee")

    def row(who, query="?kind=ip&sort=risk"):
        response = call(app, app.router, "GET", "/v1/entities" + query, principal=who)
        assert response.status == 200, response.json_body()
        return by_value(response.json_body())["198.51.100.7"]["risk"]

    def page(who):
        response = call(app, app.router, "GET", "/v1/entities/ip/198.51.100.7", principal=who)
        assert response.status == 200, response.json_body()
        return response.json_body()["risk"]

    full = row(admin)
    # 40 + 2 x 10, 20 + 5, and two tactics
    assert points(full) == [("rule", "hidden-rule", 60), ("rule", "seen-rule", 25),
                            ("tactics", None, 10)]
    assert full["score"] == 95 and full["alerts"] == 5
    mine = row(limited)
    assert points(mine) == [("rule", "seen-rule", 25)] and mine["score"] == 25
    assert mine["alerts"] == 2 and mine["level"] == "medium"
    text = str(mine)
    assert "hidden-rule" not in text and "impact" not in text
    assert not any(alert_id in text for alert_id in hidden_ids)
    assert all(alert_id in text for alert_id in seen_ids)
    # the same number on the page, in the default order and under a filter, for each caller
    assert page(limited) == mine and page(admin) == full
    assert row(limited, "?kind=ip") == mine and row(admin, "?kind=ip&min_risk=90") == full
    filtered = call(app, app.router, "GET", "/v1/entities?kind=ip&min_risk=26",
                    principal=limited).json_body()
    assert filtered["items"] == []          # 95 for the admin, 25 for this caller


def test_a_role_with_masks_gets_the_risk_order_from_the_events_it_may_read(tmp_path):
    """Nothing is aggregated for a role that masks fields; the risk order still comes
    from the alerts it may see, and the figures of a row from the events that were read."""
    import sys
    import os
    sys.path.insert(0, os.path.dirname(__file__))
    try:
        from test_entities_list import listed, person as member, scoped
        from test_entities_sources import SOURCES, ingested
    except ImportError as err:
        pytest.skip("the list fixtures could not be read here: %s" % err)
    app, router = scoped(tmp_path / "app")
    events = []
    for _, kind, _ in SOURCES:
        made = ingested(tmp_path, kind)
        app.engine.add("main", made)
        events.extend(event for event in made
                      if ((event.get("ecs") or {}).get("source") or {}).get("ip") == "192.0.2.10")
    assert events, "the fixtures hold no event from 192.0.2.10"
    sample = dict(events[0], _index="main")
    app.store.create("alerts", {
        "rule_id": "r1", "rule_name": "Seen", "title": "Seen", "severity": "high",
        "time": stamp(NOW - 400), "group": {"ecs.source.ip": "192.0.2.10"},
        "indexes": ["main"], "samples": [sample],
        "provenance": {"indexes": ["main"], "group": ["ecs.source.ip"],
                       "samples": {"stored": True}}})
    for name, masks in (("no-agent", ["ecs.user_agent"]), ("plain", [])):
        app.store.create("roles", {"name": name, "indexes": ["*"], "masked_fields": masks,
                                   "permissions": ["entities:read", "alerts:read"]})
    plain = listed(app, router, member(app, "pat", "plain"), "?kind=ip&sort=risk")
    rows = [(item["value"], item["risk"]["score"], item["events"]) for item in plain["items"]]
    # the alert names every address of its sample event: the client and the resolver
    assert rows and rows[0][0] == "192.0.2.10" and all(row[1] == 20 for row in rows)
    assert all(row[2] > 0 for row in rows) and plain["sampled_events"] == 0
    masked = listed(app, router, member(app, "max", "no-agent"), "?kind=ip&sort=risk")
    assert [(item["value"], item["risk"]["score"], item["events"])
            for item in masked["items"]] == rows
    assert masked["sampled_events"] > 0 and masked["total"] == plain["total"] == len(rows)
    assert masked["items"][0]["risk"] == plain["items"][0]["risk"]
