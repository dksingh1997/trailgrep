"""The health page counts, for the rules, only the alerts the caller may see.

The rules part of system health says how many alerts a rule raised, when it last fired,
whether it is noisy and whether it never fired. The health service makes one reading for
every caller, and that reading counts every alert. So a caller who reads one index was
told on `GET /v1/health/rules` that a rule fired three times where their alert list
showed one alert, and `GET /v1/health`, its history and `GET /v1/status` said how many
rules never fired or are noisy over alerts they may not see.

Now the part in full and the status answer are made for such a caller from the alerts
they may see, and where the part is shown in brief its words leave those counts out.
The whole server answers here (every route module, every service), through `App.handle`.
"""

import pytest
from scope_world import MARK, RULE, T0, add_role, raise_alerts, sign_in, whole_app
from server_testlib import ADMIN, Client, Clock

from trailgrep.health import checks

READ = ["health:read", "alerts:read", "alerts:write", "query:run", "indexes:read",
        "rules:read"]
#: With the permissions of the built-in indexes as well: nothing is hidden from this role.
EVERYTHING = READ + ["audit:read", "usage:read"]
DAY = 86400


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def app(tmp_path, clock):
    made = whole_app(tmp_path, [], clock)
    yield made
    made.close()


@pytest.fixture
def admin(app):
    client = Client(app)
    assert client.setup().status == 201
    return client


@pytest.fixture
def world(app, admin, clock):
    """Six alerts of one rule: alice's event is in `main`, the other five in `secret`."""
    placed = [("main", "alice", "deploy-bot")]
    placed += [("secret", "zed%d" % number, "deploy-%s-%d" % (MARK, number))
               for number in range(5)]
    return raise_alerts(app, admin, clock, placed)


@pytest.fixture
def people(world, app, admin):
    """Who reads what: everything, `main`, `secret`, and an index without alerts."""
    add_role(admin, "all-of-it", EVERYTHING, indexes=["*"])
    add_role(admin, "main-only", READ, indexes=["main"])
    add_role(admin, "secret-only", READ, indexes=["secret"])
    add_role(admin, "elsewhere", READ, indexes=["other"])
    return {"all": sign_in(app, admin, "eve@example.com", "all-of-it"),
            "main": sign_in(app, admin, "lee@example.com", "main-only"),
            "secret": sign_in(app, admin, "sam@example.com", "secret-only"),
            "none": sign_in(app, admin, "ned@example.com", "elsewhere")}


def rules_part(who, refresh=True):
    answer = who.get("/v1/health/rules" + ("?refresh=true" if refresh else ""))
    assert answer.status == 200, answer.data()
    return answer.json_body()


def row(part):
    found = [item for item in part["items"] if item["rule_id"] == RULE]
    assert len(found) == 1, part
    return found[0]


def brief(who):
    """The rules part as `GET /v1/health` shows it among the parts."""
    answer = who.get("/v1/health")
    assert answer.status == 200, answer.data()
    body = answer.json_body()
    return [part for part in body["components"] if part["id"] == "rules"][0], body


def test_the_rules_part_counts_the_alerts_the_caller_may_see(world, people, admin):
    assert row(rules_part(admin))["alerts"] == 6
    assert row(rules_part(people["all"]))["alerts"] == 6, "the control: nothing is hidden"
    seen = {name: row(rules_part(people[name])) for name in ("main", "secret", "none")}
    assert [seen[name]["alerts"] for name in ("main", "secret", "none")] == [1, 5, 0]
    assert seen["main"]["last_fired_at"] and seen["secret"]["last_fired_at"]
    # No alert of the rule is theirs to see: it reads as a rule that has not fired.
    assert seen["none"]["last_fired_at"] is None and seen["none"]["alerts_per_day"] == 0
    assert seen["main"]["alerts_per_day"] < seen["secret"]["alerts_per_day"]
    assert row(rules_part(admin))["alerts"] == 6, "what one is shown changes no other answer"
    # The run state is the same for everyone: it says nothing of events.
    for name in ("main", "secret", "none"):
        for key in ("rule_id", "name", "status", "level", "last_run_at", "last_error", "muted"):
            assert seen[name][key] == row(rules_part(admin))[key], (name, key)


def test_a_noisy_rule_is_noisy_only_over_alerts_the_caller_may_see(world, people, admin):
    """Five alerts of `secret` judged false positives make the rule noisy."""
    for actor, alert_id in world.items():
        if actor != "alice":
            closed = admin.patch("/v1/alerts/" + alert_id,
                                 {"status": "closed", "resolution": "false_positive"})
            assert closed.status == 200, closed.data()
    whole = rules_part(admin)
    assert row(whole)["noisy"] is True and "1 noisy" in whole["summary"]
    assert row(rules_part(people["secret"]))["noisy"] is True
    for name in ("main", "none"):
        part = rules_part(people[name])
        assert row(part)["noisy"] is False and row(part)["false_positive_share"] == 0.0, name
        assert "noisy" not in part["summary"], (name, part["summary"])
    # In brief, among the parts of the whole: the count of noisy rules is of every
    # alert, so it is said to a caller from whom nothing is hidden and to nobody else.
    assert "1 noisy" in brief(admin)[0]["summary"]
    assert "1 noisy" in brief(people["all"])[0]["summary"]
    for name in ("main", "secret", "none"):
        found, body = brief(people[name])
        assert found["summary"] == found["detail"] == "1 running", (name, found)
        assert "1 noisy" not in str(body), name


def test_the_history_of_the_rules_part_is_told_without_counts_of_alerts(world, people, admin,
                                                                      app):
    for actor, alert_id in world.items():
        if actor != "alice":
            assert admin.patch("/v1/alerts/" + alert_id, {
                "status": "closed", "resolution": "false_positive"}).status == 200
    rules_part(admin)                               # the first reading: all is well
    app.services["detect"].evaluator.errors[RULE] = {"error": "the query failed",
                                                     "time": "2026-12-20T10:12:00Z"}
    assert rules_part(admin)["level"] == "fail"

    def told(who):
        """Every place that tells the change of the rules part: its words."""
        found = []
        for url, key in (("/v1/health/history", "items"), ("/v1/health/history?part=rules",
                                                           "items"),
                         ("/v1/health", "history"), ("/v1/health/rules", "history")):
            entries = [entry for entry in who.get(url).json_body()[key]
                       if entry["id"] == "rules"]
            assert len(entries) == 1, (url, entries)
            assert not [key for key in entries[0] if key.startswith("_")], entries[0]
            found.append(entries[0]["summary"])
        return found

    assert set(told(admin)) == {"1 running, 1 with errors, 1 noisy"}
    assert set(told(people["all"])) == {"1 running, 1 with errors, 1 noisy"}
    for name in ("main", "secret", "none"):
        assert set(told(people[name])) == {"1 running, 1 with errors"}, name
    # What is wrong with the rule is run state, and is told to everyone.
    assert brief(people["main"])[0]["fix"] == brief(admin)[0]["fix"]
    assert "the query failed" in brief(people["main"])[0]["fix"]


def test_a_rule_never_fired_for_a_caller_who_sees_none_of_its_alerts(world, people, admin,
                                                                   app, clock):
    """Thirty days on the rule is old enough to be one that never fired. It fired, in
    `main` and in `secret`, within those days."""
    clock.now = T0 + 30 * DAY + 100
    for who, name in [(admin, ADMIN)] + [(people[key], people[key].username)
                                         for key in sorted(people)]:
        assert who.login(name).status == 200        # the sessions of a month ago are over

    def never(who):
        part = rules_part(who)
        status = who.get("/v1/status").json_body()["rules"]
        return (row(part)["never_fired"], row(part)["status"],
                part["counts"].get("never_fired", 0), "never fired" in part["summary"],
                status["never_fired"])

    fired, not_fired = (False, "ok", 0, False, 0), (True, "never_fired", 1, True, 1)
    assert never(admin) == fired and never(people["all"]) == fired
    assert never(people["main"]) == fired and never(people["secret"]) == fired
    assert never(people["none"]) == not_fired
    assert "1 rule has never fired in 30 days" in rules_part(people["none"])["fix"]
    # In brief nothing of it is said to a caller who sees a part: neither that the rule
    # fired, nor that it did not.
    for name in ("main", "secret", "none"):
        found, body = brief(people[name])
        assert found["summary"] == "1 running" and found["fix"] is None, (name, found)
        assert "never fired" not in str(body), name


def test_a_role_with_every_index_and_no_filter_is_given_the_shared_reading(world, people,
                                                                          admin):
    mine, theirs = rules_part(people["all"]), rules_part(admin, refresh=False)
    for key in ("items", "counts", "summary", "fix", "total", "checked_at"):
        assert mine[key] == theirs[key], key


# ---------------------------------------- a detect service that cannot count per caller


class Detect(object):
    """A detect service of an older shape: its rows count every alert, whoever asks."""

    impaired = None

    def rule_health(self):
        return [{"rule_id": "r1", "name": "Rule one", "last_run_at": "2026-12-20T10:00:00Z",
                 "last_error": None, "alerts": 7, "alerts_per_day": 1.0, "noisy": True,
                 "false_positive_share": 0.9, "last_fired_at": "2026-12-20T09:00:00Z",
                 "never_fired": False},
                {"rule_id": "r2", "name": "Rule two", "last_run_at": "2026-12-20T10:00:00Z",
                 "last_error": None, "alerts": 0, "status": "never_fired",
                 "never_fired": True}]


class App(object):
    def __init__(self):
        self.services = {"detect": Detect()}
        self.logged = []

    def log(self, line):
        self.logged.append(line)


def test_a_service_that_cannot_count_per_caller_gives_no_figure_of_alerts():
    app = App()
    shared = checks.check_rules(app, 0.0)
    assert shared["summary"] == "2 running, 1 never fired, 1 noisy"
    seen = checks.check_rules(app, 0.0, visible=lambda alert: None)
    assert seen["summary"] == "2 running" and seen["counts"] == {"ok": 2}
    for item in seen["items"]:
        for key in ("alerts", "alerts_per_day", "false_positive_share", "noisy",
                    "last_fired_at"):
            assert item[key] is None, (item["rule_id"], key)
        assert item["never_fired"] is False and item["status"] == "ok"
    assert checks.rules_in_brief(shared)["summary"] == "2 running"
    assert shared["summary"] == "2 running, 1 never fired, 1 noisy", "the reading is not changed"


def test_a_check_that_fails_for_one_caller_shows_them_nothing_of_the_shared_reading():
    app = App()

    def broken(visible=None):
        raise RuntimeError("the alerts could not be read")

    app.services["detect"].rule_health = broken
    found = checks.rules_for(app, 0.0, lambda alert: alert)
    assert found["level"] == "unknown" and "items" not in found
    assert "the alerts could not be read" in found["summary"]
    assert app.logged and "one caller" in app.logged[0]
