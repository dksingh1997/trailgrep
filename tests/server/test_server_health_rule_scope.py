"""The health page counts, for the rules, only the alerts the caller may see.

The rules part of system health says how many alerts a rule raised, when it last fired,
whether it is noisy and whether it never fired. The health service makes one reading for
every caller, and that reading counts every alert. So a caller who reads one index was
told on `GET /v1/health/rules` that a rule fired three times where their alert list
showed one alert, and `GET /v1/health`, its history and `GET /v1/status` said how many
rules never fired or are noisy over alerts they may not see.

Now the part in full and the status answer are made for such a caller from the alerts
they may see, and where the part is shown in brief its words leave those counts out.

The rows of the part also name every rule and quote its error. That is what the rule
list shows, and the health routes ask for `health:read` only: the built-in role `ingest`
("Reads no data") was given each rule's name with its figures. A caller without
`rules:read` is now given the part without rows.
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
    # That the rule fails is run state, and is told to everyone. Why it fails can repeat
    # values of the events it read: in brief that is quoted to a caller who sees
    # everything as stored, and to nobody else.
    assert "the query failed" in brief(admin)[0]["fix"]
    assert "the query failed" not in brief(people["main"])[0]["fix"]
    assert "it fails when it runs" in brief(people["main"])[0]["fix"]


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


# ------------------------------------- three places that tell of one rule, side by side


def figures(who):
    """What three places tell this caller about the rule: the alert list, the rule
    health report, and the rule rows of the health page."""
    listed = who.get("/v1/alerts").json_body()["total"]
    report = [item for item in who.get("/v1/rules/health").json_body()["items"]
              if item["rule_id"] == RULE][0]
    page = row(rules_part(who))
    return {"alert list": listed,
            "GET /v1/rules/health": (report["alerts"], report["last_fired_at"] is not None),
            "GET /v1/health/rules": (page["alerts"], page["last_fired_at"] is not None,
                                     page["alerts_per_day"])}


def test_the_health_page_counts_only_the_alerts_its_reader_may_see(world, people):
    """A caller who may read the index `main` only is shown one alert of the rule in
    the alert list. The health page told them the rule raised six, and how many a day."""
    seen = figures(people["main"])
    assert seen["alert list"] == 1 and seen["GET /v1/rules/health"] == (1, True)
    assert seen["GET /v1/health/rules"][0] == 1, (
        "A caller who may read `main` only is told: %r" % (seen,))


def test_the_health_page_tells_a_caller_who_sees_no_alert_of_none(world, people):
    """A caller who may read none of the indexes the alerts came from sees an empty
    alert list. The health page told them that the rule fired, how often and when."""
    seen = figures(people["none"])
    assert seen["alert list"] == 0 and seen["GET /v1/rules/health"] == (0, False)
    assert seen["GET /v1/health/rules"][:2] == (0, False), (
        "A caller who may read none of the alerts' indexes is told: %r" % (seen,))


def test_a_caller_who_reads_everything_is_told_the_same_in_all_three_places(world, people,
                                                                           admin):
    """The control: for the administrator and for a role that reads every index the
    three places agree on six alerts."""
    for who in (admin, people["all"]):
        seen = figures(who)
        assert seen["alert list"] == 6 and seen["GET /v1/rules/health"] == (6, True)
        assert seen["GET /v1/health/rules"][:2] == (6, True)


# ------------------------------------------------- a caller who may not read the rules


def fail_the_rule(app, admin):
    rules_part(admin)                               # the first reading: all is well
    app.services["detect"].evaluator.errors[RULE] = {"error": "the query failed",
                                                     "time": "2026-12-20T10:12:00Z"}
    whole = rules_part(admin)
    assert whole["level"] == "fail" and row(whole)["name"]
    return row(whole)["name"]


def test_the_rules_part_names_no_rule_to_a_caller_who_may_not_read_rules(world, app, admin):
    """The built-in role `ingest` has `health:read` and neither `rules:read` nor
    `alerts:read`: the rule list and the alert list are refused to it."""
    name = fail_the_rule(app, admin)
    add_role(admin, "watcher", ["health:read"], indexes=["*"])
    for role in ("ingest", "watcher"):
        who = sign_in(app, admin, "%s@example.com" % role, role)
        assert who.get("/v1/rules").status == 403 and who.get("/v1/alerts").status == 403
        assert who.get("/v1/rules/health").status == 403
        part = rules_part(who)
        # The state of the part is told: one rule runs and it fails.
        assert (part["level"], part["status"], part["summary"]) == (
            "fail", "down", "1 running, 1 with errors"), (role, part)
        assert part["items"] == [] and part["counts"] == {"error": 1}, (role, part)
        assert "rules:read" in part["fix"]
        for hidden in (name, RULE, "the query failed", "last_fired_at", "alerts_per_day"):
            assert hidden not in str(part), (role, hidden, part)
        assert who.get("/v1/health/rules?status=error").json_body()["items"] == []
    # Whoever reads rules is told which rule and what it said, as before.
    assert name in rules_part(admin)["fix"] and "the query failed" in rules_part(admin)["fix"]


def test_the_whole_reading_names_no_rule_to_a_caller_who_may_not_read_rules(world, app,
                                                                           admin):
    """`GET /v1/health`: the rules part in brief, the fix of the whole (that of the
    failing rule) and the history."""
    for actor, alert_id in world.items():
        if actor != "alice":
            assert admin.patch("/v1/alerts/" + alert_id, {
                "status": "closed", "resolution": "false_positive"}).status == 200
    name = fail_the_rule(app, admin)
    found, body = brief(admin)
    assert name in found["fix"] and name in body["fix"], "the control: an administrator"
    assert "1 noisy" in found["summary"]
    add_role(admin, "watcher", ["health:read"], indexes=["*"])
    for role in ("ingest", "watcher"):
        who = sign_in(app, admin, "%s@example.com" % role, role)
        found, body = brief(who)
        assert found["summary"] == "1 running, 1 with errors" and found["level"] == "fail"
        assert "rules:read" in found["fix"] and body["fix"] == found["fix"], (role, body)
        assert body["level"] == "fail", "the state of the whole is the same for everyone"
        for hidden in (name, RULE, "the query failed", "1 noisy"):
            assert hidden not in str(body), (role, hidden)
        told = [entry["summary"] for entry in who.get("/v1/health/history").json_body()["items"]
                if entry["id"] == "rules"]
        assert told == ["1 running, 1 with errors"], (role, told)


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
    unnamed = checks.rules_unnamed(shared)
    assert unnamed["summary"] == "2 running" and unnamed["items"] == []
    assert unnamed["counts"] == {} and unnamed["fix"] is None and unnamed["level"] == "ok"
    assert len(shared["items"]) == 2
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
