"""What is counted from alerts beside a rule is for a caller who may read alerts.

The rule list, the rule page, the noise report, rule health and the rules part of system
health say of each rule how many alerts it raised, how many a day, when it last fired
and what share was closed as a false positive. They are opened with `rules:read` or
`health:read`. The alert list is opened with `alerts:read`, and a role that holds the
first two without it was told all of that anyway: the alert list was refused to it, and
the count of the alerts was not.

Such a caller is now told what a caller is told whose data scope hides every alert of
the rule: the rule reads as one that has not fired. The whole server answers (every
route module, every service), through `App.handle`.
"""

import pytest
from built_in_world import key_for
from scope_world import MARK, RULE, add_role, raise_alerts, sign_in, text_of, whole_app
from server_testlib import Client

from detect_fixtures import T0, key_event

#: The alerts of the rule: two of them come from an index that not every role reads.
PLACED = [("main", "alice", "deploy-bot"), ("secret", "zed", "deploy-%s-1" % MARK),
          ("secret", "yan", "deploy-%s-2" % MARK)]
RAISED = len(PLACED)
#: A minute: how long after the alerts were raised the callers ask about them.
LATER = 60.0
DAY = 86400.0


@pytest.fixture
def app(tmp_path, logs, clock):
    made = whole_app(tmp_path, logs, clock)
    yield made
    made.close()


@pytest.fixture
def admin(app):
    client = Client(app)
    assert client.setup().status == 201
    return client


@pytest.fixture
def world(app, admin, clock):
    found = raise_alerts(app, admin, clock, PLACED)
    clock.advance(LATER)
    return found


def caller(app, admin, name, permissions, indexes=("*",)):
    add_role(admin, name, permissions, indexes=list(indexes))
    return sign_in(app, admin, "%s@example.com" % name, name)


def row(who, url, key="rule_id", lists="items"):
    answer = who.get(url)
    assert answer.status == 200, answer.data()
    return ([item for item in answer.json_body()[lists] if item[key] == RULE] or [None])[0]


def beside_the_rule(who):
    """What each route that `rules:read` opens says of the rule's alerts."""
    listed, page = row(who, "/v1/rules", key="id"), who.get("/v1/rules/" + RULE).json_body()
    noise = who.get("/v1/rules/noise").json_body()
    tuning = row(who, "/v1/rules/health")
    return {
        "rule list": (listed["hits_7d"], listed["last_fired_at"],
                      listed["noise"]["alerts_per_day"], listed["noise"]["false_positive_share"]),
        "rule page": (page["hits_7d"], page["last_fired_at"],
                      page["noise"]["alerts_per_day"], page["noise"]["false_positive_share"]),
        "noise": (noise["totals"]["alerts"], noise["totals"]["judged"],
                  noise["totals"]["false_positive"], len(noise["rules"])),
        "rule health": (tuning["alerts"], tuning["alerts_7d"], tuning["last_fired_at"],
                        tuning["alerts_per_day"], tuning["false_positive_share"],
                        tuning["closed_7d"], tuning["closed_false_positive_share"]),
    }


#: The same for a rule that has not fired.
NOT_FIRED = {"rule list": (0, None, 0.0, 0.0), "rule page": (0, None, 0.0, 0.0),
             "noise": (0, 0, 0, 0), "rule health": (0, 0, None, 0.0, 0.0, 0, None)}


def in_system_health(who):
    """What the rules part of system health says of the rule's alerts."""
    found = row(who, "/v1/health/rules?refresh=true")
    return (found["alerts"], found["last_fired_at"], found["alerts_per_day"],
            found["false_positive_share"], found["never_fired"], found["noisy"])


def close_two_as_false_positives(admin, world):
    for name in ("zed", "yan"):
        closed = admin.patch("/v1/alerts/" + world[name],
                             {"status": "closed", "verdict": "false_positive"})
        assert closed.status == 200, closed.data()


def test_the_rule_routes_without_the_permission_to_read_alerts(app, admin, world):
    close_two_as_false_positives(admin, world)
    who = caller(app, admin, "rule-reader", ["rules:read"])
    assert who.get("/v1/alerts").status == 403
    assert beside_the_rule(who) == NOT_FIRED
    # The control: the same role with `alerts:read` as well is told all of it.
    told = beside_the_rule(caller(app, admin, "rule-and-alert-reader",
                                  ["rules:read", "alerts:read"]))
    assert told["rule list"][0] == RAISED and told["rule list"][1] is not None
    assert told["rule list"][2] > 0 and told["rule list"][3] > 0
    assert told["rule page"] == told["rule list"]
    assert told["noise"] == (RAISED, 2, 2, 1)
    assert told["rule health"][:2] == (RAISED, RAISED) and told["rule health"][2] is not None
    assert told["rule health"][5] == 2 and told["rule health"][6] == 1.0


def test_the_health_routes_without_the_permission_to_read_alerts(app, admin, world):
    close_two_as_false_positives(admin, world)
    who = caller(app, admin, "health-and-rule-reader", ["health:read", "rules:read"])
    assert who.get("/v1/alerts").status == 403
    assert in_system_health(who) == (0, None, 0.0, 0.0, False, False)
    assert beside_the_rule(who) == NOT_FIRED
    told = in_system_health(caller(app, admin, "health-rule-and-alert-reader",
                                   ["health:read", "rules:read", "alerts:read"]))
    assert told[0] == RAISED and told[1] is not None and told[2] > 0 and told[3] > 0


@pytest.mark.parametrize("permissions", [["rules:read"], ["health:read"],
                                         ["health:read", "rules:read"],
                                         ["health:read", "rules:read", "query:run",
                                          "indexes:read", "cases:read", "entities:read"]],
                         ids=["rules", "health", "both", "more"])
@pytest.mark.parametrize("indexes", [["*"], ["main"]], ids=["every-index", "one-index"])
def test_no_answer_says_when_the_rule_fired(app, admin, world, permissions, indexes):
    """Every route such a role may open, with every index and with one: none holds an
    alert's id, the time the rule last fired or a count of its alerts."""
    who = caller(app, admin, "without-alerts", permissions, indexes)
    assert admin.get("/v1/rules/" + RULE).json_body()["last_fired_at"] is not None
    opened = 0
    for url in ("/v1/rules", "/v1/rules/" + RULE, "/v1/rules/noise", "/v1/rules/health",
                "/v1/rules/coverage", "/v1/health", "/v1/health/rules?refresh=true",
                "/v1/health/history", "/v1/status", "/v1/home"):
        answer = who.get(url)
        assert answer.status in (200, 403), (url, answer.data())
        if answer.status != 200:
            continue
        opened += 1
        text = text_of(answer)
        assert '"last_fired_at":"' not in text and MARK not in text, url
        assert not any(ident in text for ident in world.values()), url
        for figure in ('"alerts":%d' % RAISED, '"alerts_7d":%d' % RAISED,
                       '"hits_7d":%d' % RAISED, '"alerts": %d' % RAISED):
            assert figure not in text, (url, figure)
    assert opened, "the role opened none of the routes: the test would prove nothing"


def test_a_rule_whose_alerts_are_not_shown_reads_as_one_that_has_not_fired(app, admin, world,
                                                                          clock):
    """An active rule that raised nothing for a month is listed as one that never
    fired. For a caller who is shown none of its alerts it reads the same, as it does
    for one whose data scope hides them all: no other word would say less."""
    from trailgrep.detect.service import NEVER_FIRED_DAYS
    # Keys, for a session does not last the month.
    roles = {"sees-alerts": (["health:read", "rules:read", "alerts:read"], ["*"]),
             "sees-no-alert": (["health:read", "rules:read"], ["*"]),
             "sees-another-index": (["health:read", "rules:read", "alerts:read"], ["other"])}
    for name, (permissions, indexes) in sorted(roles.items()):
        add_role(admin, name, permissions, indexes=indexes)
    with_alerts, hidden, without = (Client(app, key=key_for(app, name, name + "-key"))
                                    for name in sorted(roles))
    moment = T0 + (NEVER_FIRED_DAYS + 1) * DAY
    clock.now = moment
    service = app.services["detect"]
    event = key_event(moment - T0 - 50, actor="alice", target="deploy-bot", _id="late")
    app.engine.add("main", [dict(event)])
    service.observer("main")(event)
    service.tick(moment + 20)
    service.drain()
    clock.now = moment + LATER
    assert with_alerts.get("/v1/alerts?status=open").json_body()["total"] >= 1
    assert in_system_health(with_alerts)[4] is False
    assert row(with_alerts, "/v1/rules/health")["never_fired"] is False
    for who in (without, hidden):
        assert in_system_health(who) == (0, None, 0.0, 0.0, True, False)
        assert row(who, "/v1/health/rules?refresh=true")["status"] == "never_fired"
        tuning = row(who, "/v1/rules/health")
        assert tuning["never_fired"] is True and tuning["alerts"] == 0
        assert who.get("/v1/status").json_body()["rules"]["never_fired"] == 1
    assert with_alerts.get("/v1/status").json_body()["rules"]["never_fired"] == 0


def test_the_role_that_reads_health_alone_is_given_no_row(app, admin, world):
    """As before: without `rules:read` the rules part has no rows at all."""
    who = caller(app, admin, "health-reader", ["health:read"])
    part = who.get("/v1/health/rules?refresh=true").json_body()
    assert part["items"] == [] and "fired" not in part["summary"]
    assert who.get("/v1/status").json_body()["rules"]["never_fired"] == 0
