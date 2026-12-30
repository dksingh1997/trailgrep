"""An alert names every index its events came from, however it was made.

What a user loses otherwise: a data scope. A role limited to the index `prod` was shown an
alert whose count and whose listed addresses were made from events in the index `secret`,
an index that role may not search: the alert said where its events came from by the
`_index` of the five newest sample events it keeps, and those were all in `prod`.

The rule of the first tests counts failed sign-ins by user over every index (`stats
count() as n, values(src) as ips by user | where n >= 6`). alice has three failed
sign-ins in `secret` and, a little later, five in `prod`: eight in one window, so the rule
fires, and it would not fire on what `prod` holds alone. bob has six in `prod` and none
anywhere else.

The promise (docs/site/admin/data-scope.md, docs/site/triage/alerts.md): an alert is
shown only when the caller may read every index its events came from. So what is stored
as `provenance.indexes` is taken from what was read, never from the samples; and where
what was read does not say it, the alert names every index its rule names
(`provenance.indexes_from` is then `rule`, else `read`).
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from detect_fixtures import T0  # noqa: E402
from test_detect_routes import Env  # noqa: E402

from trailgrep.detect.alerting import iso  # noqa: E402

URL = "/v1/rules/backtest"
RULE = "signin.failed-by-user"
ROLES = [
    {"name": "lead", "indexes": ["*"],
     "permissions": ["rules:read", "rules:write", "rules:promote", "alerts:read",
                     "alerts:write", "query:run"]},
    {"name": "prod-analyst", "indexes": ["prod"],
     "permissions": ["alerts:read", "query:run"]},
    {"name": "both-analyst", "indexes": ["prod", "secret"],
     "permissions": ["alerts:read", "query:run"]},
]
SECRET_ADDRESSES = ["10.9.9.1", "10.9.9.2", "10.9.9.3"]


def rule_doc(**changes):
    found = {
        "id": RULE, "name": "Failed sign-ins by user", "severity": "high", "status": "active",
        "query": "_type=app action=login_failed "
                 "| stats count() as n, values(src) as ips by user | where n >= 6",
        "window": "10m", "every": "10m", "dedup": "1h", "group_by": ["user"],
        "alert": {"title": "{{ n }} failed sign-ins for {{ group.user }} from {{ ips }}"}}
    found.update(changes)
    return found


def sign_in(seconds, user, src, number):
    return {"_time": iso(T0 + seconds), "_type": "app", "_id": "%s-%s-%d" % (user, src, number),
            "action": "login_failed", "user": user, "src": src}


def started(tmp_path, **changes):
    """Two indexes, the three roles and the rule; no event yet."""
    env = Env(tmp_path)
    for role in ROLES:
        env.app.store.create("roles", dict(role))
    env.app.engine.create_index("prod")
    env.app.engine.create_index("secret")
    env.ok("POST", "/v1/rules", rule_doc(**changes), role="lead", status=201)
    return env


def make(tmp_path, **changes):
    """Two indexes. alice: three failed sign-ins in `secret`, then five in `prod`, all in
    the ten minutes before T0. bob: six in `prod` and none anywhere else."""
    env = Env(tmp_path)
    for role in ROLES:
        env.app.store.create("roles", dict(role))
    env.app.engine.create_index("prod")
    env.app.engine.create_index("secret")
    env.app.engine.add("secret", [sign_in(-500 + number, "alice", address, number)
                                  for number, address in enumerate(SECRET_ADDRESSES)])
    env.app.engine.add("prod", [sign_in(-300 + number, "alice", "10.1.1.%d" % number, number)
                                for number in range(5)])
    env.app.engine.add("prod", [sign_in(-200 + number, "bob", "10.2.2.%d" % number, number)
                                for number in range(6)])
    env.ok("POST", "/v1/rules", rule_doc(**changes), role="lead", status=201)
    return env


def by_user(alerts):
    return {alert["group"]["user"]: alert for alert in alerts}


def stored_alerts(env):
    return by_user(env.service.detections.all_alerts())


def shown_to(env, role):
    """The titles of the alerts `GET /v1/alerts` gives a role."""
    return sorted(alert["title"] for alert in env.ok("GET", "/v1/alerts", role=role)["items"])


def leaked(titles):
    return [title for title in titles
            if any(address in title for address in SECRET_ADDRESSES)]


# --------------------------------------------------------------------------- the defect


def test_the_live_rule_run_by_search_names_every_index_it_read(tmp_path):
    """The same events, evaluated by the live rule with a search (its window began before
    the service did): the alert for alice names `prod` and `secret`, the indexes the search
    read, and is not shown to the role limited to `prod`. This held before."""
    env = make(tmp_path)
    found = env.service.tick(T0)
    assert sorted(d["group"]["user"] for d in found) == ["alice", "bob"]
    assert {d["mode"] for d in found} == {"scheduled"}
    stored = stored_alerts(env)
    assert stored["alice"]["provenance"]["indexes"] == ["prod", "secret"]
    assert stored["alice"]["count"] == 8
    assert env.ok("GET", "/v1/alerts", role="lead")["total"] == 2
    limited = env.ok("GET", "/v1/alerts", role="prod-analyst")
    assert limited["items"] == [] and limited["total"] == 0
    env.refused("GET", "/v1/alerts/" + stored["alice"]["id"], role="prod-analyst", status=404)


def test_an_alert_made_from_prod_alone_is_shown_to_the_role_that_reads_prod(tmp_path):
    """The check reads `prod` only (`index`). There alice has five failed sign-ins, too
    few; bob's six open an alert, and the role limited to `prod` sees it. This held
    before."""
    env = make(tmp_path)
    found = env.ok("POST", URL, {"start": iso(T0 - 3600), "end": iso(T0), "open_alerts": True,
                                 "index": "prod"}, role="lead")
    assert found["summary"]["alerts_opened"] == 1
    stored = stored_alerts(env)
    assert sorted(stored) == ["bob"] and stored["bob"]["provenance"]["indexes"] == ["prod"]
    limited = env.ok("GET", "/v1/alerts", role="prod-analyst")
    assert [alert["title"] for alert in limited["items"]] == [stored["bob"]["title"]]
    env.ok("GET", "/v1/alerts/" + stored["bob"]["id"], role="prod-analyst")


def test_an_alert_opened_from_a_check_of_past_data_names_every_index_it_was_made_from(tmp_path):
    """The check of past data opens the alert for alice from the same eight events. It
    is hidden from the role that reads `prod` only, as the live rule's alert is."""
    env = make(tmp_path)
    found = env.ok("POST", URL, {"start": iso(T0 - 3600), "end": iso(T0), "open_alerts": True},
                   role="lead")
    row = found["rules"][0]
    assert (row["rule_id"], row["mode"], row["would_raise"]) == (RULE, "replay", 2)
    assert found["summary"]["alerts_opened"] == 2
    stored = stored_alerts(env)
    assert stored["alice"]["count"] == 8 and stored["alice"]["origin"] == "backtest"
    assert env.ok("GET", "/v1/alerts", role="lead")["total"] == 2
    shown = shown_to(env, "prod-analyst")
    assert not leaked(shown), (
        "a role that reads the index `prod` only is shown an alert made from events in "
        "`secret`: %r. The stored alert says provenance.indexes == %r; the search that "
        "made it read %r." % (leaked(shown), stored["alice"]["provenance"]["indexes"],
                              sorted(env.app.engine.list_indexes())))
    assert stored["alice"]["provenance"]["indexes"] == ["prod", "secret"]
    assert stored["alice"]["provenance"]["indexes_from"] == "read"
    assert stored["alice"]["provenance"]["origin"] == "backtest"
    # Who reads both indexes sees both alerts, with the addresses.
    assert len(shown_to(env, "both-analyst")) == 2 and leaked(shown_to(env, "both-analyst"))


def test_the_page_of_such_an_alert_answers_404_to_a_role_that_may_not_read_all_of_it(tmp_path):
    """The same through `GET /v1/alerts/{id}`: an alert outside the caller's data scope
    answers as if it did not exist."""
    env = make(tmp_path)
    env.ok("POST", URL, {"start": iso(T0 - 3600), "end": iso(T0), "open_alerts": True},
           role="lead")
    stored = stored_alerts(env)
    response = env.call("GET", "/v1/alerts/" + stored["alice"]["id"], role="prod-analyst")
    assert response.status == 404, (
        "GET /v1/alerts/{id} answered %d to a role that reads `prod` only, with the title "
        "%r (the addresses 10.9.9.x are those of events in `secret`)"
        % (response.status, response.json_body().get("title")))
    env.ok("GET", "/v1/alerts/" + stored["alice"]["id"], role="both-analyst")


def arrive(env, events):
    """Events as ingest hands them over: counted by the rules, then indexed."""
    for index, event in events:
        env.service.observe(event, index)
        env.app.engine.add(index, [event])


def alice_arrives(first=60):
    events = [("secret", sign_in(first + number, "alice", address, number))
              for number, address in enumerate(SECRET_ADDRESSES)]
    events += [("prod", sign_in(first + 140 + number, "alice", "10.1.1.%d" % number, number))
               for number in range(5)]
    return events


def test_the_alert_of_a_rule_counted_at_ingest_names_every_index_it_was_made_from(tmp_path):
    """The rule is counted at ingest. alice's eight failed sign-ins arrive after the
    service started, three written to `secret` and then five to `prod`. The live alert
    names both indexes and is not shown to the role that reads `prod` only."""
    env = started(tmp_path)
    arrive(env, alice_arrives())
    env.clock.time = T0 + 600
    found = env.service.tick(T0 + 600)
    assert [(d["mode"], d["group"]["user"], d["count"]) for d in found] == [
        ("stream", "alice", 8)]
    stored = stored_alerts(env)
    shown = shown_to(env, "prod-analyst")
    assert not leaked(shown), (
        "a role that reads the index `prod` only is shown the live alert of a stream rule "
        "that was made from events in `secret`: %r. The stored alert says "
        "provenance.indexes == %r." % (leaked(shown), stored["alice"]["provenance"]["indexes"]))
    assert stored["alice"]["provenance"]["indexes"] == ["prod", "secret"]
    assert stored["alice"]["provenance"]["indexes_from"] == "read"
    assert len(shown_to(env, "both-analyst")) == 1


# --------------------------------------------------------------------------- each group, each way


CHECK = {"start": iso(T0 - 3600), "end": iso(T0), "open_alerts": True}


def bob_arrives(first=100):
    return [("prod", sign_in(first + number, "bob", "10.2.2.%d" % number, number))
            for number in range(6)]


def test_a_check_of_past_data_names_for_each_group_the_indexes_of_its_own_events(tmp_path):
    """bob's six events are all in `prod`. That alice has events in `secret` in the same
    window takes nothing from the role that reads `prod`: it is shown bob's alert."""
    env = make(tmp_path)
    env.ok("POST", URL, CHECK, role="lead")
    stored = stored_alerts(env)
    assert stored["bob"]["provenance"]["indexes"] == ["prod"]
    assert stored["bob"]["provenance"]["indexes_from"] == "read"
    shown = shown_to(env, "prod-analyst")
    assert len(shown) == 1 and "bob" in shown[0]


def test_a_rule_that_changes_its_events_before_it_counts_names_all_that_was_read(tmp_path):
    """After `eval` a group can no longer be told from its events alone. Every alert of
    such a rule names every index that was read, and so is shown to fewer callers."""
    env = make(tmp_path, query="_type=app action=login_failed | eval user=user "
                               "| stats count() as n, values(src) as ips by user | where n >= 6")
    found = env.ok("POST", URL, CHECK, role="lead")
    assert found["summary"]["alerts_opened"] == 2
    stored = stored_alerts(env)
    for user in ("alice", "bob"):
        assert stored[user]["provenance"]["indexes"] == ["prod", "secret"]
        assert stored[user]["provenance"]["indexes_from"] == "read"
    assert shown_to(env, "prod-analyst") == [] and len(shown_to(env, "both-analyst")) == 2


def test_a_group_counted_at_ingest_from_one_index_names_that_index_alone(tmp_path):
    env = started(tmp_path)
    arrive(env, alice_arrives() + bob_arrives())
    env.clock.time = T0 + 600
    assert len(env.service.tick(T0 + 600)) == 2
    stored = stored_alerts(env)
    assert stored["bob"]["provenance"]["indexes"] == ["prod"]
    assert stored["bob"]["provenance"]["indexes_from"] == "read"
    assert stored["alice"]["provenance"]["indexes"] == ["prod", "secret"]
    shown = shown_to(env, "prod-analyst")
    assert len(shown) == 1 and "bob" in shown[0]


def test_an_event_counted_without_the_name_of_its_index_makes_the_alert_name_every_index(
        tmp_path):
    """Where it is not known which index a counted event went to, the alert names every
    index its rule reads: it is shown to who may read them all, and to nobody else."""
    env = started(tmp_path)
    events = bob_arrives()
    arrive(env, events[:5])
    env.service.observe(events[5][1], None)
    env.app.engine.add("prod", [events[5][1]])
    env.clock.time = T0 + 600
    assert len(env.service.tick(T0 + 600)) == 1
    origin = stored_alerts(env)["bob"]["provenance"]
    assert origin["indexes_from"] == "rule" and origin["indexes"] == ["prod", "secret"]
    assert shown_to(env, "prod-analyst") == [] and len(shown_to(env, "both-analyst")) == 1
    assert len(shown_to(env, "lead")) == 1
