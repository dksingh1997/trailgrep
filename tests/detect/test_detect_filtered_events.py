"""A reader whose role hides rows is shown an alert only when no hidden row had a part in it.

A restriction filter says which events exist for the holder. An alert keeps five sample
events at most, and a count and a text made from every event of its group. Judging the
samples alone showed a reader `10 keys were made` when four of the ten were rows their
filter hides: the five newest happened to pass.

So the alert has to show that every event it was made from passes the reader's filter
(`provenance.events`, written when the alert is made):

- it is made from its samples alone; or
- each part of the reader's filter is a part of the rule's own filter, word for word; or
- a part of the reader's filter asks for the value the alert is grouped by.

An alert that shows none of these is not shown to a reader with a filter. A reader
without one is not concerned.

Every request goes through `App.handle` on the whole server (every route module and every
service).
"""

import os
import sys

import pytest
import yaml

sys.path.insert(0, os.path.dirname(__file__))
_SERVER = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "server")
if _SERVER not in sys.path:
    sys.path.append(_SERVER)

from detect_fixtures import SPEC_RULE, T0, key_event  # noqa: E402
from server_testlib import PASSWORD, Client, Clock, make_app  # noqa: E402

from trailgrep.auth.scope import DataScope, Grant  # noqa: E402
from trailgrep.detect.alerting import events_made  # noqa: E402
from trailgrep.detect.rules import validate_rule as load_rule  # noqa: E402
from trailgrep.server.visibility import Visibility  # noqa: E402

PERMISSIONS = ["alerts:read", "query:run", "indexes:read", "rules:read"]
BASE = "_type=aws:cloudtrail eventName=CreateAccessKey"
NAME = "userIdentity.userName"
BY_NAME = " | stats count() as n by userIdentity.userName | where n > 0"


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def app(tmp_path, clock):
    made = make_app(tmp_path, clock=clock, route_modules=None, service_modules=None)
    yield made
    made.close()


@pytest.fixture
def admin(app):
    client = Client(app)
    assert client.setup().status == 201
    return client


@pytest.fixture
def person(app, admin):
    """`person("tia", restriction_filter="team=a")`: a user with one role of that scope."""
    def make(name, **scope):
        scope.setdefault("indexes", ["*"])
        made = admin.post("/v1/roles", {"name": "role-" + name, "permissions": PERMISSIONS,
                                        "data_scope": scope})
        assert made.status == 201, made.data()
        created = admin.post("/v1/users", {"username": name + "@example.com",
                                           "password": PASSWORD, "roles": ["role-" + name]})
        assert created.status == 201, created.data()
        client = Client(app)
        assert client.login(name + "@example.com").status == 200
        return client
    return make


def write_rule(admin, clock, query, group_by=(NAME,), title="Keys were made", **more):
    clock.now = T0
    doc = yaml.safe_load(SPEC_RULE)
    doc.update({"sinks": [], "tests": [], "query": query, "group_by": list(group_by),
                "alert": {"title": title}})
    doc.update(more)
    made = admin.post("/v1/rules", doc)
    assert made.status == 201, (made.status, made.data())
    assert made.json_body()["status"] == "active"


def evaluate(app, clock, events):
    """Store the events in `prod`, show them to the rule and run its slot."""
    clock.now = T0 + 700
    app.engine.add("prod", events)
    service = app.services["detect"]
    for event in events:
        service.observer("prod")(dict(event))
    service.tick(T0 + 720)
    service.drain()
    clock.now = T0 + 730


def keys(count, team, actor="bob", first=600, **more):
    """`count` events of one actor and one team, one second apart from T0 + first."""
    return [key_event(first + number, actor=actor, team=team,
                      _id="%s-%s-%d" % (actor, team, first + number), **more)
            for number in range(count)]


def pages(caller):
    listed = caller.get("/v1/alerts").json_body()
    return [caller.get("/v1/alerts/" + item["id"]).json_body() for item in listed["items"]]


def stored(app):
    return [record.body for record in app.store.list_all("alerts")]


def seen_by(caller):
    """`[(group value, count), ...]` of the alerts the caller is shown."""
    return sorted((page["group_value"], page["count"]) for page in pages(caller))


# --------------------------------------------------------------------------- the finding


def test_a_count_over_rows_the_filter_hides_is_not_shown(app, admin, person, clock):
    """Ten keys, the six newest in team a. The five samples all pass `team=a`, and the
    count and the title were made from all ten."""
    tia = person("tia", restriction_filter="team=a")
    write_rule(admin, clock, BASE + BY_NAME, title="{{ n }} keys by {{ userIdentity.userName }}")
    evaluate(app, clock, keys(4, "b", first=600) + keys(6, "a", first=650))
    alert, = stored(app)
    assert alert["count"] == 10 and alert["title"] == "10 keys by bob"
    assert [sample["team"] for sample in alert["samples"]] == ["a"] * 5
    assert tia.post("/v1/query", {"query": "team=b"}).json_body()["events"] == []
    counted = tia.post("/v1/query", {"query": "_index=prod | stats count() as n"})
    assert counted.json_body()["rows"] == [[6]]
    assert pages(tia) == [] and tia.get("/v1/alerts").json_body()["total"] == 0
    assert tia.get("/v1/alerts/" + app.store.list_all("alerts")[0].id).status == 404
    assert seen_by(admin) == [("bob", 10)]


def test_a_rule_that_returns_events_counts_rows_the_filter_hides_too(app, admin, person, clock):
    tia = person("tia", restriction_filter="team=a")
    write_rule(admin, clock, BASE)
    evaluate(app, clock, keys(2, "b", first=600) + keys(6, "a", first=650))
    alert, = stored(app)
    assert alert["count"] == 8 and len(alert["samples"]) == 5
    assert pages(tia) == []
    assert seen_by(admin) == [("bob", 8)]


# --------------------------------------------------------------------------- what is shown


def test_an_alert_whose_samples_are_all_of_its_events_is_shown(app, admin, person, clock):
    """Three keys of alice in team a: the alert kept every one, and each passes. Dave has
    one key in each team: a sample is a hidden row."""
    tia = person("tia", restriction_filter="team=a")
    write_rule(admin, clock, BASE)
    evaluate(app, clock, keys(3, "a", actor="alice") + keys(1, "a", actor="dave", first=640)
             + keys(1, "b", actor="dave", first=645))
    assert sorted(alert["provenance"]["events"]["all"] for alert in stored(app)) == [True, True]
    assert seen_by(tia) == [("alice", 3)]
    assert seen_by(admin) == [("alice", 3), ("dave", 2)]


def test_a_table_made_from_its_samples_alone_is_shown(app, admin, person, clock):
    """The rule's `stats`, run over the kept samples alone, gives the alert's row again:
    the row says nothing that the samples do not. Six events do not come back from five."""
    tia = person("tia", restriction_filter="team=a")
    write_rule(admin, clock, BASE + BY_NAME, title="{{ n }} keys")
    evaluate(app, clock, keys(4, "a", actor="carol") + keys(5, "a", actor="erin", first=640)
             + keys(6, "a", actor="frank", first=660))
    whole = dict((alert["group"][NAME], alert["provenance"]["events"]["all"])
                 for alert in stored(app))
    assert whole == {"carol": True, "erin": True, "frank": False}
    assert seen_by(tia) == [("carol", 4), ("erin", 5)]
    assert seen_by(admin) == [("carol", 4), ("erin", 5), ("frank", 6)]


def test_a_rule_that_filters_on_what_the_reader_filters_on_is_shown(app, admin, person, clock):
    """Every event the rule read passed `team=a`: that part is in its own filter."""
    tia = person("tia", restriction_filter="team=a")
    tom = person("tom", restriction_filter="team=a sourceIPAddress=198.51.100.4")
    tib = person("tib", restriction_filter="team=b")
    write_rule(admin, clock, BASE + " team=a" + BY_NAME, title="{{ n }} keys")
    evaluate(app, clock, keys(3, "b", first=600) + keys(2, "a", first=620, ip="203.0.113.9")
             + keys(6, "a", first=650))
    alert, = stored(app)
    assert alert["count"] == 8
    assert all(sample["sourceIPAddress"] == "198.51.100.4" for sample in alert["samples"])
    assert seen_by(tia) == [("bob", 8)]
    # Tom's filter has a part the rule does not have. Every sample passes it, and two of
    # the events that were only counted do not.
    assert pages(tom) == [] and pages(tib) == []


@pytest.mark.parametrize("query, group_by", [
    (BASE + " | stats count() as n by team, userIdentity.userName | where n > 0", ["team", NAME]),
    (BASE, ["team", NAME]),
    (BASE + " | where sourceIPAddress != \"\"", ["team"]),
])
def test_an_alert_grouped_by_the_filtered_field_is_shown(app, admin, person, clock, query,
                                                         group_by):
    tia = person("tia", restriction_filter="team=a")
    tib = person("tib", restriction_filter="team=b")
    both = person("both", restriction_filter="team=a or team=b")
    neither = person("neither", restriction_filter="team=a NOT team=c")
    write_rule(admin, clock, query, group_by=group_by)
    evaluate(app, clock, keys(7, "a", first=600) + keys(8, "b", first=650))
    assert sorted((alert["group"]["team"], alert["count"]) for alert in stored(app)) == [
        ("a", 7), ("b", 8)]
    assert [page["count"] for page in pages(tia)] == [7]
    assert [page["count"] for page in pages(tib)] == [8]
    assert sorted(page["count"] for page in pages(both)) == [7, 8]
    # `NOT team=c` is not a part of the rule's filter and asks for no group value. An
    # event can hold more than one team, so the group value does not answer it.
    assert pages(neither) == []


@pytest.mark.parametrize("stages", [
    ' | eval team="a" | stats count() as n by team | where n > 0',
    " | eval team=lower(team) | stats count() as n by team | where n > 0",
    ' | stats count() as n by team | eval team="a"',
    " | stats count() as n, values(team) as teams by eventName | rename eventName as team",
])
def test_a_group_value_the_query_made_proves_nothing(app, admin, person, clock, stages):
    """The alert says `team` = a, and the events behind it hold whatever they hold."""
    tia = person("tia", restriction_filter="team=a")
    write_rule(admin, clock, BASE + stages, group_by=["team"])
    evaluate(app, clock, keys(5, "B", first=600) + keys(6, "a", first=650))
    assert len(stored(app)) >= 1
    assert pages(tia) == []


def test_a_rule_that_reads_rows_through_another_query_is_not_shown(app, admin, person, clock):
    """Both events of the alert pass `team=a`. The alert is there because a row of team
    b names the same user, and that row does not exist for the reader."""
    tia = person("tia", restriction_filter="team=a")
    write_rule(admin, clock, BASE + " team=a userIdentity.userName in {{ " + BASE
               + " team=b | fields userIdentity.userName }}", group_by=[NAME, "team"])
    evaluate(app, clock, keys(1, "b", first=600) + keys(2, "a", first=650))
    alert, = stored(app)
    assert [sample["team"] for sample in alert["samples"]] == ["a", "a"]
    assert alert["provenance"]["events"] == {"all": False}
    assert pages(tia) == []
    assert len(pages(admin)) == 1


def test_readers_without_a_filter_are_not_concerned(app, admin, person, clock):
    ian = person("ian", indexes=["prod"])
    ned = person("ned", masked_fields=["sourceIPAddress"])
    write_rule(admin, clock, BASE + BY_NAME, title="{{ n }} keys")
    evaluate(app, clock, keys(4, "b", first=600) + keys(6, "a", first=650))
    for caller in (ian, ned, admin):
        assert seen_by(caller) == [("bob", 10)]
    assert pages(ned)[0]["title"] == "10 keys"


def test_an_alert_made_before_this_was_recorded_is_not_shown(app, admin, person, clock):
    tia, ian = person("tia", restriction_filter="team=a"), person("ian", indexes=["prod"])
    write_rule(admin, clock, BASE)
    evaluate(app, clock, keys(2, "a"))
    assert seen_by(tia) == [("bob", 2)]
    record, = app.store.list_all("alerts")
    app.store.patch("alerts", record.id, {"provenance": {"events": None}})
    assert "events" not in stored(app)[0]["provenance"]
    assert pages(tia) == []
    assert seen_by(ian) == [("bob", 2)]


# --------------------------------------------------------------------------- the record


def rule_of(query, group_by=(NAME,), **more):
    doc = yaml.safe_load(SPEC_RULE)
    doc.update({"sinks": [], "tests": [], "query": query, "group_by": list(group_by),
                "alert": {"title": "t"}})
    doc.update(more)
    return load_rule(doc)


def test_what_an_alert_says_about_its_events():
    def made(rule, key, records, samples, is_table=True, total=None):
        total = len(records) if total is None else total
        return events_made(rule, key, records, samples, total, is_table, T0 + 720)

    events = keys(3, "a", actor="carol")
    plain = rule_of(BASE + " team=a", group_by=["team", NAME])
    # `_type` is a built-in field: it is not a part that is compared.
    where = ['["term", "eventName", "=", "CreateAccessKey", false]',
             '["term", "team", "=", "a", false]']
    key = ("a", "carol")
    assert made(plain, key, events, events, False) == {"all": True, "where": where,
                                                       "same": ["team", NAME]}
    assert made(plain, key, events[:1], events, False, total=3)["all"] is True
    assert made(plain, key, events[:1], events, False, total=4)["all"] is False
    # A record that is not among the samples: something else made the alert too.
    assert made(plain, key, keys(1, "b", actor="carol"), events, False, total=3)["all"] is False
    assert made(plain, key, [], [], False, total=0)["all"] is False

    table = rule_of(BASE + BY_NAME)
    assert made(table, ("carol",), [{NAME: "carol", "n": 3}], events) == {
        "all": True, "where": where[:1], "same": [NAME]}
    # The samples do not add up to the count, or to this group, or there are none.
    assert made(table, ("carol",), [{NAME: "carol", "n": 4}], events)["all"] is False
    assert made(table, ("carol",), [{NAME: "carol", "n": "3"}], events)["all"] is False
    assert made(table, ("carl",), [{NAME: "carl", "n": 3}], events)["all"] is False
    assert made(table, ("carol",), [{NAME: "carol", "n": 3}], [])["all"] is False
    assert made(table, ("carol",), [{NAME: "carol", "n": 3}],
                events[:2] + keys(1, "a", actor="dave"))["all"] is False
    # As many samples as were counted, and a row that holds what none of them holds:
    # the two searches of one evaluation did not read the same events.
    seen = rule_of(BASE + " | stats count() as n, values(sourceIPAddress) as ips by " + NAME)
    rows = [{NAME: "carol", "n": 3, "ips": ["198.51.100.7", "203.0.113.9"]}]
    assert made(seen, ("carol",), rows, events)["all"] is False
    rows = [{NAME: "carol", "n": 3, "ips": sorted(set(e["sourceIPAddress"] for e in events))}]
    assert made(seen, ("carol",), rows, events)["all"] is True
    # A count of something else than events comes back from the samples or it does not.
    users = rule_of(BASE + " | stats dc(userIdentity.arn) as count by team", group_by=["team"])
    assert made(users, ("a",), [{"team": "a", "count": 1}], events) == {
        "all": True, "where": where[:1], "same": ["team"]}
    assert made(users, ("a",), [{"team": "a", "count": 2}], events)["all"] is False
    # The count was written again after `stats`: the group value is the query's own.
    again = rule_of(BASE + " | stats count() as n by team | eval n=1", group_by=["team"])
    assert made(again, ("a",), [{"team": "a", "n": 1}], events) == {
        "all": True, "where": where[:1], "same": []}
    moved = rule_of(BASE + " | rename team as squad", group_by=["team", "squad", NAME])
    assert made(moved, ("", "a", "carol"), events, events, False)["same"] == [NAME]
    joined = rule_of(BASE + " | join type=left {{ * }} on eventName")
    assert made(joined, ("carol",), events, events, False) == {"all": False}
    first_seen = load_rule({
        "id": "t.new-country", "name": "Sign-in from a new country", "severity": "medium",
        "type": "new_value", "query": "_type=okta:system action=login team=a",
        "fields": ["country"], "scope": ["user"], "baseline": "30d", "learning": "7d",
        "window": "10m", "every": "5m"})
    assert first_seen.is_new_value
    # It fires on what no earlier event held, and those events are not among the samples.
    found = made(first_seen, ("carol",), [{"count": 1}], events[:1])
    assert found["all"] is False and '["term", "team", "=", "a", false]' in found["where"]


def test_the_view_of_a_hand_made_alert():
    """`Visibility.alert` on records as the store holds them, without a server."""
    sample = {"_index": "prod", "_time": "2026-12-20T10:00:00Z", "team": "a", "account": 7}
    part = '["term", "team", "=", "a", false]'

    def alert(events, group=None):
        origin = {"indexes": ["prod"], "title": [], "runbook": [], "fields": [], "group": {},
                  "samples": {"stored": True}}
        if events is not None:
            origin["events"] = events
        return {"id": "alr_1", "rule_name": "r", "title": "r", "group": group or {},
                "samples": [sample], "count": 9, "provenance": origin}

    def shown(text, events, group=None):
        view = Visibility(DataScope([Grant("r", ["*"], text, ())]))
        return view.alert(alert(events, group)) is not None

    assert shown("team=a", {"all": True})
    for nothing in (None, {}, {"all": False}, {"all": "yes"}, {"all": 1}, [], "all",
                    {"all": False, "where": part, "same": []},
                    {"all": False, "where": [part], "same": "team"}):
        assert not shown("team=a", nothing), nothing
    said = {"all": False, "where": [part], "same": []}
    assert shown("team=a", said) and shown("team=a team=a", said)
    assert not shown("team=a account=7", said) and not shown('team="a"', said)
    assert not shown("team:a", said) and not shown("team=a*", said)
    assert shown("team=a or team=b", said) and shown("(team=a account=7) or team=a", said)
    assert not shown("NOT team=b", said)
    # The sample fails the filter, whatever the record says.
    assert not shown("team=b", {"all": True}) and not shown("team=b", said)
    # A part that asks for the group value.
    grouped = {"all": False, "where": [], "same": ["team", "account"]}
    assert shown("team=a", grouped, {"team": "a", "account": "7"})
    assert shown("team=a account=7", grouped, {"team": "a", "account": "7"})
    assert shown('team="a" (account=7 or account=8)', grouped, {"team": "a", "account": "7"})
    assert not shown("team=a", grouped, {"team": "A", "account": "7"})
    assert not shown("team=a", grouped, {"team": "", "account": "7"})
    assert not shown("team=a", grouped, {"account": "7"})
    assert not shown("team=a", grouped, {"team": ["a"]})
    assert not shown("team=a", {"all": False, "where": [], "same": ["account"]},
                     {"team": "a", "account": "7"})
    assert not shown("account>6", grouped, {"team": "a", "account": "7"})
    assert not shown("account=7.0", grouped, {"team": "a", "account": "7"})
    assert not shown("team=a NOT account=8", grouped, {"team": "a", "account": "7"})
    # A reader without a filter is shown it whatever the record says.
    assert Visibility(DataScope([Grant("r", ["prod"], None, ())])).alert(alert(None)) is not None
