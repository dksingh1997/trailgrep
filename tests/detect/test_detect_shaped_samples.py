"""An alert is judged on events as they are stored, not as the rule's query left them.

A rule runs as the system, over every index, whoever wrote it. The alert it makes is then
shown or hidden by the reader's data scope: masked fields are removed from the sample
events, and an alert is shown only when every sample event passes the reader's
restriction filter. Both are rules about the stored event: a mask is a path in it, and a
filter reads its fields.

A rule whose query returns events can change them on the way: `rename userIdentity as
actor` moves an object, `eval team="a"` writes a field. Such samples are not the stored
events any more. The alert says how its samples were made (`provenance.samples`), and
for a reader with masks or a filter:

- a column the query made is shown only when none of the fields it was made from is
  masked, and the normalised copy (`ecs`) of a changed event is not shown;
- the alert is not shown when the query changed a field the reader's filter reads;
- when the alert does not say how its samples were made, or the query's stages cannot
  be followed, the samples are withheld from a reader with masks and the alert is not
  shown to a reader with a filter.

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

from detect_fixtures import SPEC_RULE, T0, arn, key_event  # noqa: E402
from server_testlib import PASSWORD, Client, Clock, make_app  # noqa: E402

from trailgrep.detect.alerting import provenance  # noqa: E402
from trailgrep.detect.rules import validate_rule as load_rule  # noqa: E402
from trailgrep.server.visibility import Visibility  # noqa: E402

PERMISSIONS = ["alerts:read", "query:run", "indexes:read", "rules:read", "rules:write",
               "rules:promote"]
BASE = "_type=aws:cloudtrail eventName=CreateAccessKey"
MASKS = ["userIdentity.arn", "userIdentity.userName"]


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
    """`person("ned", masked_fields=[...])`: a user with one role of that data scope."""
    def make(name, permissions=PERMISSIONS, **scope):
        scope.setdefault("indexes", ["*"])
        made = admin.post("/v1/roles", {"name": "role-" + name, "permissions": list(permissions),
                                        "data_scope": scope})
        assert made.status == 201, made.data()
        created = admin.post("/v1/users", {"username": name + "@example.com",
                                           "password": PASSWORD, "roles": ["role-" + name]})
        assert created.status == 201, created.data()
        client = Client(app)
        assert client.login(name + "@example.com").status == 200
        return client
    return make


def write_rule(author, clock, query, group_by=("userIdentity.arn",), **more):
    """An active rule; its title uses no event field unless `alert` says otherwise."""
    clock.now = T0
    doc = yaml.safe_load(SPEC_RULE)
    doc.update({"sinks": [], "tests": [], "query": query, "group_by": list(group_by),
                "alert": {"title": "A key was made"}})
    doc.update(more)
    made = author.post("/v1/rules", doc)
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


def pages(caller):
    """Every alert the caller is shown, as its page."""
    listed = caller.get("/v1/alerts").json_body()
    return [caller.get("/v1/alerts/" + item["id"]).json_body() for item in listed["items"]]


def stored(app):
    return [record.body for record in app.store.list_all("alerts")]


def two_teams():
    return [key_event(650, actor="alice", _id="k0", team="a"),
            key_event(652, actor="carol", _id="k2", team="b", note="XROWX-carol")]


# --------------------------------------------------------------------------- masked fields


def test_a_plain_rule_shows_its_samples_without_the_masked_fields(app, admin, person, clock):
    """What held before and holds now: the samples are the stored events."""
    ned = person("ned", masked_fields=MASKS)
    write_rule(ned, clock, BASE)
    evaluate(app, clock, [key_event(650, actor="alice", _id="k0")])
    assert stored(app)[0]["provenance"]["samples"] == {"stored": True}
    assert ned.post("/v1/query", {"query": "userIdentity.arn=*"}).status == 403
    shown = pages(ned)
    assert len(shown) == 1 and "alice" not in str(shown[0])
    assert shown[0]["sample_events"][0]["userIdentity"] == {}
    assert shown[0]["sample_events"][0]["requestParameters"] == {"userName": "deploy-bot"}
    assert "sample_events" in shown[0]["redacted"]
    assert arn("alice") in str(pages(admin))             # it is there for the administrator


@pytest.mark.parametrize("stages, gone", [
    ("| rename userIdentity as actor", "actor"),
    ("| rename userIdentity.arn as who", "who"),
    ("| eval who=userIdentity.arn", "who"),
    ("| eval who=lower(userIdentity.userName)", "who"),
    ("| eval who=userIdentity.arn | rename who as whom", "whom"),
    ("| rename userIdentity as a | rename a as b", "b"),
    ('| rex userIdentity.arn "user/(?P<who>.+)"', "who"),
    ("| rename userIdentity as requestParameters", "requestParameters"),
    ("| eval sourceIPAddress=userIdentity.userName", "sourceIPAddress"),
    ("| eval requestParameters.who=userIdentity.userName", "requestParameters.who"),
])
def test_a_column_made_from_a_masked_field_is_not_shown(app, admin, person, clock, stages,
                                                        gone):
    ned = person("ned", masked_fields=MASKS)
    write_rule(ned, clock, BASE + " " + stages, group_by=["eventName"])
    evaluate(app, clock, [key_event(650, actor="alice", _id="k0")])
    assert "alice" in str(stored(app)[0]["samples"])     # the rule did put it there
    shown = pages(ned)
    assert len(shown) == 1
    assert "alice" not in str(shown[0]), shown[0]["sample_events"]
    sample = shown[0]["sample_events"][0]
    node = sample
    for part in gone.split("."):
        node = node.get(part) if isinstance(node, dict) else None
    assert node is None, sample
    # What the query did not touch is still shown, and the alert says something is gone.
    assert sample["eventName"] == "CreateAccessKey" and sample["_id"] == "k0"
    assert "sample_events" in shown[0]["redacted"]
    assert "alice" in str(pages(admin))


def test_a_reader_who_wrote_no_rule_is_not_shown_the_moved_field_either(app, admin, person,
                                                                       clock):
    rae = person("rae", permissions=["alerts:read", "query:run"], masked_fields=MASKS)
    write_rule(admin, clock, BASE + " | rename userIdentity as actor",
               group_by=["requestParameters.userName"])
    evaluate(app, clock, [key_event(650, actor="alice", _id="k0")])
    assert rae.post("/v1/query", {"query": "userIdentity.arn=*"}).status == 403
    listed = rae.get("/v1/alerts")
    assert listed.json_body()["total"] == 1 and "alice" not in str(listed.json_body())
    shown = pages(rae)
    assert len(shown) == 1 and "alice" not in str(shown[0])
    assert shown[0]["group_value"] == "deploy-bot"       # made from a field that is not masked


def test_a_column_made_from_fields_that_are_not_masked_stays(app, admin, person, clock):
    ned = person("ned", masked_fields=MASKS)
    write_rule(ned, clock, BASE + ' | eval target=upper(requestParameters.userName) '
                                  '| rename sourceIPAddress as from_ip')
    evaluate(app, clock, [key_event(650, actor="alice", _id="k0", ip="198.51.100.4")])
    sample = pages(ned)[0]["sample_events"][0]
    assert sample["target"] == "DEPLOY-BOT" and sample["from_ip"] == "198.51.100.4"
    assert sample["userIdentity"] == {} and "alice" not in str(sample)


def test_the_normalised_copy_of_a_changed_event_is_not_shown(app, admin, person, clock):
    """`ecs.user.name` is the masked `userIdentity.userName`. For a stored event the
    normaliser is run again without the masked fields and tells which `ecs` values stay.
    It cannot be asked about an event the query changed: a field the query wrote with
    the right guess would make it give the hidden value back."""
    from trailgrep.sources import get_source
    event = key_event(650, actor="alice", _id="k0")
    event["ecs"] = get_source("aws:cloudtrail").normalize(event)
    assert "alice" in str(event["ecs"])
    ned = person("ned", masked_fields=MASKS)
    write_rule(ned, clock, BASE + ' | eval userIdentity.userName="alice" '
                                  '| eval userIdentity.arn="%s"' % arn("alice"),
               group_by=["eventName"])
    evaluate(app, clock, [event])
    sample = pages(ned)[0]["sample_events"][0]
    assert "ecs" not in sample and "alice" not in str(sample), sample


@pytest.mark.parametrize("stages, name", [
    ("| eval a.b=userIdentity.arn | rename a as c", "c.b"),
    ("| rename userIdentity.arn as p.q | rename p as r", "r.q"),
    ("| rename userIdentity as actor", "actor.arn"),
    ("| eval userIdentity.x=userIdentity.arn | rename userIdentity as actor", "actor.x"),
])
def test_text_made_from_a_field_that_was_moved_twice_is_withheld(app, admin, person, clock,
                                                                 stages, name):
    """The title and the group value are made from a path into a column that was itself
    moved: `c.b` after `eval a.b = ... | rename a as c`. What they were made from is
    followed through both steps."""
    ned = person("ned", masked_fields=MASKS)
    write_rule(ned, clock, BASE + " " + stages, group_by=[name],
               alert={"title": "A key was made by {{ %s }}" % name,
                      "fields": [{"label": "Who", "value": "{{ %s }}" % name}]})
    evaluate(app, clock, [key_event(650, actor="alice", _id="k0")])
    assert "alice" in stored(app)[0]["title"] and stored(app)[0]["group"] == {name: arn("alice")}
    shown = pages(ned)
    assert len(shown) == 1 and "alice" not in str(shown[0]), shown[0]
    assert shown[0]["title"] == shown[0]["rule_name"] and shown[0]["fields"] == []
    assert shown[0]["group"] == {}
    assert {"title", "group", "fields", "sample_events"} <= set(shown[0]["redacted"])
    assert "alice" not in str(ned.get("/v1/alerts").json_body())


@pytest.mark.parametrize("query, title", [
    (BASE + " | stats count() as n by eventName "
            "| join type=left {{ eventName=CreateAccessKey }} on eventName prefix got",
     "Made by {{ got.userIdentity.arn }}"),
    (BASE + " | stats count() as n by eventName "
            "| join type=left {{ eventName=CreateAccessKey | head 1 }} on eventName prefix got",
     "Made by {{ got.userIdentity }}"),
    ("let seen = {{ eventName=CreateAccessKey }}; " + BASE + " | stats count() as n by eventName "
     "| join type=left $seen on eventName prefix got", "Made by {{ got.userIdentity.arn }}"),
])
def test_text_made_from_whole_events_of_a_subquery_is_withheld(app, admin, person, clock,
                                                              query, title):
    """A join takes every field of the events a subquery returns, under a prefix: the
    column `got.userIdentity.arn` is named nowhere in the query. Text made by such a
    rule may hold any field, so a reader with masks is not shown it. The sample events
    of this rule are stored events (its result is a table), without the masked fields."""
    ned = person("ned", masked_fields=MASKS)
    write_rule(ned, clock, query, group_by=["eventName"], alert={"title": title})
    evaluate(app, clock, [key_event(650, actor="alice", _id="k0")])
    assert "alice" in stored(app)[0]["title"]
    assert stored(app)[0]["provenance"]["samples"] == {"stored": True}
    shown = pages(ned)
    assert len(shown) == 1 and "alice" not in str(shown[0]), shown[0]
    assert shown[0]["title"] == shown[0]["rule_name"] and "title" in shown[0]["redacted"]
    assert shown[0]["sample_events"][0]["userIdentity"] == {}
    assert "alice" not in str(ned.get("/v1/alerts").json_body())
    assert "alice" in str(pages(admin)[0]["title"])


def test_a_title_that_reads_a_field_of_the_sample_under_a_column_is_withheld(app, admin,
                                                                           person, clock):
    """A name in a title is looked up in the row of the result and then in the newest
    sample event. An event that keeps its fields as dotted keys has `userIdentity.arn`
    as one key, and the title finds it there although the result has a column
    `userIdentity`, a count. The title is made from that field, not from the count."""
    flat = key_event(650, actor="alice", _id="k0")
    del flat["userIdentity"]
    flat.update({"userIdentity.arn": arn("alice"), "userIdentity.userName": "alice"})
    ned = person("ned", masked_fields=MASKS)
    write_rule(ned, clock, BASE + " | stats count() as userIdentity by eventName",
               group_by=["eventName"], alert={"title": "Made by {{ userIdentity.arn }}"})
    evaluate(app, clock, [flat])
    assert stored(app)[0]["title"] == "Made by " + arn("alice")
    assert stored(app)[0]["provenance"]["title"] == ["userIdentity.arn"]
    shown = pages(ned)
    assert len(shown) == 1 and "alice" not in str(shown[0]), shown[0]
    assert shown[0]["title"] == shown[0]["rule_name"] and "title" in shown[0]["redacted"]


def test_a_plain_value_the_query_wrote_does_not_vouch_for_the_field(app, admin, person, clock):
    """Text made from an object is withheld when a masked field lies below it, unless the
    stored samples show that the field holds plain text. A value that the query wrote
    at that path says nothing about what the field held."""
    ned = person("ned", masked_fields=["requestParameters.userName"])
    write_rule(ned, clock, BASE + ' | rename requestParameters as moved '
                                  '| eval requestParameters="plain"',
               alert={"title": "A key was made: {{ moved }}"})
    evaluate(app, clock, [key_event(650, actor="alice", _id="k0")])
    assert "deploy-bot" in stored(app)[0]["title"]
    shown = pages(ned)
    assert len(shown) == 1 and "deploy-bot" not in str(shown[0]), shown[0]
    assert shown[0]["title"] == shown[0]["rule_name"] and "title" in shown[0]["redacted"]
    assert "moved" not in shown[0]["sample_events"][0]
    assert shown[0]["sample_events"][0]["requestParameters"] == "plain"   # made from nothing


@pytest.mark.parametrize("stages", [
    "| join type=left {{ eventName=CreateAccessKey | rename userIdentity as actor }} "
    "on eventName",
    "| join type=left {{ eventName=CreateAccessKey }} on eventName prefix other",
    "| eval who=toscalar({{ eventName=CreateAccessKey | fields userIdentity.arn }})",
])
def test_samples_of_a_query_that_cannot_be_followed_are_withheld(app, admin, person, clock,
                                                                 stages):
    ned = person("ned", masked_fields=MASKS)
    write_rule(ned, clock, BASE + " " + stages, group_by=["eventName"])
    evaluate(app, clock, [key_event(650, actor="alice", _id="k0")])
    assert stored(app), "the rule made no alert"
    assert "alice" in str(stored(app)[0]["samples"])
    shown = pages(ned)
    assert len(shown) == 1 and "alice" not in str(shown[0])
    assert shown[0]["sample_events"] == [] and "sample_events" in shown[0]["redacted"]


def test_an_alert_that_does_not_say_how_its_samples_were_made(app, admin, person, clock):
    """An alert made before this was recorded. Its samples may be changed events: they
    are withheld from a reader with masks, and a reader with a filter is not shown it.
    An alert of a stream rule never held anything but stored events."""
    ned = person("ned", masked_fields=MASKS)
    tia = person("tia", restriction_filter="team=a")
    ian = person("ian", indexes=["main", "other", "prod"])   # every index the rule read
    write_rule(admin, clock, BASE + " | rename userIdentity as actor", group_by=["eventName"])
    evaluate(app, clock, [key_event(650, actor="alice", _id="k0", team="a")])
    record = app.store.list_all("alerts")[0]
    app.store.patch("alerts", record.id, {"provenance": {"samples": None}})   # null removes
    assert "samples" not in stored(app)[0]["provenance"]
    assert pages(ned)[0]["sample_events"] == [] and "alice" not in str(pages(ned))
    assert pages(tia) == []
    assert len(pages(ian)) == 1 and "alice" in str(pages(ian))   # limited by index only
    assert "alice" in str(pages(admin))
    app.store.patch("alerts", record.id, {"mode": "stream"})
    assert len(pages(tia)) == 1 and len(pages(ned)[0]["sample_events"]) == 1


TRAIL_RULE = {
    "id": "aws.cloudtrail.trail-deleted", "name": "CloudTrail trail deleted",
    "severity": "high", "status": "active",
    "query": "_type=aws:cloudtrail eventName=DeleteTrail",
    "window": "5m", "every": "1m", "group_by": ["userIdentity.arn"], "dedup": "1h",
    "alert": {"title": "Trail deleted by {{ userIdentity.arn }}"},
}
BOTH_RULE = {
    "id": "aws.correlation.new-key-and-trail-deleted", "type": "correlation",
    "name": "Access key created and audit trail deleted by one principal",
    "severity": "critical", "status": "active", "entity": "userIdentity.arn", "within": "30m",
    "all_of": ["aws.iam.access-key-created-for-another-user", "aws.cloudtrail.trail-deleted"],
}


def test_the_parts_of_a_correlation_alert_are_not_shown_to_a_limited_reader(app, admin, person,
                                                                            clock):
    """The sample events of a correlation alert are summaries of the alerts it is made of,
    with the title and the group value each was given: text made from events, at no path
    of a stored event. A mask cannot find the hidden field in them and a filter has no
    event to read, so a reader with masks is not shown them and a reader with a filter is
    not shown the alert."""
    ned = person("ned", masked_fields=MASKS)
    tia = person("tia", restriction_filter="team=a")
    clock.now = T0
    first = yaml.safe_load(SPEC_RULE)
    first.update({"sinks": [], "tests": []})
    for doc in (first, TRAIL_RULE, BOTH_RULE):
        made = admin.post("/v1/rules", doc)
        assert made.status == 201, made.data()
    gone = key_event(660, actor="alice", _id="t0", team="a")
    gone["eventName"] = "DeleteTrail"
    clock.now = T0 + 700
    events = [key_event(650, actor="alice", _id="k0", team="a"), gone]
    app.engine.add("prod", events)
    service = app.services["detect"]
    for event in events:
        service.observer("prod")(dict(event))
    service.tick(T0 + 720)
    service.tick(T0 + 780)
    service.drain()
    clock.now = T0 + 790
    both = [alert for alert in stored(app) if alert["rule_id"] == BOTH_RULE["id"]]
    assert len(both) == 1 and both[0]["provenance"]["samples"] == {"stored": False}
    assert "alice" in str(both[0]["samples"])           # in the titles and groups of its parts

    def mine(caller):
        return [page for page in pages(caller) if page["rule_id"] == BOTH_RULE["id"]]

    assert len(mine(admin)) == 1 and "alice" in str(mine(admin)[0]["sample_events"])
    shown = mine(ned)
    assert len(shown) == 1 and shown[0]["sample_events"] == []
    assert "sample_events" in shown[0]["redacted"]
    assert "alice" not in str(pages(ned)) and "alice" not in str(ned.get("/v1/alerts").json_body())
    assert mine(tia) == []
    assert [page["rule_id"] for page in pages(tia)] != []   # the parts, whose rows she may see


# --------------------------------------------------------------------------- restriction filter


def test_a_plain_rule_follows_the_restriction_filter(app, admin, person, clock):
    tia = person("tia", restriction_filter="team=a")
    write_rule(tia, clock, BASE)
    evaluate(app, clock, two_teams())
    assert tia.post("/v1/query", {"query": "team=b"}).json_body()["events"] == []
    shown = pages(tia)
    assert [page["group_value"] for page in shown] == [arn("alice")]
    assert "XROWX" not in str(shown)
    assert admin.get("/v1/alerts").json_body()["total"] == 2


@pytest.mark.parametrize("stages", [
    '| eval was=team | eval team="a"',
    '| eval team="a"',
    "| rename team as was | rename eventName as team",
    '| rename team as was | eval team="a"',
    '| rex eventName "(?P<team>a)"',
    '| eval team.name="a"',
    "| fields - team",
    "| rename team as was",
])
def test_a_rule_that_changes_the_filtered_field_shows_nothing_to_that_reader(
        app, admin, person, clock, stages):
    tia = person("tia", restriction_filter="team=a")
    write_rule(tia, clock, BASE + " " + stages)
    evaluate(app, clock, two_teams())
    assert len(stored(app)) == 2
    shown = pages(tia)
    assert shown == [], [page["sample_events"] for page in shown]
    assert tia.get("/v1/alerts").json_body()["total"] == 0
    assert "XROWX" not in str(tia.get("/v1/alerts").json_body())
    assert admin.get("/v1/alerts").json_body()["total"] == 2


@pytest.mark.parametrize("text, stages", [
    ("not team=b", "| fields - team"),
    ("not team=b", "| rename team as was"),
    ("team!=b", '| eval team="c"'),
    ("not note=*", "| fields - note"),
    ("not note=*", "| rename note as remark"),
    ("a", '| eval extra="a"'),
    ("te*=a", '| eval tea="a"'),
    ("team=a or squad=a", '| eval squad="a"'),
])
def test_a_filter_that_passes_what_is_missing_is_not_fooled_by_a_dropped_field(
        app, admin, person, clock, text, stages):
    """`not team=b` is true of an event without `team`. A rule that drops the field must
    not make the row of team b pass; nor may a free-text filter or a field glob be
    satisfied by a field the query wrote."""
    tia = person("tia", restriction_filter=text)
    write_rule(tia, clock, BASE + " " + stages)
    evaluate(app, clock, two_teams())
    assert len(stored(app)) == 2
    shown = pages(tia)
    assert not [page for page in shown if page["group_value"] == arn("carol")], shown
    assert "XROWX" not in str(shown) and "carol" not in str(shown)


def test_a_rule_that_changes_other_fields_is_still_judged_by_the_filter(app, admin, person,
                                                                       clock):
    tia = person("tia", restriction_filter="team=a")
    write_rule(tia, clock, BASE + " | eval who=userIdentity.userName | rename note as remark")
    evaluate(app, clock, two_teams())
    shown = pages(tia)
    assert [page["group_value"] for page in shown] == [arn("alice")]
    assert shown[0]["sample_events"][0]["who"] == "alice" and "XROWX" not in str(shown)


@pytest.mark.parametrize("stages", [
    '| eval _index="lab"',
    "| rename _index as came_from",
    "| fields - _index",
    '| eval _index.name="lab"',
])
def test_a_sample_whose_index_the_query_wrote_is_judged_by_every_index(app, admin, clock,
                                                                      stages):
    """The masks and the filter of a role belong to an index, and a sample event says
    which index it came from in `_index`. A query can write that field. The reader here
    has masks (or a filter) on `prod` and none on `lab`; the events are in `prod`."""
    def reader(name, **prod):
        for index, scope in (("prod", prod), ("lab", {}), ("main", {}), ("other", {})):
            made = admin.post("/v1/roles", {
                "name": "%s-%s" % (name, index), "permissions": PERMISSIONS,
                "data_scope": dict(scope, indexes=[index])})
            assert made.status == 201, made.data()
        created = admin.post("/v1/users", {
            "username": name + "@example.com", "password": PASSWORD,
            "roles": ["%s-%s" % (name, index) for index in ("prod", "lab", "main", "other")]})
        assert created.status == 201, created.data()
        client = Client(app)
        assert client.login(name + "@example.com").status == 200
        return client

    ned, tia = reader("ned", masked_fields=MASKS), reader("tia", restriction_filter="team=a")
    write_rule(admin, clock, BASE + " " + stages, group_by=["eventName"])
    evaluate(app, clock, [key_event(652, actor="carol", _id="k2", team="b", note="XROWX")])
    assert len(stored(app)) == 1 and "carol" in str(stored(app)[0]["samples"])
    assert "prod" in stored(app)[0]["provenance"]["indexes"]   # the query read it
    shown = pages(ned)
    assert len(shown) <= 1 and "carol" not in str(shown), shown
    assert pages(tia) == [] and "XROWX" not in str(tia.get("/v1/alerts").json_body())


def test_a_filtered_reader_sees_no_alert_of_a_query_that_cannot_be_followed(app, admin,
                                                                            person, clock):
    tia = person("tia", restriction_filter="team=a")
    write_rule(tia, clock, BASE + " | join type=left {{ team=b | stats values(note) as notes "
                                  "by eventName }} on eventName")
    evaluate(app, clock, two_teams())
    assert len(stored(app)) == 2 and "XROWX" in str(stored(app))
    assert pages(tia) == []


# --------------------------------------------------------------------------- what is recorded


def rule_of(query, **more):
    doc = yaml.safe_load(SPEC_RULE)
    doc.update({"sinks": [], "tests": [], "query": query, "alert": {"title": "A key was made"}})
    doc.update(more)
    return load_rule(doc)


def test_a_table_and_a_stream_rule_keep_stored_events(app, admin, clock):
    write_rule(admin, clock, BASE + " | stats count() as n by userIdentity.arn | where n > 0")
    evaluate(app, clock, two_teams())
    found = stored(app)
    assert len(found) == 2
    for alert in found:
        assert alert["provenance"]["samples"] == {"stored": True}
        assert alert["samples"][0]["userIdentity"]["arn"] == alert["group"]["userIdentity.arn"]


def test_provenance_says_how_the_samples_were_made():
    plain = provenance(rule_of(BASE), [{"_index": "prod"}], returned=True)
    assert plain["samples"] == {"stored": True}
    moved = rule_of(BASE + " | rename userIdentity as actor")
    assert provenance(moved, [{"_index": "prod"}], returned=True)["samples"] == {
        "stored": False, "changed": ["actor", "userIdentity"],
        "made": {"actor": ["userIdentity"]}}
    # The same rule, when its samples were read from the index again (a table, a stream).
    assert provenance(moved, [{"_index": "prod"}])["samples"] == {"stored": True}
    lost = rule_of(BASE + " | join type=left {{ * }} on eventName")
    assert provenance(lost, [{"_index": "prod"}], returned=True)["samples"] == {"stored": False}
    # A first-seen rule reads its sample events from the index: stored events.
    first_seen = load_rule({
        "id": "t.new-country", "name": "Sign-in from a new country", "severity": "medium",
        "type": "new_value", "query": "_type=okta:system action=login", "fields": ["country"],
        "scope": ["user"], "baseline": "30d", "learning": "7d", "window": "10m", "every": "5m"})
    assert first_seen.is_new_value
    assert provenance(first_seen, [{"_index": "prod"}])["samples"] == {"stored": True}


def test_the_view_of_a_hand_made_alert():
    """`Visibility.alert` on records as the store holds them, without a server."""
    from trailgrep.auth.scope import DataScope, Grant
    sample = {"_index": "prod", "_time": "2026-12-20T10:00:00Z", "team": "b", "was": "b",
              "actor": {"arn": arn("carol")}, "eventName": "CreateAccessKey"}
    alert = {"id": "alr_1", "rule_name": "r", "title": "r", "group": {}, "samples": [sample],
             "provenance": {"indexes": ["prod"], "title": [], "runbook": [], "fields": [],
                            "group": {}, "events": {"all": True}}}

    def view(**scope):
        return Visibility(DataScope([Grant("r", ["*"], scope.get("filter"),
                                           scope.get("masked", ()))]))

    def with_samples(made):
        return dict(alert, provenance=dict(alert["provenance"], samples=made))

    masked, filtered = view(masked=["userIdentity.arn"]), view(filter="team=b")
    for made in (None, "stored", {"stored": "yes"}, {"stored": False}, {"stored": False,
                 "changed": "actor"}, {"stored": False, "changed": ["actor"], "made": []},
                 {"stored": False, "changed": [1], "made": {}}, []):
        shown = masked.alert(with_samples(made))
        assert shown["samples"] == [] and shown["redacted"] == ["sample_events"], made
        assert filtered.alert(with_samples(made)) is None, made
    assert masked.alert(alert)["samples"] == [] and filtered.alert(alert) is None
    exact = {"stored": False, "changed": ["actor", "userIdentity", "was"],
             "made": {"actor": ["userIdentity"], "was": ["team"]}}
    shown = masked.alert(with_samples(exact))
    assert shown["samples"] == [dict((key, value) for key, value in sample.items()
                                     if key != "actor")]
    assert filtered.alert(with_samples(exact))["samples"] == [sample]
    assert view(filter="was=b").alert(with_samples(exact)) is None
    assert view(filter="actor.arn=*").alert(with_samples(exact)) is None
    assert view(filter="userIdentity.type=*").alert(with_samples(exact)) is None
    # A name with a wildcard stands for names this code cannot list: the filter is not
    # trusted with such a sample.
    wild = {"stored": False, "changed": ["act*"], "made": {}}
    assert view(filter="team=b").alert(with_samples(wild)) is None
    # A column the record names and does not account for is not shown.
    loose = {"stored": False, "changed": ["actor"], "made": {}}
    assert "actor" not in masked.alert(with_samples(loose))["samples"][0]
    # Someone who is not limited sees the alert as stored, whatever it says.
    assert view().alert(with_samples(None)) == with_samples(None)
