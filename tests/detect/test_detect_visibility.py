"""A role's data scope applies to alerts, not only to searches.

Alerts are kept in the control store, so the scope `App.query` applies to a search does
not reach them by itself. `trailgrep.server.visibility` is the one rule, and these tests go
through the real routes: indexes, the restriction filter and masked fields each decide
what a caller sees of an alert. An alert whose read did not say where its events came
from names every index its rule names, and is shown to nobody who reads fewer; one that
names no index at all is shown to nobody whose scope is limited.
"""

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import T0, arn, key_event  # noqa: E402
from test_detect_routes import KEY_RULE, Env, doc  # noqa: E402

from trailgrep.detect.alerting import provenance, template_names  # noqa: E402
from trailgrep.detect.rules import validate_rule as load_rule  # noqa: E402
from trailgrep.server.visibility import Visibility  # noqa: E402

RULE_NAME = "IAM access key created for another user"
READ = ["alerts:read", "alerts:write"]
ROLES = [
    {"name": "prod-only", "permissions": READ, "indexes": ["prod"]},
    {"name": "prod-not-bob", "permissions": READ, "indexes": ["prod"],
     "restriction_filter": "not userIdentity.userName=bob"},
    {"name": "no-ip", "permissions": READ, "indexes": ["*"],
     "masked_fields": ["sourceIPAddress"]},
    {"name": "no-params", "permissions": READ, "indexes": ["*"],
     "masked_fields": ["requestParameters.**"]},
    {"name": "no-arn", "permissions": READ, "indexes": ["*"],
     "masked_fields": ["userIdentity.arn"]},
    {"name": "everything", "permissions": READ, "indexes": ["*"]},
]


@pytest.fixture
def env(tmp_path):
    """Three alerts of the spec rule: alice's and bob's events went to the index `prod`,
    carol's to `lab`. A fourth, dave's, was made without saying where its event went:
    it names every index its rule names (`*`, the rule names none), so it is shown to
    a role that reads every index and to no other."""
    env = Env(tmp_path)
    for role in ROLES:
        env.app.store.create("roles", dict(role))
    env.ok("POST", "/v1/rules", doc(sinks=[]), status=201)
    env.clock.time = T0 + 700
    prod, lab = env.service.observer("prod"), env.service.observer("lab")
    prod(key_event(650, actor="alice", _id="k0", ip="198.51.100.4"))
    prod(key_event(651, actor="bob", _id="k1", ip="198.51.100.5"))
    lab(key_event(652, actor="carol", _id="k2", ip="198.51.100.6"))
    env.service.observe(key_event(653, actor="dave", _id="k3"))
    env.service.tick(T0 + 720)
    env.service.drain()
    env.clock.time = T0 + 730
    return env


def actors(listing):
    return sorted(item["group_value"].rsplit("/", 1)[-1] if item["group_value"] else "?"
                  for item in listing["items"])


def by_actor(env, role=None):
    found = {}
    for item in env.ok("GET", "/v1/alerts", role=role)["items"]:
        found[(item["group_value"] or "?").rsplit("/", 1)[-1]] = item
    return found


def test_a_detection_records_where_it_came_from(env):
    stored = {record.body["group"]["userIdentity.arn"].rsplit("/", 1)[-1]: record.body
              for record in env.app.store.list_all("alerts")}
    origin = stored["alice"]["provenance"]
    assert origin["indexes"] == ["prod"] and stored["carol"]["provenance"]["indexes"] == ["lab"]
    assert origin["indexes_from"] == "read"
    # dave's event did not say where it went: every index the rule names, and said so.
    assert stored["dave"]["provenance"]["indexes"] == ["*"]
    assert stored["dave"]["provenance"]["indexes_from"] == "rule"
    assert origin["title"] == ["requestParameters.userName", "userIdentity.arn"]
    assert origin["fields"] == [["sourceIPAddress"]] and origin["runbook"] == []
    assert origin["group"] == {"userIdentity.arn": ["userIdentity.arn"]}
    assert stored["alice"]["samples"][0]["_index"] == "prod"


def test_without_a_limit_every_alert_is_shown_as_stored(env):
    for role in (None, "everything", "analyst"):
        listed = env.ok("GET", "/v1/alerts", role=role)
        assert actors(listed) == ["alice", "bob", "carol", "dave"] and listed["total"] == 4
        assert all("redacted" not in item for item in listed["items"])


def test_an_alert_is_shown_only_when_every_index_it_came_from_is_readable(env):
    listed = env.ok("GET", "/v1/alerts", role="prod-only")
    assert actors(listed) == ["alice", "bob"] and listed["total"] == 2
    everything = by_actor(env)
    page = env.ok("GET", "/v1/alerts/" + everything["alice"]["id"], role="prod-only")
    assert page["title"].endswith(arn("alice")) and "redacted" not in page
    # carol's came from `lab`; dave's does not say where it came from: neither is there
    for hidden in ("carol", "dave"):
        url = "/v1/alerts/" + everything[hidden]["id"]
        assert env.refused("GET", url, role="prod-only", status=404)["code"] == "not_found"
        env.refused("PATCH", url, {"action": "acknowledge"}, role="prod-only", status=404)
        assert env.app.store.get("alerts", everything[hidden]["id"]).body["status"] == "open"


def test_a_bulk_change_skips_alerts_outside_the_scope(env):
    everything = by_actor(env)
    ids = [everything[name]["id"] for name in ("alice", "carol", "dave")]
    done = env.ok("PATCH", "/v1/alerts", {"ids": ids, "action": "acknowledge"},
                  role="prod-only")
    assert done["updated"] == 1 and [item["id"] for item in done["items"]] == [ids[0]]
    assert done["failed"] == [{"id": ids[1], "error": "No such alert."},
                              {"id": ids[2], "error": "No such alert."}]
    assert env.app.store.get("alerts", ids[1]).body["status"] == "open"


def test_the_restriction_filter_hides_alerts_made_from_rows_it_hides(env):
    listed = env.ok("GET", "/v1/alerts", role="prod-not-bob")
    assert actors(listed) == ["alice"] and listed["total"] == 1
    env.refused("GET", "/v1/alerts/" + by_actor(env)["bob"]["id"], role="prod-not-bob",
                status=404)


def test_a_masked_field_leaves_the_samples_and_the_text_made_from_it(env):
    seen = by_actor(env, role="no-ip")
    # The role reads every index, so also dave's alert, whose origin is every index.
    assert sorted(seen) == ["alice", "bob", "carol", "dave"]
    assert "sourceIPAddress" not in json.dumps(
        env.ok("GET", "/v1/alerts/" + seen["dave"]["id"], role="no-ip")["sample_events"])
    page = env.ok("GET", "/v1/alerts/" + seen["alice"]["id"], role="no-ip")
    assert page["title"] == "Access key created for deploy-bot by " + arn("alice")
    assert page["fields"] == [] and "198.51.100.4" not in json.dumps(page)
    assert "sourceIPAddress" not in page["sample_events"][0]
    assert page["sample_events"][0]["requestParameters"] == {"userName": "deploy-bot"}
    assert page["redacted"] == ["sample_events", "fields"]
    assert "hides fields" in page["redacted_note"]
    assert seen["alice"]["redacted"] == ["sample_events", "fields"]


def test_a_title_made_from_a_masked_field_becomes_the_rule_name(env):
    seen = by_actor(env, role="no-params")
    page = env.ok("GET", "/v1/alerts/" + seen["alice"]["id"], role="no-params")
    assert page["title"] == RULE_NAME and seen["alice"]["title"] == RULE_NAME
    assert "deploy-bot" not in json.dumps(page)
    # An object that held only masked fields goes with them: `{}` would say so.
    assert "requestParameters" not in page["sample_events"][0]
    assert page["fields"] == [{"label": "Source IP", "value": "198.51.100.4"}]
    assert page["redacted"] == ["sample_events", "title"]
    assert page["group_value"] == arn("alice"), "the group field is not masked"


def test_a_masked_group_field_takes_the_group_and_the_entities_with_it(env):
    listed = env.ok("GET", "/v1/alerts", role="no-arn")
    assert listed["total"] == 4
    for item in listed["items"]:
        assert item["group"] == {} and item["group_value"] is None and item["entities"] == []
        assert item["title"] == RULE_NAME and "group" in item["redacted"]
        page = env.ok("GET", "/v1/alerts/" + item["id"], role="no-arn")
        text = json.dumps(page)
        assert "arn:aws:iam" not in text, "not in the title, the group, why or the samples"
        assert page["sample_events"][0]["userIdentity"] == {
            "userName": page["sample_events"][0]["userIdentity"]["userName"]}


def test_the_filtered_list_pages_without_gaps_or_repeats(env):
    first = env.ok("GET", "/v1/alerts?limit=1", role="prod-only")
    assert len(first["items"]) == 1 and first["next"] and first["total"] == 2
    second = env.ok("GET", "/v1/alerts?limit=1&cursor=" + first["next"], role="prod-only")
    assert len(second["items"]) == 1 and second["next"] is None
    assert actors({"items": first["items"] + second["items"]}) == ["alice", "bob"]
    env.refused("GET", "/v1/alerts?cursor=nonsense", role="prod-only", status=400)


def test_earlier_alerts_on_the_page_follow_the_same_rule(env):
    # a second alert for alice an hour later, this time from `lab`
    env.clock.time = T0 + 4400
    env.service.observer("lab")(key_event(4350, actor="alice", _id="k9"))
    env.service.tick(T0 + 4380)
    env.service.drain()
    newest = [item for item in env.ok("GET", "/v1/alerts")["items"]
              if item["group_value"] == arn("alice")]
    assert len(newest) == 2
    full = env.ok("GET", "/v1/alerts/" + newest[0]["id"])
    assert len(full["earlier"]) == 1
    old = env.ok("GET", "/v1/alerts/" + newest[1]["id"], role="prod-only")
    assert old["earlier"] == [], "the alert from `lab` is not listed for this caller"


# --------------------------------------------------------------------------- the pieces


def test_template_names_errs_towards_more_names():
    assert template_names("{{ userIdentity.arn }} made {{ user_names | join(', ') }}") \
        == ["userIdentity.arn", "user_names", "join"]
    found = template_names("{% if count > 3 %}x{% endif %} {{ `x-forwarded-for` }} "
                           "{{ a.b-c }} {{ 'not.a.name' ~ sourceIPAddress }}")
    assert {"count", "x-forwarded-for", "a.b", "c", "a.b-c", "sourceIPAddress"} <= set(found)
    assert "not.a.name" not in found
    assert template_names("no placeholders") == [] and template_names(None) == []


def test_provenance_follows_columns_back_to_the_fields_they_were_made_from():
    rule = load_rule(doc(
        query="_type=aws:cloudtrail eventName=CreateAccessKey\n"
              "| stats count() as n, values(requestParameters.userName) as names, "
              "values(sourceIPAddress) as ips by userIdentity.arn\n| where n >= 1",
        alert={"title": "{{ group.userIdentity.arn }} made keys for {{ names }}",
               "fields": [{"label": "IPs", "value": "{{ ips }}"},
                          {"label": "Count", "value": "{{ n }} in {{ window }}"}]}))
    samples = [{"_index": "b"}, {"_index": "a"}, {"_index": "b"}]
    origin = provenance(rule, samples, indexes=["a", "b", "c"])
    assert origin["indexes"] == ["a", "b", "c"] and origin["indexes_from"] == "read"
    # The samples are a few of the events: alone they do not say where all came from.
    unknown = provenance(rule, samples)
    assert unknown["indexes"] == ["*", "a", "b"] and unknown["indexes_from"] == "rule"
    assert provenance(rule, samples, named=["a", "b", "z"])["indexes"] == ["a", "b", "z"]
    assert origin["title"] == ["requestParameters.userName", "userIdentity.arn"]
    assert origin["fields"] == [["sourceIPAddress"], []]
    assert origin["group"] == {"userIdentity.arn": ["userIdentity.arn"]}


def test_a_rule_that_names_its_indexes_gives_an_origin_without_samples():
    rule = load_rule(doc(query="_index=prod _type=aws:cloudtrail eventName=CreateAccessKey"))
    assert provenance(rule)["indexes"] == ["prod"]
    assert provenance(rule)["indexes_from"] == "rule"
    # A pattern does not say which index it was: the detection is held to all of it.
    rule = load_rule(doc(query="_index=prod-* eventName=CreateAccessKey"))
    assert provenance(rule)["indexes"] == ["prod-*"]
    rule = load_rule(doc(query="eventName=CreateAccessKey"))
    assert provenance(rule)["indexes"] == ["*"]


class _Scope(object):
    """A data scope that reads every index but cannot say how."""

    def for_index(self, index):
        raise RuntimeError("no answer")


def test_visibility_fails_closed():
    alert = {"id": "a1", "rule_name": "R", "title": "T", "samples": [{"_index": "x", "a": 1}],
             "provenance": {"indexes": ["x"]}}
    assert Visibility(None).alert(alert) is alert, "no scope object: the system itself"
    broken = Visibility(_Scope())
    assert broken.unrestricted is False and broken.alert(alert) is None
    assert broken.event("x", {"a": 1}) is None and broken.reads("x") is False
    assert Visibility.of(object()).alert(alert) is None, "a caller about whom nothing is known"
