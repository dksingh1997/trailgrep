"""A correlation alert comes from the indexes of the detections it is made of.

Without that origin a reader whose role reads a part of the data could see no live
correlation alert at all (`trailgrep.server.visibility` hides what does not say where it
came from). With it, such a reader sees a correlation alert when every part came from
an index they may read, and only then."""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import T0, arn, key_event  # noqa: E402
from test_detect_routes import Env, doc  # noqa: E402

from trailgrep.detect.evaluator import _origins  # noqa: E402

READ = ["alerts:read", "alerts:write"]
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


def trail_event(seconds, actor, **extra):
    event = key_event(seconds, actor=actor, **extra)
    event["eventName"] = "DeleteTrail"
    return event


@pytest.fixture
def env(tmp_path):
    """Three principals each created a key and deleted a trail. alice: both events in
    `prod`. carol: the key in `prod`, the trail in `lab`. dave: the key in `prod`, the
    trail from an event that does not say which index it went to."""
    env = Env(tmp_path)
    env.app.store.create("roles", {"name": "prod-only", "permissions": READ,
                                   "indexes": ["prod"]})
    env.app.store.create("roles", {"name": "prod-and-lab", "permissions": READ,
                                   "indexes": ["prod", "lab"]})
    env.ok("POST", "/v1/rules", doc(sinks=[]), status=201)
    env.ok("POST", "/v1/rules", TRAIL_RULE, status=201)
    env.ok("POST", "/v1/rules", BOTH_RULE, status=201)
    env.clock.time = T0 + 700
    prod, lab = env.service.observer("prod"), env.service.observer("lab")
    for number, actor in enumerate(("alice", "carol", "dave")):
        prod(key_event(650 + number, actor=actor, _id="k%d" % number))
    prod(trail_event(660, "alice", _id="t0"))
    lab(trail_event(661, "carol", _id="t1"))
    env.service.observe(trail_event(662, "dave", _id="t2"))
    env.service.tick(T0 + 720)
    env.service.tick(T0 + 780)
    env.service.drain()
    env.clock.time = T0 + 790
    return env


def correlated(env, role=None):
    listed = env.ok("GET", "/v1/alerts?rule_id=%s" % BOTH_RULE["id"], role=role)
    return sorted(item["group_value"].rsplit("/", 1)[-1] for item in listed["items"])


def test_a_correlation_alert_records_the_indexes_of_its_parts(env):
    stored = {record.body["group"]["userIdentity.arn"].rsplit("/", 1)[-1]: record.body
              for record in env.app.store.list_all("alerts")
              if record.body["rule_id"] == BOTH_RULE["id"]}
    assert sorted(stored) == ["alice", "carol", "dave"]
    assert stored["alice"]["provenance"]["indexes"] == ["prod"]
    assert stored["carol"]["provenance"]["indexes"] == ["lab", "prod"]
    # One part of dave's does not say where it came from: that part names every index
    # its rule names (`*`, the rule names none), and the whole names it with it.
    assert stored["dave"]["provenance"]["indexes"] == ["*", "prod"]


def test_a_scoped_reader_sees_a_correlation_alert_whose_parts_are_all_in_scope(env):
    assert correlated(env) == ["alice", "carol", "dave"]
    assert correlated(env, "prod-only") == ["alice"]
    assert correlated(env, "prod-and-lab") == ["alice", "carol"]
    everything = {item["group_value"].rsplit("/", 1)[-1]: item for item in env.ok(
        "GET", "/v1/alerts?rule_id=%s" % BOTH_RULE["id"])["items"]}
    shown = env.ok("GET", "/v1/alerts/" + everything["alice"]["id"], role="prod-only")
    assert shown["group_value"] == arn("alice")
    for hidden in ("carol", "dave"):
        url = "/v1/alerts/" + everything[hidden]["id"]
        assert env.refused("GET", url, role="prod-only", status=404)["code"] == "not_found"
    url = "/v1/alerts/" + everything["dave"]["id"]
    assert env.refused("GET", url, role="prod-and-lab", status=404)["code"] == "not_found"


def test_one_part_of_unknown_origin_makes_the_whole_unknown():
    known = {"provenance": {"indexes": ["prod"], "indexes_from": "read"}}
    named = {"provenance": {"indexes": ["lab", "prod"], "indexes_from": "rule"}}
    assert _origins([known, named]) == ("lab", "prod")
    assert _origins([known, {"provenance": {"indexes": [], "indexes_from": "read"}}]) is None
    assert _origins([known, {}]) is None and _origins([known, {"provenance": None}]) is None
    # A part recorded before detections said how their indexes were found: what it
    # names may be the indexes of its samples alone.
    assert _origins([known, {"provenance": {"indexes": ["lab"]}}]) is None
    assert _origins([]) == ()
