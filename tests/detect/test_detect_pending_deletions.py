"""Events an administrator deleted raise no alert while the engine still holds them.

A deletion hides its events at once and the engine removes them later. A search, a rule
test and a backtest leave them out; so must the searches the detection service makes for
itself: a scheduled rule run, the history of a first-seen rule, and a backtest it starts
as the system.
"""

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import T0, stamp  # noqa: E402

from trailgrep import lifecycle  # noqa: E402
from trailgrep.api import Router  # noqa: E402
from trailgrep.api.testing import FakeApp, call  # noqa: E402
from trailgrep.detect import service as detect_service  # noqa: E402
from trailgrep.detect.rules import storage_doc, validate_rule  # noqa: E402
from trailgrep.detect.systemquery import PendingDeletions, system_runner  # noqa: E402
from trailgrep.query import parse  # noqa: E402

RULE = "test.console-login"
COUNT_RULE = "test.console-login-count"
FIRST_RULE = "test.new-address-for-user"


class Clock(object):
    def __init__(self):
        self.time = float(T0 + 300)

    def __call__(self):
        return self.time


def login(seconds, user, ident, address="198.51.100.4"):
    return {"_time": stamp(seconds), "_id": ident, "_type": "aws:cloudtrail",
            "eventName": "ConsoleLogin", "user": {"name": user}, "sourceIPAddress": address}


def rule(rule_id=RULE, **changes):
    doc = {"id": rule_id, "name": "Console sign-in", "severity": "low", "status": "active",
           "query": "_type=aws:cloudtrail eventName=ConsoleLogin", "window": "5m",
           "every": "5m", "group_by": ["user.name"],
           "alert": {"title": "{{ user.name }} signed in"}}
    doc.update(changes)
    return validate_rule(doc)


def count_rule():
    return rule(COUNT_RULE, query=(
        "_type=aws:cloudtrail eventName=ConsoleLogin | stats count() as n by user.name "
        "| where n >= 1"), alert={"title": "{{ user.name }}: {{ n }} sign-in(s)"})


class Env(object):
    """A FakeApp with events in `main` and `other`, the lifecycle routes, and a detect
    service that is made after the events are in the engine: its first evaluation of a
    window it did not watch is a scheduled run."""

    def __init__(self, tmp_path, rules):
        from trailgrep.api.routes import indexes, query
        from trailgrep.api.routes import lifecycle as lifecycle_routes
        self.clock = Clock()
        self.app = FakeApp(tmp_path, now=self.clock)
        self.app.engine.create_index("main", profile="lean")
        self.app.engine.add("main", [login(30, "alice", "m1"), login(40, "bob", "m2"),
                                     login(50, "alice", "m3", "203.0.113.9")])
        self.app.engine.add("other", [login(60, "alice", "o1"), login(70, "carol", "o2")])
        for made in rules:
            self.app.store.create("rules", storage_doc(made), id=made.id)
        self.router = Router()
        for module in (query, indexes, lifecycle_routes):
            module.register(self.router)
        self.service = None

    def delete(self, query, index="main", **span):
        """Preview, then delete with the previewed count, as the page does."""
        url = "/v1/indexes/%s/deletions" % index
        preview = self.send("POST", url, dict(span, query=query, dry_run=True))
        made = self.send("POST", url, dict(span, query=query, reason="Erasure request 7",
                                           confirm=preview["count"]), status=201)
        assert made["state"] == "pending"
        return made

    def send(self, method, url, body=None, status=200):
        response = call(self.app, self.router, method, url, body)
        found = response.body
        if isinstance(found, (bytes, bytearray)):
            found = json.loads(found.decode("utf-8"))
        assert response.status == status, (response.status, found)
        return found

    def start(self):
        self.service = detect_service.DetectService(self.app, sleep=lambda s: None, lag=0)
        self.app.services["detect"] = self.service
        return self.service

    def tick(self):
        found = self.service.tick(T0 + 300)
        self.service.drain()
        assert not self.service.evaluator.errors, self.service.evaluator.errors
        return found

    def titles(self, found=None):
        found = self.tick() if found is None else found
        return sorted(d["title"] for d in found)


def test_without_a_deletion_every_sign_in_raises(tmp_path):
    env = Env(tmp_path, [rule()])
    env.start()
    found = env.tick()
    assert {d["mode"] for d in found} == {"scheduled"}
    assert env.titles(found) == ["alice signed in", "bob signed in", "carol signed in"]
    assert "lifecycle" not in env.app.services      # asking loads nothing


def test_an_event_of_a_pending_deletion_raises_no_alert_in_a_scheduled_run(tmp_path):
    env = Env(tmp_path, [rule()])
    env.delete("user.name=bob")
    assert len(env.app.engine.events("main")) == 3              # the engine still has it
    env.start()
    found = env.tick()
    assert {d["mode"] for d in found} == {"scheduled"}
    assert env.titles(found) == ["alice signed in", "carol signed in"]
    alerts = env.service.detections.all_alerts()
    assert sorted(alert["title"] for alert in alerts) == ["alice signed in", "carol signed in"]
    assert all(sample["user"]["name"] != "bob" for alert in alerts
               for sample in alert.get("samples") or [])


def test_the_sample_events_of_an_alert_leave_the_deleted_ones_out(tmp_path):
    env = Env(tmp_path, [count_rule()])
    env.delete("sourceIPAddress=203.0.113.9")                   # alice's second sign-in
    env.start()
    found = env.tick()
    by_title = dict((d["title"], d) for d in found)
    assert sorted(by_title) == ["alice: 2 sign-in(s)", "bob: 1 sign-in(s)",
                                "carol: 1 sign-in(s)"]
    alice = by_title["alice: 2 sign-in(s)"]                     # m1 and o1; m3 is deleted
    assert sorted(sample["_id"] for sample in alice["samples"]) == ["m1", "o1"]


def test_indexes_that_must_be_read_apart_are(tmp_path):
    """`other` holds a sign-in by alice that was not deleted: the filter of the deletion
    must not hide it, so the two indexes are searched apart."""
    env = Env(tmp_path, [rule(), count_rule()])
    env.delete("user.name=alice")
    groups = lifecycle.exclusion_groups(["main", "other"], app=env.app)
    assert sorted(names for names, _ in groups) == [["main"], ["other"]]
    env.start()
    found = env.tick()
    assert sorted(d["title"] for d in found if d["rule_id"] == RULE) == [
        "alice signed in", "bob signed in", "carol signed in"]
    assert sorted(d["title"] for d in found if d["rule_id"] == COUNT_RULE) == [
        "alice: 1 sign-in(s)", "bob: 1 sign-in(s)", "carol: 1 sign-in(s)"]
    alice = [d for d in found if d["title"] == "alice signed in"][0]
    assert [sample["_id"] for sample in alice["samples"]] == ["o1"]
    assert alice["provenance"]["indexes"] == ["main", "other"]


def test_when_the_engine_has_removed_the_events_nothing_is_asked_any_more(tmp_path):
    env = Env(tmp_path, [rule()])
    env.delete("user.name=bob")
    pending = PendingDeletions(env.app)
    assert pending.any() and pending.exclusions() is not None
    env.app.engine.mature()
    assert lifecycle.get(env.app).tick()["deletions"]["applied"] == 1
    assert not pending.any() and pending.exclusions() is None
    env.start()
    assert env.titles() == ["alice signed in", "carol signed in"]


def test_a_deletion_from_an_earlier_run_is_hidden_before_the_lifecycle_service_loads(tmp_path):
    env = Env(tmp_path, [rule()])
    env.delete("user.name=bob")
    del env.app.services["lifecycle"]                # as after a restart without it
    assert PendingDeletions(env.app).any()
    env.start()
    assert env.titles() == ["alice signed in", "carol signed in"]


def test_the_history_of_a_first_seen_rule_leaves_the_deleted_events_out(tmp_path):
    """alice signed in from 203.0.113.9 two days ago, and that event is deleted. It is
    not her history any more: her sign-in from there today is from a new address."""
    first = validate_rule({
        "id": FIRST_RULE, "name": "New address for a user", "severity": "low",
        "status": "active", "type": "new_value",
        "query": "_type=aws:cloudtrail eventName=ConsoleLogin", "fields": ["sourceIPAddress"],
        "scope": ["user.name"], "baseline": "30d", "learning": "7d", "window": "5m",
        "every": "5m", "alert": {"title": "{{ group.user.name }} from {{ new_value }}"}})

    def raised(delete):
        env = Env(tmp_path / ("deleted" if delete else "kept"), [first])
        env.app.engine.add("main", [
            login(-86400 * 10, "alice", "h1"), login(-86400 * 2, "alice", "h2", "203.0.113.9"),
            login(-86400, "alice", "h3")])
        if delete:
            made = env.delete("sourceIPAddress=203.0.113.9", end=stamp(0))
            assert made["count"] == 1                # the old one, not today's
        env.start()
        return env.titles()

    assert raised(False) == []                       # she had been there before
    assert raised(True) == ["alice from 203.0.113.9"]


def test_a_backtest_the_service_starts_itself_leaves_the_deleted_events_out(tmp_path):
    env = Env(tmp_path, [rule()])
    service = env.start()
    whole = service.backtest(rule(), T0, T0 + 300)
    assert sorted(d["title"] for d in whole["detections"]) == [
        "alice signed in", "bob signed in", "carol signed in"]
    env.delete("user.name=bob")
    after = service.backtest(rule(), T0, T0 + 300)
    assert sorted(d["title"] for d in after["detections"]) == [
        "alice signed in", "carol signed in"]


def test_a_built_in_index_is_read_only_when_the_query_names_it(tmp_path):
    env = Env(tmp_path, [])
    env.app.engine.add("audit", [{"_time": stamp(80), "_id": "a1", "_type": "trailgrep:audit",
                                  "action": "rule.create"}])
    run = system_runner(env.app)
    counted = run(parse("* | stats count() as n"), env.app.engine, T0, T0 + 300, 10)
    assert counted.records() == [{"n": 5}] and counted.meta["indexes"] == ["main", "other"]
    named = run(parse("_index=_audit | stats count() as n"), env.app.engine, T0, T0 + 300, 10)
    assert named.records() == [{"n": 1}]


def test_what_cannot_be_worked_out_stops_the_run(tmp_path, monkeypatch):
    env = Env(tmp_path, [rule()])
    env.delete("user.name=bob")

    def broken(names, app=None):
        raise RuntimeError("the list of deletions cannot be read")

    monkeypatch.setattr(lifecycle, "exclusion_groups", broken)
    env.start()
    assert env.service.tick(T0 + 300) == []
    error = env.service.evaluator.errors[RULE]["error"]
    assert "the list of deletions cannot be read" in error
    assert env.service.detections.all_alerts() == []


def test_an_app_without_an_access_layer_asks_the_engine_directly():
    class Bare(object):
        engine = None

    assert system_runner(Bare()) is None
    with pytest.raises(AttributeError):
        Bare().access                                 # nothing to scope with
