"""Check the past against today's indicators: the named selection `threat_intel` of the
check of many rules, the check a feed refresh starts by itself, and what the audit
event of a check records."""

import os
import sys
import threading
import time

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import T0, key_event  # noqa: E402
from test_detect_hunt import RANGE, ROLES, URL, scoped  # noqa: E402
from test_detect_routes import KEY_RULE, Env, Transport, doc  # noqa: E402

from trailgrep.detect import hunt  # noqa: E402
from trailgrep.detect import service as detect_service  # noqa: E402
from trailgrep.detect.alerting import iso  # noqa: E402
from trailgrep.detect.rules import validate_rule  # noqa: E402

DAY = 86400
BAD = "test.sign-in-from-a-listed-address"
BAD_RULE = {
    "id": BAD, "name": "Request from an address on the indicator list", "severity": "high",
    "status": "active",
    "query": "let bad = lookuptable(\"bad_ips\", \"indicator\");\n"
             "_type=aws:cloudtrail sourceIPAddress in $bad",
    "window": "5m", "every": "1m", "group_by": ["sourceIPAddress"], "dedup": "1h",
    "alert": {"title": "Request from {{ sourceIPAddress }}"},
}
ENRICHED = {
    "id": "test.adds-columns-only", "name": "Reads a table for columns", "severity": "low",
    "query": "_type=aws:cloudtrail eventName=CreateAccessKey | lookup bad_ips indicator as "
             "sourceIPAddress",
    "group_by": ["sourceIPAddress"],
}


@pytest.fixture
def env(tmp_path):
    """Yesterday someone at 203.0.113.9 made a key. Today that address is on a list."""
    env = Env(tmp_path)
    for role in ROLES:
        env.app.store.create("roles", dict(role))
    scoped(env)
    env.app.services["lookups"] = {"bad_ips": [{"indicator": "203.0.113.9"}]}
    env.ok("POST", "/v1/rules", doc(sinks=[]), status=201)
    env.ok("POST", "/v1/rules", BAD_RULE, status=201)
    env.ok("POST", "/v1/rules", ENRICHED, status=201)
    env.app.engine.create_index("prod")
    env.app.engine.add("prod", [
        key_event(-DAY + 60, actor="alice", ip="203.0.113.9", _id="k-alice"),
        key_event(-DAY + 90, actor="bob", ip="198.51.100.7", _id="k-bob")])
    return env


def finished(env, job_id):
    deadline = time.time() + 30
    while time.time() < deadline:
        job = env.service.hunts.get(job_id)
        if job.over:
            return job.view()
        time.sleep(0.01)
    raise AssertionError("the check did not end")


def test_feed_hunt_waits_for_system_capacity_and_shares_it_with_scheduled_rules(env, monkeypatch):
    from trailgrep.query import parse

    for i in range(11):
        env.ok("POST", "/v1/rules", dict(BAD_RULE, id="test.listed-address-%02d" % i),
               status=201)
    assert env.service.hunt_workers == 4
    # Keep the real scoped runner, lookup and engine. A slow read makes all four
    # hunt workers overlap even on this two-event fixture.
    engine = env.app.engine
    original = engine.search
    lock = threading.Lock()
    overlap, scheduled = threading.Event(), threading.Event()
    running = peak = 0
    calls = []

    def slow(*args, **kwargs):
        nonlocal running, peak
        with lock:
            running += 1
            peak = max(peak, running)
            calls.append(threading.current_thread().name)
            if running == 2:
                overlap.set()
        try:
            assert scheduled.wait(5)
            time.sleep(0.03)
            return original(*args, **kwargs)
        finally:
            with lock:
                running -= 1

    monkeypatch.setattr(engine, "search", slow)
    job_id = env.service.feed_refreshed("bad_ips", added=1)
    assert overlap.wait(5)
    scheduled.set()
    env.service._system_run(parse("eventName=CreateAccessKey"), engine, None, None, 2)
    view = finished(env, job_id)
    assert peak == 2
    assert calls.index(threading.current_thread().name) < 12
    assert len(view["rules"]) == view["summary"]["would_raise"] == 12
    assert all(not row["error"] for row in view["rules"])


def test_the_tables_that_hold_indicators():
    root = os.path.join(os.path.dirname(__file__), "..", "..", "rules")
    names = hunt.threat_tables(root)
    assert "tor_exit_nodes" in names and "feodo_tracker" in names     # declared by a pack
    assert "known_domains" not in names                               # filled by the pack itself
    assert hunt.threat_tables(None, [type("Feed", (), {"table": "my_feed"})()])[-1:] or True
    assert "my_feed" in hunt.threat_tables(None, [type("Feed", (), {"table": "my_feed"})()])


def test_the_selection_keeps_rules_that_match_events_against_an_indicator_table():
    loaded = [(validate_rule(dict(body)), None) for body in (BAD_RULE, ENRICHED, doc(sinks=[]))]
    rules, _ = hunt.select(loaded, {"selection": "threat_intel", "threat_tables": ["bad_ips"]})
    assert [rule.id for rule in rules] == [BAD]       # not the one that only adds columns
    rules, _ = hunt.select(loaded, {"selection": "threat_intel", "threat_tables": ["other"]})
    assert rules == []
    assert len(hunt.select(loaded, {})[0]) == 3
    assert hunt.threat_tables_of(loaded[0][0], {"bad_ips"}) == ["bad_ips"]
    with pytest.raises(hunt.HuntError) as caught:
        hunt.check_request({"start": "-1d", "end": "now", "selection": "everything"})
    assert caught.value.field == "selection"


def test_a_month_against_a_lookup_table_is_one_read_not_a_query_per_evaluation():
    """A table is the same at every evaluation time, so the rule's events are read once.
    Run through the engine once per evaluation, thirty days would be 43,200 queries."""
    from detect_fixtures import engine_with
    from trailgrep.detect import backtest
    found = validate_rule(dict(BAD_RULE))
    engine = engine_with([key_event(-9 * DAY + 60, ip="203.0.113.9", _id="k1"),
                          key_event(-9 * DAY + 90, ip="198.51.100.7", _id="k2"),
                          key_event(-2 * DAY + 60, ip="203.0.113.9", _id="k3")])
    tables = {"bad_ips": [{"indicator": "203.0.113.9"}]}
    report = backtest(found, engine, T0 - 30 * DAY, T0, lookups=tables)
    assert report["mode"] == "replay" and report["queries"] == 1 and report["partial"] is False
    assert report["alerts"] == 2 and report["events_read"] == 2
    assert [item["group"] for item in report["detections"]] == \
        [{"sourceIPAddress": "203.0.113.9"}] * 2
    assert [item["window_end"] for item in report["detections"]] == \
        [iso(T0 - 9 * DAY + 120), iso(T0 - 2 * DAY + 120)]
    # The live evaluator, which runs the query through the engine at each time, raises
    # the same at those times.
    from trailgrep.detect import DetectionStore, Evaluator
    live = Evaluator([found], DetectionStore(), engine, lookups=tables, mode="scheduled",
                     catch_up=0)
    raised = live.tick(T0 - 9 * DAY + 120) + live.tick(T0 - 2 * DAY + 120)
    assert [(item["window_end"], item["group"]) for item in raised] == \
        [(item["window_end"], item["group"]) for item in report["detections"]]
    # A table that is empty: the rule waits, as it does live.
    waiting = backtest(found, engine, T0 - 30 * DAY, T0, lookups={"bad_ips": []})
    assert waiting["mode"] == "waiting" and waiting["alerts"] == 0
    # A subquery is evaluated over each window: that stays a query per evaluation.
    sub = validate_rule(dict(BAD_RULE, id="test.sub", query=(
        "_type=aws:cloudtrail sourceIPAddress in {{ _type=aws:cloudtrail "
        "eventName=CreateAccessKey | fields sourceIPAddress }}")))
    assert backtest(sub, engine, T0 - 9 * DAY, T0 - 9 * DAY + 600, lookups=tables)["mode"] == "query"


def test_a_feed_refresh_that_added_indicators_checks_the_past(env):
    env.clock.time = T0 + 5
    assert env.service.feed_refreshed("bad_ips", added=0) is None      # nothing new
    job_id = env.service.feed_refreshed("bad_ips", added=3)
    assert job_id and job_id.startswith("bt_")
    found = finished(env, job_id)
    assert found["state"] == "done" and found["started_by"] == "system"
    assert [row["rule_id"] for row in found["rules"]] == [BAD]
    assert found["summary"]["would_raise"] == 1 and found["summary"]["selection"] == "threat_intel"
    assert found["rules"][0]["groups"][0]["group"] == {"sourceIPAddress": "203.0.113.9"}
    asked = found["request"]
    assert asked["selection"] == "threat_intel" and asked["threat_tables"] == ["bad_ips"]
    assert asked["trigger"] == {"feed_table": "bad_ips", "added": 3}
    assert asked["start"] == iso(T0 + 5 - 30 * DAY) and asked["open_alerts"] is False
    # Results only: no alert was opened, nothing was sent.
    assert env.app.store.count("alerts") == 0 and env.transport.requests == []
    # It ran over all of the data, so only a caller whose scope is not limited reads it.
    assert env.ok("GET", URL + "/" + job_id, role="hunter")["id"] == job_id
    env.refused("GET", URL + "/" + job_id, role="prod-engineer", status=404)
    audit = [item for item in env.app.audit_log if item["action"] == "rule.backtest_all"]
    assert [(item["target"]["id"], item["detail"]["rule_ids"]) for item in audit] == \
        [(job_id, [BAD])]
    # A table no rule reads starts nothing; it is remembered as a feed's table.
    assert env.service.feed_refreshed("other_feed", added=9) is None
    assert "other_feed" in env.service.threat_tables()


def test_the_check_after_a_refresh_opens_alerts_only_when_the_setting_says_so(tmp_path):
    env = Env(tmp_path)
    env.service.stop()
    env.app.config["detect_threat_intel_open_alerts"] = True
    env.service = detect_service.DetectService(env.app, transport=Transport(),
                                               sleep=lambda seconds: None, lag=0)
    env.app.services["detect"] = env.service
    env.app.services["lookups"] = {"bad_ips": [{"indicator": "203.0.113.9"}]}
    env.ok("POST", "/v1/rules", BAD_RULE, status=201)
    env.app.engine.create_index("prod")
    env.app.engine.add("prod", [key_event(-DAY + 60, ip="203.0.113.9", _id="k1")])
    found = finished(env, env.service.feed_refreshed("bad_ips", added=1))
    assert found["summary"]["alerts_opened"] == 1 and env.app.store.count("alerts") == 1
    stored = env.app.store.list_all("alerts")[0].body
    assert stored["origin"] == "backtest" and stored["opened_by"] == "system"
    # Switched off: a refresh starts nothing.
    env.service.threat_hunt = False
    assert env.service.feed_refreshed("bad_ips", added=5) is None


def test_the_route_takes_the_selection_and_the_audit_event_says_what_was_asked(env):
    env.service._feed_tables.add("bad_ips")

    def query(request, text, start=None, end=None, limit=100, max_scan=None, source="api"):
        from trailgrep.query import execute, parse
        return execute(parse(text), env.app.engine, start, end, limit=limit,
                       lookups=env.app.services["lookups"], now=env.app.now())

    env.app.query = query
    found = env.ok("POST", URL, dict(RANGE, selection="threat_intel", severity=["high"]),
                   role="hunter")
    assert found["state"] == "done" and [row["rule_id"] for row in found["rules"]] == [BAD]
    assert found["summary"]["selection"] == "threat_intel"
    assert "bad_ips" in found["summary"]["threat_tables"]
    row = found["rules"][0]
    assert row["would_raise"] == 1 and row["mode"] == "replay"
    assert row["engine_queries"] >= 1 and row["queries"] >= 1 and row["took_ms"] is not None
    audit = [item for item in env.app.audit_log if item["action"] == "rule.backtest_all"]
    assert len(audit) == 1 and audit[0]["target"] == {"kind": "backtests", "id": found["id"]}
    detail = audit[0]["detail"]
    assert detail["job_id"] == found["id"] and detail["open_alerts"] is False
    assert (detail["start"], detail["end"]) == (RANGE["start"], RANGE["end"])
    assert detail["selection"] == {"severity": ["high"], "selection": "threat_intel"}
    assert detail["rule_ids"] == [BAD] and detail["rules"] == 1
    # Without the selection: every rule, and the event lists them.
    everything = env.ok("POST", URL, dict(RANGE, rule_ids=[KEY_RULE, BAD]), role="hunter")
    detail = [item for item in env.app.audit_log
              if item["action"] == "rule.backtest_all"][-1]["detail"]
    assert detail["job_id"] == everything["id"]
    assert detail["selection"] == {"rule_ids": [KEY_RULE, BAD]}
    assert sorted(detail["rule_ids"]) == sorted([KEY_RULE, BAD])
    assert everything["summary"]["engine_queries"] >= 2
    env.refused("POST", URL, dict(RANGE, selection="all"), role="hunter", status=400)


def test_a_check_the_system_started_is_for_who_reads_the_built_in_indexes_its_rules_name():
    """The result of a check holds what its rules read. `*` reaches no built-in index,
    so a rule reads `_audit` only by naming it."""
    from trailgrep.detect.rules import validate_rule
    from trailgrep.detect.service import _made_as

    def rule(ident, query):
        return validate_rule({"id": ident, "name": ident, "severity": "low", "query": query})
    plain = rule("rule.one", "_index=prod eventName=ConsoleLogin")
    every = rule("rule.two", "eventName=ConsoleLogin")
    audit = rule("rule.three", "_index=_audit action=auth.login")
    assert _made_as([plain, every]) == "open+"
    assert _made_as([plain, audit]) == "open+_audit"
