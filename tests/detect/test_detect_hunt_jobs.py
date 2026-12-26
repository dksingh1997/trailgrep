"""Checks of past data are kept in the detect state file: a result is there after a
restart, a check the restart interrupted says so, and the list shows what a caller may
read. Correlation rules of a check read what the same check found for their members."""

import os
import sys
import threading

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import CORRELATION_RULE, T0, arn  # noqa: E402
from test_detect_hunt import BROKEN, PAIR, RANGE, URL, rows  # noqa: E402
from test_detect_hunt import env  # noqa: E402,F401 - the fixture
from test_detect_routes import KEY_RULE, READ_RULE, Transport, doc  # noqa: E402

from trailgrep.detect import hunt  # noqa: E402
from trailgrep.detect import service as detect_service  # noqa: E402
from trailgrep.detect.alerting import iso  # noqa: E402
from trailgrep.detect.correlation import correlate  # noqa: E402
from trailgrep.detect.rules import RuleError, validate_rule  # noqa: E402
from trailgrep.detect.state import DetectState  # noqa: E402


def restart(env):
    """A new detect service on the same data folder, as after a restart of the server."""
    env.service.stop()
    env.service = detect_service.DetectService(env.app, transport=Transport(),
                                               sleep=lambda seconds: None, lag=0)
    env.app.services["detect"] = env.service
    return env.service


# --------------------------------------------------------------------------- kept over a restart


def test_a_finished_check_is_read_after_a_restart(env):
    assert env.service.state.persistent
    found = env.ok("POST", URL, RANGE, role="hunter")
    assert found["state"] == "done" and found["summary"]["would_raise"] == 4
    before = env.ok("GET", URL + "/" + found["id"], role="hunter")
    restart(env)
    after = env.ok("GET", URL + "/" + found["id"], role="hunter")
    assert after == before
    assert after["summary"]["would_raise"] == 4 and len(after["rules"]) == 3
    assert after["rules"][0]["rule_id"] == KEY_RULE and after["started_by"] == "hunter-user"
    assert after["rules"][0]["groups"][0]["group_value"] in (arn("alice"), arn("bob"))
    # The scope it was made under is kept with it.
    part = env.ok("POST", URL, RANGE, role="prod-engineer")
    restart(env)
    assert env.ok("GET", URL + "/" + part["id"], role="prod-engineer-2")["id"] == part["id"]
    env.refused("GET", URL + "/" + found["id"], role="prod-engineer", status=404)
    env.refused("GET", URL + "/" + part["id"], role="lab-engineer", status=404)
    env.refused("GET", URL + "/bt_0000000000000000", role="hunter", status=404)


def test_a_check_the_restart_interrupted_is_failed_and_says_why(env):
    gate, entered = threading.Event(), threading.Event()
    real = env.app.query

    def slow(request, text, *args, **options):
        entered.set()
        gate.wait(30)
        return real(request, text, *args, **options)

    env.app.query = slow
    response = env.call("POST", URL, dict(RANGE, **{"async": True}), role="hunter")
    assert response.status == 202
    job_id = response.json_body()["id"]
    assert entered.wait(30)
    old = env.service.hunts.get(job_id)
    assert old.state == "running"
    restart(env)
    shown = env.ok("GET", URL + "/" + job_id, role="hunter")
    assert shown["state"] == "failed" and shown["finished_at"] is None
    assert shown["error"]["code"] == "backtest_interrupted"
    assert "The server stopped while this check was running (0 of 3 rules were done)" \
        in shown["error"]["message"] and "Run the check again" in shown["error"]["message"]
    assert "summary" not in shown and "rules" not in shown
    assert shown["request"]["rules"] == 3 and shown["started_by"] == "hunter-user"
    # What the stopped server still had in hand never comes back over it.
    gate.set()
    assert old.wait(30) and old.state == "done" and old.saved is False
    again = env.ok("GET", URL + "/" + job_id, role="hunter")
    assert again == shown
    # It does not count as running: two new ones may start.
    env.app.query = real
    assert env.ok("POST", URL, RANGE, role="hunter")["state"] == "done"
    listed = env.ok("GET", URL, role="hunter")["items"]
    assert [item["state"] for item in listed] == ["done", "failed"]


def test_an_interrupted_check_that_opened_alerts_says_they_are_kept(tmp_path):
    state = DetectState(str(tmp_path / "detect.db"))
    clock = [1000.0]
    first = hunt.HuntJobs(lambda: clock[0], state=state)
    gate = threading.Event()

    def work(job):
        job.note({"would_raise": 1})
        gate.wait(30)
        return {"summary": {}, "rules": []}

    job = first.start(work, 4, "alice", "open", {"open_alerts": True, "rules": 4})
    first._save(job)                                  # the progress, as it is written now and then
    second = hunt.HuntJobs(lambda: clock[0], state=state)
    seen = second.get(job.id).view()
    assert seen["state"] == "failed" and seen["rules_done"] == 1 and seen["rules_total"] == 4
    assert "(1 of 4 rules were done)" in seen["error"]["message"]
    assert "carry this id in `backtest_id`" in seen["error"]["message"]
    assert second.cancel(job.id).view()["state"] == "failed"     # nothing to stop
    gate.set()
    assert job.wait(30)
    assert second.get(job.id).view() == seen
    # A check of a process that is still there is left alone.
    other = hunt.HuntJobs(lambda: clock[0], state=state)
    other.owner = "%d:other-service" % os.getppid()
    running = hunt._Job(2, "bob", "open", {}, clock[0])
    other._save(running)
    assert second.get(running.id).view()["state"] == "running"


def test_the_newest_fifty_of_seven_days_are_kept(tmp_path):
    assert (hunt.KEEP_JOBS, hunt.KEEP_SECONDS) == (50, 7 * 86400)
    state = DetectState(str(tmp_path / "detect.db"))
    clock = [1000.0]
    jobs = hunt.HuntJobs(lambda: clock[0], keep=3, state=state)
    made = []
    for number in range(5):
        clock[0] += 60
        job = jobs.start(lambda job: {"summary": {"n": 1}, "rules": [{"rule_id": "a"}]}, 1)
        assert job.wait(30) and job.saved
        made.append(job.id)
    later = hunt.HuntJobs(lambda: clock[0], keep=3, state=state)
    assert [job.id for job in later.all()] == made[:1:-1]            # newest first, three
    assert later.get(made[0]) is None and later.get(made[4]).view()["rules"] == [{"rule_id": "a"}]
    assert "rules" not in later.all()[0].view(rows=False)
    assert later.all()[0].view(rows=False)["summary"] == {"n": 1}
    clock[0] += 7 * 86400 - 30
    assert [job.id for job in later.all()] == made[4:]               # the others are too old
    clock[0] += 60
    assert later.all() == [] and state.jobs() == []


# --------------------------------------------------------------------------- the list


def test_the_list_shows_the_checks_a_caller_may_read(env):
    assert env.ok("GET", URL, role="hunter") == {
        "items": [], "total": 0, "next": None, "kept": 50, "kept_days": 7}
    env.clock.time = T0 + 10
    whole = env.ok("POST", URL, RANGE, role="hunter")
    env.clock.time = T0 + 20
    part = env.ok("POST", URL, dict(RANGE, rule_ids=[KEY_RULE]), role="prod-engineer")
    listed = env.ok("GET", URL, role="hunter")
    assert [item["id"] for item in listed["items"]] == [part["id"], whole["id"]]
    assert listed["total"] == 2
    first = listed["items"][0]
    assert first["state"] == "done" and first["started_by"] == "prod-engineer-user"
    assert first["started_at"] == iso(T0 + 20) and first["request"]["rules"] == 1
    assert first["summary"]["would_raise"] == 1 and "rules" not in first
    assert listed["items"][1]["summary"]["would_raise"] == 4
    # A limited caller sees what was made under their own scope, by anyone, only.
    for role in ("prod-engineer", "prod-engineer-2"):
        assert [item["id"] for item in env.ok("GET", URL, role=role)["items"]] == [part["id"]]
    mine = env.ok("GET", URL, role="lab-engineer")
    assert mine["items"] == [] and mine["total"] == 0
    assert "alice" not in str(mine) and "bob" not in str(mine)
    assert env.refused("GET", URL, role="reader")["needs"] == ["rules:write"]
    assert len(env.ok("GET", URL + "?limit=1", role="hunter")["items"]) == 1
    # It is the same after a restart.
    restart(env)
    assert env.ok("GET", URL, role="hunter") == listed
    assert [item["id"] for item in env.ok("GET", URL, role="prod-engineer")["items"]] == [
        part["id"]]


# --------------------------------------------------------------------------- correlation rules


def test_a_correlation_rule_reads_what_the_same_check_found(env):
    env.ok("POST", "/v1/rules", doc(CORRELATION_RULE), status=201)
    found = env.ok("POST", URL, RANGE, role="hunter")
    pair = rows(found)[PAIR]
    assert pair["would_raise"] == 2 and pair["mode"] == "correlation"
    assert sorted(group["group_value"] for group in pair["groups"]) == [arn("alice"), arn("bob")]
    assert pair["member_rules"] == {"total": 2, "from_this_check": 2, "from_stored": 0}
    assert pair["notes"] == ["Read what this check found for its 2 member rules; nothing of "
                             "that is stored."]
    assert pair["partial"] is False and pair["error"] is None
    assert found["summary"]["would_raise"] == 6 and found["rules"][0]["rule_id"] == PAIR
    assert "member_rules" not in rows(found)[KEY_RULE]
    # Nothing was stored: no detection, no alert.
    assert env.service.detections.list_detections() == []
    assert env.ok("GET", "/v1/alerts", role="hunter")["items"] == []
    # Alone, it reads the stored detections of its members, and there are none.
    alone = rows(env.ok("POST", URL, dict(RANGE, rule_ids=[PAIR]), role="hunter"))[PAIR]
    assert alone["would_raise"] == 0
    assert alone["member_rules"] == {"total": 2, "from_this_check": 0, "from_stored": 2}
    assert alone["notes"] == [
        "2 member rule(s) are not part of this check, so their stored detections were read: "
        "`%s`, `%s`." % (KEY_RULE, READ_RULE)]
    # With one member in the check and one not, the two are not mixed up.
    half = rows(env.ok("POST", URL, dict(RANGE, rule_ids=[PAIR, KEY_RULE]), role="hunter"))
    assert half[PAIR]["would_raise"] == 0 and half[KEY_RULE]["would_raise"] == 2
    assert half[PAIR]["member_rules"] == {"total": 2, "from_this_check": 1, "from_stored": 1}
    assert "`%s`" % READ_RULE in half[PAIR]["notes"][1]


def test_its_alerts_are_opened_once_and_from_the_check_itself(env):
    env.ok("POST", "/v1/rules/%s/promote" % READ_RULE, role="detection_engineer")
    env.ok("POST", "/v1/rules", doc(CORRELATION_RULE), status=201)
    found = env.ok("POST", URL, dict(RANGE, open_alerts=True), role="hunter")
    pair = rows(found)[PAIR]
    assert pair["would_raise"] == 2 and pair["alerts_opened"] == 2
    again = rows(env.ok("POST", URL, dict(RANGE, open_alerts=True), role="hunter"))[PAIR]
    assert again["would_raise"] == 2 and again["alerts_opened"] == 0
    assert again["alerts_existing"] == 2
    opened = [item for item in env.ok("GET", "/v1/alerts", role="hunter")["items"]
              if item["rule_id"] == PAIR]
    assert len(opened) == 2


def test_a_limited_caller_gets_the_correlation_of_what_they_may_read(env):
    env.ok("POST", "/v1/rules", doc(CORRELATION_RULE), status=201)
    limited = env.ok("POST", URL, RANGE, role="prod-engineer")
    pair = rows(limited)[PAIR]
    assert pair["would_raise"] == 1
    assert [group["group_value"] for group in pair["groups"]] == [arn("alice")]
    assert "bob" not in str(limited)
    env.refused("GET", URL + "/" + limited["id"], role="lab-engineer", status=404)


def test_a_member_that_could_not_be_checked_makes_the_count_a_lower_bound(env):
    both = "test.correlation.key-and-broken"
    env.ok("POST", "/v1/rules", {
        "id": both, "type": "correlation", "name": "Key made and the broken rule",
        "severity": "high", "entity": "userIdentity.arn", "within": "30m",
        "all_of": [KEY_RULE, BROKEN]}, status=201)
    row = rows(env.ok("POST", URL, RANGE, role="hunter"))[both]
    assert row["would_raise"] == 0 and row["error"] is None
    assert row["partial"] is True and row["lower_bound"] is True
    assert row["notes"][-1] == ("1 member rule(s) could not be evaluated in this check, so "
                                "alerts may be missing here: `%s`." % BROKEN)


def test_findings_keep_the_newest_and_say_what_they_left_out():
    rules = [validate_rule(doc(id="a.b.member-%d" % n, name="Member %d" % n)) for n in range(3)]
    pair = validate_rule({"id": "a.b.pair", "type": "correlation", "name": "Pair",
                          "severity": "low", "entity": "user",
                          "all_of": ["a.b.member-0", "a.b.member-1", "a.b.elsewhere"]})
    findings = hunt.Findings(rules + [pair], most=2)
    assert findings.keeps("a.b.member-0") and not findings.keeps("a.b.member-2")
    raised = [{"rule_id": "a.b.member-0", "event_time": iso(T0 + n), "suppressed": n == 2}
              for n in range(3)]
    findings.add("a.b.member-0", raised)
    findings.add("a.b.member-2", raised)                        # nobody reads it: not kept
    findings.settle("a.b.member-1", {"partial": True})

    class Stored(object):
        def list_detections(self, **options):
            assert options["rule_ids"] == ["a.b.elsewhere"]
            return [{"rule_id": "a.b.elsewhere", "event_time": iso(T0)}]

    reader = findings.reader(pair, Stored())
    listed = reader.list_detections(rule_ids=list(pair.members), start=T0, end=T0 + 60)
    assert [(item["rule_id"], item["event_time"]) for item in listed] == [
        ("a.b.elsewhere", iso(T0)), ("a.b.member-0", iso(T0 + 1)), ("a.b.member-0", iso(T0 + 2))]
    assert reader.list_detections(rule_id="a.b.member-0", suppressed=False) == [raised[1]]
    assert reader.list_detections(rule_id="a.b.member-0", start=T0 + 2) == [raised[2]]
    assert reader.list_detections(rule_id="a.b.member-2") == []
    account = findings.account(pair)
    assert account["member_rules"] == {"total": 3, "from_this_check": 2, "from_stored": 1}
    assert account["partial"] is True and len(account["warnings"]) == 4
    assert "were not read in full" in account["warnings"][2]
    assert "Only the newest 2 detections" in account["warnings"][3]


def test_correlation_rules_run_after_the_ones_they_read():
    def pair(name, members):
        return validate_rule({"id": "a.b.%s" % name, "type": "correlation", "name": name,
                              "severity": "low", "entity": "user", "all_of": members})

    top = pair("top", ["a.b.middle", "x.y.member"])
    middle = pair("middle", ["a.b.bottom", "x.y.member"])
    bottom = pair("bottom", ["x.y.member", "x.y.other"])
    assert [rule.id for rule in hunt._members_first([top, middle, bottom])] == [
        "a.b.bottom", "a.b.middle", "a.b.top"]
    # A circle keeps the order it came in, and nothing is lost.
    one, two = pair("one", ["a.b.two", "x.y.member"]), pair("two", ["a.b.one", "x.y.member"])
    assert [rule.id for rule in hunt._members_first([one, two, bottom])] == [
        "a.b.bottom", "a.b.one", "a.b.two"]


# --------------------------------------------------------------------------- an entry with alternatives


def detection(rule_id, seconds, user="alice"):
    return {"rule_id": rule_id, "event_time": iso(T0 + seconds), "group": {"user": user}}


def test_an_entry_of_a_correlation_rule_may_name_alternatives():
    rule = validate_rule({
        "id": "a.b.click-then-rule", "type": "correlation", "name": "Click, then a rule",
        "severity": "high", "entity": "user", "within": "1h",
        "sequence": ["x.clicked", "x.forwards|x.hides"]})
    assert rule.sequence == ("x.clicked", "x.forwards | x.hides")
    assert rule.members == ("x.clicked", "x.forwards", "x.hides")
    now = T0 + 1800
    for second in ("x.forwards", "x.hides"):
        found = correlate(rule, [detection("x.clicked", 60), detection(second, 120)], now)
        assert [match.entity for match in found] == ["alice"]
    assert correlate(rule, [detection(second, 60), detection("x.clicked", 120)], now) == []
    assert correlate(rule, [detection("x.clicked", 60), detection("x.hides", 120, "bob")],
                     now) == []
    # In `any_of` the entry counts once, however many of its rules fired.
    any_of = validate_rule({
        "id": "a.b.two-signals", "type": "correlation", "name": "Two signals",
        "severity": "high", "entity": "user", "within": "1h",
        "any_of": {"count": 2, "rules": ["x.clicked", "x.forwards | x.hides"]}})
    assert correlate(any_of, [detection("x.forwards", 60), detection("x.hides", 120)], now) == []
    assert len(correlate(any_of, [detection("x.clicked", 60), detection("x.hides", 120)],
                         now)) == 1
    for entries in (["x.clicked", "x.forwards |"], ["x.clicked", "x.a | x.a"],
                    ["x.clicked", "x.for wards | x.hides"]):
        with pytest.raises(RuleError):
            validate_rule({"id": "a.b.bad", "type": "correlation", "name": "Bad",
                           "severity": "low", "entity": "user", "sequence": entries})
    with pytest.raises(RuleError):                      # itself, as an alternative
        validate_rule({"id": "a.b.self", "type": "correlation", "name": "Self",
                       "severity": "low", "entity": "user",
                       "all_of": ["x.clicked", "x.hides | a.b.self"]})
