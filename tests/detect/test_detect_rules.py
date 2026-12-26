"""Rule loading, validation, the inline test runner and the command-line checker."""

import pytest

from trailgrep.detect import RuleError, load_rules, run_rule_tests, validate_rule
from trailgrep.detect import check as check_cli
from trailgrep.detect.rules import collect_rules, format_span, parse_rule_text, parse_span
from trailgrep.detect.testing import fire, needs_engine
from trailgrep.rulepacks.check import check_rule

from detect_fixtures import (BULK_READ_RULE, CORRELATION_RULE, SPEC_RULE, T0, arn, bulk_rule,
                             correlation_rule, key_event, read_event, rule, spec_rule, write)

LET_RULE = """
id: aws.iam.key-created-by-new-admin
name: Access key created by a recently promoted user
severity: high
query: |
  let admins = {{ earliest=@start-1h latest=@end _type=okta:system eventType=user.account.privilege.grant
                  | stats count() by target.login | fields target.login }};
  let limit = 1;
  _type=aws:cloudtrail eventName=CreateAccessKey userIdentity.userName in $admins
  | stats count() as n by userIdentity.userName
  | where n >= $limit
window: 10m
group_by: [userIdentity.userName]
tests:
  - name: a promoted user creates a key
    now: "2026-12-20T10:10:00Z"
    events:
      - {_time: "2026-12-20T09:30:00Z", _type: "okta:system", eventType: user.account.privilege.grant,
         target: {login: alice}}
      - {_time: "2026-12-20T10:05:00Z", _type: "aws:cloudtrail", eventName: CreateAccessKey,
         userIdentity: {userName: alice}}
      - {_time: "2026-12-20T10:06:00Z", _type: "aws:cloudtrail", eventName: CreateAccessKey,
         userIdentity: {userName: bob}}
    expect: {alerts: 1, groups: [alice]}
  - name: nobody was promoted
    now: "2026-12-20T10:10:00Z"
    events:
      - {_time: "2026-12-20T10:05:00Z", _type: "aws:cloudtrail", eventName: CreateAccessKey,
         userIdentity: {userName: alice}}
    expect: {alerts: 0}
"""


# --------------------------------------------------------------------------- validation


def test_spec_example_loads_with_every_field():
    found = spec_rule()
    assert found.id == "aws.iam.access-key-created-for-another-user"
    assert (found.window, found.every, found.dedup) == (300, 60, 3600)
    assert found.status == "active" and found.severity == "high"
    assert found.group_by == ("userIdentity.arn",)
    assert found.sinks == ("secops-slack",)
    assert found.techniques == ("T1098.001",) and found.tactics == ("persistence",)
    assert found.source_types == ("aws:cloudtrail",)
    assert len(found.tests) == 2 and not found.is_correlation


def test_defaults():
    found = validate_rule({"id": "a.b.c", "name": "N", "severity": "low", "query": "x=1"})
    assert (found.status, found.window, found.every, found.dedup) == ("active", 300, 60, 300)
    out = found.to_dict()
    assert out["window"] == "5m" and out["every"] == "1m" and out["dedup"] == "5m"
    assert out["status"] == "active"
    # dedup follows the window when it is not given
    assert validate_rule(dict(found.doc, window="2h")).dedup == 7200


def test_durations():
    assert [parse_span(text) for text in ("30s", "5m", "2h", "7d")] == [30, 300, 7200, 604800]
    assert [parse_span(text) for text in ("5", "5w", "0m", "m", 5, None, "1.5h")] == [None] * 7
    assert [format_span(n) for n in (30, 300, 3600, 86400, 90)] == ["30s", "5m", "1h", "1d", "90s"]


@pytest.mark.parametrize("change, field", [
    ({"id": None}, "id"),
    ({"id": "Has Spaces"}, "id"),
    ({"name": ""}, "name"),
    ({"severity": "urgent"}, "severity"),
    ({"severity": None}, "severity"),
    ({"status": "enabled"}, "status"),
    ({"query": None}, "query"),
    ({"query": "a=("}, "query"),
    ({"window": "5 minutes"}, "window"),
    ({"window": "31d"}, "window"),
    ({"every": "10m"}, "every"),
    ({"dedup": "soon"}, "dedup"),
    ({"tags": "attack.t1098"}, "tags"),
    ({"tags": ["attack.T1098"]}, "tags"),
    ({"group_by": [1]}, "group_by"),
    ({"sinks": "slack"}, "sinks"),
    ({"alert": "title"}, "alert"),
    ({"alert": {"fields": [{"label": "x"}]}}, "alert.fields[0]"),
    ({"tests": [{"name": "x"}]}, "tests[0]"),
    ({"windw": "5m"}, "windw"),
    ({"entity": "ecs.user.id"}, "entity"),
])
def test_validation_names_the_field(change, field):
    doc = {"id": "a.b.c", "name": "N", "severity": "low", "query": "x=1"}
    doc.update(change)
    with pytest.raises(RuleError) as caught:
        validate_rule(doc, "rules/x.yaml")
    assert caught.value.field == field
    assert caught.value.file == "rules/x.yaml"
    assert str(caught.value).startswith("rules/x.yaml: `%s`: " % field)


def test_query_error_carries_the_position():
    with pytest.raises(RuleError) as caught:
        validate_rule({"id": "a.b.c", "name": "N", "severity": "low", "query": "a=1 | nosuch x"})
    assert caught.value.field == "query" and isinstance(caught.value.position, int)


def test_every_problem_is_listed():
    with pytest.raises(RuleError) as caught:
        validate_rule({"id": "a.b.c", "name": "N", "severity": "bad", "query": "x=1",
                       "window": "nope"})
    assert [name for name, _ in caught.value.problems] == ["severity", "window"]


def test_correlation_rule_fields():
    found = correlation_rule()
    assert found.is_correlation and found.entity == "userIdentity.arn"
    assert found.within == 1800 and found.window == 1800 and found.dedup == 1800
    assert found.correlation_kind == "sequence" and len(found.members) == 2
    out = found.to_dict()
    assert out["type"] == "correlation" and out["within"] == "30m" and "query" not in out

    base = {"id": "c.o.r", "type": "correlation", "name": "N", "severity": "high",
            "entity": "ecs.user.id", "within": "30m"}
    any_of = validate_rule(dict(base, any_of={"count": 2, "rules": ["a.b.c", "d.e.f", "g.h.i"]}))
    assert any_of.any_of_count == 2 and any_of.correlation_kind == "any_of"
    assert validate_rule(dict(base, all_of=["a.b.c", "d.e.f"])).correlation_kind == "all_of"
    for bad, field in [
        (dict(base), "sequence"),
        (dict(base, sequence=["a.b.c"]), "sequence"),
        (dict(base, sequence=["a.b.c", "d.e.f"], all_of=["a.b.c", "d.e.f"]), "sequence"),
        (dict(base, any_of={"count": 5, "rules": ["a.b.c", "d.e.f"]}), "any_of.count"),
        (dict(base, sequence=["a.b.c", "c.o.r"]), "sequence"),
        (dict(base, sequence=["a.b.c", "d.e.f"], entity=None), "entity"),
        (dict(base, sequence=["a.b.c", "d.e.f"], query="x=1"), "query"),
        (dict(base, sequence=["a.b.c", "d.e.f"], within="soon"), "within"),
    ]:
        with pytest.raises(RuleError) as caught:
            validate_rule(bad)
        assert caught.value.field == field, bad


def test_lists_lose_repeats_and_server_keys_are_ignored():
    found = validate_rule({"id": "a.b.c", "name": "N", "severity": "low", "query": "x=1",
                           "tags": ["team.a", "team.a"], "created_at": "2026-01-01T00:00:00Z",
                           "updated_by": "usr_1"})
    assert found.tags == ("team.a",)
    assert "created_at" not in found.to_dict()


# --------------------------------------------------------------------------- files


def test_load_rules_from_a_directory(tmp_path):
    write(tmp_path, "aws/key.yaml", SPEC_RULE)
    write(tmp_path, "aws/reads.yml", BULK_READ_RULE)
    write(tmp_path, "aws/_draft.yaml", "id: nope")
    write(tmp_path, "aws/pack.yaml", "name: pack metadata")
    write(tmp_path, ".hidden/x.yaml", "id: nope")
    write(tmp_path, "notes.txt", "not a rule")
    found = load_rules(str(tmp_path))
    assert sorted(item.id for item in found) == ["aws.iam.access-key-created-for-another-user",
                                                 "aws.s3.bulk-object-read"]
    assert all(item.path and item.path.startswith(str(tmp_path)) for item in found)
    assert len(load_rules(found[0].path)) == 1


def test_load_rules_names_the_file_and_the_field(tmp_path):
    write(tmp_path, "good.yaml", SPEC_RULE)
    bad = write(tmp_path, "bad.yaml", """
        id: test.bad-severity
        name: Bad
        severity: extreme
        query: "x=1"
    """)
    broken = write(tmp_path, "broken.yaml", "id: [unclosed")
    with pytest.raises(RuleError) as caught:
        load_rules(str(tmp_path))
    errors = caught.value.errors
    assert sorted(error.file for error in errors) == [bad, broken]
    by_file = {error.file: error for error in errors}
    assert by_file[bad].field == "severity" and bad in str(by_file[bad])
    assert "YAML" in by_file[broken].message
    rules, errors = collect_rules([str(tmp_path)])
    assert len(rules) == 1 and len(errors) == 2


def test_duplicate_ids_are_an_error(tmp_path):
    write(tmp_path, "a.yaml", SPEC_RULE)
    second = write(tmp_path, "b.yaml", SPEC_RULE)
    with pytest.raises(RuleError) as caught:
        load_rules(str(tmp_path))
    assert caught.value.field == "id" and caught.value.file == second


def test_unquoted_yaml_timestamps_in_tests_are_read_as_text():
    found = parse_rule_text("""
id: test.unquoted-time
name: Unquoted time
severity: low
query: "_type=app action=login"
tests:
  - name: fires
    now: 2026-12-20T10:05:00Z
    events:
      - {_time: 2026-12-20T10:01:00Z, _type: app, action: login}
    expect: {alerts: 1}
""")
    assert found.tests[0]["now"] == "2026-12-20T10:05:00.000Z"
    assert run_rule_tests([found]).ok


# --------------------------------------------------------------------------- test runner


def test_spec_examples_pass():
    report = run_rule_tests([spec_rule(), bulk_rule(), correlation_rule()])
    assert report.ok, [str(result) for result in report.failures()]
    assert (report.passed, report.failed) == (7, 0)
    first = report.for_rule("aws.iam.access-key-created-for-another-user")[0]
    assert first.alerts == 1 and first.groups == [arn("alice")]
    assert first.name == "fires when the target differs"


def test_a_wrong_expectation_fails_with_a_reason():
    found = spec_rule()
    found.tests[0]["expect"] = {"alerts": 2}
    found.tests[1]["expect"] = {"alerts": 0, "groups": ["someone"]}
    report = run_rule_tests([found])
    assert (report.passed, report.failed) == (0, 2) and not report.ok
    assert report.results[0].message == "expected 2 alert(s), got 1"
    assert "expected groups" in report.results[1].message
    assert str(report.results[0]).startswith("FAIL  aws.iam.access-key-created-for-another-user")


def test_a_test_that_cannot_run_is_a_failure_not_a_crash():
    found = spec_rule()
    found.tests[0]["events"] = [{"_type": "aws:cloudtrail"}]
    found.tests[1]["now"] = "yesterday"
    report = run_rule_tests([found])
    assert report.failed == 2
    assert "no `_time`" in report.results[0].message
    assert report.results[1].message.startswith("failed to run")


def test_events_outside_the_window_do_not_count():
    found = spec_rule()
    fired = fire(found, [key_event(-3600)], T0 + 300)
    assert fired == []
    fired = fire(found, [key_event(60), key_event(120, actor="bob")], T0 + 300)
    assert [key for key, _ in fired] == [(arn("bob"),), (arn("alice"),)]


def test_let_and_subquery_rules_run_through_the_engine():
    found = rule(LET_RULE)
    assert needs_engine(found.parsed) and not needs_engine(spec_rule().parsed)
    report = run_rule_tests([found])
    assert report.ok, [str(result) for result in report.failures()]
    assert report.results[0].groups == ["alice"]


def test_lookup_tables_can_be_given_in_a_test():
    found = parse_rule_text("""
id: net.tor-exit-login
name: Sign-in from a listed address
severity: medium
query: '_type=app action=login src_ip in lookuptable("tor_exit_nodes", "ip")'
tests:
  - name: listed address
    now: "2026-12-20T10:05:00Z"
    lookups: {tor_exit_nodes: [{ip: 203.0.113.9}]}
    events:
      - {_time: "2026-12-20T10:01:00Z", _type: app, action: login, src_ip: 203.0.113.9}
      - {_time: "2026-12-20T10:02:00Z", _type: app, action: login, src_ip: 198.51.100.1}
    expect: {alerts: 1}
  - name: unlisted address
    now: "2026-12-20T10:05:00Z"
    lookups: {tor_exit_nodes: [{ip: 203.0.113.9}]}
    events:
      - {_time: "2026-12-20T10:02:00Z", _type: app, action: login, src_ip: 198.51.100.1}
    expect: {alerts: 0}
""")
    report = run_rule_tests([found])
    assert report.ok, [str(result) for result in report.failures()]


def test_correlation_orders():
    base = {"id": "c.o.r", "type": "correlation", "name": "N", "severity": "high",
            "entity": "user", "within": "30m"}

    def run(shape, detections, alerts):
        doc = dict(base, **shape)
        doc["tests"] = [{"name": "t", "now": "2026-12-20T10:30:00Z", "detections": detections,
                         "expect": {"alerts": alerts}}]
        report = run_rule_tests([validate_rule(doc)])
        assert report.ok, report.results[0].message

    a_then_b = [{"_time": "2026-12-20T10:05:00Z", "rule_id": "r.a.x", "user": "u1"},
                {"_time": "2026-12-20T10:09:00Z", "rule_id": "r.b.x", "user": "u1"}]
    b_then_a = [{"_time": "2026-12-20T10:09:00Z", "rule_id": "r.a.x", "user": "u1"},
                {"_time": "2026-12-20T10:05:00Z", "rule_id": "r.b.x", "user": "u1"}]
    run({"sequence": ["r.a.x", "r.b.x"]}, a_then_b, 1)
    run({"sequence": ["r.a.x", "r.b.x"]}, b_then_a, 0)
    run({"all_of": ["r.a.x", "r.b.x"]}, a_then_b, 1)
    run({"all_of": ["r.a.x", "r.b.x"]}, b_then_a, 1)
    run({"all_of": ["r.a.x", "r.b.x"]}, a_then_b[:1], 0)
    run({"any_of": {"count": 2, "rules": ["r.a.x", "r.b.x", "r.c.x"]}}, a_then_b, 1)
    run({"any_of": {"count": 2, "rules": ["r.a.x", "r.b.x", "r.c.x"]}}, a_then_b[:1], 0)
    run({"any_of": {"count": 1, "rules": ["r.a.x", "r.b.x", "r.c.x"]}}, a_then_b[:1], 1)
    # outside `within`, and for another entity
    old = [dict(a_then_b[0], _time="2026-12-20T09:40:00Z"), a_then_b[1]]
    run({"sequence": ["r.a.x", "r.b.x"]}, old, 0)
    other = [a_then_b[0], dict(a_then_b[1], user="u2")]
    run({"all_of": ["r.a.x", "r.b.x"]}, other, 0)
    # the entity may sit in `group`, as it does in a stored detection
    grouped = [{"_time": "2026-12-20T10:05:00Z", "rule_id": "r.a.x", "group": {"user": "u1"}},
               {"_time": "2026-12-20T10:09:00Z", "rule_id": "r.b.x",
                "samples": [{"user": "u1"}]}]
    run({"sequence": ["r.a.x", "r.b.x"]}, grouped, 1)


def test_a_correlation_test_may_feed_raw_events_through_the_member_rules():
    from detect_fixtures import correlation_rule, key_event, read_event, spec_rule

    def events(key_at, reads_at):
        return [key_event(key_at)] + [read_event(reads_at + n, key="k%d" % n) for n in range(3)]

    def report_for(members, test_events, alerts):
        rule = correlation_rule(tests=[{"name": "raw", "now": "2026-12-20T10:30:00Z",
                                        "events": test_events, "expect": {"alerts": alerts}}])
        return run_rule_tests([rule] + members).for_rule(rule.id)[0]

    members = [spec_rule(tests=[]), bulk_rule(tests=[])]
    right = report_for(members, events(60, 600), 1)
    assert right.passed, right.message
    assert right.groups == [arn("alice")]
    wrong_order = report_for(members, events(900, 60), 0)
    assert wrong_order.passed, wrong_order.message
    # Without the member rules in the set the test cannot run, and says so.
    alone = report_for([], events(60, 600), 1)
    assert not alone.passed and "member rules" in alone.message


# --------------------------------------------------------------------------- agreement


AGREEMENT_RULES = [
    SPEC_RULE,
    BULK_READ_RULE,
    """
id: test.many-failures
name: Many failed sign-ins
severity: medium
query: "_type=okta:system outcome.result=FAILURE | stats count() as n by actor.id | where n >= 3"
window: 10m
group_by: [actor.id]
tests:
  - name: three failures for one actor
    now: "2026-12-20T10:05:00Z"
    events:
      - {_time: "2026-12-20T10:01:00Z", _type: "okta:system", outcome: {result: FAILURE}, actor: {id: u1}}
      - {_time: "2026-12-20T10:02:00Z", _type: "okta:system", outcome: {result: FAILURE}, actor: {id: u1}}
      - {_time: "2026-12-20T10:03:00Z", _type: "okta:system", outcome: {result: FAILURE}, actor: {id: u1}}
      - {_time: "2026-12-20T10:03:00Z", _type: "okta:system", outcome: {result: FAILURE}, actor: {id: u2}}
    expect: {alerts: 1, groups: [u1]}
  - name: two is not enough
    now: "2026-12-20T10:05:00Z"
    events:
      - {_time: "2026-12-20T10:01:00Z", _type: "okta:system", outcome: {result: FAILURE}, actor: {id: u1}}
    expect: {alerts: 0}
  - name: a deliberately wrong expectation
    now: "2026-12-20T10:05:00Z"
    events:
      - {_time: "2026-12-20T10:01:00Z", _type: "okta:system", outcome: {result: FAILURE}, actor: {id: u1}}
    expect: {alerts: 4}
""",
    """
id: test.no-group
name: Root console sign-in
severity: high
query: "_type=aws:cloudtrail eventName=ConsoleLogin userIdentity.type=Root | sort -_time | head 3"
tests:
  - name: two sign-ins are one alert
    now: "2026-12-20T10:05:00Z"
    events:
      - {_time: "2026-12-20T10:01:00Z", _type: "aws:cloudtrail", eventName: ConsoleLogin, userIdentity: {type: Root}}
      - {_time: "2026-12-20T10:02:00Z", _type: "aws:cloudtrail", eventName: ConsoleLogin, userIdentity: {type: Root}}
    expect: {alerts: 1}
  - name: quiet
    now: "2026-12-20T10:05:00Z"
    events:
      - {_time: "2026-12-20T10:02:00Z", _type: "aws:cloudtrail", eventName: ConsoleLogin, userIdentity: {type: IAMUser}}
    expect: {alerts: 0}
  - name: groups on a missing field
    now: "2026-12-20T10:05:00.900Z"
    events:
      - {_time: "2026-12-20T10:05:00.500Z", _type: "aws:cloudtrail", eventName: ConsoleLogin, userIdentity: {type: Root}}
    expect: {alerts: 1}
""",
]


@pytest.mark.parametrize("text", AGREEMENT_RULES)
def test_runner_agrees_with_the_rule_pack_checker(tmp_path, text):
    """Same pass or fail, test by test, as `trailgrep.rulepacks.check`."""
    path = write(tmp_path, "rule.yaml", text)
    found = load_rules(path)[0]
    report = run_rule_tests([found])
    theirs = [str(problem) for problem in check_rule(path) if not problem.skipped]
    for result in report.results:
        label = "test %r" % result.name
        said_bad = any(label in line for line in theirs)
        assert said_bad == (not result.passed), (result, theirs)


# --------------------------------------------------------------------------- command line


def test_cli_passes_and_fails(tmp_path, capsys):
    write(tmp_path, "good/key.yaml", SPEC_RULE)
    write(tmp_path, "good/reads.yaml", BULK_READ_RULE)
    write(tmp_path, "good/corr.yaml", CORRELATION_RULE)
    assert check_cli.main([str(tmp_path / "good")]) == 0
    out = capsys.readouterr().out
    assert "PASS  aws.iam.access-key-created-for-another-user  'fires when the target differs'" in out
    assert out.strip().endswith("3 rule(s), 7 test(s): 7 passed, 0 failed, 0 error(s)")

    failing = SPEC_RULE.replace("expect: {alerts: 1}", "expect: {alerts: 3}")
    write(tmp_path, "bad/key.yaml", failing)
    assert check_cli.main([str(tmp_path / "bad"), "--quiet"]) == 1
    out = capsys.readouterr().out
    assert "FAIL" in out and "expected 3 alert(s), got 1" in out and "PASS" not in out

    write(tmp_path, "invalid/x.yaml", "id: a.b.c\nname: N\nseverity: nope\nquery: x=1\n")
    assert check_cli.main([str(tmp_path / "invalid")]) == 1
    assert "`severity`" in capsys.readouterr().out
    assert check_cli.main([]) == 2
    assert check_cli.main(["--nonsense", str(tmp_path)]) == 2


def test_cli_strict_and_json(tmp_path, capsys):
    import json
    write(tmp_path, "one.yaml", "id: a.b.c\nname: N\nseverity: low\nquery: x=1\n")
    assert check_cli.main([str(tmp_path)]) == 0
    capsys.readouterr()
    assert check_cli.main([str(tmp_path), "--strict"]) == 1
    assert "needs at least one test that expects an alert" in capsys.readouterr().out
    assert check_cli.main([str(tmp_path), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True and out["rules"] == 1 and out["errors"] == []
    write(tmp_path, "corr.yaml", CORRELATION_RULE)
    assert check_cli.main([str(tmp_path), "--strict", "--quiet"]) == 1
    assert "names rules that are not in these files" in capsys.readouterr().out
