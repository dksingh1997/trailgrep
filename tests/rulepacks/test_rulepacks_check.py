"""The rule-file checker."""

import textwrap

from trailgrep.rulepacks.check import check_paths, check_rule

GOOD = """
id: aws.iam.access-key-created-for-another-user
name: IAM access key created for another user
severity: high
query: |
  _type=aws:cloudtrail eventName=CreateAccessKey not errorCode:*
  | where `userIdentity.userName` != `requestParameters.userName`
window: 5m
every: 1m
group_by: [userIdentity.arn]
tags: [attack.persistence, attack.t1098.001]
tests:
  - name: fires when the target differs
    now: "2026-12-20T10:05:00Z"
    events:
      - {_time: "2026-12-20T10:01:00Z", _type: "aws:cloudtrail", eventName: CreateAccessKey,
         userIdentity: {arn: "arn:aws:iam::111122223333:user/alice", userName: alice},
         requestParameters: {userName: deploy-bot}, sourceIPAddress: 198.51.100.4}
    expect: {alerts: 1, groups: ["arn:aws:iam::111122223333:user/alice"]}
  - name: quiet when a user rotates their own key
    now: "2026-12-20T10:05:00Z"
    events:
      - {_time: "2026-12-20T10:01:00Z", _type: "aws:cloudtrail", eventName: CreateAccessKey,
         userIdentity: {arn: "arn:aws:iam::111122223333:user/alice", userName: alice},
         requestParameters: {userName: alice}}
    expect: {alerts: 0}
  - name: quiet when the event is outside the window
    now: "2026-12-20T10:05:00Z"
    events:
      - {_time: "2026-12-20T09:01:00Z", _type: "aws:cloudtrail", eventName: CreateAccessKey,
         userIdentity: {arn: "arn:aws:iam::111122223333:user/alice", userName: alice},
         requestParameters: {userName: deploy-bot}}
    expect: {alerts: 0}
"""


def _write(tmp_path, name, text):
    path = tmp_path / name
    path.write_text(textwrap.dedent(text))
    return str(path)


def test_the_spec_example_passes(tmp_path):
    assert [str(p) for p in check_rule(_write(tmp_path, "good.yaml", GOOD))] == []


def test_stats_rule_counts_groups(tmp_path):
    text = """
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
          - {_time: "2026-12-20T10:02:00Z", _type: "okta:system", outcome: {result: FAILURE}, actor: {id: u1}}
        expect: {alerts: 0}
    """
    assert [str(p) for p in check_rule(_write(tmp_path, "stats.yaml", text))] == []


def test_problems_are_reported(tmp_path):
    bad = GOOD.replace("severity: high", "severity: urgent").replace(
        "expect: {alerts: 0}", "expect: {alerts: 1}", 1).replace("every: 1m", "every: 10m")
    bad = bad.replace("attack.t1098.001", "attack.T1098")
    messages = " | ".join(p.message for p in check_rule(_write(tmp_path, "bad.yaml", bad)))
    assert "`severity` must be one of" in messages
    assert "`every` must not exceed `window`" in messages
    assert "expected 1 alert(s), got 0" in messages
    assert "not a valid ATT&CK tag" in messages


def test_query_errors_and_missing_tests(tmp_path):
    text = """
    id: test.broken
    name: Broken
    severity: low
    query: "a=1 | stats count( by"
    """
    messages = " | ".join(p.message for p in check_rule(_write(tmp_path, "broken.yaml", text)))
    assert "query does not parse" in messages
    text = """
    id: test.untested
    name: Untested
    severity: low
    query: "a=1"
    """
    messages = " | ".join(p.message for p in check_rule(_write(tmp_path, "untested.yaml", text)))
    assert "needs at least one test that expects an alert" in messages
    assert "needs at least one test that expects no alert" in messages


def test_duplicate_ids_across_files(tmp_path):
    _write(tmp_path, "a.yaml", GOOD)
    _write(tmp_path, "b.yaml", GOOD)
    count, problems = check_paths([str(tmp_path)])
    assert count == 2
    assert any("is also used by" in p.message for p in problems)


def test_a_rule_file_that_is_not_utf8_is_a_problem_of_that_file(tmp_path):
    path = tmp_path / "latin.yaml"
    path.write_bytes(b"id: probe.latin\nname: caf\xe9\nseverity: high\nquery: 'a:b'\n")
    problems = check_rule(str(path))
    assert len(problems) == 1 and "cannot read" in str(problems[0])
