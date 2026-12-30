"""The inline tests of a rule see the events newest first by their instant.

A rule's query runs over events newest first, as a search hands them over: `head` and
`dedup` mean "the newest". The test runner put a test's events in order by the text of
`_time`, so a test whose events share a second, or are written with different offsets,
ran the rule over another order than the engine would, and passed or failed for that
reason alone. `trailgrep.rulepacks.check` runs the same tests the same way and has to
agree, also for a time that is written without quotes, which YAML reads as a datetime.
"""

import textwrap

import pytest

from trailgrep.detect import run_rule_tests
from trailgrep.detect.rules import parse_rule_text
from trailgrep.detect.testing import fire
from trailgrep.rulepacks.check import check_rule

#: Fires when the newest sign-in is bob's.
NEWEST_IS_BOB = 'action=login | head 1 | where user="bob"'
RULE = """
id: test.newest-sign-in
name: The newest sign-in
severity: low
window: 1h
query: '%s'
tests:
  - name: this one
    now: "2026-12-20T05:30:00Z"
    events:
%s
    expect: {alerts: %d}
  - name: nothing happened
    now: "2026-12-20T05:30:00Z"
    events: []
    expect: {alerts: 0}
  - name: one event, and it matches
    now: "2026-12-20T05:30:00Z"
    events:
      - {_time: "2026-12-20T05:00:00Z", action: login, user: %s}
    expect: {alerts: 1}
"""


def text_of(events, alerts, query=NEWEST_IS_BOB, alone="bob"):
    """A rule file whose first test holds `events`: `(user, _time as written in YAML)`."""
    lines = "\n".join("      - {_time: %s, action: login, user: %s}" % (moment, user)
                      for user, moment in events)
    return textwrap.dedent(RULE) % (query, lines or "      []", alerts, alone)


def runner_says(events, alerts, query=NEWEST_IS_BOB, alone="bob"):
    """The detection engine's test runner: (passed, message) of the first test."""
    report = run_rule_tests([parse_rule_text(text_of(events, alerts, query, alone))])
    assert [result.passed for result in report.results[1:]] == [True, True], \
        [str(result) for result in report.results]
    first = report.results[0]
    return first.passed, first.message


def checker_says(tmp_path, events, alerts, query=NEWEST_IS_BOB, alone="bob"):
    """`trailgrep.rulepacks.check` on the same file: the problems it finds."""
    path = tmp_path / "rule.yaml"
    path.write_text(text_of(events, alerts, query, alone), encoding="utf-8")
    return [str(problem).split(": ", 1)[1] for problem in check_rule(str(path))]


def quoted(text):
    return '"%s"' % text


#: `(what the case shows, events as (user, _time), is bob's the newest)`. The time is
#: written as it stands in the YAML: quoted it is text, unquoted YAML makes a datetime.
CASES = [
    ("the whole second is the oldest of its second",
     [("alice", quoted("2026-12-20T05:00:05Z")), ("bob", quoted("2026-12-20T05:00:05.9Z"))],
     True),
    ("the whole second, the other way round",
     [("bob", quoted("2026-12-20T05:00:05Z")), ("alice", quoted("2026-12-20T05:00:05.900Z"))],
     False),
    (".5 is before .51",
     [("alice", quoted("2026-12-20T05:00:05.5Z")), ("bob", quoted("2026-12-20T05:00:05.51Z"))],
     True),
    ("an offset is read as its instant",
     [("alice", quoted("2026-12-20T10:00:00+05:30")), ("bob", quoted("2026-12-20T05:00:00Z"))],
     True),
    ("an offset to the west",
     [("bob", quoted("2026-12-19T21:00:01-08:00")), ("alice", quoted("2026-12-20T05:00:00Z"))],
     True),
    ("z and a zero offset are one instant: the order they are written in stays",
     [("bob", quoted("2026-12-20T05:00:05+00:00")), ("alice", quoted("2026-12-20T05:00:05Z"))],
     True),
    ("no zone is utc",
     [("alice", quoted("2026-12-20T10:30:06+05:30")), ("bob", quoted("2026-12-20T05:00:07"))],
     True),
    ("no zone is utc, and is not left for last",
     [("alice", quoted("2026-12-20T05:00:06Z")), ("bob", quoted("2026-12-20T05:00:07"))],
     True),
    ("unquoted, with offsets",
     [("alice", "2026-12-20T10:00:00+05:30"), ("bob", "2026-12-20T05:00:00Z")],
     True),
    ("unquoted against quoted",
     [("alice", quoted("2026-12-20T04:59:00Z")), ("bob", "2026-12-20T05:00:00Z")],
     True),
    ("unquoted against quoted, the other way round",
     [("alice", "2026-12-20T04:59:00Z"), ("bob", quoted("2026-12-20T05:00:00Z"))],
     True),
    ("unquoted whole second against a quoted fraction of it",
     [("alice", "2026-12-20T05:00:05Z"), ("bob", quoted("2026-12-20T05:00:05.5Z"))],
     True),
    ("a space between the date and the time",
     [("alice", quoted("2026-12-20T04:59:59Z")), ("bob", quoted("2026-12-20 05:00:00Z"))],
     True),
]


@pytest.mark.parametrize("what,events,bob_is_newest", CASES, ids=[case[0] for case in CASES])
def test_the_runner_and_the_checker_take_the_newest_by_its_instant(tmp_path, what, events,
                                                                 bob_is_newest):
    alerts = 1 if bob_is_newest else 0
    assert runner_says(events, alerts) == (True, ""), what
    assert checker_says(tmp_path, events, alerts) == [], what
    # And neither passes the opposite expectation.
    passed, message = runner_says(events, 1 - alerts)
    assert not passed and message == "expected %d alert(s), got %d" % (1 - alerts, alerts)
    wrong = checker_says(tmp_path, events, 1 - alerts)
    assert len(wrong) == 1 and wrong[0].endswith(
        "expected %d alert(s), got %d" % (1 - alerts, alerts)), wrong


#: Oldest to newest: alice, carol, bob. bob's time is written without quotes.
THREE = [("alice", quoted("2026-12-20T05:00:05Z")),
         ("bob", "2026-12-20T05:00:05.9Z"),
         ("carol", quoted("2026-12-20T10:30:05.25+05:30"))]


@pytest.mark.parametrize("stages,who", [
    ("head 1", "bob"),                               # the newest
    ("tail 1", "alice"),                             # the oldest
    ("dedup action", "bob"),                         # dedup keeps the newest
    ("stats last(user) as user", "bob"),             # of the record with the latest time
    ("stats first(user) as user", "alice"),
    ("head 2 | tail 1", "carol"),
    ("sort _time | head 1", "alice"),
    ("sort -_time | head 1", "bob"),
])
def test_every_stage_that_goes_by_time_agrees_in_both(tmp_path, stages, who):
    query = 'action=login | %s | where user="%s"' % (stages, who)
    assert runner_says(THREE, 1, query, alone=who) == (True, "")
    assert checker_says(tmp_path, THREE, 1, query, alone=who) == []


def test_fire_orders_the_events_it_is_given():
    rule = parse_rule_text(text_of([], 0))
    now = 1797744600.0                                  # 2026-12-20T05:30:00Z
    events = [{"_time": "2026-12-20T05:00:05Z", "action": "login", "user": "alice"},
              {"_time": "2026-12-20T05:00:05.9Z", "action": "login", "user": "bob"}]
    assert len(fire(rule, events, now)) == 1
    assert len(fire(rule, events[::-1], now)) == 1
    assert fire(rule, [dict(events[0], user="bob"), dict(events[1], user="alice")], now) == []


@pytest.mark.parametrize("moment", ['"soon"', "1797742800", '"2026-12-20"', "true"])
def test_a_time_that_is_none_fails_the_test_and_says_so(tmp_path, moment):
    """A test event must say when it happened. What is no RFC 3339 time is not put
    somewhere in the order: the test does not run, in the runner and in the checker."""
    events = [("bob", quoted("2026-12-20T05:00:00Z")), ("alice", moment)]
    passed, message = runner_says(events, 1)
    assert not passed and message.startswith("failed to run: TimeError: not an RFC 3339 time")
    said = checker_says(tmp_path, events, 1)
    assert len(said) == 1 and "failed to run: TimeError: not an RFC 3339 time" in said[0]
