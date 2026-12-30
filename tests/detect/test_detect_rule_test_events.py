"""A rule's test that runs through the engine is judged on every event its query
matched, or it is not judged.

A query with a subquery, a `let` or a lookup table is run through the query engine for
its tests. The engine was asked for 10,000 events and the answer was taken as all of
them: whether more had matched was never read. A test with more matching events was
judged on the newest 10,000. It passed when it expected the number of alerts they make,
and failed with "expected N alert(s), got M" when it expected the right number, without
a word about the cut.
"""

import textwrap

import pytest

from trailgrep.detect import run_rule_tests, testing
from trailgrep.detect.rules import parse_rule_text
from trailgrep.detect.testing import fire

RULE = """
id: test.sign-in-after-grant
name: Sign-in of an account that was given a role
severity: low
window: 1h
group_by: [user]
query: 'let granted = {{ action=grant | stats count() by user | fields user }}; action=login user in $granted'
tests:
  - name: the accounts
    now: "2026-12-20T05:30:00Z"
    events:
%s
    expect: {alerts: %d}
"""
NOW = 1797744600.0   # 2026-12-20T05:30:00Z


def _events(users):
    found = []
    for number in range(users):
        found.append({"_time": "2026-12-20T05:%02d:00Z" % number, "action": "grant",
                      "user": "u%d" % number})
        found.append({"_time": "2026-12-20T05:%02d:30Z" % number, "action": "login",
                      "user": "u%d" % number})
    return found


def _text(users, alerts):
    lines = "\n".join('      - {_time: "%(_time)s", action: %(action)s, user: %(user)s}' % event
                      for event in _events(users))
    return textwrap.dedent(RULE) % (lines, alerts)


def _verdict(users, alerts):
    rule = parse_rule_text(_text(users, alerts))
    assert testing.needs_engine(rule.parsed)
    result = run_rule_tests([rule]).results[0]
    return result.passed, result.message


def test_a_test_within_the_limit_is_judged_as_before():
    assert _verdict(8, 8) == (True, "")
    passed, message = _verdict(8, 5)
    assert passed is False and message == "expected 5 alert(s), got 8"


def test_a_test_with_more_matching_events_than_one_test_evaluates_has_no_verdict(monkeypatch):
    """Eight sign-ins match and one test evaluates five: the rule raises eight alerts.
    Expecting five used to pass."""
    monkeypatch.setattr(testing, "MAX_TEST_EVENTS", 5)
    for expected in (5, 8, 0):
        passed, message = _verdict(8, expected)
        assert passed is False, "expecting %d alerts passed on a part of the events" % expected
        assert "more events than one test evaluates (5, TRAILGREP_DETECT_TEST_EVENTS)" in message
        assert "no verdict" in message and "expected" not in message


def test_exactly_the_limit_is_evaluated_and_one_more_is_refused(monkeypatch):
    monkeypatch.setattr(testing, "MAX_TEST_EVENTS", 8)
    assert _verdict(8, 8) == (True, "")
    assert _verdict(9, 9)[0] is False and "no verdict" in _verdict(9, 9)[1]
    monkeypatch.setattr(testing, "MAX_TEST_EVENTS", 9)
    assert _verdict(9, 9) == (True, "")


def test_fire_says_the_same_and_evaluates_what_fits(monkeypatch):
    """`fire` is what the API's inline test and the test runner both call."""
    monkeypatch.setattr(testing, "MAX_TEST_EVENTS", 5)
    rule = parse_rule_text(_text(8, 5))
    with pytest.raises(ValueError) as caught:
        fire(rule, _events(8), NOW)
    assert "no verdict" in str(caught.value)
    assert len(fire(rule, _events(5), NOW)) == 5
    assert fire(rule, [], NOW) == []


def test_a_rule_that_needs_no_engine_has_no_such_limit(monkeypatch):
    """The same sign-ins without the subquery are evaluated in memory, all of them."""
    monkeypatch.setattr(testing, "MAX_TEST_EVENTS", 5)
    rule = parse_rule_text(_text(8, 8).replace(
        "let granted = {{ action=grant | stats count() by user | fields user }}; "
        "action=login user in $granted", "action=login"))
    assert not testing.needs_engine(rule.parsed)
    result = run_rule_tests([rule]).results[0]
    assert (result.passed, result.message) == (True, "")


def test_the_limit_is_a_setting_with_a_default_and_a_range(monkeypatch):
    assert testing.TEST_EVENTS_VARIABLE == "TRAILGREP_DETECT_TEST_EVENTS"
    monkeypatch.delenv(testing.TEST_EVENTS_VARIABLE, raising=False)
    assert testing._test_events() == testing.DEFAULT_TEST_EVENTS == 10000
    for text, expected in (("250", 250), (" 20000 ", 20000), ("0", 1), ("-3", 1),
                           ("2000000", 1000000), ("many", 10000), ("", 10000), ("1.5", 10000)):
        monkeypatch.setenv(testing.TEST_EVENTS_VARIABLE, text)
        assert testing._test_events() == expected, text
