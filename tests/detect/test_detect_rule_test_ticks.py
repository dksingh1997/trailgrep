"""The inline test of a correlation rule evaluates its member rules at every minute from
the oldest raw event to `now`, or it does not give a verdict.

Raw events of such a test are run through the member rules "on their own schedule from
the first event up to `now`" (`trailgrep.detect.testing`). That loop used to stop after
5,000 evaluation times without a word: with members that run every minute, 83 hours and
20 minutes. A test whose oldest event was older than that never evaluated the members
over its newest events, the correlation saw no detection of them, and the test reported
a verdict made from a part of the events: "expected 1 alert(s), got 0", or, with
`expect: {alerts: 0}`, a pass.

The number is a setting now, and a test that needs more evaluations than it allows fails
before anything is evaluated and says how many it needs.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import (arn, bulk_rule, correlation_rule, key_event,  # noqa: E402
                             read_event, spec_rule, stamp)

from trailgrep.detect import testing  # noqa: E402
from trailgrep.detect.testing import run_rule_test, run_rule_tests  # noqa: E402

MINUTE, HOUR = 60, 3600


def _story(oldest, expect=None):
    """A key made for another user and three reads by alice just before `now` (T0 + 30
    minutes), and one unrelated key event by bob `oldest` seconds before T0."""
    events = [key_event(-oldest, actor="bob", _id="old")]
    events.append(key_event(300, actor="alice", _id="k"))
    events += [read_event(600 + number * 30, actor="alice", key="k%d" % number, _id="r%d" % number)
               for number in range(3)]
    return {"name": "key first, then reads", "now": stamp(1800), "events": events,
            "expect": expect or {"alerts": 1, "groups": [arn("alice")]}}


def _rules():
    members = {rule.id: rule for rule in (spec_rule(), bulk_rule())}
    rule = correlation_rule()
    members[rule.id] = rule
    return rule, members


def _run(test):
    rule, members = _rules()
    return run_rule_test(rule, test, 0, members)


def test_a_correlation_test_with_a_recent_unrelated_event_passes():
    """For comparison: the oldest event is ten minutes before T0, 40 evaluation times."""
    result = _run(_story(10 * MINUTE))
    assert result.passed, result.message
    assert result.alerts == 1 and result.groups == [arn("alice")]


def test_a_test_that_needs_more_evaluations_than_one_test_runs_has_no_verdict():
    """The story with its unrelated event 96 hours old: 5,790 minutes before `now`."""
    result = _run(_story(96 * HOUR))
    assert not result.passed and result.alerts is None, (
        "passed=%r, alerts=%r, message=%r" % (result.passed, result.alerts, result.message))
    assert result.message.startswith("failed to run: ValueError: the events span 5,790 ")
    assert "at most 5,000" in result.message and "not evaluated" in result.message
    assert "TRAILGREP_DETECT_TEST_TICKS" in result.message
    assert "expected" not in result.message          # no count of alerts is reported


def test_expecting_no_alert_does_not_pass_on_events_that_were_not_evaluated():
    """With `expect: {alerts: 0}` the cut loop made the test pass: the members were
    never evaluated over alice's events, so nothing was correlated."""
    result = _run(_story(96 * HOUR, expect={"alerts": 0}))
    assert not result.passed and "not evaluated" in result.message
    # The same story inside the limit shows what the verdict is: one alert, so a failure.
    inside = _run(_story(10 * MINUTE, expect={"alerts": 0}))
    assert not inside.passed and inside.alerts == 1
    assert inside.message == "expected 0 alert(s), got 1"


def test_exactly_the_limit_is_evaluated_and_one_more_is_refused(monkeypatch):
    """Ten minutes before T0 and 30 minutes after it are 40 evaluation times."""
    monkeypatch.setattr(testing, "MAX_TEST_TICKS", 40)
    assert _run(_story(10 * MINUTE)).passed
    one_more = _run(_story(11 * MINUTE))
    assert not one_more.passed and "span 41 evaluation times" in one_more.message
    monkeypatch.setattr(testing, "MAX_TEST_TICKS", 39)
    refused = _run(_story(10 * MINUTE))
    assert not refused.passed and "span 40 evaluation times" in refused.message
    assert "at most 39" in refused.message


def test_with_the_limit_raised_the_old_event_is_evaluated_too(monkeypatch):
    """An hour before T0 is 90 evaluation times: refused at 60, run at 90."""
    monkeypatch.setattr(testing, "MAX_TEST_TICKS", 60)
    assert "not evaluated" in _run(_story(HOUR)).message
    monkeypatch.setattr(testing, "MAX_TEST_TICKS", 90)
    result = _run(_story(HOUR))
    assert result.passed, result.message


def test_the_other_ways_to_a_test_say_the_same(monkeypatch):
    """`run_rule_tests`, which the API route, the CLI and the pack checker call, and a
    test that gives detections in place of raw events, which runs no member at all."""
    monkeypatch.setattr(testing, "MAX_TEST_TICKS", 30)
    rule = correlation_rule(tests=[_story(10 * MINUTE)])
    report = run_rule_tests([spec_rule(tests=[]), bulk_rule(tests=[]), rule])
    assert (report.passed, report.failed) == (0, 1) and not report.ok
    assert "not evaluated" in report.results[0].message
    given = {"name": "detections given", "now": stamp(1800), "expect": {"alerts": 0},
             "detections": [{"_time": stamp(-96 * HOUR), "rule_id": rule.members[0],
                             "entity": arn("bob")}]}
    assert _run(given).passed
    # No raw event at all, and a single one at `now`: nothing to simulate, no refusal.
    assert _run({"name": "empty", "now": stamp(1800), "events": [],
                 "expect": {"alerts": 0}}).passed
    monkeypatch.setattr(testing, "MAX_TEST_TICKS", 1)
    assert _run({"name": "one", "now": stamp(1800), "events": [key_event(1799, _id="x")],
                 "expect": {"alerts": 0}}).passed


def test_the_limit_is_a_setting_with_a_default_and_a_range(monkeypatch):
    assert testing.TEST_TICKS_VARIABLE == "TRAILGREP_DETECT_TEST_TICKS"
    monkeypatch.delenv(testing.TEST_TICKS_VARIABLE, raising=False)
    assert testing._test_ticks() == testing.DEFAULT_TEST_TICKS == 5000
    for text, expected in (("6000", 6000), (" 10 ", 10), ("0", 1), ("-4", 1),
                           ("5000000", 1000000), ("many", 5000), ("", 5000), ("7.5", 5000)):
        monkeypatch.setenv(testing.TEST_TICKS_VARIABLE, text)
        assert testing._test_ticks() == expected, text


@pytest.mark.parametrize("oldest, needed", [(10 * MINUTE, 40), (10 * MINUTE - 30, 40),
                                            (9 * MINUTE, 39), (0, 30)])
def test_the_number_of_evaluations_is_counted_from_the_minute_after_the_oldest_event(
        monkeypatch, oldest, needed):
    monkeypatch.setattr(testing, "MAX_TEST_TICKS", needed - 1)
    assert "span %d evaluation times" % needed in _run(_story(oldest)).message
    monkeypatch.setattr(testing, "MAX_TEST_TICKS", needed)
    assert _run(_story(oldest)).passed
