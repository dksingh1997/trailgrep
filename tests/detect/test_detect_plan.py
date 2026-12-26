"""plan_rule: which rules run in the stream matcher and which go to the engine."""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import bulk_rule, correlation_rule, spec_rule  # noqa: E402

from trailgrep.detect import RulePlan, plan_rule  # noqa: E402
from trailgrep.detect.plan import index_keys  # noqa: E402
from trailgrep.detect.rules import validate_rule  # noqa: E402
from trailgrep.query import parse  # noqa: E402


def make(query, **changes):
    doc = {"id": "test.plan-rule", "name": "Plan", "severity": "low", "query": query}
    doc.update(changes)
    return validate_rule(doc)


def test_spec_rule_is_a_stream_rule():
    plan = plan_rule(spec_rule())
    assert isinstance(plan, RulePlan)
    assert plan.mode == "stream" and plan.is_stream
    assert len(plan.pre) == 1 and plan.stats is None and plan.post == ()
    assert plan.types == ("aws:cloudtrail",)
    assert plan.keys == (("eq", "eventName", "CreateAccessKey"),)


def test_stats_rule_is_a_stream_rule_with_a_post_filter():
    plan = plan_rule(bulk_rule())
    assert plan.mode == "stream"
    assert plan.stats is not None and len(plan.post) == 1 and plan.pre == ()
    assert plan.to_dict()["mode"] == "stream"
    assert "stats" in plan.reason


def test_correlation_rule_has_its_own_mode():
    plan = plan_rule(correlation_rule())
    assert plan.mode == "correlation" and not plan.is_stream


@pytest.mark.parametrize("query, word", [
    ("_type=a:b | stats avg(bytes) as b by host | where b > 1", "avg"),
    ("_type=a:b | stats p95(bytes) by host", "percentile"),
    ("_type=a:b | stats count() by host | sort -count | head 3", "sort"),
    ("_type=a:b | eval x = bytes * 2 | where x > 4", "eval"),
    ("_type=a:b | stats count() by host | stats count()", "more than one stats"),
    ("_type=a:b | stats sum(bytes * 2) as b by host", "expression"),
    ("_type=a:b | stats dc(user, host) as n", "several fields"),
    ("_index=main _type=a:b", "_index"),
    ("let bad = {{ _type=x:y | stats count() by user | fields user }}; _type=a:b user in $bad",
     "let"),
    ("_type=a:b | where _time > now() - 60 | stats count()", "now()"),
])
def test_other_shapes_are_scheduled(query, word):
    plan = plan_rule(make(query))
    assert plan.mode == "scheduled", plan.reason
    assert word in plan.reason


def test_window_and_every_must_be_whole_minutes_for_stream():
    assert plan_rule(make("_type=a:b", window="90s", every="30s")).mode == "scheduled"
    assert plan_rule(make("_type=a:b", window="2m", every="1m")).mode == "stream"
    assert plan_rule(make("_type=a:b", window="2d", every="1h")).mode == "scheduled"
    assert plan_rule(make("_type=a:b", window="1d", every="1h")).mode == "stream"


@pytest.mark.parametrize("query, types, keys", [
    ("_type=a:b eventName=Put", ("a:b",), (("eq", "eventName", "Put"),)),
    ("(_type=a:b or _type=c:d) user=root", ("a:b", "c:d"), (("eq", "user", "root"),)),
    ("_type=a:b (eventName=Put or eventName=Get)", ("a:b",),
     (("eq", "eventName", "Put"), ("eq", "eventName", "Get"))),
    ("_type=a:b message:denied", ("a:b",), (("tok", "message", "denied"),)),
    ("_type=a:b mimikatz", ("a:b",), (("tok", None, "mimikatz"),)),
    ("_type=a:b status=403", ("a:b",), ()),                    # a number is not leaf text
    ("_type=a:b src=198.51.100.0/24", ("a:b",), ()),           # a network is not leaf text
    ("_type=a:b user=adm*", ("a:b",), ()),                     # a wildcard is not a key
    ("_type=a:b not user=root", ("a:b",), ()),                 # negation gives no key
    ("_type=a:b (user=root or bytes>5)", ("a:b",), ()),        # one branch without a key
    ("user=root", (), (("eq", "user", "root"),)),
    ("_type=a:b user=root message:\"access denied\"", ("a:b",), (("eq", "user", "root"),)),
])
def test_index_keys(query, types, keys):
    assert index_keys(parse(query).filter) == (types, keys)
