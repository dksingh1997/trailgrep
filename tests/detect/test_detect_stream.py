"""StreamMatcher: the index, the per-minute buckets, samples, late events and replays."""

import os
import random
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import T0, arn, bulk_rule, key_event, read_event, spec_rule, stamp  # noqa: E402

from trailgrep.detect import StreamMatcher  # noqa: E402
from trailgrep.detect.bench import build_events, build_rules, measure  # noqa: E402
from trailgrep.detect.rules import validate_rule  # noqa: E402
from trailgrep.query import compile_predicate, run_stages  # noqa: E402
from trailgrep.query.expr import compile_expr, truthy  # noqa: E402


def make(rule_id, query, **changes):
    doc = {"id": rule_id, "name": rule_id, "severity": "low", "query": query,
           "window": "10m", "every": "1m"}
    doc.update(changes)
    return validate_rule(doc)


def test_observe_counts_matches_per_group_and_minute():
    matcher = StreamMatcher([spec_rule()])
    assert matcher.rule_ids == ["aws.iam.access-key-created-for-another-user"]
    assert matcher.observe(key_event(60)) == 1
    assert matcher.observe(key_event(70, actor="bob")) == 1
    assert matcher.observe(key_event(130)) == 1
    assert matcher.observe(key_event(80, target="alice")) == 0       # own key: the where says no
    assert matcher.observe(read_event(90)) == 0                      # another event name
    assert matcher.observe(key_event(95, errorCode="AccessDenied")) == 0
    merged = matcher.window("aws.iam.access-key-created-for-another-user", T0, T0 + 300)
    assert {key: group.n for key, group in merged.items()} == {(arn("alice"),): 2,
                                                               (arn("bob"),): 1}
    # Only the first minute.
    merged = matcher.window("aws.iam.access-key-created-for-another-user", T0 + 60, T0 + 120)
    assert {key: group.n for key, group in merged.items()} == {(arn("alice"),): 1,
                                                               (arn("bob"),): 1}
    assert matcher.window("no.such-rule", T0, T0 + 60) is None
    assert matcher.counters["matched"] == 3 and matcher.counters["observed"] == 6


def test_a_bucket_keeps_the_five_newest_samples():
    matcher = StreamMatcher([spec_rule()])
    for number in range(12):
        matcher.observe(key_event(60 + number, ip="198.51.100.%d" % number, _id="k%02d" % number))
    group = matcher.window("aws.iam.access-key-created-for-another-user", T0, T0 + 300)[(arn("alice"),)]
    assert group.n == 12
    assert [sample["_id"] for sample in group.samples] == ["k11", "k10", "k09", "k08", "k07"]
    # The order of arrival does not matter.
    other = StreamMatcher([spec_rule()])
    events = [key_event(60 + number, ip="198.51.100.%d" % number, _id="k%02d" % number)
              for number in range(12)]
    random.Random(3).shuffle(events)
    other.observe_many(events)
    again = other.window("aws.iam.access-key-created-for-another-user", T0, T0 + 300)[(arn("alice"),)]
    assert again.samples == group.samples


STATS_QUERIES = [
    "_type=aws:cloudtrail eventName=GetObject | stats count() as n by userIdentity.arn",
    "_type=aws:cloudtrail eventName=GetObject "
    "| stats count() as n, dc(requestParameters.key) as objects, sum(bytes) as total, "
    "min(bytes) as low, max(bytes) as high, values(region) as regions, count(errorCode) as bad "
    "by userIdentity.arn, region",
    "_type=aws:cloudtrail | where bytes > 100 "
    "| stats count() as n, max(_time) as last by eventName | where n > 2",
    "_type=aws:cloudtrail eventName=GetObject | stats count() as n, sum(bytes) as total",
]


def _events(count=300, seed=5):
    rng = random.Random(seed)
    events = []
    for number in range(count):
        event = read_event(rng.randrange(0, 600) + rng.random(),
                           actor=rng.choice(["alice", "bob", "carol"]),
                           key=rng.choice("abcdefgh"), _id="e%04d" % number)
        event["bytes"] = rng.choice([5, 150, 2000, 2.5, "77", None])
        event["region"] = rng.choice(["us-east-1", "eu-west-1", ["us-east-1", "ap-south-1"]])
        if event["bytes"] is None:
            del event["bytes"]
        if rng.random() < 0.2:
            event["errorCode"] = "AccessDenied"
        if rng.random() < 0.2:
            event["eventName"] = "PutObject"
        events.append(event)
    return events


@pytest.mark.parametrize("query", STATS_QUERIES)
def test_merged_buckets_equal_run_stages_over_the_window(query):
    rule = make("test.stats-rule", query)
    events = _events()
    matcher = StreamMatcher([rule])
    matcher.observe_many(events)
    from trailgrep.detect.aggregate import StatsPlan
    from trailgrep.detect.plan import plan_rule
    plan = plan_rule(rule)
    assert plan.is_stream
    stats = StatsPlan(plan.stats)
    predicate = compile_predicate(rule.parsed.filter)
    tests = [compile_expr(stage.expr) for stage in plan.pre]
    for start, end in [(T0, T0 + 600), (T0 + 120, T0 + 420), (T0 + 540, T0 + 600),
                       (T0 + 6000, T0 + 6600)]:
        kept = [event for event in events
                if start <= T0 + _offset(event) < end and predicate(event)
                and all(truthy(test(event, None)) for test in tests)]
        expected = run_stages(kept, (plan.stats,), None, end).records()
        # Read from the roll-up tree and from every minute bucket one by one.
        for merged in (matcher.window(rule.id, start, end),
                       matcher.window_flat(rule.id, start, end)):
            if stats.by:
                shown = {key: group.shown for key, group in merged.items()}
                rows = [stats.row(shown[key], merged[key].partials)
                        for key in stats.ordered(shown)]
            else:
                rows = [stats.row((), merged[()].partials if () in merged else stats.new())]
            assert rows == expected


def _offset(event):
    from trailgrep.detect.alerting import epoch
    return epoch(event["_time"]) - T0


def test_the_index_never_loses_a_match_and_saves_predicate_calls():
    rules = build_rules(300, seed=3)
    events = build_events(3000, seed=9)
    matcher = StreamMatcher(rules)
    assert len(matcher.rule_ids) == 300 and not matcher.problems
    matcher.observe_many(events)
    assert matcher.counters["errors"] == 0
    for rule in rules:
        predicate = compile_predicate(rule.parsed.filter)
        tests = [compile_expr(stage.expr) for stage in rule.parsed.stages
                 if type(stage).__name__ == "Where"
                 and rule.parsed.stages.index(stage) < _stats_position(rule)]
        expected = sum(1 for event in events if predicate(event)
                       and all(truthy(test(event, None)) for test in tests))
        merged = matcher.window(rule.id, T0, T0 + 600)
        got = _matches(rule, merged)
        assert got == expected, rule.query
    calls = matcher.counters["predicate_calls"]
    assert calls < len(events) * 10                     # not 300 per event
    assert calls >= matcher.counters["matched"]


def _stats_position(rule):
    for number, stage in enumerate(rule.parsed.stages):
        if type(stage).__name__ == "Stats":
            return number
    return len(rule.parsed.stages)


def _matches(rule, merged):
    """Events counted for a rule. With `stats ... by` an event counts once per group."""
    return sum(group.n for group in merged.values())


def test_rules_of_other_types_and_keys_are_not_called():
    rules = [make("test.type-%02d" % number, "_type=src:%02d action=login" % number)
             for number in range(50)]
    rules.append(make("test.word", "_type=src:07 mimikatz"))
    rules.append(make("test.field-word", "_type=src:07 commandLine:rclone"))
    rules.append(make("test.any-type", "user=root"))
    matcher = StreamMatcher(rules)
    event = {"_time": stamp(10), "_type": "src:07", "action": "logout", "user": "alice",
             "commandLine": "ls -la"}
    assert matcher.observe(event) == 0
    assert matcher.counters["predicate_calls"] == 0
    assert matcher.observe(dict(event, action="login")) == 1
    assert matcher.counters["predicate_calls"] == 1
    assert matcher.observe(dict(event, note="ran Mimikatz.exe")) == 1
    assert matcher.observe(dict(event, commandLine="/opt/rclone copy")) == 1
    assert matcher.observe(dict(event, user="root")) == 1
    assert matcher.observe({"_time": stamp(11), "_type": "other:thing", "user": "root"}) == 1
    assert matcher.counters["predicate_calls"] == 5


def test_only_stream_rules_that_are_enabled_are_held():
    scheduled = make("test.scheduled", "_type=a:b | stats avg(bytes) as b | where b > 5")
    paused = spec_rule(status="paused")
    staging = bulk_rule(status="staging")
    matcher = StreamMatcher([scheduled, paused, staging])
    assert matcher.rule_ids == ["aws.s3.bulk-object-read"]
    assert not matcher.has_rule("test.scheduled")


def test_late_events_are_counted_for_an_hour_then_dropped():
    matcher = StreamMatcher([spec_rule()])
    rule_id = "aws.iam.access-key-created-for-another-user"
    matcher.observe(key_event(60, _id="first"))
    assert matcher.take_changed(rule_id) == {int(T0 + 60) // 60}
    assert matcher.take_changed(rule_id) == set()
    matcher.advance(T0 + 3000)
    # The window was read before the late event: its five minutes are one merged node.
    assert matcher.window(rule_id, T0, T0 + 300)[(arn("alice"),)].n == 1
    assert matcher.stats()["nodes"] == 1
    # 50 minutes late: still counted, and the minute is reported as changed.
    assert matcher.observe(key_event(5, _id="late")) == 1
    assert matcher.take_changed(rule_id) == {int(T0) // 60}
    assert matcher.stats()["nodes"] == 0                # the node that held the minute
    assert matcher.window(rule_id, T0, T0 + 300)[(arn("alice"),)].n == 2
    assert matcher.window(rule_id, T0, T0 + 3600)[(arn("alice"),)].n == 2
    # More than an hour after its minute ended: dropped.
    matcher.advance(T0 + 3661)
    assert matcher.observe(key_event(6, _id="too-late")) == 0
    assert matcher.counters["dropped_late"] == 1
    assert matcher.take_changed(rule_id) == set()
    # Stamped more than an hour ahead of the clock: dropped too.
    assert matcher.observe(key_event(3661 + 3700, _id="future")) == 0
    assert matcher.counters["dropped_future"] == 1
    # Slightly ahead is fine.
    assert matcher.observe(key_event(3661 + 30, _id="ahead")) == 1


def test_a_replayed_event_is_counted_once():
    matcher = StreamMatcher([bulk_rule()])
    event = read_event(30, _id="same")
    assert matcher.observe(event) == 1
    assert matcher.observe(dict(event)) == 0
    assert matcher.counters["duplicates"] == 1
    group = matcher.window("aws.s3.bulk-object-read", T0, T0 + 60)[(arn("alice"),)]
    assert group.n == 1
    # Events without an `_id` cannot be recognised and are counted.
    plain = read_event(31)
    assert matcher.observe(plain) == 1 and matcher.observe(dict(plain)) == 1


def test_observe_never_raises():
    matcher = StreamMatcher([spec_rule(), bulk_rule()])
    for bad in (None, "text", 5, [], {"_type": ["aws:cloudtrail"]}, {"_type": 7},
                {"_type": "aws:cloudtrail", "eventName": "GetObject"},              # no _time
                {"_type": "aws:cloudtrail", "eventName": "GetObject", "_time": "yesterday"},
                {"_type": "aws:cloudtrail", "eventName": "GetObject", "_time": None}):
        assert matcher.observe(bad) == 0
    assert matcher.counters["dropped_no_time"] == 3
    assert matcher.window("aws.s3.bulk-object-read", T0, T0 + 600) == {}


def test_reloading_rules_keeps_buckets_of_unchanged_rules():
    matcher = StreamMatcher([spec_rule(), bulk_rule()])
    matcher.observe(key_event(60))
    matcher.observe(read_event(61))
    # The spec rule only changes its name; the other one changes its query.
    changed = bulk_rule(query="_type=aws:cloudtrail eventName=GetObject "
                              "| stats count() as n by userIdentity.arn | where n >= 9")
    matcher.set_rules([spec_rule(name="Renamed"), changed], since=T0 + 100)
    kept = matcher.window("aws.iam.access-key-created-for-another-user", T0, T0 + 300)
    assert kept[(arn("alice"),)].n == 1
    assert matcher.window("aws.s3.bulk-object-read", T0, T0 + 300) == {}
    assert matcher.covers("aws.iam.access-key-created-for-another-user", T0)
    assert not matcher.covers("aws.s3.bulk-object-read", T0)
    assert matcher.covers("aws.s3.bulk-object-read", T0 + 100)


def test_old_buckets_are_dropped_as_the_clock_moves():
    matcher = StreamMatcher([spec_rule()])
    matcher.observe(key_event(60))
    assert matcher.stats()["buckets"] == 1
    assert len(matcher.window(spec_rule().id, T0, T0 + 3600)) == 1
    assert matcher.stats()["nodes"] == 3                # of 5, 15 and 60 minutes
    matcher.advance(T0 + 3 * 3600)
    assert matcher.stats()["buckets"] == 0 and matcher.stats()["nodes"] == 0
    assert matcher.window(spec_rule().id, T0, T0 + 3600) == {}
    assert matcher.stats()["rules"] == 1


def test_events_per_second_with_500_rules(capsys):
    result = measure(rules=500, events=20000, compare=200)
    with capsys.disabled():
        sys.stdout.write("\n[stream matcher] %(rules)d rules: %(events_per_second)s events/s, "
                         "%(predicate_calls_per_event)s predicate calls per event "
                         "(without the index: %(unindexed_events_per_second)s events/s)\n" % result)
    assert result["rules"] == 500 and result["errors"] == 0
    assert result["predicate_calls_per_event"] < 25
    # A deliberately low floor: this must hold on a busy laptop too.
    assert result["events_per_second"] > 3000
