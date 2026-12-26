"""The roll-up tree of the stream matcher: which nodes a window reads, that it gives what
the flat merge of minute buckets gives, late events and replays, retention, what is
written to the state file and what comes back after a restart, a crash and a torn file."""

import math
import os
import random
import shutil
import sqlite3
import sys
import threading

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import (T0, Transport, arn, bulk_rule, key_event, read_event,  # noqa: E402
                             spec_rule)

from trailgrep.api.testing import FakeApp  # noqa: E402
from trailgrep.detect import DetectionStore, Evaluator, StreamMatcher  # noqa: E402
from trailgrep.detect import service as detect_service  # noqa: E402
from trailgrep.detect.aggregate import StatsPlan  # noqa: E402
from trailgrep.detect.alerting import epoch, iso, sample_order  # noqa: E402
from trailgrep.detect.bench import measure_state, measure_windows  # noqa: E402
from trailgrep.detect.plan import plan_rule  # noqa: E402
from trailgrep.detect.rollup import (EDGE_NODES, FANOUT, LEVELS, RuleTree, cover,  # noqa: E402
                                  cover_bound, decode_minute, encode_minute, sample_copy)
from trailgrep.detect.rules import storage_doc, validate_rule  # noqa: E402
from trailgrep.detect.state import DetectState  # noqa: E402
from trailgrep.detect.stream import LATE_SECONDS, MAX_STOP_SECONDS  # noqa: E402
from trailgrep.query import compile_predicate, run_stages  # noqa: E402
from trailgrep.query.expr import compile_expr, truthy  # noqa: E402

MINUTE = 60
HOUR = 3600
DAY = 86400
M0 = int(T0) // 60                  # the epoch minute of T0, 2026-12-20T10:00:00Z
BULK = "aws.s3.bulk-object-read"
#: The window lengths the task names, in minutes.
LENGTHS = (1, 5, 60, 360, 1440, 30 * 1440)


def make(rule_id, query, **changes):
    doc = {"id": rule_id, "name": rule_id, "severity": "low", "query": query,
           "window": "1d", "every": "1m"}
    doc.update(changes)
    return validate_rule(doc)


# --------------------------------------------------------------------------- which nodes


def spans(nodes):
    return [(number * LEVELS[level], (number + 1) * LEVELS[level]) for level, number in nodes]


def fewest(first, last):
    """The least number of aligned nodes that tile [first, last), tried every way."""
    best = {last: 0}
    for position in range(last - 1, first - 1, -1):
        best[position] = min(best[position + size] + 1 for size in LEVELS
                             if position % size == 0 and position + size <= last)
    return best[first]


def test_the_six_node_sizes_nest():
    assert LEVELS == (1, 5, 15, 60, 360, 1440)
    assert FANOUT == (5, 3, 4, 6, 4)
    assert EDGE_NODES == 34


def test_an_aligned_window_is_one_node_and_an_unaligned_one_is_bounded():
    day = (M0 // 1440) * 1440
    # Aligned windows of the six sizes are one node each.
    for level, size in enumerate(LEVELS):
        start = (M0 // size) * size
        assert cover(start, start + size) == [(level, start // size)]
    assert cover(day - 1440, day) == [(5, day // 1440 - 1)]         # 24 hours from midnight
    assert len(cover(day - 30 * 1440, day)) == 30                   # 30 days from midnight
    # 10:07 to 10:07 the next day: no whole day fits, the edges are small nodes.
    nodes = cover(M0 + 7 - 1440, M0 + 7)
    assert [level for level, _ in nodes] == [0, 0, 0, 1, 2, 2, 2, 3, 4, 4, 4, 3, 3, 3, 3, 1,
                                             0, 0]
    assert len(nodes) == 18 <= EDGE_NODES == cover_bound(M0 + 7 - 1440, M0 + 7)
    # A window of one node size reads the most when it starts one minute off: what one
    # edge lacks of a node the other edge has, so the two edges share one node's parts.
    worst = [max(len(cover(start, start + size)) for start in range(day, day + 1440))
             for size in LEVELS + (30 * 1440,)]
    assert worst == [1, 5, 7, 10, 15, 18, 47]
    assert len(cover(day + 1, day + 1441)) == 18
    # The most any range reads: both edges at their worst, and a node for each whole day.
    assert len(cover(day + 1, day + 2879)) == 34 == cover_bound(day + 1, day + 2879)
    assert len(cover(day + 1, day + 2879 + 29 * 1440)) == 63 == cover_bound(
        day + 1, day + 2879 + 29 * 1440)
    assert cover(M0, M0) == [] and cover(M0 + 3, M0 + 4) == [(0, M0 + 3)]


def test_a_cover_tiles_the_window_with_the_fewest_aligned_nodes():
    rng = random.Random(11)
    ranges = [(M0 - rng.randrange(0, 3000), rng.choice(LENGTHS[:5] + (7, 59, 61, 1439, 2000)))
              for _ in range(120)]
    ranges += [(M0 - rng.randrange(0, 100000), 30 * 1440) for _ in range(20)]
    for first, length in ranges:
        last = first + length
        nodes = cover(first, last)
        covered = spans(nodes)
        assert covered[0][0] == first and covered[-1][1] == last
        assert all(left[1] == right[0] for left, right in zip(covered, covered[1:]))
        assert all(start % LEVELS[level] == 0 for (level, _), (start, _) in zip(nodes, covered))
        assert len(nodes) <= cover_bound(first, last) <= EDGE_NODES + length // 1440
        if length <= 2000:
            assert len(nodes) == fewest(first, last)
    # No range needs more than the edge nodes and its whole days, wherever it starts.
    assert max(len(cover(start, start + 1439)) for start in range(M0, M0 + 1440)) <= 34
    assert max(len(cover(start, start + 2878)) for start in range(M0, M0 + 1440)) == 34


# --------------------------------------------------------------------------- the same answer

QUERIES = [
    ("test.plain", "_type=aws:cloudtrail eventName=GetObject", ["userIdentity.arn"]),
    ("test.count", "_type=aws:cloudtrail eventName=GetObject "
                   "| stats count() as n by userIdentity.arn", ["userIdentity.arn"]),
    ("test.every-aggregate",
     "_type=aws:cloudtrail eventName=GetObject "
     "| stats count() as n, dc(requestParameters.key) as objects, sum(bytes) as total, "
     "min(bytes) as low, max(bytes) as high, values(region) as regions, "
     "count(errorCode) as bad by userIdentity.arn, region", ["userIdentity.arn"]),
    ("test.times", "_type=aws:cloudtrail | where bytes > 100 "
                   "| stats count() as n, max(_time) as last, min(_time) as first, "
                   "sum(bytes) as total by eventName | where n > 2", []),
    ("test.no-by", "_type=aws:cloudtrail eventName=GetObject "
                   "| stats count() as n, sum(bytes) as total, "
                   "values(requestParameters.key) as keys, dc(code) as codes", []),
    ("test.mixed", "_type=aws:cloudtrail "
                   "| stats dc(sourceIPAddress) as ips, min(note) as low, max(note) as high, "
                   "sum(note) as notes, values(note) as seen by code", []),
]
# Sums of these are exact in any order, so a sum must come out the same to the last bit.
EXACT = [5, 150, 2000, 2.5, "77", 0.25, -3, None]
# Sums of these depend on the order of addition, in their last digits.
INEXACT = [0.1, 0.7, 1e-7, 123456.789, 3, "2.3", -0.3, None]


def random_events(rng, count, values, span_days=31, start=None):
    """`count` events in the `span_days` after `start` (epoch seconds; by default the
    span ends at T0): six in ten in the last two days of the span, the rest anywhere in
    it. Group keys, numbers, lists, missing fields and ids are all random."""
    events = []
    span = span_days * DAY
    start = T0 - span if start is None else start
    for number in range(count):
        offset = rng.uniform(span - 2 * DAY, span) if rng.random() < 0.6 \
            else rng.uniform(0, span)
        event = read_event(start - T0 + offset,
                           actor=rng.choice(["alice", "bob", "carol", "dave"]),
                           key=rng.choice("abcdefgh"))
        if rng.random() < 0.9:
            event["_id"] = "e%05d" % number
        value = rng.choice(values)
        if value is not None:
            event["bytes"] = value
        event["region"] = rng.choice(["us-east-1", "eu-west-1", ["us-east-1", "ap-south-1"]])
        event["code"] = rng.choice([200, 200.0, "200", 404, True])
        event["note"] = rng.choice(["a", 5, 5.0, 2.5, "2026-12-20T10:00:00Z", "17"])
        event["sourceIPAddress"] = "198.51.100.%d" % rng.randrange(1, 9)
        if rng.random() < 0.2:
            event["errorCode"] = "AccessDenied"
        if rng.random() < 0.2:
            event["eventName"] = "PutObject"
        events.append(event)
    return events


def partial_states(group):
    """The partial aggregates of a merged group as values that compare: what each one
    answers and the state it would go on from. Sums are returned apart."""
    exact, sums = [], []
    for partial in group.partials or ():
        kind = type(partial).__name__
        state = partial.dump()
        if kind == "Sum":
            sums.append(state)
            continue
        if kind == "Distinct":
            state = sorted(repr(item) for item in state)
        elif kind == "Extreme":
            # Once a value was not a number (not a time), the number (the time) kept so
            # far is never read again: what it was then is not part of the state.
            number, moment, text, count, numeric, timed = state
            state = [number if numeric else None, moment if timed else None, text, count,
                     numeric, timed]
        exact.append((kind, repr(state), repr(partial.result())))   # repr: 1 is not 1.0
    return exact, sums


def assert_same(tree, flat, exact_sums, where=""):
    """Two results of `window` hold the same: groups, counts, display values, samples in
    order and every partial aggregate. A sum of floats may differ in its last digits
    unless `exact_sums`."""
    assert sorted(tree, key=repr) == sorted(flat, key=repr), where
    for key, group in tree.items():
        other = flat[key]
        assert group.n == other.n, (where, key)
        assert repr(group.shown) == repr(other.shown), (where, key)
        assert group.samples == other.samples, (where, key)
        mine, my_sums = partial_states(group)
        theirs, their_sums = partial_states(other)
        assert mine == theirs, (where, key)
        for (total, count), (other_total, other_count) in zip(my_sums, their_sums):
            assert count == other_count, (where, key)
            if exact_sums or (isinstance(total, int) and isinstance(other_total, int)):
                assert repr(total) == repr(other_total), (where, key)
            else:                               # the last digits, and no more than those
                assert math.isclose(total, other_total, rel_tol=1e-12, abs_tol=1e-9), \
                    (where, key, total, other_total)


def random_windows(rng, start, span_days, count):
    """Windows `(start, end)` in seconds: every length the task names, aligned and not,
    and lengths picked at random."""
    first = int(start) // 60
    last = first + span_days * 1440
    out = []
    for length in LENGTHS:
        for _ in range(count):
            end = rng.randrange(first, last + 30)                  # any minute: unaligned
            out.append((end - length, end))
        size = min(length, 1440)
        aligned = (rng.randrange(first, last) // size) * size      # on a node boundary
        out.append((aligned - length, aligned))
    for _ in range(3 * count):
        end = rng.randrange(first, last + 30)
        out.append((end - rng.randrange(1, 4000), end))
    out.append((first - 10, last + 10))                             # everything there is
    return [(low * 60.0, high * 60.0) for low, high in out]


def compare_windows(matcher, rule_id, windows, exact_sums, where):
    for start, end in windows:
        assert_same(matcher.window(rule_id, start, end),
                    matcher.window_flat(rule_id, start, end), exact_sums,
                    "%s %s [%s, %s)" % (where, rule_id, iso(start), iso(end)))


@pytest.mark.parametrize("seed", range(6))
def test_the_tree_gives_what_the_flat_merge_gives(seed):
    """The randomized differential test: random rules with every mergeable aggregate,
    random group keys and minutes over 31 days, windows of every named length and of
    random lengths, aligned and not; late events that land in nodes that were already
    merged; replays; and retention in between."""
    rng = random.Random(1000 + seed)
    exact = seed % 2 == 0
    start = T0 - 31 * DAY + rng.randrange(0, 1440) * 60.0           # not on a boundary
    rules = [make(rule_id, query, group_by=group_by) for rule_id, query, group_by in QUERIES]
    matcher = StreamMatcher(rules, late_seconds=40 * DAY)
    assert sorted(matcher.rule_ids) == sorted(rule.id for rule in rules) and not matcher.problems
    events = random_events(rng, 700, EXACT if exact else INEXACT, start=start)
    rng.shuffle(events)                                             # any order of arrival
    early, late = events[:420], events[420:]
    assert matcher.observe_many(early) > 0
    windows = random_windows(rng, start, 31, 4)
    for rule in rules:
        compare_windows(matcher, rule.id, windows, exact, "first")
    built = matcher.stats()["nodes"]
    assert built > 0                                                # larger nodes exist now
    # Late events: most of them land in a minute that a merged node already holds, and
    # every such node is dropped.
    assert matcher.observe_many(late) > 0
    assert matcher.stats()["nodes"] < built
    # Replays: an event with an id is not counted again, one without is (as before).
    replayed = rng.sample(events, 80)
    counted = matcher.counters["matched"]
    duplicates = matcher.counters["duplicates"]
    matcher.observe_many(dict(event) for event in replayed)
    with_id = [event for event in replayed if "_id" in event]
    assert matcher.counters["duplicates"] > duplicates
    assert matcher.counters["matched"] > counted or len(with_id) == len(replayed)
    for rule in rules:
        compare_windows(matcher, rule.id, windows + random_windows(rng, start, 31, 2), exact,
                        "after late events")
    # The clock moves: buckets and nodes before the horizon go, the rest stays right.
    matcher.late_seconds = 2 * HOUR
    matcher.advance(T0 - 5 * DAY)
    for rule in rules:
        compare_windows(matcher, rule.id, windows, exact, "after retention")
    assert matcher.counters["errors"] == 0


@pytest.mark.parametrize("rule_id,query,group_by", QUERIES[1:5])
def test_a_tree_window_is_what_the_query_engine_computes(rule_id, query, group_by):
    """Not only equal to the flat merge: the rows are those of `run_stages` over the
    events of the window, and the samples are the five newest of those events, for
    unaligned windows of every named length. Nothing here reads a bucket."""
    rule = make(rule_id, query, group_by=group_by)
    rng = random.Random(7)
    events = random_events(rng, 500, [5, 150, 2000, 2.5, "77", None])
    matcher = StreamMatcher([rule], late_seconds=40 * DAY)
    matcher.observe_many(events)
    plan = plan_rule(rule)
    stats = StatsPlan(plan.stats)
    predicate = compile_predicate(rule.parsed.filter)
    tests = [compile_expr(stage.expr) for stage in plan.pre]
    filled_rows = 0
    for length in LENGTHS:
        for end in (T0 - 7 * 60, T0 - DAY - 13 * 60, T0 + 60):
            low = end - length * 60
            kept = [event for event in events
                    if low <= epoch(event["_time"]) < end and predicate(event)
                    and all(truthy(test(event, None)) for test in tests)]
            expected = run_stages(kept, (plan.stats,), None, end).records()
            merged = matcher.window(rule.id, low, end)
            if stats.by:
                shown = {key: group.shown for key, group in merged.items()}
                rows = [stats.row(shown[key], merged[key].partials)
                        for key in stats.ordered(shown)]
            else:
                rows = [stats.row((), merged[()].partials if () in merged else stats.new())]
            assert rows == expected, (length, iso(end))
            filled_rows += len(kept)
            by_group = {}
            for event in kept:
                for key, _ in stats.keys(event):
                    by_group.setdefault(key, []).append(sample_copy(event))
            assert sorted(by_group, key=repr) == sorted(merged, key=repr)
            for key, found in by_group.items():
                assert merged[key].n == len(found)
                assert merged[key].samples == sorted(found, key=sample_order)[:5], \
                    (length, iso(end), key)
    assert filled_rows > 500                    # the windows were not empty


def test_a_late_event_is_seen_by_every_node_that_holds_its_minute():
    rule = make("test.count", QUERIES[1][1], group_by=["userIdentity.arn"])
    matcher = StreamMatcher([rule])
    day = (int(T0) // DAY) * DAY                    # midnight before T0
    for minute in range(0, 1440, 7):
        matcher.observe(read_event(day - T0 + minute * 60 + 5, _id="m%d" % minute))
    whole = matcher.window(rule.id, day, day + DAY)[(arn("alice"),)]
    assert whole.n == 206
    tree = matcher._index.entries[rule.id].tree
    held = [len(nodes) for nodes in tree.nodes]
    assert held[4] == 1 and held[3] == 4 and all(held)         # the day and its parts
    # 06:02 is inside one node of each size. A late event there drops those five.
    assert matcher.observe(read_event(day - T0 + 6 * HOUR + 125, _id="late")) == 1
    assert [len(nodes) for nodes in tree.nodes] == [count - 1 for count in held]
    for start, end in ((day, day + DAY), (day + 6 * HOUR, day + 7 * HOUR),
                       (day + 6 * HOUR, day + 6 * HOUR + 300), (day + 5 * HOUR, day + 12 * HOUR)):
        merged = matcher.window(rule.id, start, end)
        assert_same(merged, matcher.window_flat(rule.id, start, end), True)
    again = matcher.window(rule.id, day, day + DAY)[(arn("alice"),)]
    assert again.n == 207 and [len(nodes) for nodes in tree.nodes][4] == 1
    # The same event again changes nothing and drops nothing.
    held = [len(nodes) for nodes in tree.nodes]
    assert matcher.observe(read_event(day - T0 + 6 * HOUR + 125, _id="late")) == 0
    assert [len(nodes) for nodes in tree.nodes] == held
    assert matcher.window(rule.id, day, day + DAY)[(arn("alice"),)].n == 207


def test_a_window_reads_few_nodes_where_the_flat_merge_reads_every_minute():
    """One match in every minute of 31 days: the most a window can hold."""
    rule = make("test.count", QUERIES[1][1], group_by=["userIdentity.arn"])
    matcher = StreamMatcher([rule])
    day = (int(T0) // DAY) * DAY
    first = day - 31 * DAY
    for minute in range(32 * 1440):             # to the midnight after T0
        matcher.observe({"_time": iso(first + minute * 60 + 1), "_type": "aws:cloudtrail",
                         "eventName": "GetObject", "userIdentity": {"arn": arn("alice")}})
    tree = matcher._index.entries[rule.id].tree

    def read(start, end):
        before = matcher.counters["nodes_read"]
        group = matcher.window(rule.id, start, end)[(arn("alice"),)]
        assert group.n == (end - start) // 60
        return matcher.counters["nodes_read"] - before

    assert read(day - DAY, day) == 1                            # 24 hours, aligned: one node
    assert tree.flat(day // 60 - 1440, day // 60)[2] == 1440    # the flat merge: every minute
    unaligned = read(T0 + 420 - DAY, T0 + 420)                  # 10:07 to 10:07
    assert unaligned == 18 <= EDGE_NODES
    assert read(day + 60 - DAY, day + 60) == 18                 # the worst 24 hours
    assert read(day + 60 - 2 * DAY, day - 60) == 34 == EDGE_NODES   # the worst range
    assert read(day - 30 * DAY, day) == 30                      # 30 days, aligned
    month = read(T0 + 420 - 30 * DAY, T0 + 420)                 # 30 days, unaligned
    assert month == 18 + 29 <= cover_bound(M0 + 7 - 30 * 1440, M0 + 7) == 63
    assert tree.flat(M0 + 7 - 30 * 1440, M0 + 7)[2] == 43200
    assert read(T0 + 420 - HOUR, T0 + 420) == 10                # one hour: 60 minutes flat
    assert read(T0, T0 + 6 * HOUR) == 6                         # 10:00 to 16:00 is six hours
    # Memory: the larger nodes are few beside the minute buckets, about 0.29 of them.
    sizes = tree.sizes()
    assert sizes["minutes"] == 32 * 1440
    assert sizes["nodes"] <= 0.3 * sizes["minutes"]


# --------------------------------------------------------------------------- retention


def test_nodes_are_dropped_with_the_minutes_no_window_can_reach():
    rule = make("test.count", QUERIES[1][1], group_by=["userIdentity.arn"], window="1h")
    matcher = StreamMatcher([rule], since=T0)
    tree = matcher._index.entries[rule.id].tree
    most_minutes = most_nodes = 0
    for minute in range(3 * 1440):                  # three days, one match a minute
        now = T0 + minute * 60
        matcher.observe(read_event(minute * 60 + 5, _id="m%d" % minute))
        if minute % 15 == 14:
            matcher.advance(now + 30)
            assert matcher.window(rule.id, now + 60 - HOUR, now + 60)[(arn("alice"),)].n \
                == min(60, minute + 1)
            sizes = tree.sizes()
            most_minutes = max(most_minutes, sizes["minutes"])
            most_nodes = max(most_nodes, sizes["nodes"])
    # The horizon: the window (one hour), twice the late-event allowance (an hour each)
    # and two minutes; never three days of minutes, and never a node before the horizon.
    assert most_minutes <= (HOUR + 2 * LATE_SECONDS) // 60 + 2 + 15
    assert most_nodes <= 5 * most_minutes and most_nodes < 200
    floor = tree.floor
    assert min(tree.minutes) >= floor
    for level, nodes in enumerate(tree.nodes):
        assert all(number * LEVELS[level + 1] >= floor for number in nodes)
        assert all((number + 1) * LEVELS[level + 1] > floor for number in tree.occupied[level])
    assert all(minute >= floor for minute in tree.seen)
    # A window that reaches behind the horizon gets what is left, from the tree as flat.
    end = T0 + 3 * DAY
    assert_same(matcher.window(rule.id, end - DAY, end),
                matcher.window_flat(rule.id, end - DAY, end), True)
    assert matcher.window(rule.id, end - DAY, end)[(arn("alice"),)].n == len(tree.minutes)
    # Much later nothing is left at all.
    matcher.advance(end + 7 * DAY)
    assert tree.sizes() == {"minutes": 0, "buckets": 0, "nodes": 0, "node_buckets": 0}
    assert not any(tree.occupied) and not tree.seen and tree.seen_count == 0
    assert matcher.stats()["buckets"] == 0 and matcher.stats()["nodes"] == 0


def test_a_span_without_matches_costs_nothing():
    rule = make("test.count", QUERIES[1][1], group_by=["userIdentity.arn"])
    matcher = StreamMatcher([rule])
    matcher.observe(read_event(-20 * DAY))
    matcher.observe(read_event(0))
    assert matcher.window(rule.id, T0 - 30 * DAY, T0 + 60)[(arn("alice"),)].n == 2
    tree = matcher._index.entries[rule.id].tree
    # Two minute buckets: at most five larger nodes each, and no bucket is copied.
    sizes = tree.sizes()
    assert sizes["minutes"] == 2 and sizes["nodes"] <= 10
    shared = [bucket for nodes in tree.nodes for keys in nodes.values()
              for bucket in keys.values()]
    leaves = [bucket for keys in tree.minutes.values() for bucket in keys.values()]
    assert shared and all(any(bucket is leaf for leaf in leaves) for bucket in shared)


# --------------------------------------------------------------------------- the state file


def persisted_rules():
    return [make(rule_id, query, group_by=group_by) for rule_id, query, group_by in QUERIES] \
        + [spec_rule()]


def filled(rules, seed=3, count=500, since=None, values=INEXACT):
    rng = random.Random(seed)
    matcher = StreamMatcher(rules, since=since, late_seconds=5 * DAY)
    events = random_events(rng, count, values, span_days=3, start=T0 - 3 * DAY)
    matcher.observe_many(events)
    return matcher, events, rng


def assert_same_matchers(one, other, rules, windows):
    """Two matchers hold the same buckets: every window, read both ways, to the last
    bit (they merge the same buckets in the same order)."""
    for rule in rules:
        for start, end in windows:
            where = "%s [%s, %s)" % (rule.id, iso(start), iso(end))
            assert_same(one.window(rule.id, start, end), other.window(rule.id, start, end),
                        True, where)
            assert_same(one.window_flat(rule.id, start, end),
                        other.window_flat(rule.id, start, end), True, where)


def test_a_minute_comes_back_from_its_bytes_as_it_was():
    rule = make(*QUERIES[2][:2], group_by=QUERIES[2][2])
    matcher, _, _ = filled([rule], count=300)
    tree = matcher._index.entries[rule.id].tree
    for minute in sorted(tree.minutes)[:40]:
        body = encode_minute(tree.snapshot(minute))
        assert isinstance(body, bytes)
        back = RuleTree(tree.stats)
        back.absorb(minute, decode_minute(tree.stats, body))
        one, _, _ = tree.flat(minute, minute + 1)
        other, _, _ = back.flat(minute, minute + 1)
        for key, group in one.items():
            assert partial_states(group) == partial_states(other[key])
            assert (group.n, repr(group.shown)) == (other[key].n, repr(other[key].shown))
        assert [bucket.samples for bucket in tree.minutes[minute].values()] \
            == [bucket.samples for bucket in back.minutes[minute].values()]
    with pytest.raises(Exception):
        decode_minute(tree.stats, b"not what was written")
    plain = encode_minute(RuleTree().snapshot(0) or [])
    assert decode_minute(None, plain) == {}
    with pytest.raises(ValueError):                 # buckets of a rule without stats
        decode_minute(None, encode_minute(tree.snapshot(sorted(tree.minutes)[0])))


def test_buckets_and_seen_ids_survive_a_round_trip_through_the_state_file(tmp_path):
    rules = persisted_rules()
    matcher, events, rng = filled(rules, since=T0 - 4 * DAY)
    matcher.advance(T0)
    windows = random_windows(rng, T0 - 3 * DAY, 3, 2)
    for rule in rules[:3]:
        compare_windows(matcher, rule.id, windows[:10], False, "before")   # nodes exist
    state = DetectState(str(tmp_path / "detect.db"))
    written = matcher.flush(state, T0)
    assert written["rules"] == len(rules) and written["minutes"] > 100 and written["bytes"] > 0
    assert state.rollup_size()["minutes"] == written["minutes"]
    assert matcher.flush(state, T0 + 15)["minutes"] == 0            # nothing changed since
    state.close()

    state = DetectState(str(tmp_path / "detect.db"))                # after a restart
    fresh = StreamMatcher(rules, since=T0 + 20, late_seconds=5 * DAY)
    assert not fresh.covers(rules[0].id, T0 - DAY)
    report = fresh.restore(state, T0 + 20)
    assert report["restored"] == len(rules) and report["discarded"] == 0
    assert report["failed"] == 0 and report["reason"] is None and report["saved_at"] == T0 + 15
    assert report["minutes"] == written["minutes"] and report["ids"] == written["ids"]
    assert_same_matchers(matcher, fresh, rules, windows)
    assert fresh.stats()["buckets"] == matcher.stats()["buckets"]
    # The rules cover what they covered before, and the clock is where it was.
    assert all(fresh.covers(rule.id, T0 - 4 * DAY) for rule in rules)
    assert not fresh.covers(rules[0].id, T0 - 5 * DAY)
    assert fresh.watermark == T0 + 20
    # A replay after the restart is not counted twice: the ids came back.
    with_id = [dict(event) for event in events if "_id" in event]
    before = dict(fresh.counters)
    assert fresh.observe_many(with_id) == 0
    assert fresh.counters["duplicates"] > before["duplicates"]
    assert fresh.counters["dropped_late"] == before["dropped_late"]
    assert_same_matchers(matcher, fresh, rules, windows)
    # What the restored matcher counts from here on is written as changes, not anew.
    fresh.observe(read_event(30, _id="new"))
    again = fresh.flush(state, T0 + 30)
    assert 1 <= again["minutes"] < 10 and again["dropped"] == 0
    assert written["minutes"] < state.rollup_size()["minutes"] \
        <= written["minutes"] + again["minutes"]

    # A matcher with the usual allowance of an hour takes what its windows can reach.
    # Ids are kept for the minutes that can still take an event; an older event is
    # refused as late, because the clock came back too. Either way nothing counts twice.
    short = StreamMatcher(rules, since=T0 + 40)
    report = short.restore(state, T0 + 40)
    assert report["restored"] == len(rules) and 0 < report["minutes"] < written["minutes"]
    assert short.watermark == T0 + 40
    recent = [dict(event) for event in events
              if "_id" in event and epoch(event["_time"]) >= T0 - LATE_SECONDS + 120]
    old = [dict(event) for event in events if epoch(event["_time"]) < T0 - LATE_SECONDS - 120]
    assert recent and old
    assert short.observe_many(recent) == 0 and short.counters["duplicates"] > 0
    assert short.counters["dropped_late"] == 0
    assert short.observe_many(old) == 0 and short.counters["dropped_late"] > 0
    day = [(T0 - DAY, T0 + 60), (T0 - DAY + 420, T0 + 420), (T0 - HOUR, T0), (T0 - 300, T0)]
    assert_same_matchers(fresh, short, rules, day)      # `fresh` wrote the file last
    state.close()


def test_restore_reads_no_more_than_retention_needs(tmp_path):
    rule = make("test.count", QUERIES[1][1], group_by=["userIdentity.arn"], window="1h")
    matcher = StreamMatcher([rule], late_seconds=5 * DAY)
    for hours in range(24):
        matcher.observe(read_event(-hours * HOUR + 5, _id="h%d" % hours))
    state = DetectState(str(tmp_path / "detect.db"))
    assert matcher.flush(state, T0 + 10)["minutes"] == 24
    fresh = StreamMatcher([rule])                   # the usual allowance of an hour
    report = fresh.restore(state, T0 + 60)
    # A one-hour window, the allowance of an hour and two minutes to spare: the matches
    # of the last two hours, three of the 24. Only the last hour can still take an event,
    # so only its ids are read.
    assert report["restored"] == 1 and report["minutes"] == 3 and report["ids"] == 2
    assert fresh.window(rule.id, T0 - DAY, T0 + 60)[(arn("alice"),)].n == 3
    assert state.rollup_size()["minutes"] == 24     # reading drops nothing from the file
    fresh.advance(T0 + 60)
    fresh.flush(state, T0 + 60)                     # the next flush does
    assert state.rollup_size()["minutes"] == 3 and state.rollup_size()["ids"] == 2
    state.close()


def test_stored_buckets_are_not_used_when_they_are_too_old_or_not_this_rule(tmp_path):
    rules = [bulk_rule(), spec_rule()]
    matcher = StreamMatcher(rules, since=T0)
    for number in range(6):
        matcher.observe(read_event(60 + number, key="k%d" % number, _id="r%d" % number))
    state = DetectState(str(tmp_path / "detect.db"))
    matcher.flush(state, T0 + 100)
    # Stopped for longer than half the late-event allowance: too many events of the gap
    # would be refused as late, so the rule starts empty and covers nothing before now,
    # as it used to.
    assert MAX_STOP_SECONDS == LATE_SECONDS // 2 == 1800 == matcher.max_stop
    late = StreamMatcher(rules, since=T0 + 2 * HOUR)
    report = late.restore(state, T0 + 100 + MAX_STOP_SECONDS + 1)
    assert report["restored"] == 0 and report["discarded"] == 2
    assert "late-event allowance" in report["reason"]
    assert late.window(BULK, T0, T0 + 600) == {} and not late.covers(BULK, T0)
    assert late.watermark is None
    # Just inside it they are used.
    inside = StreamMatcher(rules, since=T0 + HOUR)
    assert inside.restore(state, T0 + 100 + MAX_STOP_SECONDS)["restored"] == 2
    assert inside.window(BULK, T0, T0 + 600)[(arn("alice"),)].n == 6 and inside.covers(BULK, T0)
    # A rule whose query changed does not get the buckets of the old query.
    changed = bulk_rule(query="_type=aws:cloudtrail eventName=GetObject "
                              "| stats count() as n by userIdentity.arn | where n >= 9")
    other = StreamMatcher([changed, spec_rule()], since=T0 + 200)
    report = other.restore(state, T0 + 200)
    assert report["restored"] == 1 and report["discarded"] == 1
    assert other.window(BULK, T0, T0 + 600) == {} and not other.covers(BULK, T0)
    # Its next flush drops the stored rows of the old query.
    other.flush(state, T0 + 215)
    assert state.rollup_minutes(BULK) == [] and sorted(state.rollup_heads()) == sorted(
        rule.id for rule in rules)
    # A rule that is no longer a stream rule is dropped from the file altogether.
    StreamMatcher([spec_rule()]).flush(state, T0 + 230)
    assert list(state.rollup_heads()) == [spec_rule().id]
    # Another format is not read.
    meta = dict(state.rollup_meta(), format=99)
    state.save_rollup(meta)
    assert StreamMatcher(rules).restore(state, T0 + 240)["reason"].endswith("another format")
    assert state.drop_rollup() >= 2 and state.rollup_meta() is None
    assert StreamMatcher(rules).restore(state, T0 + 240)["reason"] == "nothing is stored"
    state.close()


def test_forgetting_a_rule_forgets_its_stored_buckets(tmp_path):
    state = DetectState(str(tmp_path / "detect.db"))
    matcher = StreamMatcher([bulk_rule(), spec_rule()])
    matcher.observe(read_event(60, _id="r1"))
    matcher.flush(state, T0 + 100)
    assert BULK in state.rule_ids() and state.rollup_size()["minutes"] == 1
    assert state.forget(BULK) >= 3                  # the head, the minute and its ids
    assert BULK not in state.rule_ids() and state.rollup_size()["minutes"] == 0
    state.close()


def test_what_another_matcher_wrote_replaces_what_this_one_held(tmp_path):
    """Two processes take turns at the work: the one that comes back must not add the
    buckets it still holds to the ones the other wrote."""
    state = DetectState(str(tmp_path / "detect.db"))
    first = StreamMatcher([bulk_rule()], since=T0)
    first.observe(read_event(60, _id="r1"))
    first.flush(state, T0 + 100)
    assert first.restore(state, T0 + 101)["reason"] == "already up to date"
    second = StreamMatcher([bulk_rule()], since=T0 + 100)
    assert second.restore(state, T0 + 110)["restored"] == 1
    assert second.restore(state, T0 + 111)["reason"] == "already up to date"
    second.observe(read_event(120, _id="r2"))
    second.flush(state, T0 + 130)
    assert first.restore(state, T0 + 140)["restored"] == 1
    assert first.window(BULK, T0, T0 + 600)[(arn("alice"),)].n == 2      # not three
    assert first.observe(read_event(120, _id="r2")) == 0                 # known from the file
    state.close()


# --------------------------------------------------------------------------- a crash


def crashed_copy(path, folder, cut=0):
    """The state file as a crash leaves it: the database and its write-ahead log, copied
    while the server still has them open, with the last `cut` bytes of the log missing."""
    os.makedirs(folder)
    target = os.path.join(folder, "detect.db")
    shutil.copy(path, target)
    shutil.copy(path + "-wal", target + "-wal")
    if cut:
        with open(target + "-wal", "r+b") as handle:
            handle.truncate(os.path.getsize(target + "-wal") - cut)
    return target


def test_a_torn_flush_leaves_the_flush_before(tmp_path):
    rules = persisted_rules()
    rng = random.Random(5)
    events = random_events(rng, 400, EXACT, span_days=1, start=T0 - DAY)
    first, second = events[:200], events[200:]
    path = str(tmp_path / "detect.db")
    state = DetectState(path)
    matcher = StreamMatcher(rules, late_seconds=2 * DAY)
    matcher.observe_many(first)
    matcher.flush(state, T0, sync=False)            # in the write-ahead log only
    matcher.observe_many(second)
    matcher.flush(state, T0 + 15, sync=False)
    only_first = StreamMatcher(rules, late_seconds=2 * DAY)
    only_first.observe_many(first)
    windows = random_windows(rng, T0 - DAY, 1, 2)

    def restored(target):
        again = DetectState(target)
        fresh = StreamMatcher(rules, late_seconds=2 * DAY)
        report = fresh.restore(again, T0 + 20)
        again.close()
        return fresh, report

    # The process was killed after the second flush: both are there.
    fresh, report = restored(crashed_copy(path, str(tmp_path / "killed")))
    assert report["restored"] == len(rules) and report["saved_at"] == T0 + 15
    assert_same_matchers(matcher, fresh, rules, windows)
    # The second flush was half written, by one byte or by pages: the first one is
    # there, whole, and nothing of the second.
    size = os.path.getsize(path + "-wal")
    for cut in (1, 100, 5000, size // 4):
        fresh, report = restored(crashed_copy(path, str(tmp_path / ("torn-%d" % cut)), cut))
        assert report["restored"] == len(rules) and report["saved_at"] == T0, cut
        assert_same_matchers(only_first, fresh, rules, windows)
        # Ingest passes the lost events again, and some that were kept: all are there once.
        fresh.observe_many(dict(event) for event in second + first[:50] if "_id" in event)
        counted = sum(group.n for group in fresh.window(QUERIES[1][0], T0 - 2 * DAY,
                                                        T0 + DAY).values())
        expected = sum(group.n for group in matcher.window(QUERIES[1][0], T0 - 2 * DAY,
                                                           T0 + DAY).values())
        without_id = sum(1 for event in second if "_id" not in event
                         and event["eventName"] == "GetObject")
        assert counted == expected - without_id, cut
    state.close()


def test_rows_that_cannot_be_read_cost_one_rule_its_buckets(tmp_path):
    rules = [bulk_rule(), spec_rule()]
    state = DetectState(str(tmp_path / "detect.db"))
    matcher = StreamMatcher(rules)
    matcher.observe(read_event(60, _id="r1"))
    matcher.observe(key_event(70, _id="k1"))
    matcher.flush(state, T0 + 100)
    minute = state.rollup_minutes(BULK)[0][0]
    state.save_rollup(dict(state.rollup_meta(), seq=99),
                      minutes=[(BULK, minute, b"\x00half a row")])
    fresh = StreamMatcher(rules, since=T0 + 100)
    report = fresh.restore(state, T0 + 110)
    assert report["restored"] == 1 and report["failed"] == 1
    assert BULK in fresh.last_error
    assert fresh.window(BULK, T0, T0 + 600) == {} and not fresh.covers(BULK, T0)
    assert len(fresh.window(spec_rule().id, T0, T0 + 600)) == 1
    # The rule starts again, and its next flush writes over the row that was broken.
    assert fresh.observe(read_event(120, _id="r2")) == 1
    fresh.flush(state, T0 + 130)
    last = StreamMatcher(rules)
    assert last.restore(state, T0 + 140)["failed"] == 0
    assert last.window(BULK, T0, T0 + 600)[(arn("alice"),)].n == 1
    state.close()


class Clock(object):
    def __init__(self, start=T0):
        self.time = float(start)

    def __call__(self):
        return self.time


def start(app):
    service = detect_service.DetectService(app, transport=Transport(), sleep=lambda s: None,
                                           lag=0)
    app.services["detect"] = service
    return service


def make_app(tmp_path, rules):
    clock = Clock()
    app = FakeApp(tmp_path, now=clock)
    for rule in rules:
        app.store.create("rules", storage_doc(rule), id=rule.id)
    app.engine.create_index("main")
    return app, clock


def reads(service, offsets, prefix="r"):
    return sum(service.observe(read_event(offset, key="k%d" % offset,
                                          _id="%s%d" % (prefix, offset)))
               for offset in offsets)


def test_a_stop_and_a_start_lose_nothing(tmp_path):
    """Three reads make the rule fire. Two are counted before the last tick and the
    third after it; the server stops and starts; the alert is raised from the buckets.
    (The reads come ten minutes after the service started, so that the rule's window of
    ten minutes is answered from its buckets and not from the index.)"""
    app, clock = make_app(tmp_path / "restarted", [bulk_rule()])
    service = start(app)
    service.start()
    assert reads(service, [700, 730]) == 2
    clock.time = T0 + 780
    assert service.tick(T0 + 780) == []                     # two reads: not yet
    assert service.evaluator.last_run[BULK]["mode"] == "stream"
    assert service.state.rollup_size()["minutes"] == 2      # written by the tick
    assert reads(service, [800]) == 1                       # counted, never evaluated
    clock.time = T0 + 810
    service.stop()                                          # writes the third read too
    assert service.state.rollup_size()["minutes"] == 3

    clock.time = T0 + 850
    again = start(app)
    again.start()
    report = again.evaluator.stream_restore
    assert report["restored"] == 1 and report["minutes"] == 3 and report["saved_at"] == T0 + 810
    assert any("read back" in line for line in app.logs)
    assert again.matcher.covers(BULK, T0)                   # since before the restart
    clock.time = T0 + 900
    found = again.tick(T0 + 900)
    assert [(d["mode"], d["group"], d["count"]) for d in found] == [
        ("stream", {"userIdentity.arn": arn("alice")}, 3)]
    assert len(found[0]["samples"]) == 3
    # An event that ingest passes again after the restart is not counted twice.
    assert reads(again, [700, 730, 800]) == 0
    assert again.matcher.counters["duplicates"] == 3
    assert again.stream_state()["buckets"] == 3 and again.stream_state()["restore"] is report
    again.stop()

    # The same events on a server that never stopped give the same detection.
    app, clock = make_app(tmp_path / "control", [bulk_rule()])
    control = start(app)
    reads(control, [700, 730])
    control.tick(T0 + 780)
    reads(control, [800])
    expected = control.tick(T0 + 900)
    # It evaluates the window that ended while the other one was stopped, too, and so
    # raises the alert a minute earlier; a stream rule does not go back to that window
    # after a restart. The window both evaluate gives the same detection.
    assert [d["window_end"] for d in expected] == [iso(T0 + 840), iso(T0 + 900)]
    assert [d["suppressed"] for d in expected] == [False, True]
    assert found[0]["suppressed"] is False
    assert expected[1]["detection_id"] == found[0]["detection_id"]
    assert expected[1]["samples"] == found[0]["samples"]
    assert expected[1]["fields"] == found[0]["fields"]

    # And a server that starts without the stored buckets raises nothing: the reads are
    # not in the index of this test, and its own buckets begin at the restart.
    app, clock = make_app(tmp_path / "without", [bulk_rule()])
    clock.time = T0 + 850
    without = start(app)
    without.start()
    assert without.evaluator.stream_restore["reason"] == "nothing is stored"
    assert without.tick(T0 + 900) == []
    assert without.evaluator.last_run[BULK]["mode"] == "scheduled"


def test_a_crash_loses_only_what_was_counted_after_the_last_tick(tmp_path):
    app, clock = make_app(tmp_path, [bulk_rule()])
    service = start(app)
    assert reads(service, [700, 730]) == 2
    clock.time = T0 + 780
    assert service.tick(T0 + 780) == []                     # the flush
    assert reads(service, [800]) == 1                       # after it: lost in the crash
    clock.time = T0 + 850                                   # no stop: the process died
    again = start(app)
    # A collector starts before the detect service does and passes an event that was
    # counted before the crash. The stored buckets are read before it is counted.
    hook = again.observer("main")
    assert hook(read_event(700, key="k700", _id="r700")) == 0
    assert again.matcher.counters["duplicates"] == 1
    report = again.evaluator.stream_restore
    assert report["restored"] == 1 and report["saved_at"] == T0 + 780
    again.start()                                           # nothing more to read
    assert again.evaluator.stream_restore is report
    clock.time = T0 + 900
    assert again.tick(T0 + 900) == []                       # two reads are there, not three
    assert again.evaluator.last_run[BULK]["mode"] == "stream"
    assert again.matcher.window(BULK, T0, T0 + 1200)[(arn("alice"),)].n == 2
    # Ingest reads the unfinished file again: the two known reads are refused, the lost
    # one is counted, and the next evaluation raises the alert.
    assert reads(again, [700, 730, 800]) == 1
    clock.time = T0 + 960
    found = again.tick(T0 + 960)
    # (The windows that the late read changed are evaluated again, as for any late event.)
    assert found and all((d["mode"], d["count"]) == ("stream", 3) for d in found)
    assert found[-1]["window_end"] == iso(T0 + 960)
    assert [d["suppressed"] for d in found].count(False) == 1       # one alert


def test_the_stored_buckets_are_read_once_however_many_threads_ask(tmp_path):
    state = DetectState(str(tmp_path / "detect.db"))
    first = Evaluator([bulk_rule()], DetectionStore(), None, state=state)
    for offset in (100, 130):
        first.observe(read_event(offset, _id="r%d" % offset, key="k%d" % offset))
    first.tick(T0 + 180)
    second = Evaluator([bulk_rule()], DetectionStore(), None, state=state)
    calls = []
    restore = second.matcher.restore

    def counted(*args, **kwargs):
        calls.append(args)
        return restore(*args, **kwargs)

    second.matcher.restore = counted
    threads = [threading.Thread(target=second.take_up_stream, args=(T0 + 200,))
               for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(calls) == 1 and second.stream_ready
    assert second.stream_restore["restored"] == 1
    assert second.matcher.window(BULK, T0, T0 + 600)[(arn("alice"),)].n == 2
    # Asking again reads the state again and finds nothing new; the report stays.
    assert second.restore_stream(T0 + 210)["reason"] == "already up to date"
    assert second.stream_restore["restored"] == 1
    assert second.matcher.window(BULK, T0, T0 + 600)[(arn("alice"),)].n == 2


def test_an_event_counted_after_the_stop_is_written_too(tmp_path):
    """The server stops its collectors after the detect service. What they still hand
    over is written a moment later, unless another process has taken the work over."""
    app, clock = make_app(tmp_path, [bulk_rule()])
    service = start(app)
    service.start()
    assert reads(service, [700, 730]) == 2
    clock.time = T0 + 780
    service.tick(T0 + 780)
    service.stop()
    assert service._late_timer is None and service.state.rollup_size()["minutes"] == 2
    hook = service.observer("main")
    assert hook(read_event(60, eventName="PutObject")) == 0      # no match: nothing to write
    assert service._late_timer is None
    assert hook(read_event(800, key="k800", _id="r800")) == 1
    timer = service._late_timer
    assert timer is not None and not timer.daemon               # an exiting process waits
    timer.join(10)
    assert service._late_timer is None and not timer.is_alive()
    assert service.state.rollup_size()["minutes"] == 3

    clock.time = T0 + 850
    again = start(app)
    again.start()
    assert again.matcher.window(BULK, T0, T0 + 1200)[(arn("alice"),)].n == 3
    clock.time = T0 + 900
    assert [d["count"] for d in again.tick(T0 + 900)] == [3]
    # The first service is still alive and counts one more event. The second one has
    # written the state since, so the first leaves it alone.
    stamp = again.state.rollup_meta()
    assert stamp["writer"] == again.matcher._writer
    assert service.observe(read_event(820, key="k820", _id="r820")) == 1
    service._late_timer.join(10)
    assert again.state.rollup_meta() == stamp
    assert again.state.rollup_size()["minutes"] == 3
    # Started again, a service writes with its ticks and needs no timer.
    again.stop()
    again.start()
    assert again.observe(read_event(840, key="k840", _id="r840")) == 1
    assert again._late_timer is None


def test_a_standby_does_not_read_the_stored_buckets(tmp_path):
    app, clock = make_app(tmp_path, [bulk_rule()])
    worker = start(app)
    reads(worker, [700, 730])
    clock.time = T0 + 780
    worker.tick(T0 + 780)

    class Coordinator(object):
        holding = False

        def may_run(self):
            return self.holding

    app.coordinator = Coordinator()
    standby = start(app)
    # An event reaches the standby (a push to its HTTP door). It is counted as before,
    # and the stored buckets stay on disk.
    assert standby.observe(read_event(800, key="k800", _id="r800")) == 1
    assert not standby.evaluator.stream_ready and standby.evaluator.stream_restore is None
    assert standby.matcher.window(BULK, T0, T0 + 1200)[(arn("alice"),)].n == 1
    # It takes the work over: `start` reads them, and adds what it counted itself.
    app.coordinator.holding = True
    clock.time = T0 + 850
    standby.start()
    assert standby.evaluator.stream_restore["restored"] == 1
    assert standby.matcher.window(BULK, T0, T0 + 1200)[(arn("alice"),)].n == 3


def test_after_a_long_stop_a_stream_rule_starts_empty_as_before(tmp_path):
    app, clock = make_app(tmp_path, [bulk_rule()])
    service = start(app)
    assert reads(service, [700, 730, 760]) == 3
    app.engine.add("main", [read_event(offset, key="k%d" % offset, _id="r%d" % offset)
                            for offset in (700, 730, 760)])
    clock.time = T0 + 780
    assert len(service.tick(T0 + 780)) == 1
    service.stop()
    assert service.state.rollup_size()["minutes"] == 2
    clock.time = T0 + 780 + MAX_STOP_SECONDS + 60
    again = start(app)
    again.start()
    report = again.evaluator.stream_restore
    assert report["restored"] == 0 and "late-event allowance" in report["reason"]
    assert any("were not used" in line for line in app.logs)
    assert again.matcher.window(BULK, T0, T0 + 1200) == {}
    assert not again.matcher.covers(BULK, T0)
    again.tick(clock.time)
    assert again.evaluator.last_run[BULK]["mode"] == "scheduled"    # read from the index
    assert again.state.rollup_size()["minutes"] == 0                # and the file is cleared
    again.stop()


def test_a_process_that_only_stood_by_does_not_write_over_the_worker(tmp_path):
    app, clock = make_app(tmp_path, [bulk_rule()])
    worker = start(app)
    reads(worker, [100, 130])
    worker.tick(T0 + 180)
    assert worker.state.rollup_size()["minutes"] == 2
    standby = detect_service.DetectService(app, transport=Transport(), sleep=lambda s: None)
    standby.stop()                                          # it never started or ticked
    assert worker.state.rollup_size()["minutes"] == 2
    assert standby.evaluator.release_stream(T0 + 200) is None


def test_a_state_file_that_cannot_be_read_does_not_stop_the_service(tmp_path):
    app, clock = make_app(tmp_path, [bulk_rule()])
    service = start(app)
    reads(service, [100, 130])
    service.tick(T0 + 180)
    service.stop()
    service.state.close()
    path = os.path.join(str(tmp_path), "detect.db")
    for side in ("-wal", "-shm"):
        if os.path.exists(path + side):
            os.remove(path + side)
    with open(path, "r+b") as handle:                       # half a file
        handle.truncate(os.path.getsize(path) // 2)
    with pytest.raises(sqlite3.DatabaseError):
        DetectState(path)
    clock.time = T0 + 250
    again = start(app)                                      # falls back to memory
    again.start()
    assert any("could not be opened" in line for line in app.logs)
    assert reads(again, [900, 910, 920], prefix="s") == 3
    clock.time = T0 + 960
    assert [(d["mode"], d["count"]) for d in again.tick(T0 + 960)] == [("stream", 3)]
    again.stop()

    class Broken(DetectState):
        def rollup_meta(self):
            raise sqlite3.OperationalError("disk I/O error")

        def save_rollup(self, *args, **kwargs):
            raise sqlite3.OperationalError("disk I/O error")

    evaluator = Evaluator([bulk_rule()], DetectionStore(), None, state=Broken())
    for offset in (100, 130, 160):
        evaluator.observe(read_event(offset, _id="r%d" % offset, key="k%d" % offset))
    assert len(evaluator.tick(T0 + 180)) == 1               # evaluation goes on
    assert "could not be read" in evaluator.stream_restore["reason"]
    assert "disk I/O error" in evaluator.errors["_stream"]["error"]
    tree = evaluator.matcher._index.entries[BULK].tree
    assert tree.dirty and not tree.stored                   # still to be written


def test_a_write_that_fails_is_said_once_and_made_up_for(tmp_path):
    app, clock = make_app(tmp_path, [bulk_rule()])
    service = start(app)
    reads(service, [700, 730])
    save = service.state.save_rollup

    def full(*args, **kwargs):
        raise sqlite3.OperationalError("database or disk is full")

    service.state.save_rollup = full
    for offset in (780, 795):
        clock.time = T0 + offset
        assert service.tick(T0 + offset) == []              # evaluation goes on
    said = [line for line in app.logs if "could not be written" in line]
    assert len(said) == 1 and "disk is full" in said[0]
    assert service.state.rollup_size()["minutes"] == 0
    service.state.save_rollup = save
    clock.time = T0 + 810
    service.tick(T0 + 810)
    assert service.state.rollup_size()["minutes"] == 2      # nothing was forgotten
    assert "_stream" not in service.evaluator.errors
    assert any("are written again" in line for line in app.logs)


def test_an_evaluator_goes_on_from_the_buckets_of_the_one_before():
    rule = bulk_rule()
    state = DetectState()
    store = DetectionStore()
    first = Evaluator([rule], store, None, state=state)
    for offset in (100, 130):
        first.observe(read_event(offset, _id="r%d" % offset, key="k%d" % offset))
    assert first.tick(T0 + 180) == []
    second = Evaluator([rule], store, None, state=state)    # no engine: buckets or nothing
    second.observe(read_event(200, _id="r200", key="k200"))  # before its first tick
    found = second.tick(T0 + 240)
    assert second.stream_restore["restored"] == 1
    assert [(d["mode"], d["count"]) for d in found] == [("stream", 3)]
    assert not second.errors
    # Without a state nothing is written and nothing comes back.
    alone = Evaluator([rule], DetectionStore(), None)
    assert alone.tick(T0 + 240) == [] and alone.stream_restore is None
    assert alone.flush_stream(T0 + 240) is None


# --------------------------------------------------------------------------- threads


def test_observing_reading_and_flushing_from_several_threads(tmp_path):
    rules = [make(rule_id, query, group_by=group_by) for rule_id, query, group_by in QUERIES[:3]]
    matcher = StreamMatcher(rules, late_seconds=5 * DAY)
    state = DetectState(str(tmp_path / "detect.db"))
    rng = random.Random(9)
    batches = []
    for worker in range(4):
        batch = random_events(rng, 600, EXACT, span_days=2, start=T0 - 2 * DAY)
        for number, event in enumerate(batch):
            event["_id"] = "t%d-%d" % (worker, number)
        batches.append(batch)
    failures = []
    done = threading.Event()

    def guarded(work):
        def run():
            try:
                work()
            except Exception as err:  # noqa: BLE001 - reported by the test below
                failures.append(repr(err))
        return run

    def read():
        local = random.Random(1)
        while not done.is_set():
            rule = local.choice(rules)
            end = T0 - local.randrange(0, 2 * 1440) * 60
            start_at = end - local.choice(LENGTHS[:5]) * 60
            merged = matcher.window(rule.id, start_at, end)
            assert all(group.n >= 1 and len(group.samples) <= 5 for group in merged.values())

    def keep():
        tick = 0
        while not done.is_set():
            tick += 1
            matcher.advance(T0 + tick)
            matcher.flush(state, T0 + tick, sync=False)

    writers = [threading.Thread(target=guarded(lambda batch=batch: matcher.observe_many(batch)))
               for batch in batches]
    others = [threading.Thread(target=guarded(read)) for _ in range(2)] \
        + [threading.Thread(target=guarded(keep))]
    for thread in writers + others:
        thread.start()
    for thread in writers:
        thread.join()
    done.set()
    for thread in others:
        thread.join()
    assert failures == [] and matcher.counters["errors"] == 0
    # Every event was counted once, the tree agrees with the minute buckets, and what
    # was flushed while events came in is what the matcher holds.
    single = StreamMatcher(rules, late_seconds=5 * DAY)
    for batch in batches:
        single.observe_many(batch)
    # (The counters are not compared: `observe` adds to them outside the lock.)
    windows = random_windows(rng, T0 - 2 * DAY, 2, 2)
    for rule in rules:
        compare_windows(matcher, rule.id, windows, True, "threads")
        for start_at, end in windows:
            got = matcher.window(rule.id, start_at, end)
            want = single.window(rule.id, start_at, end)
            assert {key: group.n for key, group in got.items()} \
                == {key: group.n for key, group in want.items()}
    matcher.flush(state, T0 + 100000)
    fresh = StreamMatcher(rules, late_seconds=5 * DAY)
    assert fresh.restore(state, T0 + 100000)["restored"] == len(rules)
    assert_same_matchers(matcher, fresh, rules, windows)
    state.close()


# --------------------------------------------------------------------------- measurements


def test_window_times_and_nodes_read(capsys):
    """Prints the figures (small sizes; `python3 -m trailgrep.detect.bench --windows` for
    the ones in the docs). The checks are on counts; times only have to be plausible."""
    result = measure_windows(groups=3, days=30, repeat=2, steps=5)
    with capsys.disabled():
        sys.stdout.write("\n[roll-up tree] %d groups, a match per group and minute for %d days "
                         "and 10 hours\n" % (result["groups"], result["days"]))
        for row in result["windows"]:
            sys.stdout.write(
                "[roll-up tree] %-3s ending %-9s flat: %5d minute buckets per group %9.3f ms;"
                " tree: %2d nodes, first read %9.3f ms, again %7.3f ms%s\n" % (
                    row["window"], row["ends"], row["minutes"], row["flat_ms"], row["nodes"],
                    row["tree_first_ms"], row["tree_again_ms"],
                    ", a minute later %.3f ms" % row["tree_next_ms"]
                    if "tree_next_ms" in row else ""))
    assert result["same"] and result["events"] == 3 * (30 * 1440 + 607)
    rows = dict(((row["window"], row["ends"]), row) for row in result["windows"])
    assert rows[("24h", "midnight")]["nodes"] == 1
    assert rows[("24h", "unaligned")]["nodes"] == 18 <= rows[("24h", "unaligned")]["bound"] == 34
    assert rows[("30d", "unaligned")]["nodes"] == 47 <= rows[("30d", "unaligned")]["bound"] == 63
    assert rows[("30d", "midnight")]["nodes"] == 30
    assert rows[("24h", "unaligned")]["minutes"] == 1440
    assert rows[("30d", "unaligned")]["minutes"] == 43200
    for row in result["windows"]:
        # A deliberately loose check: a read of merged nodes beats 1,440 merges per group.
        assert row["tree_again_ms"] * 2 < row["flat_ms"], row


def test_bytes_of_the_stored_buckets(capsys):
    """Prints the figures (small sizes; `python3 -m trailgrep.detect.bench --state` for the
    ones in the docs)."""
    result = measure_state(rules=200, events=20000, minutes=10)
    with capsys.disabled():
        sys.stdout.write(
            "\n[stored buckets] %(rules)d rules, %(events)d events over %(minutes)d minutes: "
            "%(matches)d matches, %(groups)d (rule, group) pairs, %(buckets)d minute buckets; "
            "state %(state_bytes)d bytes, events %(raw_bytes)d bytes as JSON lines "
            "(share %(share_of_raw)s); %(flushes)d flushes, median %(flush_ms_median)s ms; "
            "restore %(restore_seconds)ss\n" % result)
    assert result["same"] and result["restored_rules"] == result["rules"] == 200
    assert result["buckets"] > 0 and result["stored_minutes"] > 0
    assert 0 < result["state_bytes"] < 2 * result["raw_bytes"]
    assert result["stored_minute_bytes"] + result["stored_id_bytes"] <= result["file_bytes"]
