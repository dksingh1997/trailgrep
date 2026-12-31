"""dc(a, b) holds no more than its memory budget, whatever one record holds.

`dc(a, b)` counts the distinct combinations of the leaves of `a` and `b`. It used to build
every combination of one record as a list, and to charge the memory budget only for what
it then kept: one event of 6 KB (three fields of 150 values) took 232 MiB under a budget
of 1 MiB, and two fields of 2,000 values took 343 MiB under the default of 256 MiB.
"""

import itertools
import random
import tracemalloc

import pytest

from trailgrep import searchlimits
from trailgrep.query import parse, run_stages, stages
from trailgrep.query.predicate import field_leaves
from trailgrep.query.stages import group_key

MIB = 1 << 20


def _wide(fields, leaves):
    """One event whose `fields` each hold `leaves` different values."""
    event = {"_time": "2026-12-30T10:00:00Z"}
    for number in range(fields):
        event["f%d" % number] = ["f%d-%05d" % (number, i) for i in range(leaves)]
    return event


def _peak_of(call):
    """The most memory `call` held at one time, in bytes above what was held before it,
    and what it raised (None when it returned)."""
    tracing = tracemalloc.is_tracing()
    if not tracing:
        tracemalloc.start()
    raised = None
    try:
        tracemalloc.reset_peak()
        before = tracemalloc.get_traced_memory()[0]
        try:
            call()
        except Exception as err:  # noqa: BLE001 - the test looks at what it was
            raised = err
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        if not tracing:
            tracemalloc.stop()
    return peak - before, raised


@pytest.mark.parametrize("fields, leaves", [(2, 400), (3, 60), (4, 20)])
def test_a_distinct_count_of_several_fields_holds_no_more_than_its_budget(fields, leaves):
    """160,000 or more combinations in one event, a budget of 1 MiB: the query is refused,
    and it has not held several times the budget by then."""
    assert leaves ** fields >= 160000
    plan = parse("* | stats dc(%s) as n" % ", ".join("f%d" % i for i in range(fields)))
    event = _wide(fields, leaves)

    def run():
        with searchlimits.budget(MIB, 50000):
            run_stages([event], plan.stages)

    peak, raised = _peak_of(run)
    assert isinstance(raised, searchlimits.LimitExceeded) and "memory" in str(raised)
    # The combinations alone, as a list, are 10 MiB and more.
    assert peak < 2 * MIB, "held %.1f MiB under a budget of 1 MiB" % (peak / float(MIB))


def test_a_distinct_count_of_several_fields_within_its_budget_is_exact():
    plan = parse("* | stats dc(f0, f1) as n")
    with searchlimits.budget(64 * MIB, 50000):
        assert run_stages([_wide(2, 120), _wide(2, 150)], plan.stages).rows == [[150 * 150]]


def test_what_a_distinct_count_of_several_fields_reads_is_not_their_product():
    """The reader hands on the leaves of each field, and the accumulator walks them."""
    read = stages._combinations(("f0", "f1", "f2"))
    lists = read(_wide(3, 500))
    assert [len(values) for values in lists] == [500, 500, 500]
    assert read({"f0": ["a"], "f1": ["b"]}) == []                 # f2 is missing: nothing
    assert read({"f0": "a", "f1": [1, 1.0, True, "true"], "f2": "c"}) == [("a",), (1, "true"), ("c",)]


def _oracle(events, fields, by=None):
    """dc(fields) as the language defines it, the plain way: every combination of the
    leaves of the fields in a record, a record without one of the fields giving none."""
    groups = {}
    for event in events:
        lists = [[group_key(leaf) for leaf in field_leaves(field)(event)] for field in fields]
        keys = [group_key(leaf) for leaf in field_leaves(by)(event)] if by else [None]
        for key in set(keys):
            seen = groups.setdefault(key, set())
            if all(lists):
                seen.update(itertools.product(*lists))
    return dict((key, len(seen)) for key, seen in groups.items())


@pytest.mark.parametrize("seed", range(12))
def test_a_distinct_count_of_several_fields_counts_what_the_product_holds(seed):
    rng = random.Random(seed)
    pool = ["x", "y", "z", 1, 1.0, 2, 2.5, True, "true", False, "1", ""]

    def value():
        roll = rng.random()
        if roll < 0.15:
            return None
        if roll < 0.55:
            return rng.choice(pool)
        return [rng.choice(pool) for _ in range(rng.randint(0, 6))]

    events = []
    for _ in range(rng.randint(1, 60)):
        event = {"k": rng.choice(["one", "two", ["one", "two"], None])}
        for name in ("a", "b", "c"):
            found = value()
            if found is not None:
                event[name] = found
        events.append(event)
    for fields in (("a", "b"), ("b", "a"), ("a", "b", "c"), ("a", "a")):
        text = "dc(%s) as n" % ", ".join(fields)
        whole = run_stages(events, parse("* | stats %s" % text).stages).rows
        assert whole == [[_oracle(events, fields).get(None, 0)]], (seed, fields)
        by_key = run_stages(events, parse("* | stats %s by k" % text).stages).rows
        wanted = _oracle([event for event in events if field_leaves("k")(event)], fields, "k")
        assert dict((row[0], row[1]) for row in by_key) == wanted, (seed, fields)


def test_two_distinct_counts_of_the_same_fields_read_the_record_once_and_agree():
    events = [{"a": ["x", "y", "x"], "b": [1, 2]}, {"a": "x", "b": [2, 3]}, {"a": "z"}]
    rows = run_stages(events, parse("* | stats dc(a, b) as n, dc(a, b) as m, dc(a) as a").stages).rows
    assert rows == [[5, 5, 3]]
