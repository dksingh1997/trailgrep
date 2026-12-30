"""A backtest and the size of one read.

A rule that is run through the engine once per evaluation time (its query holds a
subquery) is evaluated by the backtest as the live rule is. Since a live rule reads a
window on that holds more matching events than one read returns, three things were wrong
in a backtest:

- its searches took no place to read on from, so reading on failed in every such window,
  and where that was the last window of the range the whole backtest failed with "The
  rule could not be evaluated";
- a search that says nothing about further events was taken to have more whenever it
  returned as many as were asked for, so a range with exactly that many was reported as
  partial, with a lower bound for a count that was exact;
- a window that was read to its end still counted as one that was not.

Now a search that can read on (`run(query, start, end, limit, after=None)`) does, one
that cannot leaves the window counted in the report, and neither stops the backtest.
"""

import os
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import T0, arn, engine_with, key_event, read_event, spec_rule  # noqa: E402

from trailgrep.detect import DetectionStore, Evaluator, backtest  # noqa: E402
from trailgrep.detect.alerting import iso  # noqa: E402
from trailgrep.detect.rules import validate_rule  # noqa: E402
from trailgrep.query import execute  # noqa: E402

READ = 4                    # the most events one read returns, in these tests
END = T0 + 600              # the evaluation time whose window holds the reads
UNREAD = "could not read every matching event"


def readers_rule():
    """Reads by a principal that made a key: run through the engine at every evaluation
    time, and its result is the matching events themselves."""
    return validate_rule({
        "id": "test.read-by-key-maker", "name": "Reads by a principal that made a key",
        "severity": "low", "window": "10m", "every": "5m", "dedup": "1h",
        "group_by": ["userIdentity.arn"],
        "query": "let makers = {{ _type=aws:cloudtrail eventName=CreateAccessKey "
                 "| stats count() by userIdentity.arn | fields userIdentity.arn }};\n"
                 "_type=aws:cloudtrail eventName=GetObject userIdentity.arn in $makers"})


def reads(alice=6, bob=1):
    """Two people made a key. Then bob read `bob` objects and, after him, alice `alice`:
    newest first, bob's reads are the last of the window that ends at `END`."""
    events = [key_event(30, actor="alice", _id="k1"), key_event(31, actor="bob", _id="k2")]
    events += [read_event(310 + n, actor="bob", key="b%d" % n, _id="rb%d" % n)
               for n in range(bob)]
    events += [read_event(400 + n, actor="alice", key="a%d" % n, _id="ra%d" % n)
               for n in range(alice)]
    return events


def old_shape(engine, most=READ):
    """`run` as it was given before a window was read on: it takes no `after`."""
    def run(query, start, end, limit):
        return execute(query, engine, start, end, limit=min(limit, most), now=end)
    return run


def reading_on(engine, most=READ, seen=None, change=None):
    """`run` that reads on from the cursor of an earlier result. `change(result)` is
    called with every result of a read that goes on."""
    def run(query, start, end, limit, after=None):
        on = {} if after is None else {"after": after}
        result = execute(query, engine, start, end, limit=min(limit, most), now=end, **on)
        if seen is not None:
            seen.append({"limit": limit, "on": after is not None,
                         "events": len(result.records())})
        if after is not None and change is not None:
            change(result)
        return result
    return run


def counts(report):
    return dict((d["group"]["userIdentity.arn"], d["count"]) for d in report["detections"])


# --------------------------------------------------------------------------- reading on


def test_a_window_past_one_read_does_not_fail_a_backtest_whose_search_cannot_read_on():
    """It did: the window that ends the range holds seven events, a read returns four."""
    report = backtest(readers_rule(), None, T0, END, run=old_shape(engine_with(reads())))
    assert report["mode"] == "query" and report["evaluations"] == 2
    # Evaluated on the newest four, and said: alice's, and none of bob's.
    assert counts(report) == {arn("alice"): READ}
    assert report["partial"] is True and report["lower_bound"] is True
    assert "1 of 2 evaluations " + UNREAD in report["warnings"][-1]


def test_a_search_that_can_read_on_reads_the_window_to_its_end():
    seen = []
    report = backtest(readers_rule(), None, T0, END,
                      run=reading_on(engine_with(reads()), seen=seen))
    assert counts(report) == {arn("alice"): 6, arn("bob"): 1}
    assert report["partial"] is False and report["lower_bound"] is False
    assert report["warnings"] == []
    # The window before it is empty: one read. This one: a first read and one that goes on.
    assert [(read["on"], read["events"]) for read in seen] == [(False, 0), (False, READ),
                                                               (True, 3)]
    assert report["queries"] == 3


def test_what_a_backtest_reads_on_is_what_the_live_rule_raises():
    events = reads(alice=9, bob=3)
    live = Evaluator([readers_rule()], DetectionStore(), engine_with(events),
                     mode="scheduled", max_events=READ)
    raised = dict((d["group"]["userIdentity.arn"], d["count"]) for d in live.tick(END))
    assert raised == {arn("alice"): 9, arn("bob"): 3} and not live.errors
    report = backtest(readers_rule(), None, T0, END, run=reading_on(engine_with(events)))
    assert counts(report) == raised and report["partial"] is False


@pytest.mark.parametrize("events", range(0, 3 * READ + 2))
def test_every_number_of_events_around_the_size_of_a_read(events):
    """Fewer than a read, exactly one, two and three reads, and one more than each."""
    bob = min(events, 2)
    engine = engine_with(reads(alice=events - bob, bob=bob))
    seen = []
    report = backtest(readers_rule(), None, T0, END, run=reading_on(engine, seen=seen))
    assert sum(counts(report).values()) == events
    assert report["partial"] is False and report["warnings"] == []
    assert sum(read["events"] for read in seen) == events          # each event read once
    assert all(read["events"] <= READ for read in seen)
    # A search that cannot read on has the whole window only when one read holds it.
    cut = backtest(readers_rule(), None, T0, END, run=old_shape(engine))
    assert sum(counts(cut).values()) == min(events, READ)
    assert cut["partial"] is (events > READ)
    assert any(UNREAD in text for text in cut["warnings"]) is (events > READ)


def test_a_read_that_fails_half_way_is_counted_and_does_not_fail_the_backtest():
    engine = engine_with(reads())

    def run(query, start, end, limit, after=None):
        if after is not None:
            raise RuntimeError("the engine went away")
        return execute(query, engine, start, end, limit=min(limit, READ), now=end)

    report = backtest(readers_rule(), None, T0, END, run=run)
    assert counts(report) == {arn("alice"): READ}                  # what was read
    assert report["partial"] is True and "1 of 2 evaluations " + UNREAD in report["warnings"][-1]


def test_a_later_read_that_was_cut_short_leaves_the_window_counted():
    def cut(result):
        result.meta["partial"] = True

    report = backtest(readers_rule(), None, T0, END,
                      run=reading_on(engine_with(reads(alice=9, bob=1)), change=cut))
    # The first read and the one that was cut short: eight of the ten events.
    assert counts(report) == {arn("alice"): 2 * READ}
    assert report["partial"] is True and "1 of 2 evaluations " + UNREAD in report["warnings"][-1]


def test_the_backtests_own_search_reads_on():
    """With no `run`, the backtest searches the engine itself. The size of one read is
    read from the environment when the program starts, so this runs in its own."""
    code = (
        "from test_detect_backtest_window_limit import END, T0, counts, reads, readers_rule\n"
        "from detect_fixtures import engine_with\n"
        "from trailgrep.detect import backtest\n"
        "from trailgrep.detect.evaluator import MAX_RULE_EVENTS\n"
        "report = backtest(readers_rule(), engine_with(reads()), T0, END)\n"
        "print(MAX_RULE_EVENTS, sorted(counts(report).values()), report['partial'],\n"
        "      report['queries'], report['warnings'])\n")
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(path for path in sys.path if path),
               TRAILGREP_DETECT_RULE_EVENTS=str(READ))
    done = subprocess.run([sys.executable, "-B", "-c", code], env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, universal_newlines=True, timeout=120)
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "%d [1, 6] False 3 []" % READ


# --------------------------------------------------------------------------- no word on more


class Plain(object):
    """The result of a search that says nothing about further events."""

    is_table = False

    def __init__(self, events):
        self._events = events

    def records(self):
        return list(self._events)


def newest(events, asked=None):
    def run(query, start, end, limit):
        if asked is not None:
            asked.append(limit)
        return Plain(events[-limit:])
    return run


@pytest.mark.parametrize("limit", [1, 2, 5, 10])
def test_as_many_events_as_the_limit_is_all_of_them_when_one_more_is_not_there(limit):
    events = [key_event(60 + n, actor="user%d" % n, _id="k%d" % n) for n in range(limit)]
    asked = []
    report = backtest(spec_rule(), None, T0, END, max_events=limit, run=newest(events, asked))
    assert report["events_read"] == limit and report["alerts"] == limit
    assert report["partial"] is False and report["lower_bound"] is False
    assert report["complete_from"] is None and report["warnings"] == []
    assert asked == [limit, limit + 1]                 # one more is asked for, once
    # One event more than the limit: the newest `limit` are read, and that is said.
    events.append(key_event(60 + limit, actor="last", _id="last"))
    report = backtest(spec_rule(), None, T0, END, max_events=limit, run=newest(events))
    assert report["events_read"] == limit and report["alerts"] == limit
    assert report["partial"] is True and report["lower_bound"] is True
    assert report["complete_from"] == iso(T0 + 61)
    # One event fewer: nothing more is asked.
    asked = []
    report = backtest(spec_rule(), None, T0, END, max_events=limit,
                      run=newest(events[:limit - 1], asked))
    assert report["partial"] is False and asked == [limit]


def test_a_search_that_fails_when_asked_for_one_more_is_reported_as_partial():
    """Then it cannot be told, and the report says the careful thing."""
    events = [key_event(60 + n, actor="user%d" % n, _id="k%d" % n) for n in range(10)]

    def run(query, start, end, limit):
        if limit > 10:
            raise RuntimeError("no more than ten")
        return Plain(events[-limit:])

    report = backtest(spec_rule(), None, T0, END, max_events=10, run=run)
    assert report["events_read"] == 10 and report["alerts"] == 10 and report["partial"] is True
