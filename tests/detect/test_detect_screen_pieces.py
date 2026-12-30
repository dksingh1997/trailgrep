"""The screen asks for a long range in pieces. No piece may count a group with a part of
its events: a group that fires would be left out, and the backtest would call its result
complete.

Two ways that happened:

- A piece was cut every `MAX_BUCKETS` buckets counted from the first second the backtest
  reads, which lies on no bucket border. The bucket that held the cut came back from
  both pieces, each time with the events of its part, and the later row took the place
  of the earlier.
- A group field that holds the number 7 in some events and the text "7" in others comes
  back from the engine as two rows of one bucket with one text. The later row took the
  place of the earlier there as well.

The reference is the same backtest with the screen off (`screen_above=None`): every
event is read and every window computed from them."""

import os
import random
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import T0, engine_with, rule  # noqa: E402
from test_detect_routes import Env  # noqa: E402

from trailgrep.detect import backtest, backtesting, screen, screenplan  # noqa: E402
from trailgrep.detect.alerting import iso  # noqa: E402
from trailgrep.detect.rules import format_span  # noqa: E402
from trailgrep.query import ast  # noqa: E402

HEAD = """
id: test.app.%s
name: Screened rule
severity: medium
status: staging
window: %s
every: %s
dedup: %s
group_by: %s
query: |
  %s
"""
WINDOW = 300                        # T0 is on a five-minute border
MALLORY = {"user": "mallory"}
TWO_BY_USER = "_type=app | stats count() as n by user | where n >= 2"


def make(query, group_by="[user]", window=WINDOW, every=60, dedup=3600, name="rule"):
    return rule(HEAD % (name, format_span(window), format_span(every), format_span(dedup),
                        group_by, query))


def event(at, user, events, **more):
    events.append(dict({"_time": iso(at), "_type": "app", "_id": "e%d" % len(events),
                        "user": user}, **more))


def raised(report):
    """What a backtest says the rule raises: when, for which group, with what count."""
    return sorted((item["window_end"], tuple(sorted(item["group"].items())), item["count"])
                  for item in report["detections"])


def replayed(found, events, start, end, **options):
    return backtest(found, engine_with(events), start, end, screen_above=None,
                    max_events=10 ** 6, max_returned=10 ** 6, **options)


def screened(found, events, start, end, **options):
    return backtest(found, engine_with(events), start, end, screen_above=0,
                    max_returned=10 ** 6, max_evaluations=10 ** 6, **options)


# --------------------------------------------------------------------------- the cut


def history(start, most, per_bucket=1):
    """`(events, end)` for a backtest that starts at `start`, with a screen that asks for
    `most` buckets at a time: in every five minutes `per_bucket` events, each by a user
    that never comes back, and two by mallory, three seconds apart, `most` windows after
    the first second the backtest reads: on either side of where a piece ended."""
    low = int(start - WINDOW)
    first = (low // WINDOW) * WINDOW
    events = []
    for number in range(most + 3):
        for user in range(per_bucket):
            event(first + number * WINDOW + 240, "user-%d-%d" % (number, user), events)
    there = low + most * WINDOW
    event(there - 1, "mallory", events)
    event(there + 2, "mallory", events)
    return events, first + (most + 3) * WINDOW


@pytest.mark.parametrize("offset", [0, 1, 90, 299])
def test_a_group_with_events_on_both_sides_of_a_piece_is_counted_whole(monkeypatch, offset):
    """The range starts `offset` seconds after a five-minute border. Every pair of
    buckets reaches the threshold when all users are counted together, so the screen
    asks per user, four buckets at a time. mallory's two events are in one window."""
    monkeypatch.setattr(screenplan, "MAX_BUCKETS", 4)
    events, end = history(T0 + offset, 4)
    slow = replayed(make(TWO_BY_USER), events, T0 + offset, end)
    fast = screened(make(TWO_BY_USER), events, T0 + offset, end)
    assert slow["mode"] == "replay" and slow["alerts"] == 1
    assert [item["group"] for item in slow["detections"]] == [MALLORY]
    assert fast["mode"] == "screened" and fast["partial"] is False
    assert raised(fast) == raised(slow) and fast["suppressed"] == slow["suppressed"]


def test_the_backtest_route_reports_the_alert_of_such_a_group(monkeypatch, tmp_path):
    """`POST /v1/rules/{id}/backtest`, which screens a rule whose filter matches more
    than 10,000 events: 1,500 users in every five minutes, and mallory."""
    monkeypatch.setattr(screenplan, "MAX_BUCKETS", 4)
    events, end = history(T0 + 90, 4, per_bucket=1500)
    env = Env(tmp_path)
    env.app.engine.create_index("main")
    env.app.engine.add("main", events)
    env.clock.time = end + 60
    doc = {"id": "test.app.two-by-user", "name": "Two by one user", "severity": "medium",
           "status": "staging", "query": TWO_BY_USER, "window": "5m", "every": "1m",
           "dedup": "1h", "group_by": ["user"]}
    env.ok("POST", "/v1/rules", doc, status=201)
    found = env.ok("POST", "/v1/rules/test.app.two-by-user/backtest",
                   {"start": iso(T0 + 90), "end": iso(end)})
    assert found["mode"] == "screened" and found["events_matched"] == len(events) > 10000
    assert found["partial"] is False and found["would_raise"] == 1, found["notes"]
    assert [sample["group"] for sample in found["samples"]] == [MALLORY]
    env.app.store.close()


# --------------------------------------------------------------------------- one text, two values


def test_a_group_that_is_a_number_in_some_events_and_text_in_others_is_not_left_out():
    """Three events of user 7 and one of user "7" in one window. The engine has a row
    for each; the screen, which knows a group by its text, must add them."""
    events = []
    for seconds in (10, 20, 30):
        event(T0 + seconds, 7, events)
    event(T0 + 40, "7", events)
    for number in range(30):
        event(T0 + 3000 + number * WINDOW, "other-%d" % number, events)
    found = make("_type=app | stats count() as n by user | where n >= 3")
    slow = replayed(found, events, T0, T0 + 12000)
    fast = screened(found, events, T0, T0 + 12000)
    assert slow["alerts"] == 1 and slow["suppressed"] == 4
    assert fast["mode"] == "screened" and fast["partial"] is False
    assert raised(fast) == raised(slow) and fast["suppressed"] == slow["suppressed"]


def test_a_group_whose_rows_were_added_is_never_settled_by_the_buckets():
    """Two events of user 7 and two of user "7" in every window: four for the text, and
    for neither row of the rule. The buckets must not say that it fires."""
    events = []
    for number in range(8):
        for seconds, user in ((10, 7), (20, 7), (30, "7"), (40, "7")):
            event(T0 + number * WINDOW + seconds, user, events)
    found = make("_type=app | stats count() as n by user | where n >= 4", dedup=WINDOW)
    slow = replayed(found, events, T0, T0 + 8 * WINDOW)
    fast = screened(found, events, T0, T0 + 8 * WINDOW)
    assert fast["mode"] == "screened" and fast["screen"]["settled_by_buckets"] == 0
    assert raised(fast) == raised(slow) and fast["suppressed"] == slow["suppressed"]


# --------------------------------------------------------------------------- the model

QUERIES = [
    ("_type=app | stats count() as n by user | where n >= %d", "[user]"),
    ("_type=app | stats count() as n by user | where n >= %d", "[user]"),
    ("_type=app | stats count() as n by user | where n < %d", "[user]"),
    ("_type=app | stats count() as n by user | where n >= %d and n <= 6", "[user]"),
    ("_type=app | stats count() as n, sum(size) as total by user "
     "| where n >= %d or total >= 40", "[user]"),
    ("_type=app | stats sum(delta) as total, count() as n by user | where total >= %d",
     "[user]"),
    ("_type=app | stats count() as n, max(size) as top by user | where n >= %d and top >= 3",
     "[user]"),
    ("_type=app | stats min(size) as least, count() as n by user "
     "| where least >= 3 and n >= %d", "[user]"),
    ("_type=app | stats count() as n, dc(host) as hosts by user "
     "| where n >= %d and hosts >= 2", "[user]"),
    ("_type=app | stats count() as n | where n >= %d", "[]"),
    ("_type=app | stats count() as n by user, host | where n >= %d", "[user, host]"),
    ("_type=app | stats count() as n by user | where n >= %d | sort -n, user | head 1",
     "[user]"),
    ("_type=app | stats count() as n, values(host) as seen by user | where n >= %d",
     "[user]"),
]
SEEDS = 300


def case(seed):
    """One history: a rule, its events, a range and the limits of the screen. Bursts of
    a few events of one user lie on bucket borders, as far past a border as the range
    starts, and anywhere; a quarter of the histories name a user by a number in some
    events and by its digits in others."""
    rnd = random.Random(seed)
    window = rnd.choice([60, 120, 300, 420])
    every = rnd.choice([span for span in (30, 60, 120, 180, 300, 420) if span <= window])
    dedup = rnd.choice([every, window, 4 * window, 20 * window])
    windows = rnd.randrange(3, 40)
    start = (int(T0) // window) * window + rnd.choice(
        [0, 1, window - 1, rnd.randrange(0, window), rnd.randrange(0, window) + 0.5])
    end = start + windows * window + rnd.choice([0, 1, rnd.randrange(0, window)])
    query, group_by = rnd.choice(QUERIES)
    found = make(query % rnd.randrange(2, 5), group_by, window, every, dedup, "model")
    events = []
    low, high = int(start) - 2 * window, int(end) + window
    mixed = rnd.random() < 0.25
    for user in range(rnd.randrange(1, 6)):
        for _ in range(rnd.randrange(1, 5)):
            border = rnd.randrange(low // window, high // window + 1) * window
            centre = rnd.choice([border, border + int(start) % window,
                                 border + int(start) % every, rnd.randrange(low, high)])
            for _ in range(rnd.randrange(1, 6)):
                at = centre + rnd.choice([-2, -1, 0, 0, 1, 2, rnd.randrange(-window, window + 1)])
                at += rnd.choice([0, 0, 0, 0, 0.25, 0.999])
                name = rnd.choice([user, str(user)]) if mixed else "user-%d" % user
                event(at, name, events, size=rnd.choice([1, 3, 20]),
                      delta=rnd.choice([-5, 1, 2, 9]), host="h%d" % rnd.randrange(0, 3))
    limits = {"MAX_BUCKETS": rnd.choice([1, 2, 3, 5, 8, max(1, windows // 2),
                                         max(1, windows // 3), 20000]),
              "MAX_CELLS": rnd.choice([1, 2, 5, 30000]),
              "MAX_REQUESTS": rnd.choice([2, 16, 1000, 1000]),
              "MAX_GROUPS": rnd.choice([1, 2, 2000, 2000])}
    options = {}
    if rnd.random() < 0.2:
        options["step"] = rnd.choice([30, 60, 120, 180, 300, 420, 600])
    if rnd.random() < 0.15:
        options["exceptions"] = [{"id": "exc_1", "rule_id": found.id, "filter": "host=h0",
                                  "reason": "a test host", "author": "bob"}]
    return found, events, start, end, limits, options, rnd.choice([60, 60, 3, 0])


def test_the_screened_backtest_raises_what_the_backtest_with_the_screen_off_raises(monkeypatch):
    """Seeded histories: groups, counts, times on and off bucket borders, ranges that
    start on no border and hold more windows than one request asks for."""
    wrong, fired, pieces = [], 0, 0
    for seed in range(SEEDS):
        found, events, start, end, limits, options, exact = case(seed)
        slow = replayed(found, events, start, end, **options)
        for name, value in limits.items():
            monkeypatch.setattr(screenplan, name, value)
        monkeypatch.setattr(backtesting, "EXACT_EVALUATIONS", exact)
        fast = screened(found, events, start, end, **options)
        fired += 1 if slow["alerts"] else 0
        pieces += 1 if limits["MAX_BUCKETS"] < (end - start) // found.window else 0
        said = None
        if fast["mode"] == "empty":
            said = None if not slow["alerts"] else "nothing matched"
        elif fast["mode"] != "screened" or fast["partial"]:
            said = "mode %s, partial %r" % (fast["mode"], fast["partial"])
        elif raised(fast) != raised(slow):
            said = "%d alert(s), the replay %d" % (fast["alerts"], slow["alerts"])
        elif [day["alerts"] for day in fast["days"]] != [day["alerts"] for day in slow["days"]]:
            said = "other days"
        elif fast["screen"]["suppressed_is_lower_bound"]:
            said = None if fast["suppressed"] <= slow["suppressed"] else "too many repeats"
        elif fast["suppressed"] != slow["suppressed"]:
            said = "%d repeat(s), the replay %d" % (fast["suppressed"], slow["suppressed"])
        if said:
            wrong.append("seed %d: %s; %s every %s, start %r, %r, %s"
                         % (seed, said, format_span(found.window), format_span(found.every),
                            start % found.window, limits, found.query.strip()))
    assert not wrong, "%d of %d histories:\n%s" % (len(wrong), SEEDS, "\n".join(wrong[:10]))
    # The histories test something: most of them raise alerts and are asked for in pieces.
    assert fired > SEEDS // 2 and pieces > SEEDS // 2


# --------------------------------------------------------------------------- the parts


@pytest.mark.parametrize("seed", range(40))
def test_a_piece_ends_where_a_bucket_ends(seed):
    rnd = random.Random(seed)
    span = rnd.choice([1, 7, 60, 300])
    ranges, at = [], rnd.randrange(0, 5000)
    for _ in range(rnd.randrange(1, 4)):
        low = at + rnd.randrange(0, 3 * span)
        high = low + rnd.randrange(1, 40 * span)
        ranges.append((low, high))
        at = (high // span + 2) * span
    most_buckets, most_cells = rnd.choice([1, 2, 5, 1000]), rnd.choice([1, 3, 10, 10 ** 6])
    cells = dict((start, rnd.randrange(0, 4)) for low, high in ranges
                 for start in range((low // span) * span, high, span))
    asked = []

    def cells_of(start):
        asked.append(start)
        return cells[start]             # asked of bucket starts only

    pieces = screenplan._sized(ranges, span, cells_of, most_cells, most_buckets)
    assert all(start % span == 0 for start in asked)
    for low, high in ranges:
        inside = [piece for piece in pieces if low <= piece[0] and piece[1] <= high]
        # The pieces of a range are the range, in order and without a gap or an overlap.
        assert inside[0][0] == low and inside[-1][1] == high
        assert all(a[1] == b[0] for a, b in zip(inside, inside[1:]))
        # Only the first second and the last of a range may lie inside a bucket.
        assert all(a[1] % span == 0 for a in inside[:-1])
        for first, last in inside:
            starts = range((first // span) * span, last, span)
            assert len(starts) <= most_buckets
            assert len(starts) == 1 or sum(cells[start] for start in starts) <= most_cells
    assert sorted(pieces) == pieces and len(pieces) == len(set(pieces))


def test_two_rows_of_one_bucket_and_group_are_added():
    aggs = (ast.Agg("count", None, None, screen.COUNT), ast.Agg("sum", "size", None, "s"),
            ast.Agg("dc", "host", None, "d"), ast.Agg("min", "size", None, "low"),
            ast.Agg("max", "size", None, "high"))
    buckets = screen.Buckets(300, aggs)
    buckets.add(600, "a", {"user": "a", screen.COUNT: 2, "s": 5, "d": 2, "low": 1, "high": 4})
    buckets.add(900, "a", {"user": "a", screen.COUNT: 1, "s": 1, "d": 1, "low": 1, "high": 1})
    assert not buckets.loose
    buckets.add(600, "a", {"user": "a", screen.COUNT: 3, "s": 7, "d": 1, "low": 0, "high": None})
    assert buckets.groups(600)["a"] == {"user": "a", screen.COUNT: 5, "s": 12, "d": 3,
                                        "low": 0, "high": 4}
    assert buckets.groups(900)["a"][screen.COUNT] == 1 and buckets.loose == {"a"}


class Table(object):
    is_table = True

    def __init__(self, rows, **meta):
        self.rows = rows
        self.meta = dict({"pushdown": True}, **meta)

    def records(self):
        return self.rows


def test_what_a_result_must_hold_to_be_relied_on():
    count = (ast.Agg("count", None, None, screen.COUNT),)
    stamp, other = iso(T0), iso(T0 + 300)
    rows = [{"_time": stamp, "user": 7, screen.COUNT: 3},
            {"_time": stamp, "user": "7", screen.COUNT: 1},
            {"_time": other, "user": "b", screen.COUNT: 2}]
    found = screen.read_buckets(Table(rows), 300, "user", screen.Buckets(300, count))
    assert found.groups(int(T0))["7"][screen.COUNT] == 4 and found.loose == {"7"}
    # The same text for two values of the engine, in two buckets: one group, two rows.
    apart = [dict(rows[0]), dict(rows[1], _time=other)]
    assert screen.read_buckets(Table(apart), 300, "user", screen.Buckets(300, count)).loose == {"7"}
    # Two rows of one bucket and nothing that says how to add them; a row without a count.
    assert screen.read_buckets(Table(rows), 300, "user") is None
    assert screen.read_buckets(Table(rows[2:]), 300, "user").groups(int(T0) + 300)["b"]
    uncounted = [{"_time": stamp, "user": "a", screen.COUNT: None}]
    assert screen.read_buckets(Table(uncounted), 300, "user", screen.Buckets(300, count)) is None
    for flaw in ({"partial": True}, {"more": True}, {"pushdown": False}):
        assert screen.read_buckets(Table(rows, **flaw), 300, "user",
                                   screen.Buckets(300, count)) is None


# --------------------------------------------------------------------------- the number


def test_the_buckets_of_one_request_are_a_setting():
    assert screenplan.SCREEN_BUCKETS_VARIABLE == "TRAILGREP_DETECT_SCREEN_BUCKETS"
    assert screenplan.DEFAULT_SCREEN_BUCKETS == 20000 and screenplan.MOST_SCREEN_BUCKETS == 60000


@pytest.mark.parametrize("text, found", [
    ("", 20000), ("500", 500), (" 7 ", 7), ("0", 1), ("-3", 1), ("999999", 60000),
    ("many", 20000), ("2.5", 20000)])
def test_the_number_from_the_environment_is_kept_inside_its_range(monkeypatch, text, found):
    monkeypatch.setenv(screenplan.SCREEN_BUCKETS_VARIABLE, text)
    assert screenplan._screen_buckets() == found


def test_the_number_is_read_from_the_environment_when_the_program_starts():
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(path for path in sys.path if path),
               TRAILGREP_DETECT_SCREEN_BUCKETS="250")
    shown = subprocess.run(
        [sys.executable, "-B", "-c",
         "from trailgrep.detect import screenplan\nprint(screenplan.MAX_BUCKETS)"],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
        timeout=120)
    assert shown.returncode == 0, shown.stderr
    assert shown.stdout.split() == ["250"]
