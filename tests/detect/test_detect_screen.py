"""The screen of a threshold rule: one aggregation says where the rule can fire, and only
there is it evaluated. It must never leave out something that fires.

The reference is the replay of every event: all events are read and every evaluation
time is computed from them in memory (`screen_above=None`). The screened backtest of
the same rule over the same events must give the same alerts, at the same times, for
the same groups."""

import os
import random
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import T0, engine_with, rule, stamp  # noqa: E402

from trailgrep.detect import backtest  # noqa: E402
from trailgrep.detect import screen, screenplan  # noqa: E402
from trailgrep.detect.backtesting import EXACT_EVALUATIONS  # noqa: E402
from trailgrep.query import ast, parse  # noqa: E402

HOUR = 3600

HEAD = """
id: test.web.%s
name: Screened rule
severity: medium
window: %s
every: %s
dedup: %s
group_by: %s
alert:
  title: "{{ client }} was seen"
query: |
  %s
"""


def make(query, group_by="[client]", window="5m", every="1m", dedup="20m", name="rule"):
    return rule(HEAD % (name, window, every, dedup, group_by, query.replace("\n", "\n  ")))


def web_events(seed, count=900, span=2 * HOUR, clients=7, paths=30):
    """Requests of a few clients. One of them comes in a burst, one is rare."""
    rnd = random.Random(seed)
    out = []
    for number in range(count):
        client = rnd.choice([1, 1, 1, 2, 2, 3, 4, 5, 6, 7][:clients + 3])
        at = rnd.randrange(0, span)
        if client == 1:
            at = rnd.randrange(span // 4, span // 2)
        if client == 7 and rnd.random() < 0.8:
            continue
        out.append({"_time": stamp(at), "_type": "web", "_id": "e%d" % number,
                    "status": rnd.choice([404, 404, 404, 200, 500]),
                    "client": "198.51.100.%d" % client,
                    "host": rnd.choice(["www.example.com", "shop.example.com"]),
                    "path": "/p%d" % rnd.randrange(0, paths),
                    "bytes": rnd.choice([0, 10, 50, 200, 900, 4000])})
    return out


def raised(report):
    """What a backtest says the rule raises: when, and for which group."""
    return sorted((item["window_end"], tuple(sorted(item["group"].items())))
                  for item in report["detections"])


def both(found, events, start=T0, end=T0 + 2 * HOUR, **options):
    engine = engine_with(events)
    slow = backtest(found, engine, start, end, screen_above=None, max_events=10 ** 6,
                    max_returned=10 ** 6, **options)
    fast = backtest(found, engine, start, end, screen_above=20, max_returned=10 ** 6,
                    **options)
    return slow, fast


def same(slow, fast, mode="screened"):
    """The screened backtest raises what the replay of every event raises."""
    assert slow["mode"] == "replay" and fast["mode"] == mode, (slow["mode"], fast["mode"])
    if mode != "screened":
        assert fast["partial"] is False and raised(fast) == raised(slow)
        assert fast["suppressed"] == slow["suppressed"]
        return
    assert fast["partial"] is False, fast["warnings"]
    assert raised(fast) == raised(slow)
    assert fast["alerts"] == slow["alerts"]
    assert [day["alerts"] for day in fast["days"]] == [day["alerts"] for day in slow["days"]]
    if fast["screen"]["suppressed_is_lower_bound"]:
        assert fast["suppressed"] <= slow["suppressed"]
        assert fast["screen"]["repeats_not_run"] > 0
    else:
        assert fast["suppressed"] == slow["suppressed"]


SHAPES = {
    "count": "_type=web status=404 | stats count() as n by client | where n >= 9",
    "distinct count with values":
        "_type=web status=404\n| stats dc(path) as paths, count() as requests, "
        "values(path) as sample by client\n| where paths >= 7",
    "no condition": "_type=web status=500 | stats count() as n by client",
    "and, or":
        "_type=web | stats count() as n, dc(path) as paths by client "
        "| where n >= 16 or (paths >= 9 and n >= 11)",
    "sum": "_type=web | stats sum(bytes) as total by client | where total > 12000",
    "max": "_type=web | stats max(bytes) as biggest, count() as n by client "
           "| where biggest >= 4000 and n >= 9",
    "min": "_type=web status=404 | stats min(bytes) as least, count() as n by client "
           "| where least >= 10 and n >= 2",
    "between": "_type=web status=404 | stats count() as n by client | where n >= 5 and n <= 7",
    "fewer than": "_type=web status=500 | stats count() as n by client | where n < 2",
    "not": "_type=web status=404 | stats count() as n by client | where not n < 9",
    "ratio": "_type=web | stats count() as n, dc(path) as paths by client "
             "| where n / paths > 1.25",
    "leading where":
        "_type=web | where status >= 400 | stats count() as n by client | where n >= 12",
    "leading eval":
        "_type=web | eval big = if(bytes >= 900, 1, 0) | where big == 1 "
        "| stats count() as n by client | where n >= 5",
    "later eval and where":
        "_type=web status=404 | stats count() as n by client | where n >= 6 "
        "| eval level = if(n >= 9, \"high\", \"low\") | where level == \"high\"",
    "count of an expression":
        "_type=web | stats count() as n, count(status >= 500) as failed by client "
        "| where n >= 14",
}


#: The engine cannot compute these: they start with `eval` or `where`. Their events fit
#: one read here, so they are read once instead of once per window.
READ_FROM_EVENTS = ("leading where", "leading eval")


@pytest.mark.parametrize("name", sorted(SHAPES))
@pytest.mark.parametrize("seed", [1, 2, 3])
def test_a_screened_rule_raises_what_the_replay_of_every_event_raises(name, seed):
    slow, fast = both(make(SHAPES[name]), web_events(seed))
    same(slow, fast, "replay" if name in READ_FROM_EVENTS else "screened")
    assert slow["alerts"] > 0, "the case tests nothing: the rule never fires"


def burst_events(seed, background=3000, burst=150):
    """Steady requests of six clients, all failing, and one client's burst of them."""
    rnd = random.Random(seed)
    out = []
    for number in range(background):
        out.append({"_time": stamp(rnd.randrange(0, 2 * HOUR)), "_type": "web",
                    "_id": "b%d" % number, "status": 404,
                    "client": "198.51.100.%d" % rnd.randrange(1, 7),
                    "path": "/p%d" % rnd.randrange(0, 30)})
    for number in range(burst):
        out.append({"_time": stamp(4000 + rnd.randrange(0, 170)), "_type": "web",
                    "_id": "x%d" % number, "status": 500, "client": "198.51.100.1",
                    "path": "/q%d" % number})
    return out


LED = "_type=web | where status >= 400 | stats count() as n by client | where n >= 90"


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_a_rule_the_engine_cannot_compute_is_screened_when_it_can_fire_in_few_places(seed):
    events = burst_events(seed)
    engine = engine_with(events)
    slow = backtest(make(LED), engine, T0, T0 + 2 * HOUR, screen_above=None,
                    max_events=10 ** 6, max_returned=10 ** 6)
    # More events than one read holds, and few of them where the rule can fire.
    fast = backtest(make(LED), engine, T0, T0 + 2 * HOUR, max_events=2500, screen_above=20,
                    max_returned=10 ** 6)
    same(slow, fast)
    assert slow["alerts"] == 1 and fast["events_matched"] == len(events)
    assert fast["screen"]["fine_pass"] is False and fast["evaluations"] <= 10


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_a_rule_the_engine_cannot_compute_reads_the_newest_events_and_says_how_far(seed):
    """It can fire everywhere and its events do not fit one read: the windows that were
    read in full are evaluated, exactly, and the report says where they begin."""
    from trailgrep.detect.alerting import epoch
    found = make("_type=web | where status >= 400 | stats count() as n by client "
                 "| where n >= 8")
    events = web_events(seed)
    engine = engine_with(events)
    fast = backtest(found, engine, T0, T0 + 2 * HOUR, max_events=450, screen_above=20,
                    max_returned=10 ** 6)
    assert fast["mode"] == "replay" and fast["partial"] is True and fast["lower_bound"] is True
    assert fast["events_read"] == 450 and fast["events_matched"] == len(events)
    assert fast["queries"] <= 6                 # the screen and two reads, not one per window
    begins = epoch(fast["complete_from"])
    assert T0 < begins < T0 + 2 * HOUR
    # No alert is made from a window that was read in part.
    assert fast["alerts"] > 0
    assert all(epoch(item["window_end"]) - 300 > begins for item in fast["detections"])
    # It is the backtest of the part that was read: the same rule over a range that
    # starts one window after the oldest event read, with every event read.
    whole = backtest(found, engine, begins + 300, T0 + 2 * HOUR, screen_above=None,
                     max_events=10 ** 6, max_returned=10 ** 6)
    assert whole["partial"] is False and raised(fast) == raised(whole)
    assert fast["suppressed"] == whole["suppressed"]
    assert any("only on the windows whose events were all read" in note
               for note in fast["warnings"])
    assert [day.get("partial") for day in fast["days"]] == [True]


def test_a_rule_of_filters_and_evals_over_too_many_events_reads_the_newest():
    """Every event is judged alone, so the events read give a lower bound; no window is
    computed by the engine for it."""
    found = make("_type=web | eval failed = if(status >= 500, 1, 0) | where failed == 1")
    events = web_events(1)
    report = backtest(found, engine_with(events), T0, T0 + 2 * HOUR, max_events=200)
    assert report["mode"] == "replay" and report["partial"] is True
    assert report["events_read"] == 200 and report["queries"] == 1
    assert report["alerts"] > 0 and "is a lower bound" in " ".join(report["warnings"])


@pytest.mark.parametrize("seed", [4, 5, 6])
def test_few_evaluations_are_all_run_so_repeats_are_counted_exactly(seed):
    # Half an hour, every minute: at most 30 evaluations.
    found = make(SHAPES["distinct count with values"], dedup="10m")
    slow, fast = both(found, web_events(seed, count=500, span=HOUR), end=T0 + 1800)
    same(slow, fast)
    assert fast["screen"]["to_evaluate"] <= EXACT_EVALUATIONS
    assert fast["screen"]["suppressed_is_lower_bound"] is False
    assert fast["suppressed"] == slow["suppressed"] and slow["suppressed"] > 0


@pytest.mark.parametrize("seed", [1, 2])
def test_two_group_fields(seed):
    found = make("_type=web status=404 | stats count() as n by client, host | where n >= 6",
                 group_by="[client, host]")
    slow, fast = both(found, web_events(seed))
    same(slow, fast)
    assert slow["alerts"] > 0


@pytest.mark.parametrize("seed", [1, 2])
def test_no_group_at_all(seed):
    found = make("_type=web status=404 | stats count() as n, dc(client) as clients "
                 "| where clients >= 5 and n >= 24", group_by="[]")
    slow, fast = both(found, web_events(seed))
    same(slow, fast)
    assert slow["alerts"] > 0


@pytest.mark.parametrize("seed", [1, 2])
def test_a_stage_that_reads_several_rows_is_screened_by_time_only(seed):
    # `head 1` of all groups is not `head 1` of some of them: no query is narrowed.
    found = make("_type=web status=404 | stats count() as n by client | where n >= 7 "
                 "| sort -n, client | head 1")
    assert screen.shape_of(found).group is None
    slow, fast = both(found, web_events(seed))
    same(slow, fast)
    assert slow["alerts"] > 0 and fast["screen"]["candidate_groups"] == 1


@pytest.mark.parametrize("seed", [1, 2])
def test_a_second_stats_is_screened_by_time_only(seed):
    found = make("_type=web status=404 | stats count() as n by client | where n >= 5 "
                 "| stats count() as clients | where clients >= 3", group_by="[]")
    slow, fast = both(found, web_events(seed))
    same(slow, fast)
    assert slow["alerts"] > 0


@pytest.mark.parametrize("seed", [1, 2])
def test_another_step_than_the_rules_own(seed):
    found = make(SHAPES["count"])
    slow, fast = both(found, web_events(seed), step="2m")
    same(slow, fast)
    assert slow["alerts"] > 0 and fast["step"] == "2m"


@pytest.mark.parametrize("seed", [1, 2])
def test_a_window_that_is_not_a_multiple_of_the_step(seed):
    found = make(SHAPES["count"], window="7m", every="3m", dedup="15m")
    slow, fast = both(found, web_events(seed))
    same(slow, fast)
    assert slow["alerts"] > 0


@pytest.mark.parametrize("seed", [1, 2])
def test_a_range_that_does_not_start_on_a_bucket(seed):
    found = make(SHAPES["count"])
    slow, fast = both(found, web_events(seed), start=T0 + 1234, end=T0 + 2 * HOUR - 77)
    same(slow, fast)
    assert slow["alerts"] > 0


@pytest.mark.parametrize("seed", [1, 2])
def test_an_exception_is_applied_and_nothing_is_taken_from_the_buckets(seed):
    found = make(SHAPES["count"], name="excepted")
    exception = {"id": "exc_1", "rule_id": found.id, "filter": "host=shop.example.com",
                 "reason": "a test host", "author": "bob"}
    slow, fast = both(found, web_events(seed), exceptions=[exception])
    same(slow, fast)
    # The screen does not know the exception: it may say "can fire", never "fires".
    assert fast["screen"]["fine_pass"] is False and fast["screen"]["settled_by_buckets"] == 0
    plain = backtest(found, engine_with(web_events(seed)), T0, T0 + 2 * HOUR, screen_above=20)
    assert plain["alerts"] >= fast["alerts"] and slow["alerts"] > 0


@pytest.mark.parametrize("seed", [1, 2])
def test_events_without_the_group_field_and_with_several_values_in_it(seed):
    events = web_events(seed)
    rnd = random.Random(seed)
    for event in events:
        roll = rnd.random()
        if roll < 0.1:
            del event["client"]
        elif roll < 0.2:
            event["client"] = [event["client"], "198.51.100.99"]
    found = make(SHAPES["count"])
    engine = engine_with(events)
    fast = backtest(found, engine, T0, T0 + 2 * HOUR, screen_above=20, max_returned=10 ** 6)
    # The reference here is the engine computing every window, as the scheduled rule
    # does: a list in the group field is grouped by the engine, not by a row scan.
    slow = backtest(found, engine, T0, T0 + 2 * HOUR, screen_above=None, max_events=5,
                    max_evaluations=10 ** 6, max_returned=10 ** 6)
    assert slow["mode"] == "aggregate" and fast["mode"] == "screened"
    assert raised(fast) == raised(slow) and slow["alerts"] > 0


def test_values_and_samples_of_an_alert_are_those_of_its_group():
    found = make(SHAPES["distinct count with values"])
    slow, fast = both(found, web_events(3))
    same(slow, fast)
    by_key = dict(((item["window_end"], tuple(sorted(item["group"].items()))), item)
                  for item in slow["detections"])
    for item in fast["detections"]:
        other = by_key[(item["window_end"], tuple(sorted(item["group"].items())))]
        assert item["title"] == other["title"] and item["count"] == other["count"]
        client = item["group"]["client"]
        assert item["samples"] and all(event["client"] == client for event in item["samples"])
        assert [event["_id"] for event in item["samples"]] == \
            [event["_id"] for event in other["samples"]]


# --------------------------------------------------------------------------- the report


def test_the_report_says_how_the_rule_was_evaluated():
    found = make(SHAPES["count"])
    events = web_events(1)
    slow, fast = both(found, events)
    assert fast["mode"] == "screened" and fast["events_read"] == 0
    assert fast["events_matched"] == len([e for e in events if e["status"] == 404])
    view = fast["screen"]
    assert set(view) == {"candidate_times", "candidate_groups", "settled_by_buckets",
                         "to_evaluate", "fine_pass", "counted_from_buckets",
                         "repeats_not_run", "suppressed_is_lower_bound"}
    # Fewer evaluations than the times the range holds, and far fewer than one per time.
    assert 0 < fast["evaluations"] < slow["evaluations"] <= 120
    assert fast["queries"] >= fast["evaluations"] and fast["engine_queries"] >= fast["queries"]
    assert slow["screen"] is None and slow["engine_queries"] >= 1
    assert any("were not read" in note for note in fast["warnings"])


def test_a_rule_whose_filter_matches_nothing_is_done_after_one_request():
    found = make("_type=web status=418 | stats count() as n by client | where n >= 1")
    report = backtest(found, engine_with(web_events(1)), T0, T0 + 2 * HOUR)
    assert report["mode"] == "empty" and report["alerts"] == 0 and report["partial"] is False
    assert report["queries"] == 1 and report["evaluations"] == 0
    assert report["events_read"] == 0 and report["events_matched"] == 0
    assert "No event in this range matches" in report["warnings"][0]


def test_a_rule_that_fires_on_silence_is_never_called_empty():
    found = make("_type=web status=418 | stats count() as n | where n < 1", group_by="[]")
    report = backtest(found, engine_with(web_events(1)), T0, T0 + 600)
    assert report["mode"] == "replay" and report["alerts"] == 1


def test_few_matching_events_are_replayed_from_one_read():
    found = make(SHAPES["count"])
    asked = []
    engine = engine_with(web_events(1, count=60))

    def run(query, low, high, limit):
        from trailgrep.query import execute
        asked.append(limit)
        return execute(query, engine, low, high, limit=limit)

    report = backtest(found, None, T0, T0 + 2 * HOUR, run=run)
    assert report["mode"] == "replay" and asked == [1000] and report["queries"] == 1


def test_a_screen_that_cannot_be_relied_on_falls_back_to_the_old_way():
    found = make(SHAPES["count"])
    engine = engine_with(web_events(1))

    def run(query, low, high, limit):
        from trailgrep.query import execute
        result = execute(query, engine, low, high, limit=limit)
        if query.stages and isinstance(query.stages[0], ast.Timechart) \
                and len(query.stages[0].aggs) > 1:
            result.meta["pushdown"] = False     # as if the engine had not aggregated
        return result

    report = backtest(found, None, T0, T0 + 2 * HOUR, run=run, screen_above=20,
                      max_returned=10 ** 6)
    slow = backtest(found, engine, T0, T0 + 2 * HOUR, screen_above=None, max_events=10 ** 6,
                    max_returned=10 ** 6)
    assert report["mode"] == "replay" and report["screen"] is None
    assert raised(report) == raised(slow)


def test_a_group_filter_that_finds_other_events_is_not_used():
    """Naming the groups in the filter must find the events the engine grouped. When it
    does not, the queries are not narrowed, and the result is still right."""
    found = make(SHAPES["count"])
    engine = engine_with(web_events(2))
    narrowed = []

    def run(query, low, high, limit):
        from trailgrep.query import execute, format_query
        text = format_query(query)
        if "client=" in text.split("|")[0]:
            narrowed.append(text)
            if query.stages and isinstance(query.stages[0], ast.Timechart):
                # The narrowed screen comes back without one client's events.
                result = execute(query, engine, low, high, limit=limit)
                result.rows = [row for row in result.rows if "198.51.100.2" not in row]
                return result
        return execute(query, engine, low, high, limit=limit)

    report = backtest(found, None, T0, T0 + 2 * HOUR, run=run, screen_above=20,
                      max_returned=10 ** 6)
    slow = backtest(found, engine, T0, T0 + 2 * HOUR, screen_above=None, max_events=10 ** 6,
                    max_returned=10 ** 6)
    assert report["mode"] == "screened" and raised(report) == raised(slow)
    # Only the screen itself named the groups; the rule's own query never did.
    assert report["screen"]["fine_pass"] is False
    assert narrowed and all("| timechart" in text for text in narrowed)


def test_more_evaluations_than_the_limit_is_partial_and_says_from_when():
    found = make(SHAPES["ratio"])
    report = backtest(found, engine_with(web_events(1)), T0, T0 + 2 * HOUR, screen_above=20,
                      max_evaluations=10)
    assert report["mode"] == "screened" and report["partial"] is True
    assert report["lower_bound"] is True and report["complete_from"] is not None
    assert report["evaluations"] <= 10
    assert any("only the newest were run" in note for note in report["warnings"])


# --------------------------------------------------------------------------- the parts


def expr(text):
    return parse("* | where %s" % text).stages[0].expr


@pytest.mark.parametrize("text, values, answer", [
    ("n >= 5", {"n": (5, 9)}, True),
    ("n >= 5", {"n": (0, 4)}, False),
    ("n >= 5", {"n": (0, 5)}, None),
    ("n > 5", {"n": (0, 5)}, False),
    ("5 <= n", {"n": (5, 9)}, True),
    ("n < 5", {"n": (5, 9)}, False),
    ("n < 5", {"n": (0, 4)}, True),
    ("n == 3", {"n": (3, 3)}, True),
    ("n == 3", {"n": (4, 9)}, False),
    ("n == 3", {"n": (0, 9)}, None),
    ("n != 3", {"n": (3, 3)}, False),
    ("n != 3", {"n": (4, 9)}, True),
    ("n >= 5 and m >= 2", {"n": (5, 9), "m": (0, 1)}, False),
    ("n >= 5 and m >= 2", {"n": (5, 9), "m": (0, 2)}, None),
    ("n >= 5 or m >= 2", {"n": (5, 9), "m": (0, 1)}, True),
    ("n >= 5 or m >= 2", {"n": (0, 4), "m": (0, 1)}, False),
    ("not n >= 5", {"n": (0, 4)}, True),
    ("not n >= 5", {"n": (0, 5)}, None),
    ("n >= 5", {}, None),                            # a column the screen does not know
    ("n / m > 2", {"n": (0, 9), "m": (1, 2)}, None),   # arithmetic is not read
    ("len(v) > 2", {"v": (0, 9)}, None),
    ("n >= m", {"n": (5, 9), "m": (0, 1)}, None),      # two columns
    ("n >= -1", {"n": (0, 0)}, True),
])
def test_a_condition_on_intervals(text, values, answer):
    assert screen.decide(expr(text), values) is answer


def test_what_the_screen_understands_of_a_rule():
    found = screen.shape_of(make(SHAPES["distinct count with values"]))
    assert found.group == "client" and found.exact_group and found.decidable and found.intact
    assert sorted(found.known) == ["paths"]          # only what the condition reads
    assert [agg.func for agg in found.aggs] == ["count", "dc"]
    engine, rows = screenplan.split_of(found)
    assert [agg.alias for agg in engine.aggs] == ["paths", "requests"]
    assert [agg.alias for agg in rows.aggs] == ["sample"] and engine.by == rows.by == ("client",)

    led = screen.shape_of(make(SHAPES["leading where"]))
    assert led.group == "client" and not led.decidable and screenplan.split_of(led) is None

    later = screen.shape_of(make(SHAPES["later eval and where"]))
    assert later.intact and not later.decidable      # a later `where` can drop the row

    renamed = screen.shape_of(make(
        "_type=web | stats count() as n by client | where n > 3 | rename client as who",
        group_by="[who]"))
    assert renamed.group == "client" and not renamed.intact and not renamed.decidable

    computed = screen.shape_of(make(
        "_type=web | eval site = lower(host) | stats count() as n by site | where n > 3",
        group_by="[site]"))
    assert computed.group is None                    # not a field of the events

    assert screen.shape_of(make("_type=web | where status >= 500", group_by="[client]")) is None
    assert screen.shape_of(make("_type=web | top 5 client", group_by="[client]")) is None


def test_a_condition_on_a_column_that_is_not_the_engines_is_not_split():
    found = screen.shape_of(make(
        "_type=web | stats count() as n, count(status >= 500) as failed by client "
        "| where failed >= 3"))
    assert screenplan.split_of(found) is None and found.known == {}


def test_a_sum_bounds_from_above_only_when_nothing_is_negative():
    found = screen.shape_of(make(SHAPES["sum"]))
    count, column, low = "trailgrep_n", found.known["total"][1], found.known["total"][2]
    cells = [{count: 3, column: 100, low: 5}, {count: 2, column: 50, low: 0}]
    _, values = screen._bounds(found, cells, False)
    assert values["total"][0] == 0 and 150 <= values["total"][1] < 150.001
    cells[1][low] = -4
    _, values = screen._bounds(found, cells, False)
    assert "total" not in values                    # then nothing is known: it may fire


def test_a_distinct_count_is_never_taken_to_be_exact():
    found = screen.shape_of(make(SHAPES["distinct count with values"]))
    column = found.known["paths"][1]
    cells = [{"trailgrep_n": 400, column: 100}, {"trailgrep_n": 300, column: 60}]
    _, loose = screen._bounds(found, cells, False)
    assert loose["paths"] == (0.0, 168.0)           # the sum, and 5% more
    _, tight = screen._bounds(found, cells, True)
    assert tight["paths"] == (95.0, 168.0)          # the largest bucket less 5%, to the sum
    # One event can hold several values: the number of events is no upper bound.
    _, many = screen._bounds(found, [{"trailgrep_n": 1, column: 9}], False)
    assert many["paths"][1] == 10.0
