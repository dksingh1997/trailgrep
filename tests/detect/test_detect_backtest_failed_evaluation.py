"""A backtest says which evaluations failed: it is never a whole result with a hole.

A backtest evaluates a rule at every evaluation time of its range. One evaluation can
fail by itself: the search engine is briefly away, a search times out, the read of the
stored detections of a correlation rule fails. The backtest looked for a failure only
after the last evaluation, and the evaluator forgets a failure as soon as a later
window is evaluated. So a failure anywhere but at the end was lost: the window was not
evaluated, the report counted it as evaluated, and `alerts` was too low with `partial`
false and no warning. A failure of the last evaluation was an error of the whole
backtest, and what the rest of the range had raised was thrown away with it.

Now every evaluation that failed is kept with its window and its error, wherever in the
range it is. The report is `partial`, `alerts` is a lower bound, `evaluations_failed`
counts them, `failed_windows` lists them, a warning names them, and the day of each is
marked. The API, the command line and the MCP tool say it too. When not one evaluation
could be made, there is nothing to report and the backtest fails, as before.
"""

import os
import sys

import pytest
import yaml

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import (T0, bulk_rule, correlation_rule, engine_with, key_event,  # noqa: E402
                             read_event, spec_rule)
from test_detect_routes import Env  # noqa: E402

from trailgrep.detect import DetectionStore, Evaluator, backtest  # noqa: E402
from trailgrep.detect import backtesting  # noqa: E402
from trailgrep.detect.alerting import iso  # noqa: E402
from trailgrep.detect.backtesting import BacktestError  # noqa: E402
from trailgrep.detect.rules import validate_rule  # noqa: E402
from trailgrep.engine.contract import EngineError  # noqa: E402
from trailgrep.query import execute  # noqa: E402

STEP = 600                  # the rules below are evaluated every ten minutes
END = T0 + 3 * STEP         # three evaluation times: T0 + 600, + 1200 and + 1800
AWAY = "the search engine answered 503"
READERS = "test.read-by-key-maker"
READERS_DOC = {
    "id": READERS, "name": "Reads by a principal that made a key", "severity": "high",
    "window": "10m", "every": "10m", "dedup": "10m", "group_by": ["userIdentity.arn"],
    "query": "let makers = {{ _type=aws:cloudtrail eventName=CreateAccessKey "
             "| stats count() by userIdentity.arn | fields userIdentity.arn }};\n"
             "_type=aws:cloudtrail eventName=GetObject userIdentity.arn in $makers"}
COUNTS_DOC = {
    "id": "test.many-reads", "name": "Many reads", "severity": "medium",
    "window": "10m", "every": "10m", "dedup": "10m", "group_by": ["userIdentity.arn"],
    "query": "_type=aws:cloudtrail eventName=GetObject "
             "| stats count() as n by userIdentity.arn | where n >= 3"}


def readers_rule():
    """Run through the engine once per evaluation time: its query holds a subquery."""
    return validate_rule(dict(READERS_DOC))


def key_and_read(windows=3):
    """A key made and an object read by alice in each ten-minute window: one alert each."""
    events = []
    for number in range(windows):
        events.append(key_event(number * STEP + 60, actor="alice", _id="k%d" % number))
        events.append(read_event(number * STEP + 120, actor="alice", _id="r%d" % number))
    return events


def four_reads(windows=3):
    """Four reads by alice in each ten-minute window: one alert each of the counting rule."""
    return [read_event(number * STEP + 60 + extra, actor="alice", key="k%d" % extra,
                       _id="r%d-%d" % (number, extra))
            for number in range(windows) for extra in range(4)]


def failing(engine, ends, error=None, always=False):
    """`run` for `backtest`: a search whose range ends at one of `ends` fails, the first
    time it is made or, with `always`, every time. Every other search is answered."""
    failed = []

    def run(query, low, high, limit, after=None):
        if int(high) in ends and (always or int(high) not in failed):
            failed.append(int(high))
            raise error if error is not None else EngineError(AWAY)
        on = {} if after is None else {"after": after}
        return execute(query, engine, low, high, limit=limit, now=high, **on)

    return run, failed


def window(end, error="EngineError: " + AWAY):
    return {"window_start": iso(end - STEP), "window_end": iso(end), "error": error}


def said(report, ends, of, error="EngineError: " + AWAY):
    """The report says that the evaluations ending at `ends` failed, of `of` in all."""
    assert report["partial"] is True and report["lower_bound"] is True
    assert report["evaluations"] == of and report["evaluations_failed"] == len(ends)
    assert report["failed_windows"] == [window(end, error) for end in ends]
    note = [text for text in report["warnings"] if "failed" in text]
    assert len(note) == 1
    assert "%d of %d evaluations failed" % (len(ends), of) in note[0]
    assert all(iso(end) in note[0] for end in ends[:3]) and error in note[0]
    assert [day["day"] for day in report["days"] if day.get("partial")] == ["2026-12-20"]


def ends_of(report):
    return [detection["window_end"] for detection in report["detections"]]


# --------------------------------------------------------------------------- where it fails


def test_a_whole_backtest_says_that_no_evaluation_failed():
    report = backtest(readers_rule(), engine_with(key_and_read()), T0, END)
    assert report["mode"] == "query" and report["alerts"] == 3 and report["partial"] is False
    assert report["evaluations_failed"] == 0 and report["failed_windows"] == []
    assert report["warnings"] == [] and not any(day.get("partial") for day in report["days"])
    # No event at all, and a rule that is not evaluated: the same fields, and no failure.
    quiet = backtest(readers_rule(), engine_with([]), T0, END)
    assert quiet["evaluations"] == 3 and quiet["alerts"] == 0 and quiet["partial"] is False
    assert quiet["evaluations_failed"] == 0 and quiet["failed_windows"] == []
    listed = validate_rule({
        "id": "test.listed-address", "name": "From a listed address", "severity": "low",
        "window": "10m", "every": "10m",
        "query": 'let bad = lookuptable("bad_ips");\n'
                 "_type=aws:cloudtrail sourceIPAddress in $bad"})
    waits = backtest(listed, engine_with(key_and_read()), T0, END)
    assert waits["mode"] == "waiting"
    assert waits["evaluations_failed"] == 0 and waits["failed_windows"] == []


def test_an_evaluation_that_fails_in_the_middle_of_the_range_is_said():
    """It was: two alerts, three evaluations, `partial` false and no warning."""
    run, failed = failing(engine_with(key_and_read()), {T0 + 2 * STEP})
    report = backtest(readers_rule(), None, T0, END, run=run)
    assert failed == [T0 + 2 * STEP]
    assert report["mode"] == "query" and report["alerts"] == 2
    assert ends_of(report) == [iso(T0 + STEP), iso(T0 + 3 * STEP)]
    said(report, [T0 + 2 * STEP], of=3)


def test_the_first_evaluation_failing_is_said():
    run, _ = failing(engine_with(key_and_read()), {T0 + STEP})
    report = backtest(readers_rule(), None, T0, END, run=run)
    assert report["alerts"] == 2 and ends_of(report) == [iso(T0 + 2 * STEP), iso(T0 + 3 * STEP)]
    said(report, [T0 + STEP], of=3)


def test_the_last_evaluation_failing_is_said_and_the_others_are_kept():
    """It was an error of the whole backtest, and what the range before it had raised
    was thrown away."""
    run, _ = failing(engine_with(key_and_read()), {T0 + 3 * STEP})
    report = backtest(readers_rule(), None, T0, END, run=run)
    assert report["alerts"] == 2 and ends_of(report) == [iso(T0 + STEP), iso(T0 + 2 * STEP)]
    said(report, [T0 + 3 * STEP], of=3)


def test_the_first_and_the_last_failing_are_both_said_in_their_order():
    run, _ = failing(engine_with(key_and_read()), {T0 + STEP, T0 + 3 * STEP})
    report = backtest(readers_rule(), None, T0, END, run=run)
    assert report["alerts"] == 1 and ends_of(report) == [iso(T0 + 2 * STEP)]
    said(report, [T0 + STEP, T0 + 3 * STEP], of=3)


def test_when_no_evaluation_could_be_made_the_backtest_fails():
    run, failed = failing(engine_with(key_and_read()), {T0 + STEP, T0 + 2 * STEP, T0 + 3 * STEP},
                          always=True)
    with pytest.raises(BacktestError) as caught:
        backtest(readers_rule(), None, T0, END, run=run)
    assert "The rule could not be evaluated: EngineError: " + AWAY in str(caught.value)
    assert sorted(set(failed)) == [T0 + STEP, T0 + 2 * STEP, T0 + 3 * STEP]


def test_one_evaluation_that_fails_of_one_is_the_backtest_failing():
    run, _ = failing(engine_with(key_and_read(1)), {T0 + STEP})
    with pytest.raises(BacktestError):
        backtest(readers_rule(), None, T0, T0 + STEP, run=run)


@pytest.mark.parametrize("error, words", [
    (TimeoutError("the search did not answer in 30 seconds"),
     "TimeoutError: the search did not answer in 30 seconds"),
    (OSError("the connection was reset"), "OSError: the connection was reset"),
    (ValueError(""), "ValueError: ")])
def test_a_timeout_or_any_other_error_is_said_with_its_own_words(error, words):
    run, _ = failing(engine_with(key_and_read()), {T0 + 2 * STEP}, error=error)
    report = backtest(readers_rule(), None, T0, END, run=run)
    assert report["alerts"] == 2
    said(report, [T0 + 2 * STEP], of=3, error=words)


def test_the_failed_window_is_not_evaluated_again_and_no_other_is_left_out():
    run, failed = failing(engine_with(key_and_read(6)), {T0 + 2 * STEP, T0 + 5 * STEP})
    report = backtest(readers_rule(), None, T0, T0 + 6 * STEP, run=run)
    assert failed == [T0 + 2 * STEP, T0 + 5 * STEP]           # each tried once
    assert ends_of(report) == [iso(T0 + n * STEP) for n in (1, 3, 4, 6)]
    said(report, [T0 + 2 * STEP, T0 + 5 * STEP], of=6)


def test_many_failures_are_counted_all_and_listed_up_to_what_a_report_returns():
    ends = [T0 + n * STEP for n in range(2, 12)]              # ten of twelve
    run, _ = failing(engine_with(key_and_read(12)), set(ends))
    report = backtest(readers_rule(), None, T0, T0 + 12 * STEP, run=run, max_returned=4)
    assert report["alerts"] == 2 and report["partial"] is True
    assert report["evaluations"] == 12 and report["evaluations_failed"] == 10
    assert report["failed_windows"] == [window(end) for end in ends[:4]]
    note = [text for text in report["warnings"] if "failed" in text][0]
    assert "10 of 12 evaluations failed" in note and "and 7 more" in note
    assert iso(ends[2]) in note and iso(ends[3]) not in note


# ----------------------------------------------------------- the other ways to evaluate


def test_a_failed_evaluation_of_a_rule_the_engine_computes_window_by_window_is_said():
    """A rule that counts, whose filter matches more events than one read returns: each
    window is computed by the engine."""
    rule, engine = validate_rule(dict(COUNTS_DOC)), engine_with(four_reads())
    whole = backtest(rule, engine, T0, END, max_events=5, screen_above=None)
    assert whole["mode"] == "aggregate" and whole["alerts"] == 3 and whole["partial"] is False
    run, failed = failing(engine, {T0 + 2 * STEP})
    report = backtest(rule, None, T0, END, run=run, max_events=5, screen_above=None)
    assert failed == [T0 + 2 * STEP] and report["mode"] == "aggregate"
    assert report["alerts"] == 2
    assert report["partial"] is True and report["lower_bound"] is True
    assert report["evaluations"] == 3 and report["evaluations_failed"] == 1
    assert report["failed_windows"] == [window(T0 + 2 * STEP)]


def test_a_failed_evaluation_of_a_screened_rule_is_said():
    """The same rule, screened: its own query is run only where it can fire."""
    rule, engine = validate_rule(dict(COUNTS_DOC)), engine_with(four_reads())
    whole = backtest(rule, engine, T0, END, screen_above=5)
    assert whole["mode"] == "screened" and whole["alerts"] == 3 and whole["partial"] is False
    run, failed = failing(engine, {T0 + 2 * STEP})
    report = backtest(rule, None, T0, END, run=run, screen_above=5)
    assert failed == [T0 + 2 * STEP] and report["mode"] == "screened"
    assert report["alerts"] == 2
    assert report["partial"] is True and report["lower_bound"] is True
    assert report["evaluations"] == 3 and report["evaluations_failed"] == 1
    assert report["failed_windows"] == [window(T0 + 2 * STEP)]


class Stored(object):
    """The detection store a correlation rule reads, failing at chosen reads."""

    def __init__(self, store, fail_at, error=None):
        self._store = store
        self._fail_at = set(fail_at)
        self._error = error or OSError("the metadata store did not answer")
        self.reads = 0

    def list_detections(self, **options):
        self.reads += 1
        if self.reads in self._fail_at:
            raise self._error
        return self._store.list_detections(**options)


def stored_detections():
    """A key made and then three objects read by alice: what the two member rules of the
    correlation rule raised, in a detection store."""
    store = DetectionStore()
    events = [key_event(60, _id="k")] + [read_event(600 + n, key="k%d" % n, _id="r%d" % n)
                                         for n in range(3)]
    live = Evaluator([spec_rule(), bulk_rule()], store, None)
    for event in events:
        live.observe(event)
    for offset in range(0, 1800, 60):
        live.tick(T0 + offset)
    return store


def test_a_correlation_rule_whose_read_of_the_stored_detections_fails_once_is_said():
    store = stored_detections()
    whole = backtest(correlation_rule(), None, T0, T0 + 3600, store=store)
    assert whole["mode"] == "correlation" and whole["alerts"] == 1
    assert whole["partial"] is False
    evaluations = whole["evaluations"]
    assert evaluations > 3
    report = backtest(correlation_rule(), None, T0, T0 + 3600, store=Stored(store, [2]))
    assert report["mode"] == "correlation" and report["evaluations"] == evaluations
    assert report["partial"] is True and report["lower_bound"] is True
    assert report["evaluations_failed"] == 1 and whole["evaluations_failed"] == 0
    failed = report["failed_windows"][0]
    assert failed["error"] == "OSError: the metadata store did not answer"
    assert failed["window_end"] > failed["window_start"]
    assert "1 of %d evaluations failed" % evaluations in report["warnings"][-1]


def test_a_correlation_rule_that_can_never_read_its_detections_fails():
    store = Stored(stored_detections(), range(1, 1000))
    with pytest.raises(BacktestError) as caught:
        backtest(correlation_rule(), None, T0, T0 + 3600, store=store)
    assert "could not be evaluated: OSError: the metadata store did not answer" in str(caught.value)


def test_a_window_that_fails_while_it_is_computed_in_memory_is_said(monkeypatch):
    """Most rules are evaluated in memory, from one read of their events (`replay`).
    A window of those can fail as well: here its stages do, once."""
    real, failed = backtesting.run_stages, []

    def stages(events, wanted, lookups, moment):
        if moment == T0 + 2 * STEP and not failed:
            failed.append(moment)
            raise ValueError("a value of this window cannot be compared")
        return real(events, wanted, lookups, moment)

    monkeypatch.setattr(backtesting, "run_stages", stages)
    report = backtest(validate_rule(dict(COUNTS_DOC)), engine_with(four_reads()), T0, END)
    assert failed == [T0 + 2 * STEP] and report["mode"] == "replay"
    assert report["alerts"] == 2 and ends_of(report) == [iso(T0 + STEP), iso(T0 + 3 * STEP)]
    said(report, [T0 + 2 * STEP], of=3,
         error="ValueError: a value of this window cannot be compared")


@pytest.mark.parametrize("number", [1, 2, 3])
def test_what_the_other_windows_raise_is_deduplicated_as_ever(number):
    """With a dedup period of an hour the three windows are one alert and two repeats.
    Whichever fails, the others are one alert and one repeat: never more alerts than
    the whole range has, which is what a lower bound says."""
    rule = validate_rule(dict(READERS_DOC, dedup="1h"))
    whole = backtest(rule, engine_with(key_and_read()), T0, END)
    assert (whole["alerts"], whole["suppressed"]) == (1, 2)
    run, _ = failing(engine_with(key_and_read()), {T0 + number * STEP})
    report = backtest(rule, None, T0, END, run=run)
    assert (report["alerts"], report["suppressed"]) == (1, 1)
    said(report, [T0 + number * STEP], of=3)


def test_a_read_past_the_first_one_that_fails_is_counted_as_a_window_not_read_whole():
    """One step later than a failed evaluation: the first read of a window came back,
    and the read that goes on from it fails. The window is evaluated on what was read
    and counted among those that could not read every matching event. It is said,
    under its own name."""
    engine = engine_with(key_and_read() + [read_event(STEP + 130, actor="alice", _id="more")])

    def run(query, low, high, limit, after=None):
        if after is not None:
            raise EngineError(AWAY)
        return execute(query, engine, low, high, limit=min(limit, 1), now=high)

    report = backtest(readers_rule(), None, T0, END, run=run)
    assert report["alerts"] == 3 and report["partial"] is True and report["lower_bound"] is True
    assert report["evaluations_failed"] == 0 and report["failed_windows"] == []
    assert any("1 of 3 evaluations could not read every matching event" in text
               for text in report["warnings"])


# --------------------------------------------------------------------------- through the API


def away_once(app, end):
    """The app's search fails once: for the first search whose range ends at `end`."""
    real, failed = app.query, []

    def query(request, text, start=None, end_=None, *rest, **options):
        if end_ == end and not failed:
            failed.append(end_)
            raise EngineError(AWAY)
        return real(request, text, start, end_, *rest, **options)

    app.query = query
    return failed


@pytest.fixture
def env(tmp_path):
    env = Env(tmp_path)
    env.ok("POST", "/v1/rules", dict(READERS_DOC, sinks=[]), status=201)
    env.app.engine.create_index("main")
    env.app.engine.add("main", key_and_read())
    return env


def test_the_backtest_route_says_which_evaluation_failed(env):
    failed = away_once(env.app, T0 + 2 * STEP)
    found = env.ok("POST", "/v1/rules/%s/backtest" % READERS, {"start": iso(T0), "end": iso(END)})
    assert failed == [T0 + 2 * STEP]
    assert found["would_raise"] == 2 and found["partial"] is True and found["lower_bound"] is True
    assert found["evaluations"] == 3 and found["evaluations_failed"] == 1
    assert found["failed_windows"] == [window(T0 + 2 * STEP)]
    assert any("1 of 3 evaluations failed" in note and iso(T0 + 2 * STEP) in note
               for note in found["notes"])
    assert [day["partial"] for day in found["by_day"]] == [True]


def test_the_check_of_many_rules_says_it_on_the_rule_and_in_its_summary(env):
    away_once(env.app, T0 + 2 * STEP)
    found = env.ok("POST", "/v1/rules/backtest",
                   {"start": iso(T0), "end": iso(END), "rule_ids": [READERS]})
    assert found["state"] == "done"
    row = found["rules"][0]
    assert row["rule_id"] == READERS and not row["error"]
    assert row["would_raise"] == 2 and row["partial"] is True and row["lower_bound"] is True
    assert any("1 of 3 evaluations failed" in note for note in row["notes"])
    assert found["summary"]["rules_partial"] == 1 and found["summary"]["partial"] is True


def test_the_services_own_search_failing_once_is_said(env):
    """The search of the detection service itself: the one a check uses that a refresh
    of a threat-intelligence feed starts."""
    real, failed = env.service._system_run, []

    def search(query, engine, start, end, limit, **options):
        if end == T0 + 2 * STEP and not failed:
            failed.append(end)
            raise EngineError(AWAY)
        return real(query, engine, start, end, limit, **options)

    env.service._system_run = search
    rule, _ = env.service.rulebook.get(READERS)
    report = env.service.backtest(rule, T0, END)
    assert failed == [T0 + 2 * STEP] and report["alerts"] == 2
    said(report, [T0 + 2 * STEP], of=3)


# ----------------------------------------------------------- the MCP tool and the command line


def test_the_mcp_tool_says_it_in_the_text_an_agent_reads():
    from trailgrep.mcp.server import McpServer
    from trailgrep.mcp.testing import Client, make_app, system_request
    app = make_app({"main": key_and_read()})
    failed = away_once(app, T0 + 2 * STEP)
    out, refused = Client(McpServer(app), system_request()).call(
        "backtest_rule", {"yaml": yaml.safe_dump(READERS_DOC, sort_keys=False),
                          "start": iso(T0), "end": iso(END)})
    assert not refused, out
    assert failed == [T0 + 2 * STEP]
    assert out["method"] == "query" and out["evaluations"] == 3 and out["alerts"] == 2
    assert any("1 of 3 evaluations failed" in text and iso(T0 + 2 * STEP) in text
               and AWAY in text for text in out.get("warnings") or [])


def test_the_command_line_says_it_in_a_note(tmp_path):
    there = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "cli")
    if there not in sys.path:
        sys.path.append(there)
    from cli_testlib import Cli
    cli, failed = Cli(tmp_path), []
    cli.engine.add("main", key_and_read())
    cli.prepare.append(lambda app: failed.append(away_once(app, T0 + 2 * STEP)))
    path = cli.write("rules/readers.yml", yaml.safe_dump(READERS_DOC, sort_keys=False))
    result = cli.ok("rules", "backtest", path, "--start", iso(T0), "--end", iso(END))
    assert [T0 + 2 * STEP] in failed
    # The first line says that the number is a lower bound, and the note is said once.
    assert "It would have raised at least 2 alerts" in result.out
    notes = [line for line in result.err.splitlines() if "evaluations failed" in line]
    assert len(notes) == 1 and notes[0].startswith("note: 1 of 3 evaluations failed")
    assert iso(T0 + 2 * STEP) in notes[0] and AWAY in notes[0]
    # As JSON it is the answer of the API. (Each command starts its own server here,
    # so the search fails once for this one as well.)
    shown = cli.ok("rules", "backtest", path, "--start", iso(T0), "--end", iso(END),
                   "--json").json()
    assert shown["would_raise"] == 2 and shown["partial"] is True
    assert shown["evaluations_failed"] == 1
    assert shown["failed_windows"] == [window(T0 + 2 * STEP)]
