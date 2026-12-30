"""An aggregate made from part of the events is never handed over as the answer.

`max_rows` and `limit` count rows of the result: a `stats`, a `timechart` or a `sort`
runs over every event that matches, and then the first rows are returned. A search that
stops early is a different thing. The server marks that result `partial`, and a count of
3 for 120 matching events is not the count, however few rows were asked for. The query
helpers of the SDK raise `ApiError` with the code `incomplete_result` for such a result
before a row of it is returned, and `allow_partial=True` is the one way to get the rows.
That holds for `client.query`, `client.query_iter`, `client.query.histogram` and
`client.query.export`.

The tests go through the real app (`LocalTransport`) on the fake engine. The last ones
script what a server says, for the answers the app does not give by itself.
"""

import pytest
from sdk_testlib import SECRET_KEY, Clock, FakeTransport, stamp

from trailgrep.engine.fake import FakeEngine
from trailgrep.sdk import ApiError, Client, LocalTransport
from trailgrep.server import App

MATCHING = 120          # events that match every query below
TEAMS = "abc"           # the groups of the `by team` queries, a third of the events each
SCAN_LIMIT = 3          # where the searches that stop early stop
RANGE = "-3h"           # holds every event
FAST = 0.01             # seconds between two looks at a job

# `wh*:alice` is checked row by row, so a scan limit stops it. `who=alice` is counted
# by the engine, which a scan limit does not touch.
COUNT = "wh*:alice | stats count() as n"
BY_TEAM = "wh*:alice | stats count() as n by team"
CHART = "wh*:alice | timechart span=10m count()"
TOP = "wh*:alice | sort -n | head 2"
SEVERAL = "wh*:alice | eval one=1 | stats count() as n, dc(team) as teams, max(n) as top"
EVENTS = "wh*:alice"
STAGED = [COUNT, BY_TEAM, CHART, TOP, SEVERAL]      # each needs every event that matches
BY_ENGINE = "who=alice | stats count() as n"

A_THIRD = MATCHING // len(TEAMS)
GROUPS = [{"team": team, "n": A_THIRD} for team in TEAMS]
STOPPED = "the scan limit is %d" % SCAN_LIMIT


def make_app(tmp_path, **config):
    engine = FakeEngine()
    engine.add("main", [{"_time": stamp(10 + 10 * number), "_type": "custom:json",
                         "who": "alice", "team": TEAMS[number % len(TEAMS)], "n": number}
                        for number in range(MATCHING)])
    return App(dict({"data_dir": str(tmp_path / "data")}, **config), engine=engine,
               env={"TRAILGREP_SECRET_KEY": SECRET_KEY}, clock=Clock(), log=lambda *_, **__: None,
               auth_overrides={"password_iterations": 1000})


@pytest.fixture
def whole(tmp_path):
    """A client of a server that reads every event."""
    app = make_app(tmp_path)
    yield Client(transport=LocalTransport(app))
    app.close()


@pytest.fixture
def short(tmp_path):
    """A client of a server whose searches stop after SCAN_LIMIT events."""
    app = make_app(tmp_path, query_max_scan=SCAN_LIMIT)
    yield Client(transport=LocalTransport(app))
    app.close()


def job(client, text, **options):
    return client.query_iter(text, start=RANGE, poll=FAST, index="main", **options)


def taken(rows):
    """The rows an iterator handed over and the error that ended it, or None."""
    got = []
    try:
        for row in rows:
            got.append(row)
    except ApiError as error:
        return got, error
    return got, None


def is_incomplete(error):
    """The error of a result that is not the whole answer, with what stopped the search."""
    return (error is not None and (error.status, error.code) == (0, "incomplete_result")
            and STOPPED in error.message)


def said_partial(found):
    """What the server said in the metadata, as `Rows` and `JobRows` keep it."""
    return bool(found.meta.get("partial"))


# -- the reported shape ----------------------------------------------------------------


def test_a_count_of_120_events_with_max_rows_1_is_120_or_an_error_and_never_3(whole, short):
    # A server that stops after three events: the count it has is 3.
    rows = job(short, COUNT, max_rows=1)
    got, error = taken(rows)
    assert is_incomplete(error)
    assert got == []                                   # the 3 is not handed over
    assert error.details["partial"] is True and "allow_partial=True" in error.message
    assert error.details["job_id"] == rows.job_id and error.details["rows"] == 1
    assert any(STOPPED in note for note in error.details["notes"])
    assert rows.partial is True and rows.more is True and rows.meta["partial"] is True

    # The same question to a server that reads every event.
    rows = job(whole, COUNT, max_rows=1)
    assert list(rows) == [{"n": MATCHING}]
    assert rows.more is False and rows.partial is False


def test_a_scan_limit_the_request_names_is_no_different(whole):
    got, error = taken(job(whole, COUNT, max_rows=1, max_scan=SCAN_LIMIT))
    assert is_incomplete(error) and got == []
    with pytest.raises(ApiError) as caught:
        whole.query(COUNT, start=RANGE, index="main", max_scan=SCAN_LIMIT)
    assert is_incomplete(caught.value)


# -- the job path: every shape, every row count ------------------------------------------


@pytest.mark.parametrize("max_rows", [1, 2, 3, 4, None])
@pytest.mark.parametrize("text", STAGED)
def test_rows_made_from_part_of_the_events_raise_whatever_max_rows_is(short, text, max_rows):
    """One row, two, as many as the result has, one more, or no number at all."""
    rows = job(short, text, max_rows=max_rows)
    _, error = taken(rows)
    assert is_incomplete(error)
    assert rows.more is True and said_partial(rows)


@pytest.mark.parametrize("text", STAGED)
def test_the_error_comes_before_the_first_row(short, text):
    """Code that takes one row and leaves must not leave with a wrong number."""
    with pytest.raises(ApiError) as caught:
        next(iter(job(short, text, max_rows=1)))
    assert is_incomplete(caught.value) and caught.value.details["yielded"] == 0


def test_the_newest_events_of_a_filter_are_right_until_the_search_stops(short):
    """A filter alone needs no more events than it returns: the newest two are the same
    two whether the search could have gone on or not. One more than it could read is
    not there to return."""
    for max_rows in (1, 2, SCAN_LIMIT):
        rows = job(short, EVENTS, max_rows=max_rows)
        assert [event["n"] for event in rows] == list(range(max_rows))
        assert rows.more is True and not said_partial(rows)
    for max_rows in (SCAN_LIMIT + 1, None):
        rows = job(short, EVENTS, max_rows=max_rows)
        _, error = taken(rows)
        assert is_incomplete(error) and said_partial(rows)
    two = short.query(EVENTS, start=RANGE, index="main", limit=2)
    assert [event["n"] for event in two] == [0, 1] and two.more is True and not said_partial(two)
    with pytest.raises(ApiError) as caught:
        short.query(EVENTS, start=RANGE, index="main")
    assert is_incomplete(caught.value) and caught.value.details["rows"] == SCAN_LIMIT


@pytest.mark.parametrize("page_size", [1, 2, 1000])
def test_paging_through_a_job_changes_nothing(whole, short, page_size):
    assert list(job(whole, BY_TEAM, page_size=page_size)) == GROUPS
    events = job(whole, EVENTS, page_size=page_size * 7)
    assert [event["n"] for event in events] == list(range(MATCHING)) and events.more is False
    got, error = taken(job(short, BY_TEAM, page_size=page_size))
    assert is_incomplete(error) and got == []


# -- what `max_rows` and `limit` do cut: rows, after the stages ---------------------------


@pytest.mark.parametrize("max_rows, held, more", [(1, 1, True), (2, 2, True), (3, 3, False),
                                                  (4, 3, False), (None, 3, False)])
def test_max_rows_takes_the_first_groups_of_a_count_over_every_event(whole, max_rows, held, more):
    rows = job(whole, BY_TEAM, max_rows=max_rows)
    assert list(rows) == GROUPS[:held]                 # each group counted in full
    assert rows.more is more and not said_partial(rows)


def test_max_rows_never_shortens_what_a_stage_is_computed_over(whole):
    chart = job(whole, CHART, max_rows=1)
    assert [row["count"] for row in chart] == [MATCHING // 2]
    assert chart.more is True and not said_partial(chart)
    assert [row["n"] for row in job(whole, TOP, max_rows=1)] == [MATCHING - 1]
    assert list(job(whole, SEVERAL, max_rows=1)) == [
        {"n": MATCHING, "teams": len(TEAMS), "top": MATCHING - 1}]
    two = job(whole, EVENTS, max_rows=2)
    assert [event["n"] for event in two] == [0, 1] and two.more is True
    assert not said_partial(two)


def test_a_count_the_engine_makes_is_whole_whatever_the_scan_limit_is(short):
    """The rule follows what the server says about the result, not the limits it has."""
    rows = job(short, BY_ENGINE, max_rows=1)
    assert list(rows) == [{"n": MATCHING}] and rows.more is False and not said_partial(rows)
    assert short.query(BY_ENGINE, start=RANGE, index="main") == [{"n": MATCHING}]


# -- asking for the partial rows ---------------------------------------------------------


@pytest.mark.parametrize("max_rows", [1, None])
def test_allow_partial_yields_the_rows_and_says_what_they_are(short, max_rows):
    rows = job(short, COUNT, max_rows=max_rows, allow_partial=True)
    assert rows.partial is None and rows.more is None    # not known before the last row
    assert list(rows) == [{"n": SCAN_LIMIT}]
    assert rows.partial is True and rows.more is True
    assert any(STOPPED in note for note in rows.notes)


def test_allow_partial_raises_for_no_cut_at_all(short, whole):
    groups = job(short, BY_TEAM, page_size=1, allow_partial=True)
    assert list(groups) == [{"team": team, "n": 1} for team in TEAMS]
    assert groups.partial is True
    events = job(short, EVENTS, allow_partial=True)
    assert [event["n"] for event in events] == [0, 1, 2] and events.partial is True
    # Nothing is partial here; the flag changes nothing but what `partial` says.
    rows = job(whole, COUNT, allow_partial=True)
    assert list(rows) == [{"n": MATCHING}] and rows.partial is False and rows.more is False


# -- the synchronous path ------------------------------------------------------------------


@pytest.mark.parametrize("limit", [1, 2, 100])
@pytest.mark.parametrize("text", STAGED)
def test_query_raises_for_a_result_made_from_part_of_the_events(short, text, limit):
    with pytest.raises(ApiError) as caught:
        short.query(text, start=RANGE, index="main", limit=limit)
    assert is_incomplete(caught.value)
    assert caught.value.details["partial"] is True and "job_id" not in caught.value.details


def test_query_returns_the_partial_result_when_asked_to(short):
    found = short.query(COUNT, start=RANGE, index="main", allow_partial=True)
    assert found == [{"n": SCAN_LIMIT}]
    assert found.partial is True and found.more is True
    assert any(STOPPED in note for note in found.notes)


def test_query_returns_whole_results_and_plain_cuts_as_before(whole):
    count = whole.query(COUNT, start=RANGE, index="main", limit=1)
    assert count == [{"n": MATCHING}] and count.more is False and not said_partial(count)
    # A table is returned whole: `limit` is a number of events.
    groups = whole.query(BY_TEAM, start=RANGE, index="main", limit=1)
    assert groups == GROUPS and not said_partial(groups)
    # Five of the events, each one as it is, and `more` says the rest exist: no error.
    events = whole.query(EVENTS, start=RANGE, index="main", limit=5)
    assert [event["n"] for event in events] == [0, 1, 2, 3, 4]
    assert events.more is True and not said_partial(events)


def test_run_returns_what_the_api_sends_and_checks_nothing(short):
    raw = short.query.run(COUNT, start=RANGE, index="main")
    assert raw["rows"] == [[SCAN_LIMIT]]
    assert raw["meta"]["partial"] is True and raw["meta"]["more"] is True


# -- the histogram ---------------------------------------------------------------------------


def test_histogram_raises_for_counts_that_are_short(short, whole):
    with pytest.raises(ApiError) as caught:
        short.query.histogram(EVENTS, start=RANGE, index="main")
    assert is_incomplete(caught.value) and caught.value.message.startswith("The histogram ")
    floor = short.query.histogram(EVENTS, start=RANGE, index="main", allow_partial=True)
    assert floor["total"] == SCAN_LIMIT and floor["more"] is True and floor["exact"] is False
    # Counted in full: by the server that reads everything, and by the engine.
    assert whole.query.histogram(EVENTS, start=RANGE, index="main")["total"] == MATCHING
    counted = short.query.histogram("who=alice", start=RANGE, index="main")
    assert counted["total"] == MATCHING and counted["more"] is False


# -- the export ------------------------------------------------------------------------------

BUILT_FROM_PART = "so the table is built from part of them"


def export(client, text, **options):
    return client.query.export(text, start=RANGE, index="main", **options)


@pytest.mark.parametrize("limit", [None, 1])
@pytest.mark.parametrize("text", [COUNT, BY_TEAM, CHART, SEVERAL])
def test_export_raises_for_a_table_built_from_part_of_the_events(short, text, limit):
    with pytest.raises(ApiError) as caught:
        export(short, text, limit=limit)
    error = caught.value
    assert (error.status, error.code) == (0, "incomplete_result")
    assert error.message.startswith("The exported file was made from part of the events")
    assert error.details["partial"] is True and error.details["notes"]
    assert "rows" not in error.details and error.details["bytes"] > 0


def test_export_returns_the_partial_file_when_asked_to(short):
    found = export(short, COUNT, allow_partial=True)
    assert bytes(found) == b"n\r\n%d\r\n" % SCAN_LIMIT
    assert found.partial is True and found.more is True and BUILT_FROM_PART in found.note
    with pytest.raises(ApiError) as caught:
        export(short, COUNT)
    assert BUILT_FROM_PART in caught.value.message


def test_export_of_the_whole_answer_or_of_its_first_rows_is_returned_as_before(whole, short):
    count = export(whole, COUNT)
    assert bytes(count) == b"n\r\n%d\r\n" % MATCHING and count.more is False
    first = export(whole, BY_TEAM, limit=1)                # one group, counted in full
    assert bytes(first) == b"team,n\r\na,%d\r\n" % A_THIRD and first.more is True
    events = export(whole, EVENTS, format="jsonl")
    assert events.count(b"\n") == MATCHING and events.more is False
    assert bytes(export(short, BY_ENGINE)) == b"n\r\n%d\r\n" % MATCHING
    # The newest two events are the newest two, wherever the search would have stopped.
    two = export(short, EVENTS, format="jsonl", limit=2)
    assert two.count(b"\n") == 2 and two.more is True
    # None of the four says its rows are made from part of the events.
    assert not any(getattr(found, "partial", False) for found in (count, first, events, two))


def test_export_of_events_the_search_did_not_all_read_raises(short):
    with pytest.raises(ApiError) as caught:
        export(short, EVENTS, format="jsonl")
    assert caught.value.code == "incomplete_result" and caught.value.details["partial"] is True
    part = export(short, EVENTS, format="jsonl", allow_partial=True)
    assert part.count(b"\n") == SCAN_LIMIT and part.partial is True and part.more is True
    with pytest.raises(ApiError) as caught:
        export(short, TOP, format="jsonl")                 # not the two that belong on top
    assert caught.value.code == "incomplete_result"


def test_the_server_says_partial_in_a_header_of_the_export(short, whole):
    body = {"query": COUNT, "start": RANGE, "index": ["main"]}
    _, headers, data = short.exchange("POST", "/v1/query/export", None, body)
    assert headers.get("x-trailgrep-partial") == "true"
    assert headers.get("x-trailgrep-more") == "true" and data == b"n\r\n%d\r\n" % SCAN_LIMIT
    _, headers, _ = whole.exchange("POST", "/v1/query/export", None, body)
    assert headers.get("x-trailgrep-partial") is None
    assert headers.get("x-trailgrep-more") == "false"


# -- what a server says, scripted -------------------------------------------------------------

NOTE = "Read the newest 3 of the 120 events (the scan limit is 3)."


def scripted(*answers):
    transport = FakeTransport(*answers)
    return Client(transport=transport, api_key=None, env={}, sleep=lambda seconds: None), transport


def table_page(status, rows, total, **meta):
    return (200, {"job_id": "job_1", "status": status, "total_rows": total, "more": True,
                  "result": {"columns": ["n"], "rows": rows, "events": None, "meta": meta}})


def test_a_done_job_that_says_partial_raises_and_is_not_cancelled():
    client, transport = scripted(
        (202, {"job_id": "job_1"}),
        table_page("done", [[3]], 1, partial=True, more=True, notes=[NOTE]))
    rows = client.query_iter("team=a | stats count() as n", max_rows=1)
    got, error = taken(rows)
    assert got == [] and error.code == "incomplete_result" and NOTE in error.message
    assert error.details == {"job_id": "job_1", "yielded": 0, "rows": 1, "notes": [NOTE],
                             "partial": True}
    assert rows.partial is True and rows.more is True and rows.notes == [NOTE]
    assert transport.last["method"] == "GET"            # the job is done: nothing to cancel


def test_a_running_job_that_says_partial_raises_and_is_cancelled():
    client, transport = scripted(
        (202, {"job_id": "job_1"}),
        table_page("running", [[3]], None, partial=True, more=True, notes=[NOTE]), (200, {}))
    got, error = taken(client.query_iter("team=a | stats count() as n", max_rows=1))
    assert got == [] and error.code == "incomplete_result" and error.details["rows"] == 1
    assert (transport.last["method"], transport.last["path"]) == ("DELETE", "/v1/query/jobs/job_1")


def test_partial_said_on_a_later_page_stops_the_rows_there():
    client, _ = scripted(
        (202, {"job_id": "job_1"}),
        table_page("running", [[1], [2]], None),
        table_page("done", [[3]], 3, partial=True, more=True, notes=[NOTE]))
    got, error = taken(client.query_iter("team=a | fields n", page_size=2))
    assert got == [{"n": 1}, {"n": 2}]
    assert error.code == "incomplete_result"
    assert (error.details["yielded"], error.details["rows"]) == (2, 3)

    client, _ = scripted(
        (202, {"job_id": "job_1"}),
        table_page("running", [[1], [2]], None, partial=True),
        table_page("done", [[3]], 3))
    rows = client.query_iter("team=a | fields n", page_size=2, allow_partial=True)
    assert list(rows) == [{"n": 1}, {"n": 2}, {"n": 3}]
    assert rows.partial is True and rows.more is True    # an earlier page said so


def test_more_without_partial_is_still_the_cut_max_rows_asks_for():
    client, _ = scripted(
        (202, {"job_id": "job_1"}), table_page("done", [[40]], 1, more=True, partial=False))
    rows = client.query_iter("team=a | stats count() as n by who", max_rows=1)
    assert list(rows) == [{"n": 40}] and rows.more is True and not said_partial(rows)


def test_query_and_histogram_follow_what_a_scripted_server_says():
    client, _ = scripted((200, {"columns": ["n"], "rows": [[3]],
                                "meta": {"partial": True, "more": True, "notes": [NOTE]}}))
    with pytest.raises(ApiError) as caught:
        client.query("team=a | stats count() as n")
    assert caught.value.details == {"rows": 1, "notes": [NOTE], "partial": True}
    assert caught.value.message == (
        "The result of the query was made from part of the events that match, not from "
        "all of them, so it is not the answer to the query. " + NOTE + " Narrow the time "
        "range or the filter, or pass `allow_partial=True` to take it as it is.")

    client, _ = scripted((200, {"columns": ["n"], "rows": [[3]], "meta": {"more": True}}))
    assert client.query("team=a | stats count() as n by who").more is True

    client, _ = scripted((200, {"buckets": [{"t": "2026-12-24T09:55:00Z", "count": 3}],
                                "more": True, "meta": {"notes": NOTE}}))
    with pytest.raises(ApiError) as caught:
        client.query.histogram("team=a")
    assert caught.value.code == "incomplete_result" and NOTE in caught.value.message
    assert caught.value.details["rows"] == 1
