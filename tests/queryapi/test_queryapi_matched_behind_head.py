"""What the answer and the history say of a count that stopped at a `head`.

3,000 events match `_index=msgs msg=*ell*`, a filter the index cannot answer alone: the
events are checked row by row. Behind `| head 5` the run reads until it has five and
stops. Five is then how many it had found, not how many match. The answer gave it as
`matched` with `more` false, history kept it as the total, and the console printed "the
filter matched 5 events" beside the query.

`matched` is the number of events that matched, and only that. A run that stopped at a
`head` with events left unchecked has no such number: `matched` is null and `at_least`
is how many it had found. Its result is whole, so `more` of the answer stays false. The
history entry has the shape of every run without a total: `matched` null, `more` true
(more matched, or may have, than the number kept) and `at_least`.
"""

import pytest
from queryapi_testlib import body_text, data, header, make_events

ROW_CHECKED = "_index=msgs msg=*ell*"      # all 3,000 events match; checked row by row


def messages(app, count=3000, name="msgs"):
    events = make_events(count, step=1, index_tag=name)
    for number, event in enumerate(events):
        event["msg"] = "hello world %d" % number
        event["n"] = number
    app.engine.add(name, events)


def newest(api, ann):
    return data(api("GET", "/v1/query/history", principal=ann))["items"][0]


@pytest.fixture
def ann(app, user):
    messages(app)
    return user("ann", "analyst")


@pytest.mark.parametrize("stages, limit, found", [
    ("| head 5", 100, 5),
    ("| head 50", 50, 50),                   # `head N` under a limit of N: whole, not counted
    ("| limit 5", 100, 5),                   # `limit` is another word for `head`
    ("| eval x = 1 | head 5", 100, 5),
    ("| fields msg | head 5", 100, 5),
    ("| rename msg as text | head 5", 100, 5),
    ("| head 5 | stats count()", 100, 5),
    ("| head 5 | where n >= 0", 100, 5),
    ("| head 5 | sort n", 100, 5),
    ("| head 5 | dedup _type", 100, 5),
    ("| head 5 | tail 2", 100, 5),
    ("| head 5 | top msg", 100, 5),
    ("| head 5 | head 2", 100, 5),           # the first `head` is where the read stops
])
def test_history_does_not_keep_the_rows_of_a_head_as_the_events_that_matched(
        api, ann, stages, limit, found):
    """The run read 5 (or 50) of the 3,000 matching events and stopped, because `head`
    needed no more. Neither the answer nor history says that so many events matched."""
    query = "%s %s" % (ROW_CHECKED, stages)
    meta = data(api("POST", "/v1/query", {"query": query, "limit": limit}, principal=ann))["meta"]
    assert meta["matched"] is None and meta["at_least"] == found, meta
    assert meta["exact"] is False and meta["more"] is False and meta["partial"] is False
    entry = newest(api, ann)
    assert entry["query"] == query
    assert (entry["matched"], entry["more"], entry["at_least"]) == (None, True, found), (
        "3,000 events match %r; the history entry says %r" % (ROW_CHECKED, entry))


def test_the_answer_does_not_give_the_rows_of_a_head_as_all_the_events_that_match(api, ann):
    """With `more` false and a number in `matched`, the number is every matching event."""
    answer = data(api("POST", "/v1/query", {"query": ROW_CHECKED + " | head 5", "limit": 100},
                      principal=ann))
    meta = answer["meta"]
    assert len(answer["events"]) == 5 and meta["more"] is False
    assert meta["matched"] is None, (
        "3,000 events match; meta says matched=%r with more=%r, exact=%r, partial=%r"
        % (meta["matched"], meta["more"], meta["exact"], meta["partial"]))
    assert meta["at_least"] == 5


def test_a_head_above_the_limit_is_cut_by_the_limit_and_says_more(api, ann):
    """`head 500` under a limit of 50: the limit cut the result, as without a `head`.
    That answer says `more`, and its `matched` is the events found so far, as before."""
    meta = data(api("POST", "/v1/query", {"query": ROW_CHECKED + " | head 500", "limit": 50},
                    principal=ann))["meta"]
    assert meta["more"] is True and meta["exact"] is False and meta["matched"] == 50
    assert "at_least" not in meta
    entry = newest(api, ann)
    assert (entry["matched"], entry["more"], entry["at_least"]) == (None, True, 50)


def test_a_head_that_no_event_reaches_reads_to_the_end_and_is_counted(app, api, user):
    """`head 2000` over a filter that matches 1,200 events: the run read every candidate
    before `head` had its rows, so 1,200 is the number of events that match."""
    messages(app, 1200, "few")
    ann = user("ann", "analyst")
    meta = data(api("POST", "/v1/query", {"query": "_index=few msg=*ell* | head 2000",
                                          "limit": 2000}, principal=ann))["meta"]
    assert (meta["matched"], meta["more"], meta["exact"]) == (1200, False, False)
    assert "at_least" not in meta
    entry = newest(api, ann)
    assert (entry["matched"], entry["more"], entry["at_least"]) == (1200, False, None)


def test_a_head_that_took_the_last_candidate_is_counted(app, api, user):
    """1,200 events, `head 1200`: the read stopped at the last one the index had for the
    filter. Nothing was left unchecked, so 1,200 is the total."""
    messages(app, 1200, "few")
    ann = user("ann", "analyst")
    meta = data(api("POST", "/v1/query", {"query": "_index=few msg=*ell* | head 1200",
                                          "limit": 2000}, principal=ann))["meta"]
    assert (meta["matched"], meta["more"], meta["exact"]) == (1200, False, False)
    assert "at_least" not in meta
    assert newest(api, ann)["matched"] == 1200


def test_a_scan_limit_behind_a_head_is_partial_as_before(api, ann):
    """`sort n | head 5` must read everything; the scan limit stops it. That is the
    partial result it always was: `matched` holds what was read, with `more`."""
    meta = data(api("POST", "/v1/query", {"query": ROW_CHECKED + " | sort n | head 5",
                                          "max_scan": 100}, principal=ann))["meta"]
    assert meta["partial"] is True and meta["more"] is True and meta["matched"] == 100
    assert "at_least" not in meta
    entry = newest(api, ann)
    assert (entry["matched"], entry["more"], entry["at_least"]) == (None, True, 100)


# ------------------------------------------------------------------------------- controls


def test_a_filter_the_engine_answers_keeps_its_total_behind_head(api, ann):
    """The same steps with a filter the engine counts by itself: 3,000, behind `head` too."""
    for stages in ("| head 5", "| eval x = 1 | head 5", "| head 5 | stats count()"):
        meta = data(api("POST", "/v1/query", {"query": "_index=msgs " + stages, "limit": 100},
                        principal=ann))["meta"]
        assert (meta["matched"], meta["exact"], meta["more"]) == (3000, True, False), stages
        assert "at_least" not in meta
        entry = newest(api, ann)
        assert (entry["matched"], entry["more"], entry["at_least"]) == (3000, False, None)


def test_the_row_checked_filter_cut_by_the_limit_is_kept_as_at_least(api, ann):
    """No `head`: the limit cuts, the answer says `more`, and history keeps `at_least`."""
    meta = data(api("POST", "/v1/query", {"query": ROW_CHECKED, "limit": 5}, principal=ann))["meta"]
    assert meta["more"] is True and meta["exact"] is False and meta["matched"] == 5
    entry = newest(api, ann)
    assert (entry["matched"], entry["more"], entry["at_least"]) == (None, True, 5)


@pytest.mark.parametrize("stages", [
    "| sort n | head 5",                     # a sort reads every event before it cuts
    "| where n >= 0 | head 5",               # `where` may drop rows before the `head`
    "| dedup msg | head 5",
    "| tail 5",
    "| top 5 msg",
    "| rare 5 msg",
    "| stats count() by _type | head 1",
])
def test_the_row_checked_filter_read_to_its_end_is_counted(api, ann, stages):
    meta = data(api("POST", "/v1/query", {"query": "%s %s" % (ROW_CHECKED, stages),
                                          "limit": 100}, principal=ann))["meta"]
    assert meta["matched"] == 3000 and meta["more"] is False and "at_least" not in meta
    entry = newest(api, ann)
    assert (entry["matched"], entry["more"], entry["at_least"]) == (3000, False, None)


# ------------------------------------------------------------------------ jobs and exports


def test_a_job_behind_a_head_gives_no_total_either(app, api, ann):
    """A job of a query with stages runs it once and passes on what the run said."""
    from trailgrep.queryapi import service
    jobs = service.get(app).jobs
    made = data(api("POST", "/v1/query/jobs", {"query": ROW_CHECKED + " | head 5"},
                    principal=ann))
    assert jobs.wait(made["job_id"], 30)
    done = data(api("GET", "/v1/query/jobs/%s" % made["job_id"], principal=ann))
    assert done["status"] == "done" and done["total_rows"] == 5 and done["more"] is False
    meta = done["result"]["meta"]
    assert (meta["matched"], meta["at_least"], meta["more"]) == (None, 5, False)
    entry = newest(api, ann)
    assert entry["how"] == "job"                       # a job's entry keeps no count
    assert (entry["matched"], entry["more"], entry["at_least"]) == (None, None, None)

    # The control: the index counts this filter, and the job says what it counted.
    made = data(api("POST", "/v1/query/jobs", {"query": "_index=prod | head 5"}, principal=ann))
    assert jobs.wait(made["job_id"], 30)
    meta = data(api("GET", "/v1/query/jobs/%s" % made["job_id"], principal=ann))["result"]["meta"]
    assert meta["matched"] == 120 and "at_least" not in meta


def test_an_export_behind_a_head_is_whole_and_keeps_no_count(api, ann):
    response = api("POST", "/v1/query/export", {"query": ROW_CHECKED + " | head 5",
                                                "format": "jsonl"}, principal=ann)
    assert response.status == 200
    assert len([line for line in body_text(response).splitlines() if line.strip()]) == 5
    assert header(response, "X-Trailgrep-More") == "false"     # the five that were asked for
    assert header(response, "X-Trailgrep-Note") is None
    entry = newest(api, ann)
    assert entry["how"] == "export"
    assert (entry["matched"], entry["more"], entry["at_least"]) == (None, None, None)
