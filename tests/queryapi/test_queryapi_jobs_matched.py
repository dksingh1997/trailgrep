"""How many events a query job says match.

A job over a filter reads its time range in slices, newest first, and stops when it
holds `max_rows` events. `result.meta.matched` was the sum of what the slices it had
read reported: a job that kept the newest 50 of 120 events said `matched: 53` with
`exact: true`, where the same query run at once (`POST /v1/query`) says 120. The page
that shows the result printed "the newest 50 of 53 events".

What holds: `matched` is what matches in the whole range whenever `exact` is true. A
job that stops before the start of its range (it is full, or the memory for rows is)
counts what is left once, without reading it. When that count is no count, `exact` is
false.

The engine is the fake one: 120 events, one a minute, in the two hours asked for.
"""

import pytest
from queryapi_testlib import data
from test_queryapi_jobs import TWO_HOURS, jobs, read, start  # noqa: F401 - fixtures

from trailgrep.engine import EngineError

#: Every tenth event of the 120.
ERRORS = {"query": "_index=prod status=500", "start": "-2h", "end": "now"}


def at_once(api, body):
    """The same query through `POST /v1/query`."""
    response = api("POST", "/v1/query", body)
    assert response.status == 200, data(response)
    return data(response)


def as_job(api, manager, body):
    """The job, done, with all its rows."""
    job, _ = start(api, body)
    assert manager.wait(job["job_id"], 10)
    done = read(api, job["job_id"], "?limit=10000")
    assert done["status"] == "done", done
    return done


def counts(meta):
    return {"matched": meta["matched"], "exact": meta["exact"], "more": meta["more"]}


class Recorder(object):
    """Stands in for `app.query` and passes every call on. `counted` is the calls that
    asked for a count and no event (`limit` 0). `change(result)` is applied to what
    such a call returns."""

    def __init__(self, app, monkeypatch, change=None):
        self.real = app.query
        self.change = change
        self.calls = []
        self.counted = []
        monkeypatch.setattr(app, "query", self)

    def __call__(self, request, text, start=None, end=None, limit=100, max_scan=None,
                 source="api"):
        self.calls.append((start, end, limit))
        result = self.real(request, text, start, end, limit=limit, max_scan=max_scan,
                           source=source)
        if limit == 0:
            self.counted.append((start, end))
            if self.change is not None:
                self.change(result)
        return result


# ------------------------------------------------------------------------ the report


def test_a_job_that_filled_up_counts_every_event_that_matches(api, jobs):  # noqa: F811
    """The reported shape: 120 match, the job keeps the newest 50."""
    control = at_once(api, dict(TWO_HOURS, limit=50))
    assert len(control["events"]) == 50
    assert counts(control["meta"]) == {"matched": 120, "exact": True, "more": True}

    done = as_job(api, jobs, dict(TWO_HOURS, limit=50))
    assert done["total_rows"] == 50 and done["more"] is True
    assert len(done["result"]["events"]) == 50
    assert counts(done["result"]["meta"]) == {"matched": 120, "exact": True, "more": True}
    assert any("Only the first 50 events are kept" in note
               for note in done["result"]["meta"]["notes"])


# ------------------------------------------------------------- every place it can stop


@pytest.mark.parametrize("limit", [1, 7, 8, 9, 50, 52, 53, 54, 60, 112, 113, 119, 120, 121,
                                   5000])
def test_a_job_counts_what_the_same_query_run_at_once_counts(api, jobs, limit):  # noqa: F811
    """Full in the middle of a slice, full at the end of one (52, 53), full in the
    last slice (113, 119), and not full at all."""
    body = dict(TWO_HOURS, limit=limit)
    control = at_once(api, body)
    done = as_job(api, jobs, body)
    assert counts(done["result"]["meta"]) == counts(control["meta"])
    assert done["result"]["meta"]["matched"] == 120
    assert done["total_rows"] == len(control["events"]) == min(limit, 120)
    assert done["more"] is (limit < 120)
    assert [event["_id"] for event in done["result"]["events"]] \
        == [event["_id"] for event in control["events"]], "the same events, newest first"


@pytest.mark.parametrize("limit", [1, 3, 11, 12, 13, 100])
def test_a_job_over_a_filter_that_matches_a_part_counts_that_part(api, jobs, limit):  # noqa: F811
    body = dict(ERRORS, limit=limit)
    control = at_once(api, body)
    assert control["meta"]["matched"] == 12
    done = as_job(api, jobs, body)
    assert counts(done["result"]["meta"]) == counts(control["meta"])
    assert done["total_rows"] == min(limit, 12) and done["more"] is (limit < 12)


@pytest.mark.parametrize("body", [
    {"query": "_index=prod", "start": "-1h", "end": "now", "limit": 10},
    {"query": "_index=prod", "start": "-2h", "end": "-1h", "limit": 10},
    {"query": "_index=prod", "start": "-90m", "end": "-10m", "limit": 79},
])
def test_a_job_over_a_part_of_the_events_counts_that_part(api, jobs, body):  # noqa: F811
    control = at_once(api, body)
    done = as_job(api, jobs, body)
    assert counts(done["result"]["meta"]) == counts(control["meta"])
    assert done["result"]["meta"]["matched"] in (60, 80) and done["more"] is True


def test_a_job_that_matches_nothing_says_so(api, jobs):  # noqa: F811
    body = {"query": "_index=prod eventName=NoSuchCall", "start": "-2h", "end": "now",
            "limit": 5}
    done = as_job(api, jobs, body)
    assert done["total_rows"] == 0 and done["more"] is False
    assert counts(done["result"]["meta"]) == {"matched": 0, "exact": True, "more": False}
    assert counts(done["result"]["meta"]) == counts(at_once(api, body)["meta"])


def test_the_count_is_on_every_page_of_the_rows(api, jobs):  # noqa: F811
    job, _ = start(api, dict(TWO_HOURS, limit=50))
    assert jobs.wait(job["job_id"], 10)
    for page in ("", "?offset=40&limit=5", "?offset=49&limit=1", "?offset=500"):
        meta = read(api, job["job_id"], page)["result"]["meta"]
        assert counts(meta) == {"matched": 120, "exact": True, "more": True}, page


def test_a_job_made_without_the_api_counts_the_same(app, jobs):  # noqa: F811
    """As a part of the server makes one: straight from the manager."""
    from trailgrep.auth import Principal
    principal = Principal.system()
    now = int(app.now())
    made = jobs.create(principal, "_index=prod", now - 7200, now, limit=50)
    assert jobs.wait(made["job_id"], 10)
    done = jobs.get(principal, made["job_id"], 0, 1000)
    assert done["status"] == "done" and done["total_rows"] == 50
    assert counts(done["result"]["meta"]) == {"matched": 120, "exact": True, "more": True}


# -------------------------------------------------------------------- how it is counted


def test_what_is_left_is_counted_once_and_not_read(api, app, jobs, monkeypatch):  # noqa: F811
    seen = Recorder(app, monkeypatch)
    done = as_job(api, jobs, dict(TWO_HOURS, limit=50))
    assert done["result"]["meta"]["matched"] == 120
    assert len(seen.counted) == 1, "one count, of the part of the range that was not read"
    started, ended = seen.counted[0]
    slices = [(lower, upper) for lower, upper, limit in seen.calls if limit]
    assert ended == slices[-1][0], "up to the slice the job stopped in"
    assert started == min(lower for lower, _ in slices) - 450 * (16 - len(slices))
    assert len(slices) == 7, "the slices after the one that filled the job were not read"


def test_a_job_that_read_its_whole_range_counts_nothing_more(
        api, app, jobs, monkeypatch):  # noqa: F811
    seen = Recorder(app, monkeypatch)
    for limit in (119, 120, 5000):
        done = as_job(api, jobs, dict(TWO_HOURS, limit=limit))
        assert done["result"]["meta"]["matched"] == 120
    assert seen.counted == []


@pytest.mark.parametrize("change", [{"exact": False}, {"partial": True}])
def test_a_count_that_is_no_count_makes_the_number_inexact(
        api, app, jobs, monkeypatch, change):  # noqa: F811
    """The engine cannot answer the filter by itself, or a limit stopped the count:
    what was counted is then not the total, and the job says so."""
    def no_count(result):
        result.meta.update(change)
        result.meta["matched"] = 5
    Recorder(app, monkeypatch, no_count)
    done = as_job(api, jobs, dict(TWO_HOURS, limit=50))
    meta = done["result"]["meta"]
    assert meta["exact"] is False and meta["more"] is True
    assert meta["matched"] == 53 + 5, "what the job read, and what was counted"


def test_a_count_the_engine_does_not_answer_fails_the_job(
        api, app, jobs, monkeypatch):  # noqa: F811
    """As when the engine does not answer for a slice: the job does not end as done
    with a number it could not get."""
    def down(result):
        raise EngineError("connection refused")
    Recorder(app, monkeypatch, down)
    job, _ = start(api, dict(TWO_HOURS, limit=50))
    assert jobs.wait(job["job_id"], 10)
    failed = read(api, job["job_id"])
    assert failed["status"] == "failed" and failed["error"]["code"] == "engine_error"
    assert failed["result"] is None and failed["total_rows"] == 0


def test_a_scan_limit_on_the_job_does_not_make_a_wrong_total(api, jobs):  # noqa: F811
    done = as_job(api, jobs, dict(TWO_HOURS, limit=50, max_scan=50))
    meta = done["result"]["meta"]
    assert done["total_rows"] == 50 and meta["more"] is True
    assert meta["matched"] == 120 or meta["exact"] is False, meta


# ------------------------------------------------------------- the memory for rows is full


def test_a_job_that_stopped_because_the_memory_is_full_counts_the_rest_too(
        api, app, jobs):  # noqa: F811
    """The sibling of the report: the job ends with the rows that fit, and the events
    of the slices it never came to were not in `matched` either."""
    whole = as_job(api, jobs, TWO_HOURS)
    size = jobs.stats()["bytes"]
    assert whole["total_rows"] == 120 and size > 0
    assert data(api("DELETE", "/v1/query/jobs/%s" % whole["job_id"]))["removed"]
    app.config["query_jobs_max_result_bytes"] = size // 3

    done = as_job(api, jobs, TWO_HOURS)
    meta = done["result"]["meta"]
    assert 0 < done["total_rows"] < 120 and done["more"] is True
    assert any("query_jobs_max_result_bytes" in note for note in meta["notes"])
    assert counts(meta) == {"matched": 120, "exact": True, "more": True}
