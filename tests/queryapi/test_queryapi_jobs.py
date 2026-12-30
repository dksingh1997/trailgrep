"""Query jobs: POST /v1/query/jobs, GET, DELETE. Worker threads are real; a gate on
`app.query` makes every interleaving deterministic."""

import threading

import pytest
from queryapi_testlib import NOW, data, header, stamp

from trailgrep.engine import EngineError
from trailgrep.queryapi import service
from trailgrep.queryapi.jobs import time_slices
from trailgrep.queryapi.service import QueryApi

TWO_HOURS = {"query": "_index=prod", "start": "-2h", "end": "now"}


class Gate(object):
    """Stands in for `app.query`: lets the first `free` calls through, then holds every
    call until `release` is set. `blocked` is set once a call is being held."""

    def __init__(self, app, free=0):
        self.real = app.query
        self.free = free
        self.calls = []
        self.blocked = threading.Event()
        self.release = threading.Event()
        self.clamp = None

    def __call__(self, request, text, start=None, end=None, limit=100, max_scan=None,
                 source="api"):
        self.calls.append({"as": request, "text": text, "start": start, "end": end,
                           "limit": limit, "thread": threading.current_thread().name})
        if len(self.calls) > self.free:
            self.blocked.set()
            assert self.release.wait(10), "the gate was never released"
        if self.clamp is not None:
            limit = min(limit, self.clamp)
        return self.real(request, text, start, end, limit=limit, max_scan=max_scan,
                         source=source)


@pytest.fixture
def gate(app, monkeypatch):
    """`gate(free=1)` installs a Gate; it is released when the test ends, pass or fail."""
    made = []

    def install(free=0):
        found = Gate(app, free)
        monkeypatch.setattr(app, "query", found)
        made.append(found)
        return found
    yield install
    for found in made:
        found.release.set()


@pytest.fixture
def jobs(app):
    return service.get(app).jobs


def start(api, body=None, principal=None):
    response = api("POST", "/v1/query/jobs", body or TWO_HOURS, principal=principal)
    assert response.status == 202, data(response)
    return data(response), response


def read(api, job_id, query="", principal=None):
    response = api("GET", "/v1/query/jobs/%s%s" % (job_id, query), principal=principal)
    assert response.status == 200, data(response)
    return data(response)


# --------------------------------------------------------------------------- lifecycle


def test_a_job_is_created_queued_then_runs_to_done(api, jobs):
    job, response = start(api)
    assert header(response, "Location") == "/v1/query/jobs/%s" % job["job_id"]
    assert sorted(job) == ["created_at", "end", "error", "expires_at", "finished_at", "job_id",
                           "max_rows", "more", "progress", "query", "start", "started_at",
                           "status", "total_rows"]
    assert job["status"] == "queued" and job["progress"] == 0.0 and job["total_rows"] == 0
    assert job["more"] is False
    assert job["query"] == "_index=prod"
    assert (job["start"], job["end"]) == (stamp(NOW - 7200), stamp(NOW))
    assert job["created_at"] == stamp(NOW) and job["finished_at"] is None
    assert job["max_rows"] == 10000

    assert jobs.wait(job["job_id"])
    done = read(api, job["job_id"])
    assert done["status"] == "done" and done["progress"] == 1.0 and done["error"] is None
    assert done["total_rows"] == 120 and done["limit"] == 100 and done["max_rows"] == 10000
    assert done["started_at"] == stamp(NOW) and done["finished_at"] == stamp(NOW)
    assert done["expires_at"] == stamp(NOW + 3600)
    assert done["offset"] == 0
    result = done["result"]
    assert result["columns"] is None and result["rows"] is None
    assert [event["_id"] for event in result["events"]] == [
        "prod-%04d" % number for number in range(100)]             # a page of 100, newest first
    assert result["meta"]["matched"] == 120 and result["meta"]["partial"] is False
    # Every matching event is held: nothing is cut, and the 16 slices are all counted.
    assert done["more"] is False and result["meta"]["more"] is False
    assert result["meta"]["engine_queries"] >= 16 and result["meta"]["notes"] == []
    assert result["meta"]["indexes"] == ["prod"]       # as each slice's query reported


@pytest.mark.parametrize("fixture", ["POST_v1_query_jobs", "GET_v1_query_jobs_ID",
                                     "DELETE_v1_query_jobs_ID"])
def test_answers_have_the_shape_of_the_web_fixtures(api, jobs, gate, fixture):
    import io
    import json
    import os
    path = os.path.join(os.path.dirname(__file__), "..", "..", "web", "mock", fixture + ".json")
    if not os.path.exists(path):
        pytest.skip("no web fixture in this tree")
    with io.open(path, encoding="utf-8") as handle:
        wanted = json.load(handle)
    if fixture.startswith("DELETE"):
        held = gate(free=1)
        job, _ = start(api)
        assert held.blocked.wait(10)
        found = data(api("DELETE", "/v1/query/jobs/%s" % job["job_id"]))
        held.release.set()
    else:
        # With the bounds the fixture's job was started with: it shows the ones it had.
        body = {"query": "_index=prod | stats count() as failures by eventName"}
        body.update((name, value) for name, value in (("start", "-2h"), ("end", "now"))
                    if wanted[name] is not None)
        job, _ = start(api, body)
        jobs.wait(job["job_id"])
        found = job if fixture.startswith("POST") else read(api, job["job_id"])
    assert set(wanted) <= set(found)
    for name in wanted:
        if name not in ("error", "status", "job_id"):
            assert type(found[name]) is type(wanted[name]), name
    if fixture.startswith("GET"):
        assert set(wanted["result"]) == set(found["result"])
        assert set(wanted["result"]["meta"]) <= set(found["result"]["meta"])
        assert found["status"] == wanted["status"] == "done"


def test_rows_are_paged_with_offset_and_limit(api, jobs):
    job, _ = start(api)
    jobs.wait(job["job_id"])
    rest = read(api, job["job_id"], "?offset=100")
    assert [event["_id"] for event in rest["result"]["events"]] == [
        "prod-%04d" % number for number in range(100, 120)]
    assert rest["offset"] == 100 and rest["limit"] == 100 and rest["total_rows"] == 120
    some = read(api, job["job_id"], "?offset=3&limit=2")
    assert [event["_id"] for event in some["result"]["events"]] == ["prod-0003", "prod-0004"]
    assert (some["offset"], some["limit"], some["total_rows"]) == (3, 2, 120)
    assert read(api, job["job_id"], "?offset=500")["result"]["events"] == []
    assert api("GET", "/v1/query/jobs/%s?offset=-1" % job["job_id"]).status == 400
    assert api("GET", "/v1/query/jobs/%s?limit=0" % job["job_id"]).status == 400


def test_a_table_job_keeps_columns_and_rows(api, jobs):
    job, _ = start(api, {"query": "_index=prod | stats count() by eventName | sort eventName",
                         "start": "-2h"})
    jobs.wait(job["job_id"])
    done = read(api, job["job_id"], "?limit=2")
    assert done["status"] == "done" and done["total_rows"] == 5
    assert done["result"]["columns"] == ["eventName", "count"]
    assert done["result"]["rows"] == [["AssumeRole", 24], ["ConsoleLogin", 24]]
    assert done["result"]["events"] is None


def test_limit_bounds_the_rows_a_job_keeps(api, app, jobs):
    job, _ = start(api, dict(TWO_HOURS, limit=30))
    jobs.wait(job["job_id"])
    done = read(api, job["job_id"])
    assert done["total_rows"] == 30 and done["max_rows"] == 30
    assert [event["_id"] for event in done["result"]["events"]] == [
        "prod-%04d" % number for number in range(30)]
    assert done["more"] is True and done["result"]["meta"]["more"] is True
    assert done["result"]["meta"]["notes"] == [
        "Only the first 30 events are kept; narrow the time range, add a filter or raise `limit`."]
    app.store.set_setting("query", {"job_max_rows": 12})
    capped, _ = start(api, dict(TWO_HOURS, limit=5000))
    jobs.wait(capped["job_id"])
    assert capped["max_rows"] == 12 and read(api, capped["job_id"])["total_rows"] == 12
    table, _ = start(api, {"query": "_index=prod | stats count() by bytes"})
    jobs.wait(table["job_id"])
    cut = read(api, table["job_id"])
    assert cut["total_rows"] == 12 and cut["more"] is True
    assert cut["result"]["meta"]["notes"][-1].startswith("Only the first 12 rows are kept")
    whole, _ = start(api, {"query": "_index=prod | stats count() by eventName"})
    jobs.wait(whole["job_id"])
    assert read(api, whole["job_id"])["more"] is False
    listed = data(api("GET", "/v1/query/jobs"))["items"]
    assert [item["more"] for item in listed] == [False, True, True, True]     # newest first


def test_a_job_without_a_time_range_says_when_it_is_cut(api, jobs):
    job, _ = start(api, {"query": "_index=prod", "limit": 50})
    jobs.wait(job["job_id"])
    done = read(api, job["job_id"])
    assert done["total_rows"] == 50 and done["more"] is True
    assert done["result"]["meta"]["more"] is True
    assert "first 50 events" in done["result"]["meta"]["notes"][-1]
    exact, _ = start(api, {"query": "_index=prod", "limit": 120})
    jobs.wait(exact["job_id"])
    assert read(api, exact["job_id"])["more"] is False


def test_a_job_without_a_time_range_runs_in_one_call(api, jobs, gate):
    seen = gate(free=99)
    job, _ = start(api, {"query": "_index=prod", "limit": 500})
    jobs.wait(job["job_id"])
    assert read(api, job["job_id"])["total_rows"] == 120
    assert len(seen.calls) == 1


def test_a_job_runs_in_a_worker_thread_as_its_creator(api, jobs, gate, user):
    ann = user("ann", "analyst")
    seen = gate(free=99)
    job, _ = start(api, principal=ann)
    jobs.wait(job["job_id"])
    assert seen.calls and {call["as"].id for call in seen.calls} == {ann.id}
    assert {call["thread"] for call in seen.calls} != {threading.current_thread().name}
    assert all(call["thread"].startswith("trailgrep-query-job") for call in seen.calls)


# --------------------------------------------------------------------------- progress


def test_progress_and_rows_are_visible_while_a_job_runs(api, jobs, gate):
    held = gate(free=1)                           # the first slice runs, the second waits
    job, _ = start(api)
    assert held.blocked.wait(10)
    running = read(api, job["job_id"], "?limit=3")
    assert running["status"] == "running"
    assert running["progress"] == 0.0625          # one slice of sixteen
    assert running["total_rows"] == 8             # 7.5 minutes of one event a minute
    assert [event["_id"] for event in running["result"]["events"]] == [
        "prod-0000", "prod-0001", "prod-0002"]
    assert running["finished_at"] is None and running["expires_at"] is None
    listed = data(api("GET", "/v1/query/jobs"))["items"]
    assert [(item["job_id"], item["status"]) for item in listed] == [(job["job_id"], "running")]
    held.release.set()
    assert jobs.wait(job["job_id"])
    done = read(api, job["job_id"])
    assert done["status"] == "done" and done["progress"] == 1.0 and done["total_rows"] == 120
    assert len(held.calls) == 16


def test_a_sliced_job_reads_newest_first_and_stops_when_it_has_enough(api, jobs, gate):
    seen = gate(free=99)
    job, _ = start(api, dict(TWO_HOURS, limit=20))
    jobs.wait(job["job_id"])
    done = read(api, job["job_id"])
    assert done["total_rows"] == 20 and done["progress"] == 1.0
    # Three slices are read: 8 + 7 + the 5 still wanted. The thirteen slices before
    # them are not read; what matches in them is counted, once and with no event.
    assert [call["limit"] for call in seen.calls] == [20, 12, 5, 0]
    ends = [call["end"] for call in seen.calls]
    assert ends[0] == NOW and ends == sorted(ends, reverse=True)
    assert (seen.calls[3]["start"], seen.calls[3]["end"]) == (NOW - 7200, seen.calls[2]["start"])
    # The last slice said more events match than it was asked for: the job is cut.
    assert done["more"] is True and done["result"]["meta"]["more"] is True
    assert done["result"]["meta"]["partial"] is False
    # And the number beside it is of the whole range, not of the three slices.
    assert done["result"]["meta"]["matched"] == 120 and done["result"]["meta"]["exact"] is True


def test_a_job_that_fills_up_on_a_slice_edge_counts_what_is_left(api, jobs, gate):
    seen = gate(free=99)
    job, _ = start(api, dict(TWO_HOURS, limit=8))        # the newest slice holds exactly 8
    jobs.wait(job["job_id"])
    done = read(api, job["job_id"])
    assert done["total_rows"] == 8
    # The slice gave all it had, so one count of the rest of the range settles it.
    assert [call["limit"] for call in seen.calls] == [8, 0]
    assert (seen.calls[1]["start"], seen.calls[1]["end"]) == (NOW - 7200, seen.calls[0]["start"])
    assert done["more"] is True
    assert done["result"]["meta"]["notes"] == [
        "Only the first 8 events are kept; narrow the time range, add a filter or raise `limit`."]


def test_a_job_that_holds_every_event_is_not_cut(api, jobs, gate):
    seen = gate(free=99)
    # Four hours asked for, events only in the last two: full after eight slices of sixteen.
    job, _ = start(api, {"query": "_index=prod", "start": "-4h", "end": "now", "limit": 120})
    jobs.wait(job["job_id"])
    done = read(api, job["job_id"])
    assert done["total_rows"] == 120 and done["progress"] == 1.0
    assert [call["limit"] for call in seen.calls][-1] == 0 and len(seen.calls) == 9
    assert done["more"] is False and done["result"]["meta"]["more"] is False
    assert done["result"]["meta"]["notes"] == []
    # Full exactly at the start of the range: nothing is left to count.
    edge, _ = start(api, dict(TWO_HOURS, limit=120))
    jobs.wait(edge["job_id"])
    assert read(api, edge["job_id"])["more"] is False
    assert [call["limit"] for call in seen.calls][-1] != 0


def test_a_slice_the_server_cut_short_is_reported(api, jobs, gate):
    held = gate(free=99)
    held.clamp = 5                                # the server returns five events a query
    job, _ = start(api, dict(TWO_HOURS, limit=1000))
    jobs.wait(job["job_id"])
    done = read(api, job["job_id"])
    assert done["status"] == "done" and done["total_rows"] == 80          # 16 slices of 5
    assert done["result"]["meta"]["partial"] is True
    assert done["more"] is True and done["result"]["meta"]["more"] is True
    notes = done["result"]["meta"]["notes"]
    assert len(notes) == 1 and "shorter time range" in notes[0]


def test_a_slice_the_scan_limit_stopped_is_reported_by_the_executors_note(api, jobs):
    job, _ = start(api, dict(TWO_HOURS, query="_index=prod userIdentity.*:alice", max_scan=1))
    jobs.wait(job["job_id"])
    done = read(api, job["job_id"])
    meta = done["result"]["meta"]
    assert done["status"] == "done" and 0 < done["total_rows"] < 40
    assert done["more"] is True and meta["more"] is True and meta["partial"] is True
    assert meta["exact"] is False
    assert [note for note in meta["notes"] if "scan limit is 1" in note]
    assert not [note for note in meta["notes"] if "one query may return" in note]


@pytest.mark.parametrize("length, count", [(7200, 16), (960, 16), (600, 10), (119, 1), (60, 1),
                                           (1, 1), (86400 * 30, 16), (1000, 16)])
def test_time_slices_cover_the_range_newest_first(length, count):
    slices = time_slices(NOW - length, NOW)
    assert len(slices) <= count and len(slices) >= min(count, 1)
    assert slices[0][1] == NOW and slices[-1][0] == NOW - length
    for (lower, upper), (older_lower, older_upper) in zip(slices, slices[1:]):
        assert older_upper == lower               # no gap and no overlap
    assert all(lower < upper for lower, upper in slices)
    if length >= 120:
        assert all(upper - lower >= 60 for lower, upper in slices[:-1])


# --------------------------------------------------------------------------- cancel


def test_cancelling_a_running_job_stops_it_at_the_next_slice(api, jobs, gate):
    held = gate(free=1)
    job, _ = start(api)
    assert held.blocked.wait(10)
    response = api("DELETE", "/v1/query/jobs/%s" % job["job_id"])
    assert response.status == 200
    assert data(response) == {"cancelled": True, "job_id": job["job_id"],
                              "status": "cancelled", "removed": False}
    held.release.set()
    assert jobs.wait(job["job_id"])
    assert len(held.calls) == 2                   # the slice in flight ended; no third began
    after = read(api, job["job_id"])
    assert after["status"] == "cancelled" and after["result"] is None
    assert after["total_rows"] == 0
    assert after["finished_at"] == stamp(NOW) and after["expires_at"] == stamp(NOW + 3600)


def test_cancelling_a_queued_job_means_it_never_runs(api, app, gate):
    app.services["queryapi"] = QueryApi(app, workers=1)
    jobs = app.services["queryapi"].jobs
    held = gate(free=0)
    first, _ = start(api)
    assert held.blocked.wait(10)
    second, _ = start(api, {"query": "_index=prod status=500", "start": "-2h"})
    assert read(api, second["job_id"])["status"] == "queued"
    assert data(api("DELETE", "/v1/query/jobs/%s" % second["job_id"]))["status"] == "cancelled"
    held.release.set()
    assert jobs.wait(first["job_id"]) and jobs.wait(second["job_id"])
    assert read(api, first["job_id"])["status"] == "done"
    assert read(api, second["job_id"])["status"] == "cancelled"
    assert {call["text"] for call in held.calls} == {"_index=prod"}        # never the second


def test_deleting_a_finished_job_removes_it(api, app, jobs):
    job, _ = start(api)
    jobs.wait(job["job_id"])
    response = api("DELETE", "/v1/query/jobs/%s" % job["job_id"])
    assert response.status == 200
    assert data(response) == {"cancelled": False, "job_id": job["job_id"], "status": "done",
                              "removed": True}
    assert api("GET", "/v1/query/jobs/%s" % job["job_id"]).status == 404
    assert api("DELETE", "/v1/query/jobs/%s" % job["job_id"]).status == 404
    assert app.store.find("query_jobs", job["job_id"]) is None
    assert data(api("GET", "/v1/query/jobs"))["items"] == []


def test_a_job_that_cannot_be_cut_up_is_discarded_when_cancelled(api, jobs, gate):
    held = gate(free=0)
    job, _ = start(api, {"query": "_index=prod | stats count() by eventName", "start": "-2h"})
    assert held.blocked.wait(10)
    assert read(api, job["job_id"])["progress"] == 0.0
    assert data(api("DELETE", "/v1/query/jobs/%s" % job["job_id"]))["status"] == "cancelled"
    held.release.set()
    assert jobs.wait(job["job_id"])
    after = read(api, job["job_id"])
    assert after["status"] == "cancelled" and after["result"] is None


# --------------------------------------------------------------------------- ownership


def test_a_job_belongs_to_its_creator(api, jobs, user):
    ann, ben = user("ann", "analyst"), user("ben", "admin")
    job, _ = start(api, principal=ann)
    jobs.wait(job["job_id"])
    assert read(api, job["job_id"], principal=ann)["total_rows"] == 120
    for method in ("GET", "DELETE"):
        response = api(method, "/v1/query/jobs/%s" % job["job_id"], principal=ben)
        assert response.status == 404              # even for an administrator
        assert data(response)["error"]["code"] == "not_found"
    assert api("GET", "/v1/query/jobs/%s" % job["job_id"]).status == 404   # the system caller
    assert read(api, job["job_id"], principal=ann)["status"] == "done"     # still there
    assert data(api("GET", "/v1/query/jobs", principal=ben))["items"] == []
    mine = data(api("GET", "/v1/query/jobs", principal=ann))
    assert [item["job_id"] for item in mine["items"]] == [job["job_id"]]
    assert "result" not in mine["items"][0] and mine["next"] is None and mine["total"] == 1


def test_jobs_are_listed_newest_first_and_paged(api, jobs, user, clock):
    ann = user("ann", "analyst")
    made = []
    for number in range(3):
        job, _ = start(api, {"query": "_index=prod bytes=%d" % number}, principal=ann)
        jobs.wait(job["job_id"])
        made.append(job["job_id"])
        clock.advance(1)
    first = data(api("GET", "/v1/query/jobs?limit=2", principal=ann))
    assert [item["job_id"] for item in first["items"]] == [made[2], made[1]]
    assert first["next"] and first["total"] == 3
    rest = data(api("GET", "/v1/query/jobs?limit=2&cursor=%s" % first["next"], principal=ann))
    assert [item["job_id"] for item in rest["items"]] == [made[0]]


def test_too_many_active_jobs_are_refused(api, app, gate, user):
    app.services["queryapi"] = QueryApi(app, workers=1)
    ann, ben = user("ann", "analyst"), user("ben", "analyst")
    held = gate(free=0)
    for _ in range(10):
        start(api, principal=ann)
    assert held.blocked.wait(10)
    response = api("POST", "/v1/query/jobs", TWO_HOURS, principal=ann)
    assert response.status == 429
    assert data(response)["error"]["code"] == "too_many_jobs"
    assert api("POST", "/v1/query/jobs", TWO_HOURS, principal=ben).status == 202   # per caller


# --------------------------------------------------------------------------- failure, expiry


def test_a_job_that_fails_says_why(api, app, jobs, monkeypatch):
    def down(*args, **kwargs):
        raise EngineError("connection refused")

    monkeypatch.setattr(app.engine, "search", down)
    job, _ = start(api)
    jobs.wait(job["job_id"])
    failed = read(api, job["job_id"])
    assert failed["status"] == "failed" and failed["result"] is None
    assert failed["total_rows"] == 0
    assert failed["error"]["code"] == "engine_error"
    assert failed["expires_at"] == stamp(NOW + 3600)


def test_an_unexpected_error_is_logged_not_shown(api, app, jobs, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("secret internal detail")

    monkeypatch.setattr(app, "query", broken)
    job, _ = start(api)
    jobs.wait(job["job_id"])
    failed = read(api, job["job_id"])
    assert failed["error"]["code"] == "internal_error"
    assert "secret internal detail" not in failed["error"]["message"]
    assert any("secret internal detail" in line for line in app.logs)


def test_a_refusal_inside_the_worker_becomes_the_jobs_error(api, app, jobs, monkeypatch):
    from trailgrep.api import ApiError

    def refuse(*args, **kwargs):
        raise ApiError.forbidden("Your role cannot read the index prod.", index="prod")

    monkeypatch.setattr(app, "query", refuse)
    job, _ = start(api)
    jobs.wait(job["job_id"])
    failed = read(api, job["job_id"])
    assert failed["status"] == "failed"
    assert failed["error"]["code"] == "forbidden" and failed["error"]["index"] == "prod"


@pytest.mark.parametrize("body, code", [
    ({"query": "eventName:("}, "invalid_query"),
    ({"query": 5}, "invalid_request"),
    ({"query": "x", "max_rows": 10}, "invalid_request"),
    ({"query": "_index=prod", "index": "prod"}, "invalid_request"),
    ({"query": "x", "limit": 0}, "invalid_request"),
    ({"query": "x", "start": "-1h", "end": "-2h"}, "invalid_request"),
])
def test_a_bad_job_request_creates_nothing(api, app, body, code):
    response = api("POST", "/v1/query/jobs", body)
    assert response.status == 400 and data(response)["error"]["code"] == code
    assert app.store.count("query_jobs", {"record": "job"}) == 0


def test_a_finished_job_expires(api, app, jobs, clock):
    app.store.set_setting("query", {"job_ttl_seconds": 600})
    job, _ = start(api)
    jobs.wait(job["job_id"])
    assert read(api, job["job_id"])["expires_at"] == stamp(NOW + 600)
    clock.advance(599)
    assert read(api, job["job_id"])["status"] == "done"
    clock.advance(1)
    assert api("GET", "/v1/query/jobs/%s" % job["job_id"]).status == 404
    assert app.store.find("query_jobs", job["job_id"]) is None


def test_tick_removes_expired_jobs_and_keeps_the_rest(api, app, jobs, clock):
    old, _ = start(api)
    jobs.wait(old["job_id"])
    clock.advance(3000)
    new, _ = start(api)
    jobs.wait(new["job_id"])
    clock.advance(700)                            # the first is past its hour, the second not
    service.get(app).tick(clock())
    assert app.store.find("query_jobs", old["job_id"]) is None
    assert app.store.find("query_jobs", new["job_id"]) is not None
    assert [item["job_id"] for item in data(api("GET", "/v1/query/jobs"))["items"]] == [
        new["job_id"]]


def test_without_a_scheduler_creating_a_job_sweeps_the_expired_ones(api, app, jobs, clock):
    old, _ = start(api)
    jobs.wait(old["job_id"])
    assert len(jobs._runs[old["job_id"]].rows) == 120          # its rows are held in memory
    clock.advance(3601)
    new, _ = start(api)                           # nobody called tick; nobody read the old job
    jobs.wait(new["job_id"])
    assert old["job_id"] not in jobs._runs
    assert app.store.find("query_jobs", old["job_id"]) is None
    assert read(api, new["job_id"])["status"] == "done"


def test_a_job_whose_rows_were_lost_in_a_restart_is_failed(api, app, jobs):
    job, _ = start(api)
    jobs.wait(job["job_id"])
    app.services.pop("queryapi").stop()           # a new process holds no rows
    lost = read(api, job["job_id"])
    assert lost["status"] == "failed" and lost["result"] is None
    assert lost["error"]["code"] == "job_lost"


def test_history_is_not_listed_among_jobs_and_a_job_is_in_history(api, jobs, user):
    ann = user("ann", "analyst")
    api("POST", "/v1/query", {"query": "_index=prod alice"}, principal=ann)
    job, _ = start(api, principal=ann)
    jobs.wait(job["job_id"])
    listed = data(api("GET", "/v1/query/jobs", principal=ann))["items"]
    assert [item["job_id"] for item in listed] == [job["job_id"]]
    history = data(api("GET", "/v1/query/history", principal=ann))["items"]
    assert [(item["query"], item["how"]) for item in history] == [
        ("_index=prod", "job"), ("_index=prod alice", "query")]
    history_id = history[0]["id"]
    assert api("GET", "/v1/query/jobs/%s" % history_id, principal=ann).status == 404


def test_no_job_is_accepted_after_the_service_stops(api, app):
    service.get(app).stop()
    response = api("POST", "/v1/query/jobs", TWO_HOURS)
    assert response.status == 503
