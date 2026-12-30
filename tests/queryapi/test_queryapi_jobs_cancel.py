"""Query jobs: a cancel reaches the search that is running.

A search asks `searchguard.check()` between the pieces of work it does, and stops there
when its caller went away. A job has no caller on a connection. What stops its search is
the job's own signal, which `DELETE`, the removal of the job and the stop of the server
all set. A job used to keep that signal to itself: the search of a cancelled job ran to
its end and only its result was thrown away.
"""

import importlib
import threading
import time

import pytest
from queryapi_testlib import data, make_events
from test_queryapi_jobs import TWO_HOURS, jobs, read, start  # noqa: F401 - fixtures
from test_queryapi_server import build, member, shut

from trailgrep import searchguard
from trailgrep.api.testing import call
from trailgrep.queryapi import service

STAGED = {"query": "_index=prod | stats count() as n by eventName", "start": "-2h",
          "end": "now"}
#: Seconds a cancelled search may take to stop: far less than the searches below would
#: go on for, far more than the time to their next check.
PROMPT = 2.0


class LongSearch(object):
    """Stands in for `app.query`: a read of `steps` pieces of `pause` seconds, a minute
    in all. Like the search engine it asks `searchguard.check()` before each piece."""

    def __init__(self, app, steps=6000, pause=0.01):
        self.real = app.query
        self.steps, self.pause = steps, pause
        self.calls = 0
        self.read = 0
        self.began = threading.Event()
        self.ended = threading.Event()
        self.abandon = threading.Event()        # the test is over
        self.raised = None

    def __call__(self, request, text, start=None, end=None, limit=100, max_scan=None,
                 source="api"):
        self.calls += 1
        self.began.set()
        try:
            for _ in range(self.steps):
                if self.abandon.is_set():
                    break
                searchguard.check()
                self.read += 1
                time.sleep(self.pause)
        except Exception as err:
            self.raised = type(err).__name__
            raise
        finally:
            self.ended.set()
        return self.real(request, text, start, end, limit=limit, max_scan=max_scan,
                         source=source)


@pytest.fixture
def long_search(app, monkeypatch):
    found = LongSearch(app)
    monkeypatch.setattr(app, "query", found)
    yield found
    found.abandon.set()


def state(app, job_id):
    record = app.store.find("query_jobs", job_id)
    return None if record is None else record.body


# --------------------------------------------------------------------------- DELETE


def test_a_cancel_stops_the_search_of_a_query_that_is_one_call(api, app, jobs, long_search):
    job, _ = start(api, STAGED)
    assert long_search.began.wait(10)
    answer = data(api("DELETE", "/v1/query/jobs/%s" % job["job_id"]))
    assert answer == {"cancelled": True, "job_id": job["job_id"], "status": "cancelled",
                      "removed": False}
    assert long_search.ended.wait(PROMPT), "the search went on after its job was cancelled"
    assert long_search.raised == "SearchCancelled"
    assert long_search.read < long_search.steps
    assert jobs.wait(job["job_id"], PROMPT)
    # The search ended with "cancelled". That is how it was stopped, not a failure.
    after = read(api, job["job_id"])
    assert (after["status"], after["error"], after["total_rows"]) == ("cancelled", None, 0)
    assert after["result"] is None
    assert app.logs == []


def test_a_cancel_stops_the_slice_that_is_being_read(api, app, jobs, long_search):
    """A filter is read in slices. The cancel stops the slice in hand; it does not wait
    for the next one to begin."""
    job, _ = start(api, TWO_HOURS)
    assert long_search.began.wait(10)
    assert data(api("DELETE", "/v1/query/jobs/%s" % job["job_id"]))["cancelled"] is True
    assert long_search.ended.wait(PROMPT), "the slice was read to its end after the cancel"
    assert jobs.wait(job["job_id"], PROMPT)
    assert long_search.calls == 1                    # and no further slice was begun
    assert read(api, job["job_id"])["status"] == "cancelled"


def test_a_job_cancelled_before_it_began_never_searches(api, app, jobs, long_search):
    app.services["queryapi"] = service.QueryApi(app, workers=1)
    first, _ = start(api, STAGED)
    assert long_search.began.wait(10)
    waiting, _ = start(api, STAGED)                  # behind the first, on one worker
    assert data(api("DELETE", "/v1/query/jobs/%s" % waiting["job_id"]))["cancelled"] is True
    assert data(api("DELETE", "/v1/query/jobs/%s" % first["job_id"]))["cancelled"] is True
    made = app.services["queryapi"].jobs
    assert made.wait(first["job_id"], PROMPT) and made.wait(waiting["job_id"], PROMPT)
    assert long_search.calls == 1


# --------------------------------------------------------------------------- removal, stop


def test_removing_a_job_stops_its_search(api, app, jobs, long_search):
    """What expiry and the removal of a job do to its rows, they do to its search."""
    job, _ = start(api, STAGED)
    assert long_search.began.wait(10)
    jobs._forget(job["job_id"])
    assert long_search.ended.wait(PROMPT), "the search went on after its job was removed"
    assert long_search.raised == "SearchCancelled"
    assert state(app, job["job_id"]) is None
    assert api("GET", "/v1/query/jobs/%s" % job["job_id"]).status == 404


def test_stopping_the_server_stops_the_searches_of_its_jobs(api, app, jobs, long_search):
    job, _ = start(api, STAGED)
    assert long_search.began.wait(10)
    workers = list(jobs._threads)
    began = time.monotonic()
    app.services["queryapi"].stop()
    assert long_search.ended.is_set(), "the search was still running when stop() returned"
    assert time.monotonic() - began < PROMPT
    assert not [thread.name for thread in workers if thread.is_alive()]
    # Nobody cancelled the job: it is found lost when the server is back.
    assert state(app, job["job_id"])["status"] == "running"


# --------------------------------------------------------------------------- the server


class SlowEngine(object):
    """The engine's `search`, a tenth of a second slower each time, and counted."""

    def __init__(self, engine, pause=0.1):
        self.real = engine.search
        self.pause = pause
        self.calls = 0
        self.abandon = threading.Event()
        self.reached = threading.Event()             # three reads were made

    def __call__(self, *args, **kwargs):
        self.calls += 1
        if self.calls >= 3:
            self.reached.set()
        self.abandon.wait(self.pause)
        return self.real(*args, **kwargs)


@pytest.fixture
def slow(tmp_path, monkeypatch):
    """The real server app over the fake engine, with an index of 600 events that is
    read ten events at a time: 61 reads, six seconds, for a query that reads them all."""
    app = build(tmp_path / "data")
    app.engine.add("big", make_events(600, index_tag="big"))
    monkeypatch.setattr(importlib.import_module("trailgrep.query.execute"), "MAX_PAGE", 10)
    engine = SlowEngine(app.engine)
    monkeypatch.setattr(app.engine, "search", engine)
    app.slow = engine
    yield app
    engine.abandon.set()
    shut(app)


def test_on_the_server_a_cancelled_job_stops_reading_the_engine(slow):
    pat = member(slow, "pat", indexes=["prod", "big"])
    body = {"query": "_index=big | where bytes >= 0 | stats count() as n", "start": "-12h",
            "end": "now"}
    made = call(slow, slow.router, "POST", "/v1/query/jobs", body, principal=pat)
    assert made.status == 202, data(made)
    job_id = data(made)["job_id"]
    assert slow.slow.reached.wait(10)
    answer = data(call(slow, slow.router, "DELETE", "/v1/query/jobs/%s" % job_id,
                       principal=pat))
    read_before = slow.slow.calls
    assert answer["cancelled"] is True
    manager = slow.services["queryapi"].jobs
    assert manager.wait(job_id, PROMPT), "the job went on reading after it was cancelled"
    # The read in hand may finish, and no more than that.
    assert slow.slow.calls - read_before <= 1 and slow.slow.calls < 61
    after = data(call(slow, slow.router, "GET", "/v1/query/jobs/%s" % job_id, principal=pat))
    assert (after["status"], after["error"], after["total_rows"]) == ("cancelled", None, 0)
    # The search gave its place back and is counted as cancelled, not as an error.
    assert slow.search_admission.active == 0
    counted = slow.metrics.value("trailgrep_queries_total",
                                 {"source": "api", "outcome": "cancelled"})
    assert counted == 1
    assert not slow.metrics.value("trailgrep_queries_total",
                                  {"source": "api", "outcome": "error"})
    assert not [line for line in slow.test_logs if "failed" in str(line)]


def test_on_the_server_a_job_that_is_not_cancelled_reads_to_the_end(slow):
    """The same job left alone: the signal that stops a search is only the cancel."""
    slow.slow.pause = 0.0
    pat = member(slow, "pat", indexes=["prod", "big"])
    body = {"query": "_index=big | where bytes >= 0 | stats count() as n", "start": "-12h",
            "end": "now"}
    job_id = data(call(slow, slow.router, "POST", "/v1/query/jobs", body,
                       principal=pat))["job_id"]
    assert slow.services["queryapi"].jobs.wait(job_id)
    done = data(call(slow, slow.router, "GET", "/v1/query/jobs/%s" % job_id, principal=pat))
    assert done["status"] == "done" and done["result"]["rows"] == [[600]]
    assert slow.slow.calls == 61
