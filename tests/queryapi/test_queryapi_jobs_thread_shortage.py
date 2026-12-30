"""Query jobs made while the system starts no thread, and a manager that stops.

When the system has no thread to give (`RuntimeError: can't start new thread`), the
manager used to keep the worker thread it could not start as if it ran. Two jobs
submitted during the shortage answered 500, stayed `queued` and counted against their
caller for ever; with both places taken by threads that never ran, every job after
them answered 202 and stayed `queued` too. The thread that says the jobs are alive was
kept in the same way, and `stop` raised on the threads that had never started.

What holds: a job is taken whether or not a thread could be started, a thread that
could not be started is asked for again when the next job is made and at the next
beat, and a manager stops without an error.
"""

import re
import threading
import time

from queryapi_testlib import data
from test_queryapi_jobs import TWO_HOURS, jobs, read, start  # noqa: F401 - fixtures

from trailgrep.queryapi import jobs as jobs_module
from trailgrep.queryapi.service import QueryApi

WORKER = re.compile(r"^trailgrep-query-job-\d+$")
BEATER = "trailgrep-query-job-beat"


class Shortage(object):
    """The system starts no thread that `refused` names, for as long as `on` is true.
    `names` is the threads it was asked for and did not start."""

    def __init__(self, monkeypatch, refused=WORKER.match):
        self.on = True
        self.names = []
        real, outer = threading.Thread.start, self

        def begin(thread):
            if outer.on and refused(thread.name or ""):
                outer.names.append(thread.name)
                raise RuntimeError("can't start new thread")
            return real(thread)
        monkeypatch.setattr(threading.Thread, "start", begin)


def ended(api, job_ids, seconds=10.0):
    """Wait, with a deadline, until each job has ended. Returns the status of each."""
    deadline = time.monotonic() + seconds
    while True:
        found = [read(api, job_id)["status"] for job_id in job_ids]
        if all(status not in ("queued", "running") for status in found) \
                or time.monotonic() >= deadline:
            return found
        time.sleep(0.01)


def test_jobs_made_while_no_thread_could_be_started_run_once_one_can(api, app, jobs,  # noqa: F811
                                                                   monkeypatch):
    """The reported shape: two jobs during the shortage, a third after it."""
    shortage = Shortage(monkeypatch)
    during = [api("POST", "/v1/query/jobs", TWO_HOURS) for _ in range(2)]
    assert [response.status for response in during] == [202, 202], "they were 500 and 500"
    assert len(shortage.names) == 2
    found = jobs.health()
    assert found["workers"] == 0 and found["workers_missing"] == 2
    assert found["workers_not_started"] == 2
    assert jobs._threads == [], "no thread that never ran is counted as a worker"

    shortage.on = False
    after = api("POST", "/v1/query/jobs", TWO_HOURS)
    assert after.status == 202
    ids = [data(response)["job_id"] for response in during + [after]]
    assert ended(api, ids) == ["done", "done", "done"]
    assert jobs.health()["workers"] == 2 and jobs.health()["workers_missing"] == 0
    assert jobs.stats()["active"] == 0


def test_jobs_of_a_shortage_do_not_count_against_their_caller_for_ever(api, app, monkeypatch):
    app.config["query_jobs_max_per_owner"] = 2
    manager = QueryApi(app, workers=1)
    app.services["queryapi"] = manager
    shortage = Shortage(monkeypatch)
    first, _ = start(api)
    second, _ = start(api)
    refused = api("POST", "/v1/query/jobs", TWO_HOURS)
    assert refused.status == 429, "two are queued, and they count while they are"
    assert data(refused)["error"]["code"] == "too_many_jobs"

    shortage.on = False
    manager.jobs.beat()                       # the beat asks for the thread again
    assert ended(api, [first["job_id"], second["job_id"]]) == ["done", "done"]
    assert manager.jobs.stats()["active"] == 0
    third, _ = start(api)
    assert ended(api, [third["job_id"]]) == ["done"]


def test_a_shortage_that_ends_between_two_workers_leaves_one_to_ask_for(api, app, monkeypatch):
    """Three workers are wanted and the system gives one thread, then none."""
    manager = QueryApi(app, workers=3)
    app.services["queryapi"] = manager
    given = []

    def scarce(name):
        if not WORKER.match(name):
            return False
        given.append(name)
        return len(given) > 1
    shortage = Shortage(monkeypatch, scarce)
    job, _ = start(api)
    assert ended(api, [job["job_id"]]) == ["done"], "the one worker there is runs it"
    assert manager.jobs.health()["workers"] == 1
    assert manager.jobs.health()["workers_missing"] == 2

    shortage.on = False
    manager.jobs.beat()
    assert manager.jobs.health()["workers"] == 3
    assert manager.jobs.health()["workers_missing"] == 0
    manager.stop()


def test_the_thread_that_beats_is_asked_for_again_too(api, app, jobs, monkeypatch):  # noqa: F811
    """Without it another process on the same store takes the jobs of this one for
    lost. It used to be kept without having started, and never asked for again."""
    shortage = Shortage(monkeypatch, lambda name: name == BEATER)
    first, _ = start(api)
    assert ended(api, [first["job_id"]]) == ["done"], "the workers started"
    assert shortage.names == [BEATER]
    assert jobs._beater is None, "a thread that never ran is not kept"
    assert any("the thread that says they are alive could not be started" in line
               for line in app.logs)

    shortage.on = False
    second, _ = start(api)
    assert ended(api, [second["job_id"]]) == ["done"]
    assert jobs._beater is not None and jobs._beater.is_alive()


def test_a_manager_that_got_no_thread_stops_without_an_error(api, app, monkeypatch):
    """`stop` used to raise on the threads that had never started ("cannot join thread
    before it is started"), and so did not give the jobs up."""
    manager = QueryApi(app)
    app.services["queryapi"] = manager
    Shortage(monkeypatch, lambda name: bool(WORKER.match(name)) or name == BEATER)
    job, _ = start(api)
    assert app.store.find(jobs_module.KIND, job["job_id"]).body["holder"] is not None
    manager.stop()                                       # does not raise
    body = app.store.find(jobs_module.KIND, job["job_id"]).body
    assert body["holder"] is None, "given up: the next process ends it as lost at once"
    refused = api("POST", "/v1/query/jobs", TWO_HOURS)
    assert refused.status == 503
