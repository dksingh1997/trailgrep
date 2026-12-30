"""Query jobs when two server processes share one store.

An `api` process and a `worker` process, or a server and its standby, each have a job
manager of their own over the same records (`trailgrep.server.role`). The rows of a job
are in the memory of the process that runs it. A manager used to take every job it did
not hold itself for lost: the sweep of the worker process, once a minute, ended the
running and the finished jobs of the API process as `failed`, `job_lost`, and so did a
list or a read that reached the other process.

A job is lost only when its process is known to be gone.
"""

import subprocess
import sys

import pytest
from queryapi_testlib import data
from test_queryapi_jobs import TWO_HOURS, gate, jobs, read, start  # noqa: F401 - fixtures

from trailgrep.queryapi import jobs as jobs_module
from trailgrep.queryapi.service import QueryApi

SILENT = jobs_module.HOLDER_SILENT_SECONDS


class Second(object):
    """A second server process on the same store: a query service of its own, which
    holds no rows of the first. Inside `with`, requests go to it."""

    def __init__(self, app):
        self.app = app
        self.first = app.services["queryapi"]
        self.service = QueryApi(app)
        self.jobs = self.service.jobs

    def __enter__(self):
        self.app.services["queryapi"] = self.service
        return self

    def __exit__(self, *raised):
        self.app.services["queryapi"] = self.first


@pytest.fixture
def second(app, jobs):  # noqa: F811 - the fixture of that name
    made = Second(app)
    yield made
    made.service.stop()


def running(api, gate):  # noqa: F811
    """A job of the first process whose search is held after its first slice."""
    held = gate(free=1)
    job, _ = start(api)
    assert held.blocked.wait(5)
    return job["job_id"], held


def stored(app, job_id):
    return app.store.find("query_jobs", job_id).body


def test_the_sweep_of_another_process_leaves_a_running_job_alone(api, app, jobs, gate, second):  # noqa: F811
    job_id, held = running(api, gate)
    second.jobs.tick(app.now())
    assert stored(app, job_id)["status"] == "running"
    held.release.set()
    assert jobs.wait(job_id)
    done = read(api, job_id)
    assert done["status"] == "done" and done["error"] is None
    assert done["result"]["events"]


def test_the_sweep_of_another_process_leaves_a_finished_job_and_its_rows(api, app, jobs, second):  # noqa: F811
    job, _ = start(api)
    assert jobs.wait(job["job_id"])
    second.jobs.tick(app.now())
    done = read(api, job["job_id"])
    assert done["status"] == "done" and done["result"]["events"]


def test_a_list_or_a_read_in_another_process_does_not_end_the_job(api, app, jobs, gate, second):  # noqa: F811
    job_id, held = running(api, gate)
    with second:
        listed = data(api("GET", "/v1/query/jobs"))["items"]
        assert [(item["job_id"], item["status"]) for item in listed] == [(job_id, "running")]
        refused = api("GET", "/v1/query/jobs/%s" % job_id)
        # The rows are in the other process. "done" or "running" with no rows from
        # here would read as an empty result.
        assert refused.status == 409, data(refused)
        assert data(refused)["error"]["code"] == "job_elsewhere"
    assert stored(app, job_id)["status"] == "running"
    held.release.set()
    assert jobs.wait(job_id)
    with second:
        assert api("GET", "/v1/query/jobs/%s" % job_id).status == 409
        assert data(api("GET", "/v1/query/jobs"))["items"][0]["status"] == "done"
    assert read(api, job_id)["result"]["events"]


def test_a_job_whose_process_fell_silent_is_lost(api, app, clock, jobs, gate, second):  # noqa: F811
    job_id, _ = running(api, gate)
    clock.advance(SILENT - 1)
    second.jobs.tick(app.now())
    assert stored(app, job_id)["status"] == "running"
    clock.advance(2)
    second.jobs.tick(app.now())
    body = stored(app, job_id)
    assert body["status"] == "failed" and body["error"]["code"] == "job_lost"


def test_a_process_that_says_it_is_alive_keeps_its_jobs(api, app, clock, jobs, gate, second):  # noqa: F811
    job_id, held = running(api, gate)
    finished, _ = start(api, {"query": "_index=prod alice"})
    for _ in range(4):
        clock.advance(SILENT - 1)
        jobs.beat()
        second.jobs.tick(app.now())
        assert stored(app, job_id)["status"] == "running"
    held.release.set()
    assert jobs.wait(job_id) and jobs.wait(finished["job_id"])
    clock.advance(SILENT - 1)
    jobs.beat()
    second.jobs.tick(app.now())
    assert read(api, job_id)["status"] == "done"
    assert read(api, finished["job_id"])["status"] == "done"


def test_a_process_that_stops_gives_its_jobs_up(api, app, jobs, second):  # noqa: F811
    job, _ = start(api)
    assert jobs.wait(job["job_id"])
    jobs.stop()
    second.jobs.tick(app.now())                   # no silence to wait for
    body = stored(app, job["job_id"])
    assert body["status"] == "failed" and body["error"]["code"] == "job_lost"
    with second:
        assert read(api, job["job_id"])["error"]["code"] == "job_lost"


def test_a_job_of_a_process_that_no_longer_exists_is_lost_at_once(api, app, jobs, gate, second):  # noqa: F811
    job_id, _ = running(api, gate)
    ended = subprocess.Popen([sys.executable, "-c", "pass"])
    ended.wait()
    app.store.mutate("query_jobs", job_id, lambda body: body.update(holder_pid=ended.pid))
    second.jobs.tick(app.now())
    body = stored(app, job_id)
    assert body["status"] == "failed" and body["error"]["code"] == "job_lost"


def test_a_process_id_from_another_machine_says_nothing(api, app, jobs, gate, second):  # noqa: F811
    job_id, _ = running(api, gate)
    ended = subprocess.Popen([sys.executable, "-c", "pass"])
    ended.wait()
    app.store.mutate("query_jobs", job_id, lambda body: body.update(
        holder_pid=ended.pid, holder_place="another-host|0|0|0"))
    second.jobs.tick(app.now())
    assert stored(app, job_id)["status"] == "running"


def test_a_job_without_a_holder_is_lost_as_before(api, app, jobs, second):  # noqa: F811
    """A record an earlier release made names no process: nobody holds its rows."""
    job, _ = start(api)
    assert jobs.wait(job["job_id"])

    def older(body):
        for name in ("holder", "holder_at", "holder_pid", "holder_place"):
            body.pop(name, None)
    app.store.mutate("query_jobs", job["job_id"], older)
    second.jobs.tick(app.now())
    assert stored(app, job["job_id"])["error"]["code"] == "job_lost"


def test_a_cancel_in_another_process_stops_the_job_where_it_runs(api, app, jobs, gate, second):  # noqa: F811
    job_id, held = running(api, gate)
    with jobs._lock:
        run = jobs._runs[job_id]
    with second:
        gone = data(api("DELETE", "/v1/query/jobs/%s" % job_id))
    assert gone["cancelled"] is True and not run.cancel.is_set()
    jobs.beat()
    assert run.cancel.is_set()                    # its search stops at its next check
    held.release.set()
    assert jobs.wait(job_id)
    assert read(api, job_id)["status"] == "cancelled"
    assert jobs.stats()["bytes"] == 0


def test_a_job_removed_in_another_process_gives_its_memory_back(api, app, jobs, second):  # noqa: F811
    job, _ = start(api)
    assert jobs.wait(job["job_id"])
    assert jobs.stats()["holding"] == 1
    with second:
        gone = data(api("DELETE", "/v1/query/jobs/%s" % job["job_id"]))
    assert gone["removed"] is True
    jobs.beat()
    assert jobs.stats() == {"active": 0, "holding": 0, "bytes": 0}
    assert api("GET", "/v1/query/jobs/%s" % job["job_id"]).status == 404


def test_a_job_is_shown_by_its_own_process_as_before(api, app, jobs):  # noqa: F811
    job, _ = start(api, TWO_HOURS)
    assert jobs.wait(job["job_id"])
    body = stored(app, job["job_id"])
    assert body["holder"] == jobs._holder and body["holder_at"] == app.now()
    shown = read(api, job["job_id"])
    assert shown["status"] == "done" and "holder" not in shown
