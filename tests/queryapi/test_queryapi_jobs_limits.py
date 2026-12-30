"""Query jobs: how many one caller and one process may have, and what is refused past it.

The limits are server settings (`query_jobs_max_per_owner`, ...), so each test sets its
own on the app before the first job is made.
"""

import threading

import pytest
from queryapi_testlib import data
from test_queryapi_jobs import TWO_HOURS, gate, jobs, read, start  # noqa: F401 - fixtures

from trailgrep.queryapi.service import QueryApi
from trailgrep.server import config as server_config


def one_worker(app):
    app.services["queryapi"] = QueryApi(app, workers=1)
    return app.services["queryapi"].jobs


# --------------------------------------------------------------------------- one caller


def test_simultaneous_submissions_do_not_pass_the_callers_limit(api, app, gate, user,
                                                                monkeypatch):
    """Twenty-four requests of one caller at the same moment: ten jobs, not twenty-four.
    The count and the new job are one step. They used to be two, with every request
    counting before any had made its job; the wait below holds each count until all
    have counted, which is that order made certain."""
    one_worker(app)
    ann = user("ann", "analyst")
    gate(free=0)                               # no job ends while the requests arrive
    racers = 24
    together = threading.Barrier(racers)
    counted = threading.Barrier(racers)
    listing = app.store.list_all

    def slow(kind, filters=None, *args, **kwargs):
        found = listing(kind, filters, *args, **kwargs)
        if kind == "query_jobs" and "owner" in (filters or {}):
            try:
                counted.wait(2)
            except threading.BrokenBarrierError:
                pass
        return found

    monkeypatch.setattr(app.store, "list_all", slow)
    answers = []

    def submit():
        together.wait(10)
        response = api("POST", "/v1/query/jobs", TWO_HOURS, principal=ann)
        answers.append((response.status, (data(response).get("error") or {}).get("code")))

    threads = [threading.Thread(target=submit, name="racer-%d" % number)
               for number in range(racers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert sorted(answers) == [(202, None)] * 10 + [(429, "too_many_jobs")] * 14
    listed = data(api("GET", "/v1/query/jobs?limit=100", principal=ann))["items"]
    assert len([item for item in listed if item["status"] in ("queued", "running")]) == 10


def test_the_callers_limit_is_a_server_setting(api, app, gate, user):
    app.config["query_jobs_max_per_owner"] = 2
    one_worker(app)
    ann, ben = user("ann", "analyst"), user("ben", "analyst")
    held = gate(free=0)
    first, _ = start(api, principal=ann)
    start(api, principal=ann)
    assert held.blocked.wait(10)
    refused = api("POST", "/v1/query/jobs", TWO_HOURS, principal=ann)
    assert refused.status == 429
    assert data(refused)["error"]["code"] == "too_many_jobs"
    assert "2 query jobs" in data(refused)["error"]["message"]
    assert api("POST", "/v1/query/jobs", TWO_HOURS, principal=ben).status == 202
    # A job that is cancelled no longer counts, whether it had started or not.
    assert data(api("DELETE", "/v1/query/jobs/%s" % first["job_id"],
                    principal=ann))["status"] == "cancelled"
    assert api("POST", "/v1/query/jobs", TWO_HOURS, principal=ann).status == 202
    assert api("POST", "/v1/query/jobs", TWO_HOURS, principal=ann).status == 429


def test_a_job_that_ended_no_longer_counts(api, app, user):
    app.config["query_jobs_max_per_owner"] = 1
    made = one_worker(app)
    ann = user("ann", "analyst")
    for _ in range(3):                         # one after the other: each ends first
        job, _ = start(api, principal=ann)
        assert made.wait(job["job_id"])
        assert read(api, job["job_id"], principal=ann)["status"] == "done"


@pytest.mark.parametrize("name, default, low, high", [
    ("query_jobs_max_per_owner", 10, 1, 100000),
])
def test_the_settings_are_checked_when_the_server_starts(name, default, low, high):
    variable = "TRAILGREP_" + name.upper()
    assert server_config.load_config(env={})[name] == default
    assert server_config.load_config(env={variable: str(low)})[name] == low
    assert server_config.load_config(env={variable: str(high)})[name] == high
    for bad in (str(low - 1), str(high + 1), "many", "1.5", "-3"):
        with pytest.raises(server_config.ConfigError) as caught:
            server_config.load_config(env={variable: bad})
        assert name in str(caught.value), bad
