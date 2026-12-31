"""Query jobs: how many one caller and one process may have, how much memory their rows
may take, and what happens past each limit.

The limits are server settings (`query_jobs_max_per_owner`, `query_jobs_max_active`,
`query_jobs_max_result_bytes`), so each test sets its own on the app before the first job
is made.
"""

import json
import threading

import pytest
from queryapi_testlib import data
from test_queryapi_jobs import TWO_HOURS, gate, jobs, read, start  # noqa: F401 - fixtures
from test_queryapi_server import build, member, shut

from trailgrep.api.testing import call
from trailgrep.engine import EngineError
from trailgrep.queryapi import jobs as jobs_module
from trailgrep.queryapi.service import QueryApi
from trailgrep.server import config as server_config

SORTED = {"query": "_index=prod | sort bytes", "start": "-2h", "end": "now"}


def one_worker(app):
    app.services["queryapi"] = QueryApi(app, workers=1)
    return app.services["queryapi"].jobs


def weight(rows):
    """What the memory limit counts for these rows: six bytes for each byte of their
    JSON text. Written out here, so that the tests hold the server to its documentation
    and not to its own function."""
    return sum(6 * len(json.dumps(row, separators=(",", ":"))) for row in rows)


def finish(api, made, body=None, principal=None):
    """Run one job to its end and return its id."""
    job, _ = start(api, body, principal=principal)
    assert made.wait(job["job_id"])
    return job["job_id"]


def rows_of(api, job_id, principal=None):
    result = read(api, job_id, "?limit=10000", principal=principal)["result"]
    return result["rows"] if result["columns"] is not None else result["events"]


def one_result(api, made, principal=None):
    """The weight of the rows of one job over `prod` (120 events), measured by running
    one and removing it again."""
    job_id = finish(api, made, principal=principal)
    size = weight(rows_of(api, job_id, principal))
    assert made.stats() == {"active": 0, "holding": 1, "bytes": size}
    assert data(api("DELETE", "/v1/query/jobs/%s" % job_id, principal=principal))["removed"]
    assert made.stats() == {"active": 0, "holding": 0, "bytes": 0}
    return size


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


# --------------------------------------------------------------------------- the process


def test_the_process_takes_no_more_jobs_than_its_limit(api, app, gate, user):
    """The queue of jobs had no end: every caller could add its ten."""
    app.config["query_jobs_max_active"] = 3
    one_worker(app)
    held = gate(free=0)
    people = [user("person%d" % number, "analyst") for number in range(4)]
    made = [start(api, principal=person)[0] for person in people[:3]]
    assert held.blocked.wait(10)
    refused = api("POST", "/v1/query/jobs", TWO_HOURS, principal=people[3])
    assert refused.status == 429
    error = data(refused)["error"]
    assert error["code"] == "job_queue_full" and "3 query jobs" in error["message"]
    # Nothing was made for the one that was refused.
    assert data(api("GET", "/v1/query/jobs", principal=people[3]))["items"] == []
    assert app.services["queryapi"].jobs.stats()["active"] == 3
    # A caller at its own limit is told that, which it can do something about.
    app.config["query_jobs_max_per_owner"] = 1
    own = api("POST", "/v1/query/jobs", TWO_HOURS, principal=people[0])
    assert (own.status, data(own)["error"]["code"]) == (429, "too_many_jobs")
    # A job that is cancelled gives its place to the next, whoever asks.
    assert data(api("DELETE", "/v1/query/jobs/%s" % made[1]["job_id"],
                    principal=people[1]))["cancelled"] is True
    assert api("POST", "/v1/query/jobs", TWO_HOURS, principal=people[3]).status == 202
    assert api("POST", "/v1/query/jobs", TWO_HOURS, principal=people[1]).status == 429


def test_left_alone_the_process_takes_a_hundred_jobs(api, app, gate, user):
    one_worker(app)
    gate(free=0)
    people = [user("person%d" % number, "analyst") for number in range(11)]
    for person in people[:10]:
        for _ in range(10):
            start(api, principal=person)
    refused = api("POST", "/v1/query/jobs", TWO_HOURS, principal=people[10])
    assert (refused.status, data(refused)["error"]["code"]) == (429, "job_queue_full")
    assert "100 query jobs" in data(refused)["error"]["message"]


def test_simultaneous_submissions_do_not_pass_the_limit_of_the_process(api, app, gate, user):
    app.config["query_jobs_max_active"] = 7
    one_worker(app)
    gate(free=0)
    people = [user("person%d" % number, "analyst") for number in range(20)]
    together = threading.Barrier(len(people))
    answers = []

    def submit(person):
        together.wait(10)
        answers.append(api("POST", "/v1/query/jobs", TWO_HOURS, principal=person).status)

    threads = [threading.Thread(target=submit, args=(person,)) for person in people]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert sorted(answers) == [202] * 7 + [429] * 13


# --------------------------------------------------------------------------- memory


def test_the_rows_of_a_job_are_weighed_and_their_memory_is_given_back(api, app, clock, gate,
                                                                      monkeypatch):
    made = one_worker(app)
    one_result(api, made)                                  # done, then removed
    # A job that is cancelled while it holds the rows of its first three slices.
    held = gate(free=3)
    job, _ = start(api)
    assert held.blocked.wait(10)
    running = read(api, job["job_id"], "?limit=1000")
    assert running["status"] == "running" and running["total_rows"] > 0
    assert made.stats() == {"active": 1, "holding": 1,
                            "bytes": weight(running["result"]["events"])}
    assert data(api("DELETE", "/v1/query/jobs/%s" % job["job_id"]))["cancelled"] is True
    assert made.stats() == {"active": 0, "holding": 0, "bytes": 0}
    held.release.set()
    assert made.wait(job["job_id"])
    assert made.stats() == {"active": 0, "holding": 0, "bytes": 0}
    # A job that fails after it kept rows.
    calls = []
    real = held.real

    def failing(request, text, start=None, end=None, limit=100, max_scan=None, source="api"):
        calls.append(text)
        if len(calls) == 4:
            raise EngineError("the engine went away")
        return real(request, text, start, end, limit=limit, max_scan=max_scan, source=source)

    monkeypatch.setattr(app, "query", failing)
    failed = finish(api, made)
    assert read(api, failed)["error"]["code"] == "engine_error"
    assert made.stats() == {"active": 0, "holding": 0, "bytes": 0}
    monkeypatch.setattr(app, "query", real)
    # A table, and then its expiry.
    table = finish(api, made, {"query": "_index=prod | stats count() as n by eventName",
                               "start": "-2h", "end": "now"})
    rows = rows_of(api, table)
    assert len(rows) == 5 and made.stats() == {"active": 0, "holding": 1, "bytes": weight(rows)}
    clock.advance(3601)
    made.tick(clock())
    assert made.stats() == {"active": 0, "holding": 0, "bytes": 0}


def test_the_result_read_longest_ago_is_dropped_when_rows_no_longer_fit(api, app, user):
    """Finished jobs kept their rows for an hour whatever they came to. They now share
    one amount of memory, and the oldest result makes room for the newest."""
    made = one_worker(app)
    ann = user("ann", "analyst")
    one = one_result(api, made, ann)
    app.config["query_jobs_max_result_bytes"] = int(2.5 * one)
    first, second = finish(api, made, principal=ann), finish(api, made, principal=ann)
    before = read(api, first, "?limit=1", principal=ann)
    assert before["status"] == "done" and before["total_rows"] == 120
    assert read(api, second, "?limit=1", principal=ann)["status"] == "done"   # read later
    third = finish(api, made, principal=ann)
    dropped = read(api, first, principal=ann)
    assert dropped["status"] == "failed" and dropped["total_rows"] == 0
    assert dropped["result"] is None and dropped["more"] is False
    assert dropped["error"]["code"] == "result_dropped"
    assert "query_jobs_max_result_bytes" in dropped["error"]["message"]
    assert "Run the query again" in dropped["error"]["message"]
    # It ended when it ended and expires when it would have.
    assert (dropped["finished_at"], dropped["expires_at"]) == (before["finished_at"],
                                                               before["expires_at"])
    for job_id in (second, third):
        kept = read(api, job_id, "?limit=1000", principal=ann)
        assert kept["status"] == "done" and len(kept["result"]["events"]) == 120
    assert made.stats() == {"active": 0, "holding": 2, "bytes": 2 * one}
    listed = data(api("GET", "/v1/query/jobs", principal=ann))["items"]
    assert [(item["job_id"], item["status"]) for item in listed] == [
        (third, "done"), (second, "done"), (first, "failed")]


def test_a_result_that_was_read_outlives_one_that_was_not(api, app, user):
    made = one_worker(app)
    ann = user("ann", "analyst")
    one = one_result(api, made, ann)
    app.config["query_jobs_max_result_bytes"] = int(2.5 * one)
    first, second = finish(api, made, principal=ann), finish(api, made, principal=ann)
    read(api, first, "?limit=5", principal=ann)            # the older one is being used
    third = finish(api, made, principal=ann)
    assert read(api, second, principal=ann)["error"]["code"] == "result_dropped"
    assert read(api, first, principal=ann)["status"] == "done"
    assert read(api, third, principal=ann)["status"] == "done"


def test_the_caller_that_holds_the_most_gives_way_first(api, app, user):
    made = one_worker(app)
    ann, ben = user("ann", "analyst"), user("ben", "analyst")
    one = one_result(api, made, ann)
    app.config["query_jobs_max_result_bytes"] = int(3.5 * one)
    bens = finish(api, made, principal=ben)                # the oldest result of all
    first, second = finish(api, made, principal=ann), finish(api, made, principal=ann)
    third = finish(api, made, principal=ann)
    assert read(api, first, principal=ann)["error"]["code"] == "result_dropped"
    assert read(api, bens, principal=ben)["status"] == "done"
    assert len(rows_of(api, bens, ben)) == 120
    assert [read(api, job_id, principal=ann)["status"] for job_id in (second, third)] == [
        "done", "done"]
    assert made.stats() == {"active": 0, "holding": 3, "bytes": 3 * one}


@pytest.mark.parametrize("body", [TWO_HOURS, SORTED], ids=["in slices", "as one query"])
def test_a_caller_that_holds_less_is_not_pushed_out(api, app, user, body):
    """Ben holds a little and Ann's job would take all there is. Ann's job gives way: it
    keeps the rows that fit and says that there were more."""
    made = one_worker(app)
    ann, ben = user("ann", "analyst"), user("ben", "analyst")
    one = one_result(api, made, ann)
    bens = finish(api, made, dict(TWO_HOURS, limit=20), principal=ben)
    small = made.stats()["bytes"]
    assert small == weight(rows_of(api, bens, ben))
    most = app.config["query_jobs_max_result_bytes"] = small + one // 2
    job_id = finish(api, made, body, principal=ann)
    cut = read(api, job_id, "?limit=1000", principal=ann)
    assert cut["status"] == "done" and cut["more"] is True
    kept = cut["result"]["events"]
    assert 0 < len(kept) < 120 and cut["total_rows"] == len(kept)
    assert cut["result"]["meta"]["more"] is True
    note, = [text for text in cut["result"]["meta"]["notes"] if "memory" in text]
    assert "query_jobs_max_result_bytes" in note
    assert "only the first %d events are kept" % len(kept) in note
    assert made.stats() == {"active": 0, "holding": 2, "bytes": small + weight(kept)}
    assert made.stats()["bytes"] <= most
    assert len(rows_of(api, bens, ben)) == 20              # untouched
    assert read(api, bens, principal=ben)["status"] == "done"


def test_a_job_larger_than_all_the_memory_keeps_what_fits(api, app):
    made = one_worker(app)
    one = one_result(api, made)
    most = app.config["query_jobs_max_result_bytes"] = one // 3
    cut = read(api, finish(api, made), "?limit=1000")
    assert cut["status"] == "done" and cut["more"] is True
    assert 0 < cut["total_rows"] < 120
    assert made.stats()["bytes"] == weight(cut["result"]["events"]) <= most
    # The next job finds the memory taken by a result it may drop: its own caller's.
    again = read(api, finish(api, made), "?limit=1000")
    assert again["status"] == "done" and again["total_rows"] == cut["total_rows"]
    assert made.stats()["holding"] == 1 and made.stats()["bytes"] <= most


def test_the_rows_of_a_job_that_still_runs_are_not_dropped(api, app, user, monkeypatch):
    made = app.services["queryapi"] = QueryApi(app, workers=2)
    made = made.jobs
    ann, ben = user("ann", "analyst"), user("ben", "analyst")
    one = one_result(api, made, ann)
    real = app.query
    calls, reached, go_on = [], threading.Event(), threading.Event()

    def query(request, text, start=None, end=None, limit=100, max_scan=None, source="api"):
        if request.id == ann.id:
            calls.append(text)
            if len(calls) > 3:                             # three slices are kept
                reached.set()
                assert go_on.wait(10)
        return real(request, text, start, end, limit=limit, max_scan=max_scan, source=source)

    monkeypatch.setattr(app, "query", query)
    try:
        running, _ = start(api, principal=ann)
        assert reached.wait(10)
        held = made.stats()["bytes"]
        mine = read(api, running["job_id"], "?limit=1000", principal=ann)
        assert mine["status"] == "running" and held == weight(mine["result"]["events"]) > 0
        app.config["query_jobs_max_result_bytes"] = held + one // 4
        bens = finish(api, made, principal=ben)            # wants more than there is
        cut = read(api, bens, "?limit=1000", principal=ben)
        assert cut["status"] == "done" and cut["more"] is True and 0 < cut["total_rows"] < 120
        still = read(api, running["job_id"], "?limit=1000", principal=ann)
        assert still["status"] == "running" and still["error"] is None
        assert still["result"]["events"] == mine["result"]["events"]
    finally:
        go_on.set()
    assert made.wait(running["job_id"])
    ended = read(api, running["job_id"], principal=ann)
    assert ended["status"] == "done" and ended["more"] is True
    assert made.stats()["bytes"] <= app.config["query_jobs_max_result_bytes"]


def test_a_dropped_result_is_never_shown_as_an_empty_one(api, app, user, monkeypatch):
    """The rows go first and the job's record is written after. Whoever asks in between,
    or has the old record in hand, is told that the result was dropped: a job that was
    done with rows must not look done without them."""
    made = one_worker(app)
    ann = user("ann", "analyst")
    one = one_result(api, made, ann)
    app.config["query_jobs_max_result_bytes"] = int(1.5 * one)
    first = finish(api, made, principal=ann)
    stale = app.store.find("query_jobs", first)
    assert stale.body["status"] == "done" and stale.body["rows"] == 120
    write = made._end

    def not_yet(job_id, status, *args, **kwargs):
        if job_id == first and status == "failed":
            return None                                    # the record is not written yet
        return write(job_id, status, *args, **kwargs)

    monkeypatch.setattr(made, "_end", not_yet)
    finish(api, made, principal=ann)
    assert app.store.find("query_jobs", first).body["status"] == "done"
    for view in (read(api, first, "?limit=10", principal=ann), made._view(stale, 0, 10)):
        assert (view["status"], view["total_rows"], view["result"]) == ("failed", 0, None)
        assert view["error"]["code"] == "result_dropped" and view["more"] is False
    listed = data(api("GET", "/v1/query/jobs", principal=ann))["items"]
    assert [item["status"] for item in listed if item["job_id"] == first] == ["failed"]


def test_the_count_of_memory_stays_true_when_many_callers_work_at_once(api, app, user):
    """Four callers start, read, cancel and remove jobs at the same time, with room for
    three results. Whatever the order, the memory counted is the memory held and never
    more than the limit; and when every job is removed, it is nothing."""
    made = app.services["queryapi"] = QueryApi(app, workers=3)
    made = made.jobs
    people = [user("person%d" % number, "analyst") for number in range(4)]
    one = one_result(api, made, people[0])
    most = app.config["query_jobs_max_result_bytes"] = 3 * one
    seen, problems = [], []

    def held():
        with made._lock:
            return made._held, sum(jobs_module.weigh(row) for run in made._runs.values()
                                   for row in run.rows)

    def work(person, turn):
        try:
            for number in range(12):
                body = SORTED if (number + turn) % 3 == 0 else TWO_HOURS
                job, _ = start(api, body, principal=person)
                job_id = job["job_id"]
                if (number + turn) % 4 == 1:
                    api("DELETE", "/v1/query/jobs/%s" % job_id, principal=person)  # early
                assert made.wait(job_id)
                view = read(api, job_id, "?limit=1000", principal=person) \
                    if (number + turn) % 4 != 1 else None
                if view is not None:
                    rows = (view["result"] or {}).get("events")
                    assert view["status"] in ("done", "failed"), view
                    if view["status"] == "done":
                        # Never done with rows missing and nothing said.
                        assert len(rows) == 120 or view["more"] is True, view
                    else:
                        assert view["error"]["code"] == "result_dropped" and rows is None
                counted, there = held()
                seen.append(counted)
                assert counted == there
                if number % 2:
                    api("DELETE", "/v1/query/jobs/%s" % job_id, principal=person)
        except Exception as err:  # noqa: BLE001 - reported by the test's own thread
            problems.append("%s: %r" % (person.username, err))

    threads = [threading.Thread(target=work, args=(person, turn))
               for turn, person in enumerate(people)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    assert problems == []
    assert len(seen) == 48 and max(seen) <= most
    counted, there = held()
    assert counted == there == made.stats()["bytes"] <= most
    for person in people:
        for item in data(api("GET", "/v1/query/jobs?limit=100", principal=person))["items"]:
            api("DELETE", "/v1/query/jobs/%s" % item["job_id"], principal=person)
    assert made.stats() == {"active": 0, "holding": 0, "bytes": 0}


# --------------------------------------------------------------------------- the server


def test_on_the_server_the_limits_are_its_settings(tmp_path):
    app = build(tmp_path / "data", query_jobs_max_per_owner=1, query_jobs_max_active=2,
                query_jobs_max_result_bytes=1 << 20)
    try:
        people = [member(app, "person%d" % number, indexes=["prod"]) for number in range(3)]
        hold = threading.Event()
        real = app.query

        def held(*args, **kwargs):
            assert hold.wait(10)
            return real(*args, **kwargs)

        app.query = held
        try:
            answers = [call(app, app.router, "POST", "/v1/query/jobs", TWO_HOURS,
                            principal=person) for person in people[:2]]
            assert [answer.status for answer in answers] == [202, 202]
            own = call(app, app.router, "POST", "/v1/query/jobs", TWO_HOURS, principal=people[0])
            assert (own.status, data(own)["error"]["code"]) == (429, "too_many_jobs")
            full = call(app, app.router, "POST", "/v1/query/jobs", TWO_HOURS,
                        principal=people[2])
            assert (full.status, data(full)["error"]["code"]) == (429, "job_queue_full")
        finally:
            app.query = real
            hold.set()
        manager = app.services["queryapi"].jobs
        ids = [data(answer)["job_id"] for answer in answers]
        for job_id in ids:
            assert manager.wait(job_id)
        # A megabyte of memory holds the rows of a few jobs over 120 events, not of ten.
        pat = people[0]
        for _ in range(10):
            made = call(app, app.router, "POST", "/v1/query/jobs", TWO_HOURS, principal=pat)
            assert made.status == 202, data(made)
            ids.append(data(made)["job_id"])
            assert manager.wait(ids[-1])
        assert 0 < manager.stats()["bytes"] <= 1 << 20
        listed = data(call(app, app.router, "GET", "/v1/query/jobs?limit=100",
                           principal=pat))["items"]
        codes = [(item["error"] or {}).get("code") for item in reversed(listed)]
        # The other caller holds one result, less than Pat: it is not the one to go.
        other = data(call(app, app.router, "GET", "/v1/query/jobs/%s?limit=1000" % ids[1],
                          principal=people[1]))
        assert other["status"] == "done" and len(other["result"]["events"]) == 120
        kept = manager.stats()["holding"] - 1
        assert 0 < kept < 10
        assert codes == ["result_dropped"] * (11 - kept) + [None] * kept
    finally:
        shut(app)


@pytest.mark.parametrize("name, default, low, high", [
    ("query_jobs_max_per_owner", 10, 1, 100000),
    ("query_jobs_max_active", 100, 1, 100000),
    ("query_jobs_max_result_bytes", 512 * 1024 * 1024, 1024 * 1024, 1 << 40),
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


def test_without_a_server_the_limits_are_the_servers_defaults():
    """An app made by hand has no settings. The job manager then uses these."""
    assert jobs_module.MAX_ACTIVE_PER_OWNER == server_config.SETTINGS[
        "query_jobs_max_per_owner"][1]
    assert jobs_module.MAX_ACTIVE == server_config.SETTINGS["query_jobs_max_active"][1]
    assert jobs_module.MAX_RESULT_BYTES == server_config.SETTINGS[
        "query_jobs_max_result_bytes"][1]
