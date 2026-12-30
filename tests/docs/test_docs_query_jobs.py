"""docs/site: what the pages say about the limits of query jobs is what the server does.

`query/saved-and-jobs.md`, `query/errors.md`, `api/errors.md` and `api/rate-limits.md`
say how many jobs one caller and the whole server take, how much memory the rows of jobs
may take, and what a job looks like when its rows were dropped. The numbers are compared
with the server's settings, and the statements are made true on the real server app.
The same pages and `admin/data-scope.md` say that the rows of a job are shown only while
the caller's access is the one they were read under.
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import test_docs_query_api as api  # noqa: E402
import test_docs_query_examples as pages  # noqa: E402

from trailgrep.queryapi import jobs  # noqa: E402
from trailgrep.server import config  # noqa: E402

SITE = os.path.join(pages.ROOT, "docs", "site")
EVENTS = dict(api.DAY, query="_index=cloudtrail")


def page(*parts):
    with open(os.path.join(SITE, *parts), encoding="utf-8") as handle:
        return handle.read()


def answer(response):
    return api.as_json(api.body_text(response))


def test_docs_query_jobs_the_limits_on_the_pages_are_the_servers_defaults():
    defaults = dict((name, config.SETTINGS[name][1]) for name in (
        "query_jobs_max_per_owner", "query_jobs_max_active", "query_jobs_max_result_bytes"))
    assert defaults == {"query_jobs_max_per_owner": 10, "query_jobs_max_active": 100,
                        "query_jobs_max_result_bytes": 512 * 1024 * 1024}
    saved = page("query", "saved-and-jobs.md")
    for row in (
            "| Jobs queued or running for one owner | 10 | The server setting "
            "`query_jobs_max_per_owner` |",
            "| Jobs queued or running for all callers | 100 | The server setting "
            "`query_jobs_max_active` |",
            "| Memory for the rows of all jobs | 512 MiB, estimated | The server setting "
            "`query_jobs_max_result_bytes` |"):
        assert row in saved, row
    errors = page("query", "errors.md")
    for row in (
            "| Jobs queued or running for one owner | 10, or the server setting "
            "`query_jobs_max_per_owner` | `too_many_jobs` |",
            "| Jobs queued or running for all callers | 100, or the server setting "
            "`query_jobs_max_active` | `job_queue_full` |",
            "| Memory for the rows of all jobs | 512 MiB, or the server setting "
            "`query_jobs_max_result_bytes` |"):
        assert row in errors, row
    limits = page("api", "rate-limits.md")
    for row in ("| Query jobs queued or running, for each caller | "
                "`query_jobs_max_per_owner`, 10 | 429 `too_many_jobs`.",
                "| Query jobs queued or running, for all callers | `query_jobs_max_active`, "
                "100 | 429 `job_queue_full`.",
                "| Memory for the rows that query jobs keep | `query_jobs_max_result_bytes`, "
                "512 MiB |"):
        assert row in limits, row
    for name in ("too_many_jobs", "job_queue_full"):
        assert "| `%s` | 429 |" % name in page("api", "errors.md"), name
    # "six bytes for each byte of a row written as JSON"
    assert jobs.MEMORY_PER_TEXT_BYTE == 6
    assert "six\n  bytes for each byte of a row written as JSON" in saved
    assert "six bytes for each byte of a row written as JSON" in page(
        "operations", "configuration.md")


def test_docs_query_jobs_a_result_that_was_dropped_says_result_dropped(tmp_path):
    """saved-and-jobs.md: "When the rows a job has just read do not fit, results of
    finished jobs are dropped until they do. ... of its results the one that was read
    longest ago. A job whose result was dropped shows the status `failed` with the code
    `result_dropped`." And errors.md, "Errors inside a job"."""
    server = api.Server(str(tmp_path / "small"),
                        config={"query_jobs_max_result_bytes": 1024 * 1024})
    try:
        made = []
        for _ in range(200):
            job = answer(server.send("POST", "/v1/query/jobs", EVENTS))
            server.wait(job["job_id"])
            made.append(job["job_id"])
            # The list shows the state of each job and reads no rows.
            listed = answer(server.send("GET", "/v1/query/jobs?limit=500"))["items"]
            if any(item["status"] != "done" for item in listed):
                break
        states = dict((item["job_id"], item["status"]) for item in listed)
        first = answer(server.send("GET", "/v1/query/jobs/%s" % made[0]))
        newest = answer(server.send("GET", "/v1/query/jobs/%s" % made[-1]))
        held = server.app.services["queryapi"].jobs.stats()["bytes"]
    finally:
        server.close()
    assert 2 < len(made) < 200, "one megabyte holds the rows of a few of these jobs"
    # The oldest, which nobody read, is the one that went.
    assert [states[job_id] for job_id in made] == ["failed"] + ["done"] * (len(made) - 1)
    assert first["status"] == "failed" and first["error"]["code"] == "result_dropped", first
    assert first["total_rows"] == 0 and first["result"] is None
    assert "Run the query again" in first["error"]["message"]
    assert newest["status"] == "done" and newest["total_rows"] > 0
    assert 0 < held <= 1024 * 1024
    for name in (("query", "errors.md"), ("query", "saved-and-jobs.md"),
                 ("api", "rate-limits.md")):
        assert "`result_dropped`" in page(*name), name


def test_docs_query_jobs_a_job_that_does_not_fit_keeps_what_fits(tmp_path):
    """saved-and-jobs.md: "the job keeps the rows that fit. It ends as `done` with `more`
    set to `true`, and a note in `result.meta.notes` names the setting." The smallest
    memory the setting takes is one mebibyte; 600 events of two kilobytes are more."""
    engine = api.data.build_engine()
    engine.create_index("bulk")
    engine.add("bulk", [{"_time": "2026-12-20T12:%02d:%02dZ" % (number // 60, number % 60),
                         "_type": "custom:json", "n": number, "msg": "x" * 2000}
                        for number in range(600)])
    server = api.Server(str(tmp_path / "bulk"), engine=engine,
                        config={"query_jobs_max_result_bytes": 1024 * 1024})
    try:
        job = answer(server.send("POST", "/v1/query/jobs", dict(api.DAY, query="_index=bulk")))
        server.wait(job["job_id"])
        cut = answer(server.send("GET", "/v1/query/jobs/%s?limit=1000" % job["job_id"]))
        held = server.app.services["queryapi"].jobs.stats()["bytes"]
    finally:
        server.close()
    assert cut["status"] == "done" and cut["more"] is True, cut
    assert 0 < cut["total_rows"] < 600 and len(cut["result"]["events"]) == cut["total_rows"]
    assert 0 < held <= 1024 * 1024
    notes = [note for note in cut["result"]["meta"]["notes"]
             if "`query_jobs_max_result_bytes`" in note]
    assert len(notes) == 1, cut["result"]["meta"]["notes"]
    assert "only the first %d events are kept" % cut["total_rows"] in notes[0]


def test_docs_query_jobs_rows_follow_the_callers_access(tmp_path):
    """saved-and-jobs.md: "The rows are shown only while your access is still the same.
    After any change of it ... the job shows the status `failed` with the code
    `access_changed`, in the list too, and its rows are dropped. ... Run the query
    again: it reads what you may read now." errors.md lists the code under "Errors
    inside a job", and admin/data-scope.md says it of every answer the server keeps."""
    server = api.Server(str(tmp_path / "access"))
    try:
        pat = server.person("pat", indexes=["cloudtrail", "okta"])
        body = dict(api.DAY, query="alice")
        job = answer(server.send("POST", "/v1/query/jobs", body, pat))
        server.wait(job["job_id"])
        url = "/v1/query/jobs/%s?limit=1000" % job["job_id"]
        before = answer(server.send("GET", url, principal=pat))
        server.app.store.patch("roles", "role-pat", {"indexes": ["okta"]})
        after = answer(server.send("GET", url, principal=pat))
        listed = answer(server.send("GET", "/v1/query/jobs", principal=pat))["items"]
        held = server.app.services["queryapi"].jobs.stats()
        again = answer(server.send("POST", "/v1/query/jobs", body, pat))
        server.wait(again["job_id"])
        now = answer(server.send("GET", "/v1/query/jobs/%s?limit=1000" % again["job_id"],
                                 principal=pat))
    finally:
        server.close()

    def indexes(view):
        return sorted(set(event["_index"] for event in view["result"]["events"]))

    assert before["status"] == "done" and indexes(before) == ["cloudtrail", "okta"], before
    assert after["status"] == "failed" and after["error"]["code"] == "access_changed", after
    assert after["total_rows"] == 0 and after["result"] is None
    assert "Run the query again" in after["error"]["message"]
    assert [(item["job_id"], item["status"], item["error"]["code"], item["total_rows"])
            for item in listed] == [(job["job_id"], "failed", "access_changed", 0)]
    assert held == {"active": 0, "holding": 0, "bytes": 0}
    assert now["status"] == "done" and indexes(now) == ["okta"], now
    for name in (("query", "saved-and-jobs.md"), ("query", "errors.md"),
                 ("admin", "data-scope.md")):
        assert "`access_changed`" in page(*name), name
