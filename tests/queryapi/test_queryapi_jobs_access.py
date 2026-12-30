"""Query jobs: rows read under one data scope are not shown under another.

A job keeps its rows in memory for an hour. A role can change in that hour: an index is
taken away, a filter is added, a field is hidden. `POST /v1/query` asks for the caller's
rights on every call and so follows at once. The rows of a job were read before, and a
job only checked whose it was: its rows stayed readable until they expired.

These tests run on the real server app, where `app.query` applies the data scope.
"""

import threading

import pytest
from queryapi_testlib import data
from test_queryapi_jobs import TWO_HOURS
from test_queryapi_server import ask, build, member, person, real, shut  # noqa: F401

from trailgrep.api.testing import call
from trailgrep.auth import DataScope, Grant, Principal
from trailgrep.queryapi import held

SECRET = {"query": "_index=secret", "start": "-2h", "end": "now"}
LOGINS = {"query": "ConsoleLogin", "start": "-2h", "end": "now"}
#: One call, not slices: 24 sign-ins in `prod`, 26 with the two in `secret`.
COUNT = {"query": "ConsoleLogin | stats count() as n", "start": "-2h", "end": "now"}


def finish(real, ask, principal, body):
    """Run one job to its end; return its id and what it then shows."""
    made = ask("POST", "/v1/query/jobs", body, principal=principal)
    assert made.status == 202, data(made)
    job_id = data(made)["job_id"]
    assert manager(real).wait(job_id)
    return job_id, show(ask, principal, job_id)


def show(ask, principal, job_id):
    answer = ask("GET", "/v1/query/jobs/%s?limit=1000" % job_id, principal=principal)
    assert answer.status == 200, data(answer)
    return data(answer)


def manager(real):
    return real.services["queryapi"].jobs


def change(real, username, **fields):
    real.store.patch("roles", "role-%s" % username, fields)


def ended_for_access(view, before=None):
    """The job is failed with `access_changed`, shows no row and says what to do."""
    assert (view["status"], view["total_rows"], view["more"]) == ("failed", 0, False), view
    assert view["result"] is None
    assert view["error"]["code"] == "access_changed"
    assert "Run the query again" in view["error"]["message"]
    if before is not None:      # it ended when it ended, and expires when it would have
        assert (view["finished_at"], view["expires_at"]) == (before["finished_at"],
                                                             before["expires_at"])
    return True


# --------------------------------------------------------------------------- a finished job


def test_rows_are_not_served_after_the_index_was_taken_away(real, ask, person):
    pat = person("pat", indexes=["prod", "secret"])
    job_id, before = finish(real, ask, pat, SECRET)
    assert before["status"] == "done"
    assert {event["_id"][:7] for event in before["result"]["events"]} == {"secret-"}
    assert manager(real).stats()["bytes"] > 0
    change(real, "pat", indexes=["prod"])
    assert ask("POST", "/v1/query", SECRET, principal=pat).status == 403
    assert ended_for_access(show(ask, pat, job_id), before)
    assert manager(real).stats() == {"active": 0, "holding": 0, "bytes": 0}
    # The rows are gone for good: giving the index back does not bring them back.
    change(real, "pat", indexes=["prod", "secret"])
    assert ended_for_access(show(ask, pat, job_id), before)
    assert real.store.find("query_jobs", job_id).body["status"] == "failed"
    # Running it again is what works.
    _, again = finish(real, ask, pat, SECRET)
    assert again["status"] == "done" and len(again["result"]["events"]) == 10


def test_rows_are_not_served_after_a_filter_was_put_on_the_role(real, ask, person):
    pat = person("pat", indexes=["prod"])
    job_id, before = finish(real, ask, pat, TWO_HOURS)
    assert len(before["result"]["events"]) == 120
    change(real, "pat", restriction_filter="eventName=ConsoleLogin")
    assert ended_for_access(show(ask, pat, job_id), before)
    _, again = finish(real, ask, pat, TWO_HOURS)
    assert {event["eventName"] for event in again["result"]["events"]} == {"ConsoleLogin"}


def test_rows_are_not_served_after_a_field_was_hidden(real, ask, person):
    pat = person("pat", indexes=["prod"])
    job_id, before = finish(real, ask, pat, TWO_HOURS)
    assert all("sourceIPAddress" in event for event in before["result"]["events"])
    change(real, "pat", masked_fields=["sourceIPAddress"])
    assert ended_for_access(show(ask, pat, job_id), before)
    _, again = finish(real, ask, pat, TWO_HOURS)
    assert len(again["result"]["events"]) == 120
    assert not any("sourceIPAddress" in event for event in again["result"]["events"])


def test_a_table_is_not_served_either(real, ask, person):
    pat = person("pat", indexes=["prod", "secret"])
    job_id, before = finish(real, ask, pat, {
        "query": "_index=secret | stats count() as n by eventName", "start": "-2h"})
    assert before["status"] == "done" and before["result"]["rows"]
    change(real, "pat", indexes=["prod"])
    assert ended_for_access(show(ask, pat, job_id), before)


def test_the_list_shows_the_job_as_failed_and_its_rows_are_dropped(real, ask, person):
    pat = person("pat", indexes=["prod", "secret"])
    job_id, _ = finish(real, ask, pat, SECRET)
    other, _ = finish(real, ask, person("ben", indexes=["prod"]), TWO_HOURS)
    held_by_ben = manager(real).stats()["bytes"] - 0
    change(real, "pat", indexes=["prod"])
    listed = data(ask("GET", "/v1/query/jobs", principal=pat))["items"]
    assert [(item["job_id"], item["status"], (item["error"] or {}).get("code"),
             item["total_rows"]) for item in listed] == [(job_id, "failed", "access_changed", 0)]
    # Pat's rows went; Ben's, whose scope did not change, are where they were.
    assert manager(real).stats()["holding"] == 1
    assert 0 < manager(real).stats()["bytes"] < held_by_ben
    assert other != job_id


def test_a_change_that_leaves_the_scope_as_it_was_keeps_the_rows(real, ask, person):
    pat = person("pat", indexes=["prod", "secret"])
    job_id, before = finish(real, ask, pat, SECRET)
    # Somebody else's role, a permission that opens no index, and a second role that
    # says what the first says or that opens nothing.
    person("ben", indexes=["prod"])
    change(real, "ben", indexes=["prod", "secret"], masked_fields=["bytes"])
    change(real, "pat", permissions=["query:run", "indexes:read", "dashboards:read"])
    real.store.create("roles", {"name": "same-again", "permissions": ["query:run"],
                                "indexes": ["secret", "prod"]})
    real.store.create("roles", {"name": "opens-nothing", "permissions": ["query:run"],
                                "indexes": []})
    real.auth.set_roles(pat.user_id, ["role-pat", "same-again", "opens-nothing"])
    after = show(ask, pat, job_id)
    assert after["status"] == "done"
    assert after["result"]["events"] == before["result"]["events"]


def test_a_wider_scope_ends_the_job_too(real, ask, person):
    """The rows a job holds are then no longer what the query returns. The rule has no
    exception to get wrong: any change of the scope, and the query is run again."""
    pat = person("pat", indexes=["prod"])
    job_id, before = finish(real, ask, pat, LOGINS)
    assert len(before["result"]["events"]) == 24
    change(real, "pat", indexes=["prod", "secret"])
    assert ended_for_access(show(ask, pat, job_id), before)
    _, again = finish(real, ask, pat, LOGINS)
    assert len(again["result"]["events"]) == 26


def test_an_account_that_is_no_longer_active_reads_nothing(real, ask, person):
    pat = person("pat", indexes=["prod", "secret"])
    job_id, before = finish(real, ask, pat, SECRET)
    real.auth.disable_user(pat.user_id)
    refused = ask("GET", "/v1/query/jobs/%s" % job_id, principal=pat)
    assert refused.status in (401, 403)
    # And when something reaches the job manager all the same, it gives no rows.
    view = manager(real).get(pat, job_id, 0, 1000)
    assert ended_for_access(view, before)
    assert "no longer active" in view["error"]["message"]
    assert manager(real).stats()["bytes"] == 0


# --------------------------------------------------------------------------- a running job


class Slices(object):
    """Stands in for `app.query`: does something before or after the call with a given
    number, and can hold the worker before it."""

    def __init__(self, app):
        self.real = app.query
        self.calls = 0
        self.before = {}
        self.after = {}
        self.hold_at = None
        self.held = threading.Event()
        self.go_on = threading.Event()

    def __call__(self, *args, **kwargs):
        self.calls += 1
        number = self.calls
        act = self.before.get(number)
        if act is not None:
            act()
        if self.hold_at == number:
            self.held.set()
            assert self.go_on.wait(10)
        try:
            return self.real(*args, **kwargs)
        finally:
            act = self.after.get(number)
            if act is not None:
                act()


@pytest.fixture
def slices(real, monkeypatch):
    found = Slices(real)
    monkeypatch.setattr(real, "query", found)
    yield found
    found.go_on.set()


def test_a_job_ends_when_the_scope_changes_between_two_slices(real, ask, person, slices):
    """The first three slices are read with the index `secret`, the fourth without. A job
    used to go on and end `done`, holding rows of both scopes."""
    pat = person("pat", indexes=["prod", "secret"])
    slices.before[4] = lambda: change(real, "pat", indexes=["prod"])
    job_id, view = finish(real, ask, pat, LOGINS)
    assert ended_for_access(view)
    assert slices.calls == 4                       # and no further slice was read
    assert manager(real).stats() == {"active": 0, "holding": 0, "bytes": 0}
    assert real.store.find("query_jobs", job_id).body["rows"] == 0


def test_the_rows_found_so_far_are_not_paged_under_a_new_scope(real, ask, person, slices):
    pat = person("pat", indexes=["prod", "secret"])
    slices.hold_at = 4
    made = data(ask("POST", "/v1/query/jobs", LOGINS, principal=pat))
    assert slices.held.wait(10)
    running = show(ask, pat, made["job_id"])
    assert running["status"] == "running" and running["total_rows"] > 0
    change(real, "pat", indexes=["prod"])
    assert ended_for_access(show(ask, pat, made["job_id"]))
    # The worker is told too: it reads no further slice and leaves the job as it is.
    slices.go_on.set()
    assert manager(real).wait(made["job_id"])
    assert slices.calls == 4
    assert ended_for_access(show(ask, pat, made["job_id"]))
    assert manager(real).stats() == {"active": 0, "holding": 0, "bytes": 0}


def test_a_job_whose_account_ends_while_it_runs_fails_and_keeps_nothing(real, ask, person,
                                                                        slices):
    pat = person("pat", indexes=["prod", "secret"])
    slices.before[4] = lambda: real.auth.disable_user(pat.user_id)
    made = data(ask("POST", "/v1/query/jobs", LOGINS, principal=pat))
    assert manager(real).wait(made["job_id"])
    body = real.store.find("query_jobs", made["job_id"]).body
    assert (body["status"], body["rows"]) == ("failed", 0)
    assert manager(real).stats() == {"active": 0, "holding": 0, "bytes": 0}
    assert slices.calls == 4


def test_rows_a_worker_is_about_to_keep_are_not_kept_once_the_job_has_ended(real, ask, person,
                                                                            monkeypatch):
    """The worker has read under the old scope and is held just before it keeps the rows.
    The job is read under the new scope: it ends there, and the rows never arrive."""
    pat = person("pat", indexes=["prod", "secret"])
    jobs = manager(real)
    keep, reached, go_on = jobs._keep, threading.Event(), threading.Event()

    def held_back(run, rows, columns=None):
        reached.set()
        assert go_on.wait(10)
        return keep(run, rows, columns)

    monkeypatch.setattr(jobs, "_keep", held_back)
    try:
        made = data(ask("POST", "/v1/query/jobs", SECRET, principal=pat))
        assert reached.wait(10)
        change(real, "pat", indexes=["prod"])
        assert ended_for_access(show(ask, pat, made["job_id"]))
    finally:
        go_on.set()
    assert jobs.wait(made["job_id"])
    assert ended_for_access(show(ask, pat, made["job_id"]))
    assert jobs.stats() == {"active": 0, "holding": 0, "bytes": 0}
    assert real.store.find("query_jobs", made["job_id"]).body["rows"] == 0


def test_what_a_job_keeps_was_read_under_the_scope_it_remembers(real, ask, person, slices):
    """The role is widened just after the job has read the caller's rights and narrowed
    again before the query returns: on both sides of the query the scope is the same.
    The job hands its query the rights it read, so the rows are of that scope. A query
    that read the rights for itself would have counted the two events of `secret`, and
    the job would have kept that count under the mark of the scope without `secret`."""
    pat = person("pat", indexes=["prod"])
    slices.before[1] = lambda: change(real, "pat", indexes=["prod", "secret"])
    slices.after[1] = lambda: change(real, "pat", indexes=["prod"])
    job_id, view = finish(real, ask, pat, COUNT)
    assert slices.calls == 1
    assert view["status"] == "done" and view["result"]["rows"] == [[24]]
    # The control: what the same query counts with the wider role.
    change(real, "pat", indexes=["prod", "secret"])
    _, wide = finish(real, ask, pat, COUNT)
    assert wide["result"]["rows"] == [[26]]


def test_a_scope_that_changed_while_a_query_ran_ends_the_job(real, ask, person, slices):
    """Read under the scope the job had, which is not the caller's any more when the
    query returns: nothing is kept."""
    pat = person("pat", indexes=["prod", "secret"])
    slices.after[1] = lambda: change(real, "pat", indexes=["prod"])
    job_id, view = finish(real, ask, pat, COUNT)
    assert ended_for_access(view)
    assert manager(real).stats() == {"active": 0, "holding": 0, "bytes": 0}


def test_the_server_runs_a_query_under_the_rights_it_is_handed(real, person):
    """`App.query(principal, ..., access=...)`: what lets a job know the scope of its rows."""
    pat = person("pat", indexes=["prod", "secret"])
    with_secret = real.access.context(pat)
    change(real, "pat", indexes=["prod"])

    def count(**options):
        return len(real.query(pat, "ConsoleLogin", "-2h", "now", limit=1000, **options).events)

    assert count() == 24                                    # it reads the rights itself
    assert count(access=real.access.context(pat)) == 24
    assert count(access=with_secret) == 26                  # exactly the rights it was given
    # Rights that were read for somebody else are not used.
    ben = person("ben", indexes=["prod", "secret"])
    assert count(access=real.access.context(ben)) == 24
    # And rights that are not active are refused as ever.
    real.auth.disable_user(pat.user_id)
    with pytest.raises(Exception) as refused:
        count(access=real.access.context(pat))
    assert getattr(refused.value, "status", None) == 403


def test_a_job_that_waits_runs_under_the_scope_of_the_moment_it_runs(tmp_path):
    """Nothing was read for it yet, so there is nothing to take away: it is not ended
    for the change, and what it reads is what the caller may read then."""
    app = build(tmp_path / "data")
    try:
        from trailgrep.queryapi.service import QueryApi
        app.services["queryapi"] = QueryApi(app, workers=1)
        jobs = app.services["queryapi"].jobs
        pat = member(app, "pat", indexes=["prod", "secret"])
        gate, real_query = threading.Event(), app.query

        def held(*args, **kwargs):
            assert gate.wait(10)
            return real_query(*args, **kwargs)

        app.query = held
        send = lambda body: data(call(app, app.router, "POST", "/v1/query/jobs", body,  # noqa: E731
                                      principal=pat))["job_id"]
        first, named, unnamed = send(TWO_HOURS), send(SECRET), send(LOGINS)
        app.store.patch("roles", "role-pat", {"indexes": ["prod"]})
        waiting = data(call(app, app.router, "GET", "/v1/query/jobs/%s" % unnamed,
                            principal=pat))
        assert waiting["status"] == "queued" and waiting["error"] is None
        app.query = real_query
        gate.set()
        for job_id in (first, named, unnamed):
            assert jobs.wait(job_id)
        read = lambda job_id: data(call(  # noqa: E731
            app, app.router, "GET", "/v1/query/jobs/%s?limit=1000" % job_id, principal=pat))
        # The index it names is closed now: refused as `POST /v1/query` refuses it.
        refused = read(named)
        assert refused["status"] == "failed" and refused["error"]["code"] == "forbidden"
        found = read(unnamed)
        assert found["status"] == "done"
        assert {event["_id"][:5] for event in found["result"]["events"]} == {"prod-"}
        assert len(found["result"]["events"]) == 24
    finally:
        shut(app)


# --------------------------------------------------------------------------- the mark


def scope(*grants):
    return DataScope([Grant(*grant) for grant in grants])


def test_the_mark_of_a_scope_is_its_rules_and_nothing_else():
    one = held.digest(scope(("analyst", ["prod", "secret"], "team=a", ["token"])))
    assert one.startswith("scope:") and len(one) == 6 + 64
    # The name of the role, the order of its lists and a rule that is there twice.
    assert one == held.digest(scope(("renamed", ["secret", "prod"], "team=a", ["token"])))
    assert one == held.digest(scope(("a", ["prod", "secret"], "team=a", ["token"]),
                                    ("b", ["secret", "prod"], "team=a", ["token"])))
    # Every rule counts.
    others = [
        scope(("analyst", ["prod"], "team=a", ["token"])),
        scope(("analyst", ["prod", "secret"], None, ["token"])),
        scope(("analyst", ["prod", "secret"], "team=b", ["token"])),
        scope(("analyst", ["prod", "secret"], "team=a", [])),
        scope(("analyst", ["prod", "secret"], "team=a", ["token"], ["_audit"])),
        scope(("analyst", ["prod", "secret"], "team=a", ["token"]), ("more", ["other"])),
        scope(),
    ]
    marks = [held.digest(other) for other in others]
    assert one not in marks and len(set(marks)) == len(marks)
    # A scope that cannot be read has no mark, and no mark is equal to nothing.
    assert held.digest(None) is None and held.digest(object()) is None


def test_who_is_not_active_has_no_mark(real, person):
    pat = person("pat", indexes=["prod"])
    mark = held.scope_mark(real, pat)
    assert mark == held.digest(real.access.context(pat).scope) and mark is not None
    assert held.scope_mark(real, person("ben", indexes=["prod"])) == mark     # the same rules
    assert held.scope_mark(real, person("eve", indexes=["secret"])) != mark
    real.auth.disable_user(pat.user_id)
    assert held.scope_mark(real, pat) is None
    assert held.scope_mark(real, Principal("user", user_id="usr_nobody")) is None
    assert held.scope_mark(real, "not a principal") is None
    # `current` gives the rights the mark is of, to run a query under.
    dan = person("dan", indexes=["prod"])
    access, same = held.current(real, dan)
    assert same == mark == held.mark_of(access) and access.principal is dan and access.live

    class Bare(object):
        """An app with no access control: it applies no scope to a query either."""
    assert held.scope_mark(Bare(), pat) == held.NO_CONTROL
    assert held.current(Bare(), pat) == (None, held.NO_CONTROL)
