"""A user's query history when the same query runs twice at the same moment.

`History.record` keeps one entry for a query that is run again and counts the runs in
it. It used to read the newest entry, add one in Python and write the entry back, with
nothing between the read and the write to keep a second run out: two tabs, or a
dashboard and a script, both read the same count, and one run was lost. Two first runs
of a new query both added an entry. The look and the write are now one store
transaction.

The second run is started when the first has looked at the newest entry and has not
written yet, on a thread of its own, and the first goes on once the second has gone as
far as it can: to the store's write lock. What is asserted is the same whichever of
the two the system lets run first from there, so nothing is timed.
"""

import threading

from trailgrep.api.testing import FakeApp
from trailgrep.auth import Principal
from trailgrep.queryapi.saved import JOBS, History

QUERY = "eventName=ConsoleLogin | stats count() by sourceIPAddress"
MINE = {"record": "history"}


def someone(app, name="ann@example.com"):
    user = app.auth.create_user(name, roles=["analyst"])
    return Principal("user", user_id=user.id, username=name)


def second_run_in_the_gap(store, other_store, second):
    """The calling thread's first look at the history in `store` is answered; then
    `second()` runs on another thread until it asks `other_store` (the same store, or
    the one of a second server process) for the write lock. Returns the thread."""
    first_thread = threading.current_thread()
    at_the_write_lock = threading.Event()
    started = []
    real_list, real_begin = store.list, other_store._begin

    def begin(conn, wait):
        if threading.current_thread() is not first_thread:
            at_the_write_lock.set()
        return real_begin(conn, wait)

    def list_then_the_other_run(kind, *args, **kwargs):
        found = real_list(kind, *args, **kwargs)
        if kind == JOBS and not started and threading.current_thread() is first_thread:
            other = threading.Thread(target=second, name="second-tab")
            started.append(other)
            other.start()
            assert at_the_write_lock.wait(30), "the second run never reached the store"
        return found

    other_store._begin = begin
    store.list = list_then_the_other_run
    return started


def finish(started):
    assert len(started) == 1
    started[0].join(30)
    assert not started[0].is_alive(), "the second run did not finish"


def entries(app):
    return [(item.body["query"], item.body["runs"])
            for item in app.store.list(JOBS, MINE, order="desc").items]


def test_two_runs_of_one_query_at_the_same_moment_are_both_counted(tmp_path):
    app = FakeApp(tmp_path)
    ann = someone(app)
    history = History(app)
    history.record(ann, QUERY, "-1h", None)                              # run 1
    assert entries(app) == [(QUERY, 1)]
    started = second_run_in_the_gap(app.store, app.store,
                                    lambda: history.record(ann, QUERY, "-1h", None))
    history.record(ann, QUERY, "-1h", None)                              # runs 2 and 3
    finish(started)
    assert app.logs == [], app.logs
    assert entries(app) == [(QUERY, 3)], (
        "the query ran 3 times and its history says %r: a run was lost between the look "
        "at the count and the write" % (entries(app),))
    app.store.close()


def test_the_same_three_runs_one_after_the_other(tmp_path):
    """The control."""
    app = FakeApp(tmp_path)
    ann = someone(app)
    history = History(app)
    for _ in range(3):
        history.record(ann, QUERY, "-1h", None)
    assert entries(app) == [(QUERY, 3)] and app.logs == []
    app.store.close()


def test_two_first_runs_of_a_new_query_at_once_make_one_entry(tmp_path):
    """The step before a count exists: neither run finds an entry to add to."""
    app = FakeApp(tmp_path)
    ann = someone(app)
    history = History(app)
    history.record(ann, "eventName=StopLogging", "-1h", None)            # something older
    started = second_run_in_the_gap(app.store, app.store,
                                    lambda: history.record(ann, QUERY, "-1h", None))
    history.record(ann, QUERY, "-1h", None)
    finish(started)
    assert app.logs == [], app.logs
    assert entries(app) == [(QUERY, 2), ("eventName=StopLogging", 1)]
    app.store.close()


def test_two_server_processes_count_both_runs(tmp_path):
    """Each process has its own store connection and its own history object; the
    database file is what they share."""
    first, second = FakeApp(tmp_path), FakeApp(tmp_path)
    ann = someone(first)
    mine, theirs = History(first), History(second)
    mine.record(ann, QUERY, "-1h", None)
    started = second_run_in_the_gap(first.store, second.store,
                                    lambda: theirs.record(ann, QUERY, "-1h", None))
    mine.record(ann, QUERY, "-1h", None)
    finish(started)
    assert first.logs == [] and second.logs == [], (first.logs, second.logs)
    assert entries(first) == [(QUERY, 3)] == entries(second)
    second.store.close()
    first.store.close()


def test_another_persons_run_at_the_same_moment_is_their_own_entry(tmp_path):
    app = FakeApp(tmp_path)
    ann, bo = someone(app), someone(app, "bo@example.com")
    history = History(app)
    history.record(ann, QUERY, "-1h", None)
    started = second_run_in_the_gap(app.store, app.store,
                                    lambda: history.record(bo, QUERY, "-1h", None))
    history.record(ann, QUERY, "-1h", None)
    finish(started)
    assert history.list(ann)["items"][0]["runs"] == 2 and history.list(ann)["total"] == 1
    assert history.list(bo)["items"][0]["runs"] == 1 and history.list(bo)["total"] == 1
    app.store.close()


def test_the_limit_holds_when_two_new_queries_arrive_at_once(tmp_path):
    """The entries over the limit are counted and removed in the same transaction."""
    app = FakeApp(tmp_path)
    app.store.set_setting("query", {"history_per_user": 3})
    ann = someone(app)
    history = History(app)
    for number in range(3):
        history.record(ann, "eventName=Old%d" % number, "-1h", None)
    started = second_run_in_the_gap(app.store, app.store,
                                    lambda: history.record(ann, "eventName=NewB", "-1h", None))
    history.record(ann, "eventName=NewA", "-1h", None)
    finish(started)
    assert app.logs == [], app.logs
    assert sorted(entries(app)) == [("eventName=NewA", 1), ("eventName=NewB", 1),
                                    ("eventName=Old2", 1)]
    app.store.close()


def test_a_store_that_cannot_be_written_is_logged_and_the_query_is_not_failed(tmp_path):
    app = FakeApp(tmp_path)
    ann = someone(app)
    history = History(app)
    history.record(ann, QUERY, "-1h", None)

    def refuse(*args, **kwargs):
        raise RuntimeError("disk full")

    app.store.update = refuse
    history.record(ann, QUERY, "-1h", None)                              # does not raise
    del app.store.update
    assert len(app.logs) == 1 and "query history was not written" in app.logs[0]
    assert entries(app) == [(QUERY, 1)]
    history.record(ann, QUERY, "-1h", None)
    assert entries(app) == [(QUERY, 2)]                                  # nothing half done
    app.store.close()
