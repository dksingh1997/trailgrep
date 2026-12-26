"""Several threads on one database file: optimistic concurrency and atomic counters."""

import os
import sqlite3
import threading
import time

import pytest

from trailgrep.store import BusyError, DuplicateError, Store, VersionConflictError


def _run(workers):
    threads = [threading.Thread(target=worker) for worker in workers]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert not any(thread.is_alive() for thread in threads)


def test_two_threads_updating_the_same_version_one_wins(store):
    record = store.create("saved_queries", {"name": "shared", "query": "start"})
    barrier = threading.Barrier(2)
    outcomes = []

    def writer(text):
        def work():
            barrier.wait(10)
            try:
                store.update("saved_queries", record.id, {"name": "shared", "query": text},
                             version=1, actor="usr_%s" % text)
                outcomes.append(("ok", text))
            except VersionConflictError as err:
                outcomes.append(("conflict", err.actual))
        return work

    _run([writer("left"), writer("right")])
    assert sorted(kind for kind, _ in outcomes) == ["conflict", "ok"]
    winner = [text for kind, text in outcomes if kind == "ok"][0]
    final = store.get("saved_queries", record.id)
    assert final.version == 2 and final.body["query"] == winner
    assert [item for item in outcomes if item[0] == "conflict"][0][1] == 2
    # Exactly one update was audited: the loser left no trace of a change.
    updates = [e for e in store.drain_audit() if e["action"] == "saved_query.update"]
    assert len(updates) == 1 and updates[0]["actor"]["id"] == "usr_%s" % winner


def test_many_rounds_of_racing_writers_never_lose_or_double_apply(store):
    record = store.create("cases", {"title": "race", "tasks": []})
    rounds, writers = 15, 4
    wins = []
    lock = threading.Lock()

    def worker(name):
        def work():
            for _ in range(rounds):
                while True:
                    current = store.get("cases", record.id)
                    body = dict(current.body)
                    body["tasks"] = body["tasks"] + [{"title": "%s-%d" % (name, len(body["tasks"]))}]
                    try:
                        store.update("cases", record.id, body, version=current.version)
                    except VersionConflictError:
                        continue
                    with lock:
                        wins.append(name)
                    break
        return work

    _run([worker("w%d" % number) for number in range(writers)])
    final = store.get("cases", record.id)
    assert len(wins) == rounds * writers
    assert len(final.body["tasks"]) == rounds * writers  # no lost update
    assert final.version == 1 + rounds * writers


def test_mutate_is_atomic_across_threads(store):
    record = store.create("cases", {"title": "counter", "notes": []})

    def work():
        for _ in range(25):
            store.mutate("cases", record.id, lambda body: body["notes"].append({"text": "x"}))

    _run([work] * 4)
    assert len(store.get("cases", record.id).body["notes"]) == 100


def test_unique_name_holds_under_a_race(store):
    barrier = threading.Barrier(6)
    outcomes = []

    def work():
        barrier.wait(10)
        try:
            store.create("lookup_tables", {"name": "only_one"})
            outcomes.append("ok")
        except DuplicateError:
            outcomes.append("duplicate")

    _run([work] * 6)
    assert sorted(outcomes) == ["duplicate"] * 5 + ["ok"]
    assert store.count("lookup_tables") == 1


def test_usage_counters_add_up_across_threads(store):
    def work():
        for _ in range(50):
            store.add_usage(index="main", bytes_ingested=10, events_ingested=1)

    _run([work] * 4)
    assert store.usage(group_by=())[0]["bytes_ingested"] == 2000
    assert store.usage(group_by=())[0]["events_ingested"] == 200


def test_each_thread_gets_its_own_connection(store):
    seen = []

    def work():
        seen.append(store._conn())
        seen.append(store._conn())

    _run([work, work])
    assert seen[0] is seen[1] and seen[2] is seen[3] and seen[0] is not seen[2]
    assert all(store._conn() is not one for one in seen)


def test_the_connection_of_a_thread_that_ended_is_closed(store):
    # A server answers every request on a new thread: a connection that outlived its
    # thread would hold the database file open until the process ends.
    kept = []

    def work():
        store.count("cases")
        kept.append(store._conn())

    mine = store._conn()
    for _ in range(40):
        _run([work, work])
    assert len(kept) == 80 and len(set(map(id, kept))) == 80
    _run([work])
    assert len(store._conns) <= 2, "this thread's, and the one of the thread that just ended"
    for old in kept[:80]:
        with pytest.raises(sqlite3.ProgrammingError):
            old.execute("SELECT 1")
    assert store._conn() is mine and store.count("cases") == 0


def test_threads_that_come_and_go_do_not_keep_files_open(store):
    if not os.path.isdir("/dev/fd"):
        pytest.skip("no /dev/fd to count open files with")

    def work():
        store.count("cases")

    _run([work])
    before = len(os.listdir("/dev/fd"))
    for _ in range(60):
        _run([work, work])
    assert len(os.listdir("/dev/fd")) - before <= 6


def test_two_store_objects_on_one_file_see_each_other(db_path, clock):
    with Store(db_path, env={}, clock=clock) as first, Store(db_path, env={}, clock=clock) as second:
        record = first.create("saved_queries", {"name": "a", "query": "*"})
        assert second.get("saved_queries", record.id).version == 1
        second.update("saved_queries", record.id, {"name": "a", "query": "b"}, version=1)
        with pytest.raises(VersionConflictError):
            first.update("saved_queries", record.id, {"name": "a", "query": "c"}, version=1)


def test_failed_transaction_leaves_no_partial_change(store):
    with pytest.raises(RuntimeError):
        with store.transaction():
            store.create("saved_queries", {"name": "a", "query": "*"})
            store.create("cases", {"title": "c"})
            raise RuntimeError("boom")
    assert store.count("saved_queries") == 0 and store.count("cases") == 0
    assert store.drain_audit() == []  # the audit events rolled back with the changes


def test_nested_transaction_can_fail_alone(store):
    with store.transaction():
        store.create("saved_queries", {"name": "kept", "query": "*"})
        with pytest.raises(DuplicateError):
            with store.transaction():
                store.create("lookup_tables", {"name": "t"})
                store.create("lookup_tables", {"name": "t"})
    assert store.count("saved_queries") == 1
    assert store.count("lookup_tables") == 0
    assert [event["action"] for event in store.drain_audit()] == ["saved_query.create"]


def test_memory_store_is_shared_by_threads(clock):
    with Store(":memory:", env={}, clock=clock) as store:
        record = store.create("cases", {"title": "c", "notes": []})

        def work():
            for _ in range(20):
                store.mutate("cases", record.id, lambda body: body["notes"].append({"text": "x"}))

        _run([work] * 3)
        assert len(store.get("cases", record.id).body["notes"]) == 60


# --- one writer at a time: what the others are told ----------------------------------------

class _Holder(object):
    """A thread that keeps the store's write lock until `release` is called."""

    def __init__(self, store):
        self.store = store
        self.held, self.free = threading.Event(), threading.Event()
        self.thread = threading.Thread(target=self._work)

    def _work(self):
        with self.store.transaction():
            self.held.set()
            self.free.wait(30)

    def __enter__(self):
        self.thread.start()
        assert self.held.wait(10)
        return self

    def __exit__(self, *exc):
        self.free.set()
        self.thread.join(30)
        assert not self.thread.is_alive()


def _key(store):
    user = store.create("users", {"username": "alice"})
    return store.create("api_keys", {"name": "k", "user_id": user.id, "key_hash": "ab" * 32,
                                     "prefix": "tgk_abcd"}, internal=True)


def test_a_writer_that_waited_too_long_is_told_busy_and_changes_nothing(db_path, env):
    store = Store(db_path, env=env, busy_timeout=0.2)
    try:
        with _Holder(store):
            began = time.monotonic()
            with pytest.raises(BusyError) as caught:
                store.create("saved_queries", {"name": "late", "query": "*"})
            assert 0.15 < time.monotonic() - began < 5
        err = caught.value
        assert (err.status, err.code, err.retry_after) == (503, "busy", 2)
        assert err.to_dict() == {"error": {
            "code": "busy", "message": "Another change is still being written, so this one "
                                       "was not made. Try again in a moment."}}
        assert store.count("saved_queries") == 0
        # Once the other writer is done the same call goes through.
        assert store.create("saved_queries", {"name": "late", "query": "*"}).version == 1
    finally:
        store.close()


def test_a_touch_that_does_not_wait_is_skipped_while_another_writer_works(store):
    key = _key(store)
    with _Holder(store):
        began = time.monotonic()
        assert store.touch("api_keys", key.id, {"last_used_at": "2026-12-20T12:00:00.000000Z"},
                           wait=False) is False
        assert time.monotonic() - began < 2          # the busy timeout is ten seconds
        assert "last_used_at" not in store.get("api_keys", key.id).body
    # The connection waits as long as before for its next ordinary write.
    waits = store._conn().execute("PRAGMA busy_timeout").fetchone()[0]
    assert waits == int(store.busy_timeout * 1000) == 10000
    assert store.touch("api_keys", key.id, {"last_used_at": "2026-12-20T12:00:00.000000Z"},
                       wait=False) is True
    assert store.get("api_keys", key.id).body["last_used_at"].startswith("2026-12-20")


def test_a_touch_that_waits_is_still_told_busy(db_path, env):
    store = Store(db_path, env=env, busy_timeout=0.2)
    try:
        key = _key(store)
        with _Holder(store):
            with pytest.raises(BusyError):
                store.touch("api_keys", key.id, {"last_used_at": "2026-12-20T12:00:00.000000Z"})
    finally:
        store.close()


def test_a_touch_that_does_not_wait_inside_a_transaction_is_part_of_it(store):
    key = _key(store)
    with store.transaction():
        assert store.touch("api_keys", key.id, {"last_used_at": "2026-12-20T12:00:00.000000Z"},
                           wait=False) is True
    assert store.get("api_keys", key.id).body["last_used_at"].startswith("2026-12-20")


def test_a_store_in_memory_skips_the_touch_the_same_way(env):
    store = Store(":memory:", env=env)
    try:
        key = _key(store)
        with _Holder(store):
            assert store.touch("api_keys", key.id, {"last_used_at": "x"}, wait=False) is False
        assert store.touch("api_keys", key.id, {"last_used_at": "x"}, wait=False) is True
    finally:
        store.close()
