"""A store that is closed while another thread works on it.

SQLite does not allow a connection to be closed under a thread that is inside a call on
it. Where SQLite is built for one thread per connection (macOS) the process ended with a
segmentation fault; elsewhere the thread found its connection closed in the middle of a
transaction. A server that stops closes its store while a worker that outlived the stop
may still write.
"""

import json
import os
import sqlite3
import subprocess
import sys
import threading

import pytest

from trailgrep.store import Store, StoreError

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

CHILD = r'''
import json, os, sys, threading, time
from trailgrep.store import Store, StoreError

folder, rounds, writers = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
seen = {}
lock = threading.Lock()


def note(name):
    with lock:
        seen[name] = seen.get(name, 0) + 1


for number in range(rounds):
    store = Store(os.path.join(folder, "round-%d.db" % number), secret_key="k" * 32,
                  busy_timeout=5.0)
    going = threading.Event()

    def work(kind):
        going.wait(10)
        try:
            while True:
                if kind % 2:
                    store.add_usage(index="main", bytes_ingested=1, events_ingested=1)
                else:
                    store.count("cases")
                    store.create("cases", {"title": "one of many"})
        except StoreError as err:
            note("closed" if str(err) == "store is closed" else "StoreError: %s" % err)
        except BaseException as err:
            note("%s: %s" % (type(err).__name__, err))

    threads = [threading.Thread(target=work, args=(n,), daemon=True) for n in range(writers)]
    for thread in threads:
        thread.start()
    going.set()
    time.sleep(0.002 * (number % 7))
    store.close()
    for thread in threads:
        thread.join(30)
    note("alive") if any(thread.is_alive() for thread in threads) else None
print(json.dumps(seen, sort_keys=True))
'''


def test_closing_a_store_many_threads_write_to_never_ends_the_process(tmp_path):
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(
        [os.path.join(REPO, "src")] + [p for p in os.environ.get("PYTHONPATH", "").split(
            os.pathsep) if p]), PYTHONDONTWRITEBYTECODE="1")
    rounds, writers = 60, 6
    done = subprocess.run([sys.executable, "-X", "faulthandler", "-c", CHILD, str(tmp_path),
                           str(rounds), str(writers)], env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=600)
    assert done.returncode == 0, "exit %d: %s" % (done.returncode,
                                                  done.stderr.decode("utf-8", "replace")[-3000:])
    seen = json.loads(done.stdout.decode("utf-8"))
    # Every writer of every round was told that the store is closed, and nothing else.
    assert seen == {"closed": rounds * writers}


def _held_open(store, block, done=None):
    """A thread that is inside `block(store)` (a context manager) and waits there. Returns
    (thread, entered, leave, out): `out` gets what the thread saw."""
    entered, leave, out = threading.Event(), threading.Event(), {}

    def work():
        try:
            with block(store) as conn:
                out["conn"] = conn
                entered.set()
                assert leave.wait(30)
                if done is not None:
                    out["done"] = done(store, conn)
        except BaseException as err:  # noqa: BLE001 - the test looks at it
            out["error"] = err
        try:
            store.count("cases")
        except BaseException as err:  # noqa: BLE001
            out["after"] = err

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    assert entered.wait(30)
    return thread, leave, out


def _closed(conn):
    try:
        conn.execute("SELECT 1")
    except sqlite3.ProgrammingError:
        return True
    return False


def test_a_transaction_another_thread_is_in_is_ended_by_it_and_then_closed(store):
    def write(store, conn):
        store.create("cases", {"title": "written after the close"})
        return store.count("cases")

    thread, leave, out = _held_open(store, lambda s: s.transaction(), write)
    path = store.path
    store.close()
    assert not _closed(out["conn"]), "closed under the thread that works on it"
    leave.set()
    thread.join(30)
    assert not thread.is_alive() and "error" not in out, out.get("error")
    assert out["done"] == 1
    assert _closed(out["conn"])
    assert isinstance(out["after"], StoreError) and str(out["after"]) == "store is closed"
    assert not store._busy and not store._late
    with Store(path, secret_key="k" * 32) as again:
        assert again.count("cases") == 1        # what the thread was at was committed


def test_a_transaction_that_fails_after_the_close_is_undone_and_its_connection_closed(store):
    def fail(store, conn):
        store.create("cases", {"title": "never kept"})
        raise RuntimeError("the work fails")

    thread, leave, out = _held_open(store, lambda s: s.transaction(), fail)
    path = store.path
    store.close()
    leave.set()
    thread.join(30)
    assert isinstance(out["error"], RuntimeError) and _closed(out["conn"])
    assert not store._busy and not store._late
    with Store(path, secret_key="k" * 32) as again:
        assert again.count("cases") == 0


def test_a_read_another_thread_is_in_is_ended_by_it_and_then_closed(store):
    store.create("cases", {"title": "there"})

    def read(store, conn):
        return conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0], store.count("cases")

    thread, leave, out = _held_open(store, lambda s: s._reading(), read)
    store.close()
    assert not _closed(out["conn"])
    leave.set()
    thread.join(30)
    assert out["done"] == (1, 1) and _closed(out["conn"])
    assert isinstance(out["after"], StoreError)
    assert not store._busy and not store._late


def test_only_the_outermost_block_closes_the_connection(store):
    inner_left, go_on, out = threading.Event(), threading.Event(), {}
    entered = threading.Event()

    def work():
        with store.transaction() as conn:
            out["conn"] = conn
            with store.transaction():
                with store._reading():
                    entered.set()
                    assert go_on.wait(30)
                store.create("cases", {"title": "inner"})
            out["open_after_inner"] = not _closed(conn)
            inner_left.set()
            store.create("cases", {"title": "outer"})
            out["count"] = store.count("cases")

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    assert entered.wait(30)
    store.close()
    store.close()                                  # asked twice: nothing more happens
    go_on.set()
    thread.join(30)
    assert not thread.is_alive()
    assert out["open_after_inner"] and out["count"] == 2 and _closed(out["conn"])
    assert not store._busy and not store._late


def test_a_connection_no_thread_works_on_is_closed_at_once(store):
    parked, leave, kept = threading.Event(), threading.Event(), []

    def work():
        store.count("cases")
        kept.append(store._conn())
        parked.set()
        assert leave.wait(30)
        try:
            store.count("cases")
        except StoreError as err:
            kept.append(err)

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    assert parked.wait(30)
    mine = store._conn()
    store.close()
    assert _closed(kept[0]) and _closed(mine)       # the thread lives, and is not at work
    leave.set()
    thread.join(30)
    assert str(kept[1]) == "store is closed"
    assert not store._conns and not store._busy and not store._late


def test_the_thread_that_closes_inside_its_own_transaction_ends_it_first(tmp_path):
    path = str(tmp_path / "own.db")
    store = Store(path, secret_key="k" * 32)
    with store.transaction() as conn:
        store.create("cases", {"title": "kept"})
        store.close()
        assert not _closed(conn)
        store.create("cases", {"title": "kept as well"})
    assert _closed(conn)
    with pytest.raises(StoreError, match="store is closed"):
        store.count("cases")
    with Store(path, secret_key="k" * 32) as again:
        assert again.count("cases") == 2


def test_nothing_new_is_begun_on_a_closed_store(store):
    store.close()
    for call in (lambda: store.count("cases"), lambda: store.create("cases", {"title": "x"}),
                 lambda: store.transaction().__enter__(), lambda: store._reading().__enter__()):
        with pytest.raises(StoreError, match="store is closed"):
            call()
    assert not store._busy and not store._late


def test_a_read_that_is_ended_by_another_thread_gives_the_connection_back(store):
    """A generator that reads may be closed by the thread that collects it."""
    def rows():
        with store._reading() as conn:
            yield conn
            yield conn

    reading = rows()
    conn = next(reading)
    store.close()
    assert not _closed(conn)
    other = threading.Thread(target=reading.close)
    other.start()
    other.join(30)
    assert _closed(conn) and not store._busy and not store._late


def test_a_store_in_memory_waits_for_the_thread_that_works_on_it():
    store = Store(":memory:", secret_key="k" * 32)
    thread, leave, out = _held_open(
        store, lambda s: s.transaction(),
        lambda s, conn: (s.create("cases", {"title": "in memory"}), s.count("cases"))[1])
    closer = threading.Thread(target=store.close, daemon=True)
    closer.start()
    closer.join(0.3)
    assert closer.is_alive(), "the one connection was closed under the thread at work"
    leave.set()
    thread.join(30)
    closer.join(30)
    assert not closer.is_alive() and "error" not in out and out["done"] == 1
    # The thread may have read once more before the close got the lock it waited for.
    assert "after" not in out or isinstance(out["after"], StoreError)
    with pytest.raises(StoreError, match="store is closed"):
        store.count("cases")


def test_a_store_in_memory_does_not_wait_for_ever(monkeypatch):
    store = Store(":memory:", secret_key="k" * 32, busy_timeout=0.2)
    thread, leave, out = _held_open(store, lambda s: s.transaction())
    store.close()                                   # the thread never leaves; the close ends
    assert store._closed and store._shared is None
    leave.set()
    thread.join(30)


def test_closing_does_not_leave_files_open(tmp_path):
    if not os.path.isdir("/dev/fd"):
        pytest.skip("no /dev/fd to count open files with")
    before = len(os.listdir("/dev/fd"))
    for number in range(12):
        store = Store(str(tmp_path / ("files-%d.db" % number)), secret_key="k" * 32)
        thread, leave, out = _held_open(store, lambda s: s.transaction())
        store.close()
        leave.set()
        thread.join(30)
        assert _closed(out["conn"])
    assert len(os.listdir("/dev/fd")) - before <= 2
