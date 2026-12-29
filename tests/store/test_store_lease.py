"""The worker lease (`trailgrep.store.lease`): one holder at a time, take-over after the
timeout, the list of live processes and the run keys of scheduled jobs. Two `Store`
objects on one file stand in for two processes."""

import threading

import pytest

from trailgrep.store import Store
from trailgrep.store.lease import CLOCK_SLACK, DEFAULT_TIMEOUT, Lease

T0 = 1_800_000_000.0


@pytest.fixture
def stores(tmp_path):
    path = str(tmp_path / "trailgrep.db")
    first, second = Store(path), Store(path)
    yield first, second
    first.close()
    second.close()


def pair(stores):
    first, second = stores
    return (Lease(first, "h_one", host="siem-1", pid=101),
            Lease(second, "h_two", host="siem-2", pid=202))


def test_nobody_holds_a_lease_that_was_never_taken(stores):
    one, _ = pair(stores)
    assert one.read() is None
    assert one.renew(T0) is False
    assert one.release() is False


def test_the_first_to_ask_holds_it_and_the_second_does_not(stores):
    one, two = pair(stores)
    assert one.acquire(T0) is True
    assert two.acquire(T0 + 1) is False
    assert two.read() == {"holder": "h_one", "host": "siem-1", "pid": 101,
                          "acquired": T0, "renewed": T0}
    # Asking again as the holder is a renewal, not a new lease.
    assert one.acquire(T0 + 2) is True
    assert one.read()["acquired"] == T0 and one.read()["renewed"] == T0 + 2


def test_a_renewed_lease_cannot_be_taken_however_long_it_is_held(stores):
    one, two = pair(stores)
    one.acquire(T0)
    for step in range(1, 20):
        assert one.renew(T0 + 10 * step) is True
        assert two.acquire(T0 + 10 * step + 5) is False
    assert two.read()["holder"] == "h_one"


def test_a_lease_not_renewed_for_the_timeout_is_taken_over(stores):
    one, two = pair(stores)
    one.acquire(T0)
    assert two.acquire(T0 + DEFAULT_TIMEOUT) is False          # exactly the timeout: not yet
    assert two.acquire(T0 + DEFAULT_TIMEOUT + 0.5) is True
    row = one.read()
    assert (row["holder"], row["host"], row["pid"]) == ("h_two", "siem-2", 202)
    assert row["acquired"] == T0 + DEFAULT_TIMEOUT + 0.5
    # The old holder learns it at its next renewal and may not take it back.
    assert one.renew(T0 + DEFAULT_TIMEOUT + 1) is False
    assert one.acquire(T0 + DEFAULT_TIMEOUT + 2) is False


def test_the_timeout_is_the_callers(stores):
    one, two = pair(stores)
    one.acquire(T0)
    assert two.acquire(T0 + 6, timeout=10) is False
    assert two.acquire(T0 + 11, timeout=10) is True


def test_a_released_lease_is_free_at_once(stores):
    one, two = pair(stores)
    one.acquire(T0)
    assert two.release() is False                              # not theirs to give up
    assert one.release() is True
    assert one.read() is None
    assert two.acquire(T0 + 1) is True


def test_two_that_ask_at_the_same_moment_cannot_both_win(tmp_path):
    path = str(tmp_path / "trailgrep.db")
    opened = [Store(path) for _ in range(6)]
    try:
        Lease(opened[0], "warm").read()                        # the tables exist
        won, start = [], threading.Barrier(len(opened))

        def ask(number):
            lease = Lease(opened[number], "h_%d" % number)
            start.wait()
            if lease.acquire(T0):
                won.append(number)

        threads = [threading.Thread(target=ask, args=(number,))
                   for number in range(len(opened))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        assert len(won) == 1
        assert Lease(opened[0], "reader").read()["holder"] == "h_%d" % won[0]
    finally:
        for store in opened:
            store.close()


def test_a_lease_needs_the_id_of_who_asks(stores):
    with pytest.raises(ValueError):
        Lease(stores[0], "")


def test_the_lease_writes_no_audit_event_and_no_record(stores):
    one, _ = pair(stores)
    before = stores[0].audit_backlog()
    one.acquire(T0)
    one.renew(T0 + 5)
    one.beat(T0 + 5, "primary")
    one.claim_run("detect", 7, T0 + 5)
    one.release()
    assert stores[0].audit_backlog() == before


# -- who else is there ----------------------------------------------------------------------

def test_every_process_that_beats_is_listed_until_it_goes_quiet(stores):
    one, two = pair(stores)
    one.beat(T0, "primary")
    two.beat(T0 + 2, "standby")
    one.beat(T0 + 10, "primary")
    seen = two.processes(T0 + 12, within=30)
    assert [(row["holder"], row["role"], row["host"], row["pid"]) for row in seen] == [
        ("h_one", "primary", "siem-1", 101), ("h_two", "standby", "siem-2", 202)]
    assert seen[0]["started"] == T0 and seen[0]["seen"] == T0 + 10
    # h_two stopped beating: 31 seconds later it is no longer counted.
    one.beat(T0 + 33, "primary")
    assert [row["holder"] for row in one.processes(T0 + 33, within=30)] == ["h_one"]


def test_a_process_that_stops_cleanly_leaves_the_list(stores):
    one, two = pair(stores)
    one.beat(T0, "primary")
    two.beat(T0, "standby")
    two.forget()
    assert [row["holder"] for row in one.processes(T0 + 1)] == ["h_one"]


def test_a_role_change_is_seen_at_the_next_beat(stores):
    one, _ = pair(stores)
    one.beat(T0, "standby")
    one.beat(T0 + 5, "primary")
    assert [(row["role"], row["started"]) for row in one.processes(T0 + 5)] == [("primary", T0)]


# -- run keys ---------------------------------------------------------------------------------

def test_a_run_key_is_given_once_whoever_asks(stores):
    one, two = pair(stores)
    assert one.claim_run("detect", 100, T0) is True
    assert one.claim_run("detect", 100, T0 + 1) is False       # the same process again
    assert two.claim_run("detect", 100, T0 + 2) is False       # another process
    assert two.last_run("detect") == {"slot": 100, "holder": "h_one", "at": T0}


def test_the_next_interval_has_its_own_key_and_each_job_its_own(stores):
    one, two = pair(stores)
    assert one.claim_run("detect", 100, T0) is True
    assert two.claim_run("detect", 101, T0 + 15) is True
    assert one.claim_run("detect", 100, T0 + 16) is False      # an interval that is over
    assert one.claim_run("reports", 100, T0 + 16) is True
    assert one.last_run("detect") == {"slot": 101, "holder": "h_two", "at": T0 + 15}
    assert one.last_run("nothing") is None


def test_a_key_written_by_a_clock_that_was_ahead_does_not_hold_the_job_up(stores):
    one, two = pair(stores)
    ahead = T0 + 365 * 86400.0
    assert one.claim_run("detect", int(ahead // 15), ahead) is True
    # The clock is set right. Within the slack the key still counts ...
    assert one.claim_run("detect", int((ahead - CLOCK_SLACK + 1) // 15),
                         ahead - CLOCK_SLACK + 1) is False
    # ... further back it is taken for what it is: a key from a wrong clock.
    assert two.claim_run("detect", int(T0 // 15), T0) is True
    assert two.last_run("detect")["holder"] == "h_two"


# -- a holder whose process no longer exists -------------------------------------------

PLACE = "siem-1|0242ac110002|boot-a|pid:[4026531836]"


def same_place(stores, place=PLACE, other=PLACE):
    """Two processes of one machine: the same host name and the same place."""
    first, second = stores
    return (Lease(first, "h_one", host="siem-1", pid=101, place=place),
            Lease(second, "h_two", host="siem-1", pid=202, place=other))


class Pids(object):
    """A stand-in for the question "does this process id still exist here"."""

    def __init__(self, *gone):
        self.gone = set(gone)
        self.asked = []

    def __call__(self, pid):
        self.asked.append(pid)
        return pid in self.gone


def test_a_holder_that_is_gone_on_this_machine_is_replaced_without_waiting(stores):
    one, two = same_place(stores)
    assert one.acquire(T0) is True
    one.beat(T0, "primary")
    pids = Pids()
    # It exists: one second after its last renewal nothing may be taken.
    assert two.acquire(T0 + 1, gone=pids) is False and pids.asked == [101]
    pids.gone.add(101)                                        # killed
    assert two.acquire(T0 + 2, gone=pids) is True
    assert two.read() == {"holder": "h_two", "host": "siem-1", "pid": 202,
                          "acquired": T0 + 2, "renewed": T0 + 2}
    assert two.taken == {"reason": "gone",
                         "from": {"holder": "h_one", "host": "siem-1", "pid": 101}}
    # The dead process cannot say goodbye: it is not counted as a second one.
    two.beat(T0 + 2, "primary")
    assert [row["holder"] for row in two.processes(T0 + 2)] == ["h_two"]
    # And it has lost: should it come back, its renewal fails.
    assert one.renew(T0 + 3) is False


def test_without_the_question_only_the_timeout_decides(stores):
    one, two = same_place(stores)
    one.acquire(T0)
    assert two.acquire(T0 + 1) is False                       # no `gone`: as before
    assert two.acquire(T0 + DEFAULT_TIMEOUT + 1) is True
    assert two.taken["reason"] == "expired"


@pytest.mark.parametrize("why, place, other", [
    ("another host", "siem-1|0242ac110002|boot-a|pid:[1]", "siem-2|0242ac110003|boot-b|pid:[1]"),
    ("another container of the same host name", "siem-1|0242ac110002|boot-a|pid:[1]",
     "siem-1|0242ac110002|boot-a|pid:[2]"),
    ("the same machine after a reboot", "siem-1|0242ac110002|boot-a|pid:[1]",
     "siem-1|0242ac110002|boot-b|pid:[1]"),
    ("a holder that wrote no place", None, PLACE),
    ("a caller that knows no place", PLACE, None),
    ("neither knows", None, None),
])
def test_a_holder_somewhere_else_is_never_taken_for_gone(stores, why, place, other):
    one, two = same_place(stores, place, other)
    one.acquire(T0)
    pids = Pids(101)                                          # "gone", if anyone asked
    assert two.acquire(T0 + 1, gone=pids) is False, why
    assert pids.asked == [], "the process id of %s must not even be looked up" % why
    assert two.acquire(T0 + DEFAULT_TIMEOUT, gone=pids) is False
    assert two.acquire(T0 + DEFAULT_TIMEOUT + 0.5, gone=pids) is True     # the timeout holds
    assert two.taken["reason"] == "expired"


def test_a_row_that_names_the_callers_own_process_id_is_not_taken_for_gone(stores):
    """Two containers both run the server as process 1. The other one is not here to be
    looked up, so nothing is concluded."""
    first, second = stores
    one = Lease(first, "h_one", host="siem-1", pid=1, place=PLACE)
    two = Lease(second, "h_two", host="siem-1", pid=1, place=PLACE)
    one.acquire(T0)
    pids = Pids(1)
    assert two.acquire(T0 + 1, gone=pids) is False and pids.asked == []


@pytest.mark.parametrize("answer", [False, None, 1, "yes"])
def test_only_a_plain_yes_counts_as_gone(stores, answer):
    one, two = same_place(stores)
    one.acquire(T0)
    assert two.acquire(T0 + 1, gone=lambda pid: answer) is False


def test_a_question_that_fails_and_a_row_without_a_process_id_keep_to_the_timeout(stores):
    one, two = same_place(stores)
    one.acquire(T0)

    def broken(pid):
        raise OSError("no such thing as a process table here")

    assert two.acquire(T0 + 1, gone=broken) is False
    nameless = Lease(stores[0], "h_three", host="siem-1", pid=None, place=PLACE)
    one.release()
    nameless.acquire(T0 + 2)
    pids = Pids()
    assert two.acquire(T0 + 3, gone=pids) is False and pids.asked == []


def test_a_lease_table_made_before_the_place_was_recorded_still_works(tmp_path):
    """An existing data directory has the table without the column."""
    import sqlite3
    path = str(tmp_path / "trailgrep.db")
    store = Store(path)
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE server_lease (name TEXT PRIMARY KEY, holder TEXT NOT NULL, "
                 "host TEXT, pid INTEGER, acquired REAL NOT NULL, renewed REAL NOT NULL)")
    conn.execute("INSERT INTO server_lease VALUES ('worker', 'h_old', 'siem-1', 77, ?, ?)",
                 (T0, T0))
    conn.commit()
    conn.close()
    try:
        new = Lease(store, "h_new", host="siem-1", pid=202, place=PLACE)
        assert new.read() == {"holder": "h_old", "host": "siem-1", "pid": 77,
                              "acquired": T0, "renewed": T0}
        pids = Pids(77)
        # The old row says nothing about its place: the timeout decides.
        assert new.acquire(T0 + 1, gone=pids) is False and pids.asked == []
        assert new.acquire(T0 + DEFAULT_TIMEOUT + 1, gone=pids) is True
        # From here on the row has a place, and a second process of this place can tell.
        after = Lease(store, "h_after", host="siem-1", pid=303, place=PLACE)
        pids = Pids(202)
        assert after.acquire(T0 + DEFAULT_TIMEOUT + 2, gone=pids) is True
        assert after.taken["reason"] == "gone"
    finally:
        store.close()


def test_the_place_of_a_process_and_the_real_question():
    import os

    from trailgrep.store.lease import pid_gone, place_of
    assert place_of(None) is None and place_of("") is None
    here = place_of("siem-1")
    assert here is not None and here.startswith("siem-1|")
    assert place_of("siem-1") == here, "the same process says the same place twice"
    assert place_of("siem-2") != here
    assert pid_gone(os.getpid()) is False                     # this very process exists
    if os.name != "nt":
        assert pid_gone(1) is False                           # exists, and is not ours


def test_a_process_that_has_exited_is_gone():
    """The real question, asked about a real process: a child that ran and was reaped."""
    import os
    import subprocess
    import sys

    from trailgrep.store.lease import pid_gone
    if os.name == "nt":
        pytest.skip("the question is never asked on Windows")
    child = subprocess.Popen([sys.executable, "-c", "pass"])
    assert pid_gone(child.pid) is False or child.poll() is not None
    child.wait(30)
    assert pid_gone(child.pid) is True
    assert pid_gone("not a number") is False and pid_gone(-5) is False


def test_linux_place_without_a_network_interface(monkeypatch):
    from trailgrep.store import lease

    addresses = iter([1, 2, 3])
    monkeypatch.setattr(lease.uuid, "getnode", lambda: next(addresses))
    monkeypatch.setattr(lease, "_first_line", lambda path: "boot-a")
    monkeypatch.setattr(lease.os, "readlink", lambda path: "pid:[41]")
    here = lease.place_of("server")
    assert here and here == lease.place_of("server")
    monkeypatch.setattr(lease.os, "readlink", lambda path: "pid:[42]")
    assert here != lease.place_of("server")
    monkeypatch.setattr(lease.os, "readlink", lambda path: "pid:[41]")
    monkeypatch.setattr(lease, "_first_line", lambda path: "boot-b")
    assert here != lease.place_of("server")
