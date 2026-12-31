"""Several `trailgrep ingest` processes for the same files: a run that is killed or
stopped at each step of its work, three runs at once, `--watch`, and a data
directory that cannot be written.

What holds for all of them: the index holds every event once. A file that a dead run
held is left alone while its claim is young and is read by one run once it is old. A
run that cannot write its state down, or cannot renew its claims for as long as a
claim may get old, ends with status 1 and names what failed; it does not hang.

The processes and the folder they work in are those of test_cli_ingest_claim_kept.py:
every run is the real command in a process of its own that can be made to wait at
one point of its work, and the time its claims are judged by is a file. Where a test
waits for a process, it waits for something that process writes, with a limit.
"""

import os
import signal
import sqlite3
import time

import pytest

from test_cli_ingest_claim_kept import BOUND, LIMIT, THREE, Site, four_files, nothing_new

pytestmark = pytest.mark.skipif(not hasattr(signal, "SIGSTOP") or not hasattr(os, "WUNTRACED"),
                                reason="it stops and continues processes with signals")

POINTS = ["read", "hold", "checkpoint", "publish", "stored"]
#: Seconds a process here waits for a state database that is locked.
LOCKED_SECONDS = 0.2


@pytest.fixture
def site(tmp_path):
    made = Site(tmp_path)
    yield made
    made.close()


def process(run):
    return "process %d on %s" % (run.pid, os.uname().nodename)


def until(check):
    """Wait until `check()` holds; False when it does not after `LIMIT` seconds."""
    end = time.monotonic() + LIMIT
    while not check():
        if time.monotonic() >= end:
            return False
        time.sleep(0.01)
    return True


def records(site):
    """`{file: (status, events)}` as the state database of the data directory has it."""
    db = sqlite3.connect(os.path.join(site.root, "data", "ingest.db"), timeout=LIMIT)
    try:
        # The row without a key says which index the records are for.
        found = db.execute("SELECT key, status, events FROM ingest_files "
                           "WHERE key != ''").fetchall()
        db.commit()
        return dict((key, (status, events)) for key, status, events in found)
    finally:
        db.close()


def three_files(site):
    """Three files of three events; their names, and the nine addresses in them."""
    names = ["app-%d.jsonl" % number for number in range(3)]
    for number, name in enumerate(names):
        site.file(name, (10 + number, 20 + number, 30 + number))
    return names, sorted("203.0.113.%d" % (minute + number) for number in range(3)
                         for minute in (10, 20, 30))


# -- a run that is killed or stopped at a step of its work --------------------------------


@pytest.mark.parametrize("point", POINTS)
def test_a_file_of_a_run_killed_at_any_step_is_left_while_its_claim_is_young_and_read_once(
        site, point):
    site.file("app.jsonl")
    first = site.start(point)
    first.process.kill()                         # nothing is given back or written down
    first.end()
    assert first.code == -signal.SIGKILL
    before = site.stored()
    young = site.run()                           # at once: the file is the dead run's
    assert young.code == 0 and young.json()["held"] == 1, young
    assert (young.json()["held_by"], young.json()["objects"]) == ([process(first)], 0)
    assert young.json()["held_seconds"] == BOUND and site.stored() == before
    site.later(BOUND - 1)
    assert site.run().json()["held"] == 1        # still its own
    site.later(1)
    taken = site.run()                           # as old as a claim may get
    assert taken.code == 0 and "held" not in taken.json(), taken
    assert site.stored() == THREE, (
        "one file of 3 events. The first run was killed at the step `%s`, when the "
        "index held %d events; after the run that took the file over it holds %d: %s"
        % (point, len(before), len(site.stored()), site.stored()))
    # What the engine had stored before the kill is not sent a second time.
    assert (taken.json()["objects"], taken.json()["events"]) == (1, 3 - len(before))
    assert site.claims() == []
    nothing_new(site)


@pytest.mark.parametrize("point", ["hold", "stored"])
def test_a_run_stopped_at_a_step_for_longer_than_the_bound_stores_nothing_twice(site, point):
    """The steps that test_cli_ingest_claim_kept.py does not stop a run at: before
    its look at the claims, and when the engine has stored a request of which nothing
    is written down."""
    site.file("app.jsonl")
    first = site.start(point)
    first.stop()                                 # the whole process: it renews nothing
    site.later(BOUND + 1)
    second = site.run()                          # the claim is old: the file is taken over
    first.resume().go().end()
    assert site.stored() == THREE, (
        "the first run was stopped at the step `%s` for %d seconds, the second run "
        "took its file over, and after the first run went on the index holds %d "
        "events: %s. The first run said %r"
        % (point, BOUND + 1, len(site.stored()), site.stored(), first.err.strip()))
    assert second.code == 0 and "held" not in second.json(), second
    assert second.json()["objects"] == 1
    assert first.code == 1 and first.out == "", first
    assert "lost its claim on app.jsonl" in first.err, first
    assert site.claims() == []
    nothing_new(site)


def test_with_workers_the_files_of_a_run_that_was_killed_are_read_once(site):
    """The process that holds the claims is killed while a worker waits for its
    answer. The workers end by themselves: the run's output closes."""
    names, twelve = four_files(site)
    first = site.start("hold", "--workers", "2")
    first.process.kill()
    first.end()
    assert first.code == -signal.SIGKILL and site.stored() == []
    young = site.run("--workers", "2")
    assert young.code == 0 and young.json()["held"] == 4 and young.json()["objects"] == 0
    assert young.json()["held_files"] == names and young.json()["held_by"] == [process(first)]
    site.later(BOUND)
    taken = site.run("--workers", "2")
    assert taken.code == 0 and "held" not in taken.json(), taken
    assert (taken.json()["objects"], taken.json()["events"]) == (4, 12)
    assert site.stored() == twelve and site.claims() == []
    nothing_new(site, files=4)


# -- more runs than two -------------------------------------------------------------------


@pytest.mark.parametrize("workers", [(), ("--workers", "2")])
def test_three_runs_that_overlap_store_every_event_once(site, workers):
    """The first run holds a file and the second the next one when the third starts:
    it reads what is left, and says to whom it left the others."""
    names, nine = three_files(site)
    first = site.start("read")
    second = site.start("read")
    assert [key for key, _since in site.claims()] == names[:2]
    third = site.run(*workers)
    assert third.code == 0 and third.json()["held_files"] == names[:2], third
    assert third.json()["held_by"] == sorted([process(first), process(second)])
    assert (third.json()["objects"], third.json()["events"]) == (1, 3)
    second.go().end()
    first.go().end()
    assert site.stored() == nine, (
        "3 files of 3 events and three runs that overlap: the index holds %d events"
        % len(site.stored()))
    for run, held in ((second, 1), (first, 0)):
        assert run.code == 0 and run.json().get("held", 0) == held, run
        assert (run.json()["objects"], run.json()["events"]) == (1, 3)
    assert site.claims() == []
    nothing_new(site, files=3)


def test_of_two_runs_that_find_the_file_of_a_dead_run_one_reads_it(site):
    site.file("app.jsonl")
    dead = site.start("read")
    dead.process.kill()
    dead.end()
    site.later(BOUND)
    taker = site.start("read")                   # it has taken the file over
    other = site.run()
    assert other.code == 0 and other.json()["held_by"] == [process(taker)], other
    assert other.json()["objects"] == 0
    taker.go().end()
    assert taker.code == 0 and (taker.json()["objects"], taker.json()["events"]) == (1, 3)
    assert site.stored() == THREE and site.claims() == []
    nothing_new(site)


@pytest.mark.parametrize("runs", [2, 4])
def test_runs_started_at_the_same_moment_for_the_files_of_a_dead_run_read_each_once(site, runs):
    """Nothing settles which of them is first: a file is read by one of them, and
    the others leave it or find it done."""
    _names, twelve = four_files(site)
    dead = site.start("hold", "--workers", "2")  # it holds all four
    dead.process.kill()
    dead.end()
    site.later(BOUND)
    started = [site.start("-") for _ in range(runs)]
    for run in started:
        run.end()
    assert site.stored() == twelve, (
        "4 files of 3 events that a dead run held, and %d runs at the same moment: "
        "the index holds %d events" % (runs, len(site.stored())))
    assert [run.code for run in started] == [0] * runs, started
    assert sum(run.json()["objects"] for run in started) == 4
    assert sum(run.json()["events"] for run in started) == 12
    assert site.claims() == []
    nothing_new(site, files=4)


# -- with --watch -------------------------------------------------------------------------


def test_with_watch_a_round_that_takes_longer_than_the_bound_keeps_its_file(site):
    site.file("app.jsonl")
    first = site.start("read", "--watch", "--interval", "0.05")
    site.later(BOUND + 1)
    renewed = site.renewed(["app.jsonl"])
    second = site.run()
    first.go()
    done = until(lambda: records(site) == {"app.jsonl": ("done", 3)} and site.claims() == [])
    first.tell(signal.SIGINT).end()
    assert renewed, "the run did not renew its claim while it was working"
    assert second.code == 0 and second.json()["held"] == 1 and second.json()["objects"] == 0
    # Between its rounds a run holds nothing.
    assert done, "the round did not end with the file written down and given back"
    assert first.code == 0, first
    assert site.stored() == THREE and site.claims() == []
    nothing_new(site)


def test_with_watch_a_run_that_was_stopped_for_longer_than_the_bound_ends_with_status_1(site):
    site.file("app.jsonl")
    first = site.start("read", "--watch", "--interval", "0.05")
    first.stop()
    site.later(BOUND + 1)
    second = site.run()
    first.resume().go().end()                    # it ends by itself: nobody tells it to
    assert site.stored() == THREE, (
        "the second run took the file over and stored its 3 events; after the run "
        "with --watch went on the index holds %d. It said %r"
        % (len(site.stored()), first.err.strip()))
    assert second.code == 0 and (second.json()["objects"], second.json()["events"]) == (1, 3)
    assert first.code == 1 and first.out == "", first
    assert "lost its claim on app.jsonl" in first.err, first
    assert site.claims() == []
    nothing_new(site)


def test_with_watch_the_file_of_a_dead_run_is_left_in_one_round_and_read_in_a_later_one(site):
    """The dead run held the first of two files. The run with --watch reads the
    second one in its first round, after it has left the first."""
    site.file("app-0.jsonl", (10, 20, 30))
    site.file("app-1.jsonl", (11, 21, 31))
    dead = site.start("read")
    dead.process.kill()
    dead.end()
    watching = site.start("-", "--watch", "--interval", "0.05")
    first_round = until(lambda: records(site) == {"app-1.jsonl": ("done", 3)})
    site.later(BOUND)                            # the dead run's claim is old now
    later_round = until(lambda: records(site).get("app-0.jsonl") == ("done", 3)
                        and site.claims() == [])
    watching.tell(signal.SIGINT).end()
    assert first_round, "the run did not read the file that nobody held"
    assert later_round, "the run did not read the dead run's file when its claim was old"
    assert watching.code == 0, watching
    assert ("1 file was left to another `trailgrep ingest` that is reading it now (%s): "
            "app-0.jsonl." % process(dead)) in watching.err
    assert site.stored() == sorted(THREE + ["203.0.113.11", "203.0.113.21", "203.0.113.31"])
    nothing_new(site, files=2)


# -- a data directory that cannot be written ----------------------------------------------


class Locked(object):
    """Another program that holds the state database locked for writing."""

    def __init__(self, site):
        self.db = sqlite3.connect(os.path.join(site.root, "data", "ingest.db"),
                                  timeout=LIMIT, isolation_level=None)
        self.db.execute("BEGIN IMMEDIATE")

    def close(self):
        self.db.execute("ROLLBACK")
        self.db.close()


@pytest.fixture
def quick(monkeypatch):
    """The processes of a test wait `LOCKED_SECONDS` for a locked database."""
    monkeypatch.setenv("INGEST_CHILD_LOCKED_SECONDS", str(LOCKED_SECONDS))


# With workers the steps `read` and `stored` are taken in a worker process, which is
# not made to wait here: tests/ingest/test_ingest_write_fails.py has those.
@pytest.mark.parametrize("point, workers", [
    ("read", ()), ("checkpoint", ()), ("stored", ()), ("checkpoint", ("--workers", "2"))])
def test_a_run_that_cannot_write_its_state_ends_with_status_1_and_nothing_is_stored_twice(
        site, quick, point, workers):
    """The claim cannot be looked at, the position of a request cannot be saved, or
    what was done with a file cannot be written down."""
    names, twelve = four_files(site)
    first = site.start(point, *workers)
    lock = Locked(site)
    try:
        first.go().end()                         # `end` has a limit: a hang fails here
    finally:
        lock.close()
    assert first.code == 1 and first.out == "", first
    assert "database is locked" in first.err, first
    # One request holds the four files, which are small. The run had claimed the
    # first of them at the step `read`, and all of them at the later steps.
    before = site.stored()
    assert before == (twelve if point == "stored" else [])
    # Its claims could not be given back either. They are left alone until they are old.
    held = sorted(key for key, _since in site.claims())
    assert held == (names[:1] if point == "read" else names)
    young = site.run()
    assert young.code == 0 and young.json()["held_files"] == held, young
    assert young.json()["held_by"] == [process(first)]
    site.later(BOUND)
    last = site.run()
    assert last.code == 0 and "held" not in last.json(), last
    assert site.stored() == twelve, (
        "4 files of 3 events. The state database was locked when the first run was at "
        "the step `%s`; it ended with status 1, and after the next runs the index "
        "holds %d events" % (point, len(site.stored())))
    assert site.claims() == []
    nothing_new(site, files=4)


@pytest.mark.parametrize("workers", [(), ("--workers", "2")])
def test_a_run_that_cannot_renew_its_claims_for_the_bound_ends_with_status_1(
        site, quick, workers):
    names, twelve = four_files(site)
    first = site.start("renewals", *workers)
    lock = Locked(site)
    try:
        site.later(BOUND)                        # no renewal has worked for that long
        first.go().end()
    finally:
        lock.close()
    assert first.code == 1 and first.out == "", first
    assert ("the claims of this run could not be renewed for %d seconds (OperationalError: "
            "database is locked), so another run may take its objects over. Nothing more "
            "is sent" % BOUND) in first.err, first
    assert site.stored() == []
    # The claims are as old as a claim may get: the next run does not wait for them.
    second = site.run()
    assert second.code == 0 and "held" not in second.json(), second
    assert (second.json()["objects"], second.json()["events"]) == (4, 12)
    assert site.stored() == twelve and site.claims() == []
    nothing_new(site, files=4)
