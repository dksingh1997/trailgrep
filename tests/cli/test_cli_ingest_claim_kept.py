"""Two `trailgrep ingest` processes for the same files, when the first one takes long,
is stopped, is killed or is told to end.

A run claims a file before it reads it, and a claim that was not renewed for
`TRAILGREP_INGEST_CLAIM_SECONDS` is taken over by the next run. So a run has to keep
its claims for as long as it works, however long that is; a run that was stopped as a
whole for longer than that must find its file taken before it sends or writes
anything more; and a run that is ended gives its files back, so that the next one
does not wait.

Every run here is a process of its own that runs the real command with the built-in
engine (`ingest_claim_child.py`). The processes are made to wait at one point of
their work and are stopped, continued and ended with signals; the time their claims
are judged by is a file, so no test waits for time to go by.
"""

import json
import os
import signal
import sqlite3
import subprocess
import sys
import threading
import time

import pytest

from cli_testlib import NOW, REPO

from trailgrep.engine.chunk.engine import ChunkEngine

pytestmark = pytest.mark.skipif(not hasattr(signal, "SIGSTOP") or not hasattr(os, "WUNTRACED"),
                                reason="it stops and continues processes with signals")

CHILD = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ingest_claim_child.py")
#: `TRAILGREP_INGEST_CLAIM_SECONDS` of every process here: the least it can be.
BOUND = 60
#: Seconds a wait for a process gets. What is waited for comes in a moment.
LIMIT = 120.0
THREE = ["203.0.113.10", "203.0.113.20", "203.0.113.30"]


class Run(object):
    """One command in a process of its own. With a `point` it is waiting there when
    this returns."""

    def __init__(self, root, point, more):
        env = dict((name, value) for name, value in os.environ.items()
                   if not name.startswith("TRAILGREP_"))
        env.update(PYTHONPATH=os.path.join(REPO, "src"), PYTHONDONTWRITEBYTECODE="1",
                   TRAILGREP_INGEST_CLAIM_SECONDS=str(BOUND))
        self.process = subprocess.Popen(
            [sys.executable, "-B", CHILD, root, point] + list(more), stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, env=env)
        self.pid = self.process.pid
        self.code, self.out, self.err = None, "", ""
        if point != "-":
            line = self.line()
            if line != "at %s\n" % point:
                self.process.kill()
                self.end()
                raise AssertionError(
                    "the run did not get to the point `%s`: it ended with status %s and "
                    "said %r and %r" % (point, self.code, line + self.out, self.err))

    def line(self):
        """The next line the process writes; "" when it ended without one, or has
        written none after `LIMIT` seconds."""
        read = []
        reader = threading.Thread(target=lambda: read.append(self.process.stdout.readline()),
                                  daemon=True)
        reader.start()
        reader.join(LIMIT)
        return read[0] if read else ""

    def go(self):
        """Let a run that waits at its point go on."""
        self.process.stdin.write("go\n")
        self.process.stdin.flush()
        return self

    def stop(self):
        """Stop the whole process, as a debugger or a suspended machine does, and
        return when it is stopped."""
        os.kill(self.pid, signal.SIGSTOP)
        _pid, status = os.waitpid(self.pid, os.WUNTRACED)
        assert os.WIFSTOPPED(status), status
        return self

    def resume(self):
        os.kill(self.pid, signal.SIGCONT)
        return self

    def tell(self, number):
        """Send the process a signal that asks it to end."""
        os.kill(self.pid, number)
        return self

    def end(self):
        """Wait for the process to end; its status and what it wrote are kept. A
        process that is still there after `LIMIT` seconds is killed, and the test
        fails."""
        try:
            self.out, self.err = self.process.communicate(timeout=LIMIT)
        except subprocess.TimeoutExpired:
            self.process.kill()
            raise AssertionError("the run had not ended after %d seconds" % LIMIT)
        self.code = self.process.returncode
        return self

    def json(self):
        return json.loads(self.out)

    def __repr__(self):
        return "Run(code=%r, out=%r, err=%r)" % (self.code, self.out, self.err)


class Site(object):
    """A folder with a data directory, log files, and the clock of its processes."""

    def __init__(self, root):
        self.root = str(root)
        self.runs = []
        self.now = 0.0
        os.mkdir(os.path.join(self.root, "logs"))
        self.clock(1000.0)

    def clock(self, now):
        """Set the time the processes make and judge claims by."""
        fresh = os.path.join(self.root, "clock.new")
        with open(fresh, "w") as out:
            out.write(repr(float(now)))
        os.replace(fresh, os.path.join(self.root, "clock"))
        self.now = float(now)

    def later(self, seconds):
        self.clock(self.now + seconds)

    def file(self, name, minutes=(10, 20, 30)):
        """One file of invented sign-in events, as JSON lines."""
        path = os.path.join(self.root, "logs", name)
        with open(path, "w") as out:
            for minute in minutes:
                out.write(json.dumps({"timestamp": "2026-12-24T09:%02d:00Z" % minute,
                                      "msg": "sign-in", "user": "alice@example.com",
                                      "src_ip": "203.0.113.%d" % minute}) + "\n")
        os.utime(path, (NOW - 1800, NOW - 1800))

    def start(self, point="-", *more):
        run = Run(self.root, point, more)
        self.runs.append(run)
        return run

    def run(self, *more):
        """A command from its start to its end."""
        return self.start("-", *more).end()

    def stored(self):
        """The addresses of the events the index holds, each as often as it is there."""
        engine = ChunkEngine(os.path.join(self.root, "data", "chunks"), scan_workers=0)
        try:
            found = engine.search(["app-logs"], {"size": 100, "query": {"match_all": {}}})
        finally:
            engine.close()
        return sorted(hit["_source"]["src_ip"] for hit in found["hits"]["hits"])

    def claims(self):
        """`(file, the time its claim counts from)` for every claim there is."""
        db = sqlite3.connect(os.path.join(self.root, "data", "ingest.db"))
        try:
            found = db.execute("SELECT key, claimed_at FROM ingest_files_claims "
                               "ORDER BY key").fetchall()
            db.commit()
            return found
        finally:
            db.close()

    def renewed(self, names, seconds=30.0):
        """Wait until the claims on these files count from the time of the clock: the
        run that holds them has renewed them. False when it has not after `seconds`."""
        until = time.monotonic() + seconds
        while self.claims() != [(name, self.now) for name in sorted(names)]:
            if time.monotonic() >= until:
                return False
            time.sleep(0.01)
        return True

    def close(self):
        for run in self.runs:
            if run.process.poll() is None:
                os.kill(run.pid, signal.SIGCONT)
                run.process.kill()
                run.end()


@pytest.fixture
def site(tmp_path):
    made = Site(tmp_path)
    yield made
    made.close()


def nothing_new(site, files=1):
    """A last run finds every file recorded as done, and stores nothing."""
    last = site.run()
    assert last.code == 0, last
    assert (last.json()["objects"], last.json()["events"]) == (0, 0) and "held" not in last.json()
    assert last.json()["files_matching"] == files
    return last


def test_a_run_that_takes_longer_than_the_bound_keeps_its_file(site):
    site.file("app.jsonl")
    first = site.start("read")                   # it holds the file and has read nothing
    site.later(BOUND + 1)                        # more time than a claim may get old
    renewed = site.renewed(["app.jsonl"])
    second = site.run()
    first.go().end()
    assert site.stored() == THREE, (
        "the folder holds one file of 3 events. The first run was still reading it "
        "when its claim was %d seconds old, the second run started then, and the "
        "index holds %d events: %s. The second run said %s"
        % (BOUND + 1, len(site.stored()), site.stored(), second.out.strip()))
    assert renewed, "the first run did not renew its claim while it was working"
    assert second.code == 0 and second.json()["held"] == 1, second
    assert second.json()["held_files"] == ["app.jsonl"] and second.json()["objects"] == 0
    assert second.json()["held_by"] == ["process %d on %s" % (first.pid, os.uname().nodename)]
    assert first.code == 0, first
    assert (first.json()["objects"], first.json()["events"]) == (1, 3)
    assert site.claims() == []
    nothing_new(site)


def test_a_run_that_was_stopped_for_longer_than_the_bound_sends_nothing_when_it_goes_on(site):
    site.file("app.jsonl")
    first = site.start("read")
    first.stop()                                 # the whole process: it renews nothing
    site.later(BOUND + 1)
    second = site.run()                          # the claim is old: the file is taken over
    first.resume().go().end()
    assert site.stored() == THREE, (
        "the first run was stopped for %d seconds, the second run took its file over "
        "and stored the 3 events, and after the first run went on the index holds "
        "%d: %s. The first run ended with status %s and said %r"
        % (BOUND + 1, len(site.stored()), site.stored(), first.code, first.err.strip()))
    assert second.code == 0 and "held" not in second.json(), second
    assert (second.json()["objects"], second.json()["events"]) == (1, 3)
    assert first.code == 1 and first.out == "", first
    assert "lost its claim on app.jsonl" in first.err and "Nothing more is sent" in first.err
    assert "0 events of 0 files were indexed before that" in first.err
    assert site.claims() == []
    nothing_new(site)


def test_a_run_stopped_after_its_look_at_the_claims_stores_nothing_when_it_goes_on(site):
    """The run has looked at its claim, which was its own, and is stopped before the
    engine has the request stored. What it writes next is the position of that
    request, and that is refused: the file is another run's by then, and the engine
    is not let to make the events part of the index."""
    site.file("app.jsonl")
    first = site.start("checkpoint")
    first.stop()
    site.later(BOUND + 1)
    second = site.run()
    first.resume().go().end()
    assert site.stored() == THREE, (
        "the first run was stopped after it had looked at its claim, the second run "
        "took its file over and stored the 3 events, and after the first run went on "
        "the index holds %d: %s. The first run ended with status %s and said %r"
        % (len(site.stored()), site.stored(), first.code, first.err.strip()))
    assert second.code == 0 and (second.json()["objects"], second.json()["events"]) == (1, 3)
    assert first.code == 1 and first.out == "", first
    assert "lost its claim on app.jsonl" in first.err, first
    assert site.claims() == []
    nothing_new(site)                            # what the second run wrote down stands


def test_a_run_stopped_while_it_publishes_a_request_does_not_store_it_beside_the_next_run(site):
    """The events are written and the position is saved; the receipt that makes them
    part of the index is not written yet. The run that takes the file over asks the
    engine about that request, which cancels it, and sends the events itself."""
    site.file("app.jsonl")
    first = site.start("publish")
    first.stop()
    site.later(BOUND + 1)
    second = site.run()
    first.resume().go().end()
    assert second.code == 0 and (second.json()["objects"], second.json()["events"]) == (1, 3)
    assert first.code == 1, first
    nothing_new(site)                            # what the second run wrote down stands
    assert site.stored() == THREE, (
        "the second run stored the 3 events; after the first run went on and a third "
        "run the index holds %d: %s. The first run said %r"
        % (len(site.stored()), site.stored(), first.err.strip()))
    assert "lost its claim on app.jsonl" in first.err, first
    assert site.claims() == []


def test_a_run_killed_after_the_engine_stored_its_events_is_not_read_a_second_time(site):
    site.file("app.jsonl")
    first = site.start("stored")
    first.process.kill()                         # nothing is given back or written down
    first.end()
    assert first.code == -signal.SIGKILL and site.stored() == THREE
    young = site.run()                           # at once: the file is the dead run's
    assert young.code == 0 and young.json()["held"] == 1, young
    assert young.json()["held_files"] == ["app.jsonl"] and young.json()["objects"] == 0
    assert young.json()["held_by"] == ["process %d on %s" % (first.pid, os.uname().nodename)]
    site.later(BOUND)
    taken = site.run()                           # the claim is old: the engine is asked
    assert taken.code == 0 and "held" not in taken.json(), taken
    assert (taken.json()["objects"], taken.json()["events"]) == (1, 0)
    assert site.stored() == THREE, (
        "the engine had stored the 3 events when the first run was killed; after the "
        "run that took the file over the index holds %d: %s"
        % (len(site.stored()), site.stored()))
    assert site.claims() == []
    nothing_new(site)


@pytest.mark.parametrize("name, status", [
    ("SIGTERM", -signal.SIGTERM), ("SIGHUP", -signal.SIGHUP), ("SIGINT", 130)])
def test_a_run_that_is_told_to_end_gives_its_file_back_first(site, name, status):
    site.file("app.jsonl")
    first = site.start("read")
    assert [key for key, _since in site.claims()] == ["app.jsonl"]
    first.tell(getattr(signal, name)).end()
    assert site.claims() == [], (
        "the run was sent %s while it held app.jsonl and ended with status %s; its "
        "claim is still there, so the next run leaves the file for %d seconds"
        % (name, first.code, BOUND))
    assert first.code == status, first           # it ended the way the signal ends it
    second = site.run()                          # at once: no time has gone by
    assert second.code == 0 and "held" not in second.json(), second
    assert (second.json()["objects"], second.json()["events"]) == (1, 3)
    assert site.stored() == THREE


def four_files(site):
    for number in range(4):
        site.file("app-%d.jsonl" % number, (10 + number, 20 + number, 30 + number))
    return (["app-%d.jsonl" % number for number in range(4)],
            sorted("203.0.113.%d" % (minute + number) for number in range(4)
                   for minute in (10, 20, 30)))


def test_with_workers_a_run_that_takes_longer_than_the_bound_keeps_its_files(site):
    names, twelve = four_files(site)
    first = site.start("hold", "--workers", "2")  # a worker asks to send; nothing is sent
    site.later(BOUND + 1)
    renewed = site.renewed(names)
    second = site.run()
    first.go().end()
    assert site.stored() == twelve, (
        "4 files of 3 events; the index holds %d events" % len(site.stored()))
    assert renewed, "the first run did not renew its claims while its workers worked"
    assert second.code == 0 and second.json()["held"] == 4 and second.json()["objects"] == 0
    assert first.code == 0, first
    assert (first.json()["objects"], first.json()["events"]) == (4, 12)
    assert site.claims() == []
    nothing_new(site, files=4)


def test_with_workers_a_run_that_was_stopped_for_longer_than_the_bound_sends_nothing(site):
    _names, twelve = four_files(site)
    first = site.start("hold", "--workers", "2")
    first.stop()                                 # the process that holds the claims
    site.later(BOUND + 1)
    second = site.run()
    first.resume().go().end()
    assert site.stored() == twelve, (
        "the second run took the 4 files over and stored their 12 events; after the "
        "first run went on the index holds %d. The first run said %r"
        % (len(site.stored()), first.err.strip()))
    assert second.code == 0 and (second.json()["objects"], second.json()["events"]) == (4, 12)
    assert first.code == 1 and "lost its claim on app-" in first.err, first
    assert site.claims() == []
    nothing_new(site, files=4)


def test_with_workers_a_run_stopped_after_its_look_at_the_claims_stores_nothing(site):
    """A worker was let to send, and asks the process that holds the claims to save
    the position of its request. That process is stopped then, and answers when the
    files are another run's: the worker is told so, and stores nothing."""
    _names, twelve = four_files(site)
    first = site.start("checkpoint", "--workers", "2")
    first.stop()
    site.later(BOUND + 1)
    second = site.run()
    first.resume().go().end()
    assert site.stored() == twelve, (
        "the second run took the 4 files over and stored their 12 events; after the "
        "first run went on the index holds %d. The first run said %r"
        % (len(site.stored()), first.err.strip()))
    assert second.code == 0 and (second.json()["objects"], second.json()["events"]) == (4, 12)
    assert first.code == 1 and "lost its claim on app-" in first.err, first
    assert site.claims() == []
    nothing_new(site, files=4)
