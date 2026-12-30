"""Ingest nodes (`cluster.ingestnode`): any number of processes ingest the objects of
one source, each object once, and go on where one of them stopped or died."""

import json
import os
import signal
import sys
import threading
import time
import zlib

import pytest

from trailgrep.cluster import ingestnode
from trailgrep.cluster.ingestnode import Claimer, NodeSettings, job_status, partition_of, run_node
from trailgrep.objstore.lease import Lease
from trailgrep.engine import EngineError, open_engine
from trailgrep.engine.fake import FakeEngine
from trailgrep.objstore import LocalStore

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "ingest"))
from test_ingest_support import cloudtrail_file, sample_event  # noqa: E402

INDEX = "trail"
# The source type has a pattern for the keys CloudTrail writes; these objects have
# other names.
RULE = dict(id="r1", name="Trail", index=INDEX, source_type="aws:cloudtrail", prefix="trail/",
            key_regex=r"\.json\.gz$")
PER_OBJECT = 50
BATCH = 40


class Clock(object):
    def __init__(self, now=1798000000.0):
        self.now = now

    def __call__(self):
        return self.now


class Killed(BaseException):
    """Stands for a process that is gone: nothing after it runs to its end."""


def fill(tmp_path, objects=24, start=0, per_object=PER_OBJECT):
    """Objects of CloudTrail in the source folder; the `sequence` numbers they hold."""
    store = LocalStore(str(tmp_path / "source"))
    for number in range(start, start + objects):
        records = [sample_event(number * per_object + offset) for offset in range(per_object)]
        store.put("trail/2026/12/%02d/file-%03d.json.gz" % (number % 5, number),
                  cloudtrail_file(records))
    return list(range(start * per_object, (start + objects) * per_object))


def settings_of(tmp_path, **changes):
    values = dict(source="file://" + str(tmp_path / "source"), rule=dict(RULE), job="trail-job",
                  engine="chunk", engine_url=str(tmp_path / "chunks"), partitions=8,
                  batch_events=BATCH, lease_seconds=60.0, list_seconds=0.0,
                  options={"scan_workers": 0, "chunk_rows": 100})
    values.update(changes)
    return NodeSettings(**values)


def engine_of(tmp_path):
    return open_engine("chunk", str(tmp_path / "chunks"), scan_workers=0, search_nodes=(),
                       chunk_rows=100)


def sequences(tmp_path):
    """The `sequence` of every event in the index, sorted: a number twice is an event
    that was ingested twice."""
    engine = engine_of(tmp_path)
    found = engine.search([INDEX], {"query": {"match_all": {}}, "size": 10000,
                                    "track_total_hits": True})
    assert found["hits"]["total"]["value"] <= 10000
    return sorted(hit["_source"]["sequence"] for hit in found["hits"]["hits"])


def state_of(tmp_path, job="trail-job"):
    """What the state objects of a job say: key of the object to `[status, events]`."""
    root = os.path.join(str(tmp_path / "chunks"), "_ingest", job, "parts")
    out = {}
    for name in sorted(os.listdir(root)) if os.path.isdir(root) else []:
        if name.endswith(".state.json"):
            with open(os.path.join(root, name)) as handle:
                for key, item in json.load(handle)["files"].items():
                    out[key] = [item[1], item[2]]
    return out


class Counting(object):
    """An engine in front of another that counts the requests and can do something
    before or after one of them."""

    def __init__(self, engine, before=None, after=None):
        self.engine = engine
        self.before = before or {}
        self.after = after or {}
        self.requests = 0
        self.events = 0

    def ingest(self, index, events):
        number = self.requests + 1
        if number in self.before:
            self.before[number]()
        reply = self.engine.ingest(index, events)
        self.requests = number
        self.events += len(events)
        if number in self.after:
            self.after[number]()
        return reply

    def __getattr__(self, name):
        return getattr(self.engine, name)


class Mortal(object):
    """A store that stops answering when its process "dies"."""

    def __init__(self, store):
        self.store = store
        self.dead = False

    def __getattr__(self, name):
        inner = getattr(self.store, name)

        def call(*args, **options):
            if self.dead:
                raise Killed()
            return inner(*args, **options)

        return call


# --------------------------------------------------------------------------- one and many


def test_one_claimer_ingests_every_object_once(tmp_path):
    wanted = fill(tmp_path)
    report = Claimer(settings_of(tmp_path), threading.Event()).run()
    assert report["ok"] is True and report["errors"] == []
    assert (report["objects"], report["events"], report["failed"]) == (24, len(wanted), 0)
    assert report["parts"] == len(set(partition_of(key, 8) for key in state_of(tmp_path)))
    assert sequences(tmp_path) == wanted
    recorded = state_of(tmp_path)
    assert len(recorded) == 24
    assert all(item == ["done", PER_OBJECT] for item in recorded.values())
    # Nobody holds anything when the work is done.
    status = job_status(settings_of(tmp_path))
    assert (status["objects"], status["done"], status["left"], status["held"]) == (24, 24, 0, 0)
    assert status["events"] == len(wanted)


def test_files_left_alone_by_their_names_are_counted_and_said_once(tmp_path):
    fill(tmp_path, objects=4)
    store = LocalStore(str(tmp_path / "source"))
    for name in ("trail/notes.txt", "trail/2026/12/01/digest.json"):
        store.put(name, b"not a log")
    said = []
    claimer = Claimer(settings_of(tmp_path), threading.Event(), notice=said.append)
    report = claimer.run()
    assert report["ok"] is True
    assert (report["files_seen"], report["files_matching"], report["objects"]) == (6, 4, 4)
    assert len(said) == 1 and "2 of the 6 files under file://" in said[0]
    assert "aws:cloudtrail" in said[0] and "--all-files" in said[0]
    # The same listing again says nothing; a listing that changed says it again.
    claimer._parts()
    assert len(said) == 1
    store.put("trail/more.txt", b"x")
    claimer._parts()
    assert len(said) == 2 and "3 of the 7 files" in said[1]
    # One file, and one that is left alone, are said in the singular.
    alone = []
    single = Claimer(settings_of(tmp_path, job="one", rule=dict(RULE, prefix="trail/more")),
                     threading.Event(), notice=alone.append)
    single.run()
    assert "1 of the 1 file under" in alone[0] and "has a name" in alone[0]
    assert "is left alone" in alone[0]


def test_a_job_written_with_the_pattern_of_the_names_goes_on(tmp_path):
    """An earlier release kept `key_regex` in the settings of a job and refused a node
    with another one."""
    wanted = fill(tmp_path, objects=3)
    Claimer(settings_of(tmp_path), threading.Event()).run()
    path = tmp_path / "chunks" / "_ingest" / "trail-job" / "job.json"
    job = json.loads(path.read_text(encoding="utf-8"))
    assert "key_regex" not in job["rule"]
    job["rule"]["key_regex"] = "an-old-pattern"
    path.write_text(json.dumps(job), encoding="utf-8")
    more = fill(tmp_path, objects=2, start=3)
    report = Claimer(settings_of(tmp_path, rule=dict(RULE, key_regex=".*")),
                     threading.Event()).run()
    assert report["ok"] is True and report["objects"] == 2
    assert sequences(tmp_path) == wanted + more
    # What a job cannot change is still refused.
    other = Claimer(settings_of(tmp_path, rule=dict(RULE, index="other")),
                    threading.Event()).run()
    assert other["ok"] is False and "another rule" in other["errors"][0]


def test_nothing_is_said_when_every_name_is_taken_or_nobody_listens(tmp_path, capsys):
    fill(tmp_path, objects=3)
    said = []
    report = Claimer(settings_of(tmp_path), threading.Event(), notice=said.append).run()
    assert said == [] and (report["files_seen"], report["files_matching"]) == (3, 3)
    LocalStore(str(tmp_path / "source")).put("trail/readme.txt", b"x")
    quiet = Claimer(settings_of(tmp_path), threading.Event()).run()
    assert (quiet["files_seen"], quiet["files_matching"]) == (4, 3)
    assert capsys.readouterr().err == ""
    # A node says it on its standard error, as a note.
    from trailgrep.cluster.ingestnode import run_node
    summed = run_node(settings_of(tmp_path, workers=1))
    assert (summed["files_seen"], summed["files_matching"]) == (4, 3)
    assert capsys.readouterr().err.startswith("note: 1 of the 4 files under file://")


def test_a_second_run_reads_nothing_again(tmp_path):
    wanted = fill(tmp_path)
    Claimer(settings_of(tmp_path), threading.Event()).run()
    report = Claimer(settings_of(tmp_path), threading.Event()).run()
    assert report["ok"] is True
    assert (report["objects"], report["events"], report["parts"]) == (0, 0, 0)
    assert sequences(tmp_path) == wanted


def test_objects_that_arrive_later_are_ingested_by_the_next_run(tmp_path):
    wanted = fill(tmp_path, objects=10)
    Claimer(settings_of(tmp_path), threading.Event()).run()
    wanted += fill(tmp_path, objects=6, start=10)
    report = Claimer(settings_of(tmp_path), threading.Event()).run()
    assert (report["objects"], report["events"]) == (6, 6 * PER_OBJECT)
    assert sequences(tmp_path) == wanted


def test_several_claimers_share_the_work_and_no_object_is_read_twice(tmp_path):
    wanted = fill(tmp_path, objects=60)
    reports = []

    def work():
        reports.append(Claimer(settings_of(tmp_path, partitions=16), threading.Event()).run())

    threads = [threading.Thread(target=work) for _ in range(5)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(120)
    assert len(reports) == 5 and all(report["ok"] for report in reports), reports
    assert sum(report["objects"] for report in reports) == 60
    assert sum(report["events"] for report in reports) == len(wanted)
    assert sum(1 for report in reports if report["objects"]) >= 2, "more than one worked"
    assert len(set(report["owner"] for report in reports)) == 5
    assert sequences(tmp_path) == wanted


def test_a_node_with_worker_processes(tmp_path):
    wanted = fill(tmp_path, objects=30)
    report = run_node(settings_of(tmp_path, workers=3))
    assert report["ok"] is True and report["errors"] == [], report
    assert (report["workers"], report["objects"], report["events"]) == (3, 30, len(wanted))
    assert report["cpu_seconds"] > 0 and report["seconds"] > 0
    assert sequences(tmp_path) == wanted


def _workers():
    import multiprocessing
    return [process for process in multiprocessing.active_children()
            if process.name.startswith("trailgrep-ingest-")]


def _kill_one_then_stop(stop, seen, settings, wait_for_another=True):
    """Kills a worker process of the node that runs in this process, waits until the
    node has as many workers again (or for a moment) and nothing is left to ingest,
    and stops it."""
    deadline = time.monotonic() + 60
    while len(_workers()) < 2 and time.monotonic() < deadline:
        time.sleep(0.05)
    before = sorted(process.pid for process in _workers())
    seen["before"] = before
    os.kill(before[0], signal.SIGKILL)
    while time.monotonic() < deadline:
        now = sorted(process.pid for process in _workers())
        if before[0] not in now and (len(now) == 2 or not wait_for_another):
            break
        time.sleep(0.05)
    while time.monotonic() < deadline:
        try:
            if job_status(settings)["left"] == 0:
                break
        except Exception:  # noqa: BLE001 - the job is not written down yet
            pass
        time.sleep(0.2)
    seen["after"] = sorted(process.pid for process in _workers())
    stop.set()


@pytest.mark.skipif(not hasattr(signal, "SIGKILL"), reason="needs a process to kill")
def test_a_worker_process_that_is_killed_is_started_again(tmp_path, monkeypatch, capfd):
    """What the system does to a process that takes too much memory. The node used to go
    on with one worker fewer for as long as it ran, and said so only when it ended."""
    monkeypatch.delenv(ingestnode.RESTARTS_VARIABLE, raising=False)
    wanted = fill(tmp_path, objects=12)
    stop, seen = threading.Event(), {}
    # It watches its source, as a node of a fleet does: it runs until it is stopped.
    settings = settings_of(tmp_path, workers=2, once=False, interval=0.2, lease_seconds=3.0)
    killer = threading.Thread(target=_kill_one_then_stop, args=(stop, seen, settings),
                              daemon=True)
    killer.start()
    report = run_node(settings, stop=stop)
    killer.join(90)
    assert len(seen["before"]) == 2 and len(seen["after"]) == 2, seen
    assert seen["before"][0] not in seen["after"], "the killed one is gone"
    assert report["restarted"] == 1 and report["workers"] == 2
    assert report["ok"] is True and report["errors"] == [], report
    assert sequences(tmp_path) == wanted, "every event once, whoever held it"
    assert job_status(settings_of(tmp_path))["left"] == 0
    said = capfd.readouterr().err
    assert "worker process" in said and "ended on its own (signal SIGKILL)" in said
    assert "(1 of at most 5 times)" in said


@pytest.mark.skipif(not hasattr(signal, "SIGKILL"), reason="needs a process to kill")
def test_a_node_can_be_told_not_to_start_a_worker_again(tmp_path, monkeypatch):
    monkeypatch.setenv(ingestnode.RESTARTS_VARIABLE, "0")
    wanted = fill(tmp_path, objects=12)
    stop, seen = threading.Event(), {}
    settings = settings_of(tmp_path, workers=2, once=False, interval=0.2, lease_seconds=3.0)
    killer = threading.Thread(target=_kill_one_then_stop,
                              args=(stop, seen, settings, False), daemon=True)
    killer.start()
    report = run_node(settings, stop=stop)
    killer.join(90)
    assert len(seen["after"]) == 1, "it went on with the worker it had"
    assert report["restarted"] == 0 and report["ok"] is False
    assert sequences(tmp_path) == wanted, "the other worker ingested what was left"


@pytest.mark.parametrize("text, number", [
    (None, 5), ("", 5), ("0", 0), ("3", 3), (" 7 ", 7), ("-2", 0), ("5000", 1000),
    ("many", 5), ("2.5", 5)])
def test_how_often_a_worker_is_started_again_is_a_setting(monkeypatch, text, number):
    if text is None:
        monkeypatch.delenv(ingestnode.RESTARTS_VARIABLE, raising=False)
    else:
        monkeypatch.setenv(ingestnode.RESTARTS_VARIABLE, text)
    assert ingestnode.worker_restarts() == number
    assert (ingestnode.DEFAULT_RESTARTS, ingestnode.MOST_RESTARTS) == (5, 1000)


def test_how_a_worker_ended_is_said_in_words():
    assert ingestnode._how_ended(-9) == "signal SIGKILL"
    assert ingestnode._how_ended(-250) == "signal 250"
    assert ingestnode._how_ended(1) == "status 1"


def test_a_node_says_how_often_it_started_a_worker_again():
    one = dict(ingestnode._new_report(), ok=True)
    assert ingestnode._summed([one, dict(one)], 1.0, 2)["restarted"] == 0
    summed = ingestnode._summed([one, dict(one)], 1.0, 2, restarted=2)
    assert summed["restarted"] == 2 and summed["ok"] is True
    # A worker that was not started again sent no report: the node is not ok.
    assert ingestnode._summed([one], 1.0, 2, restarted=5)["ok"] is False


def test_a_node_of_one_claimer_runs_in_its_own_process(tmp_path):
    wanted = fill(tmp_path, objects=4)
    report = run_node(settings_of(tmp_path))
    assert report["ok"] is True and report["workers"] == 1
    assert report["events"] == len(wanted) and sequences(tmp_path) == wanted


# --------------------------------------------------------------------------- stopping


def test_a_claimer_told_to_stop_sends_no_further_request(tmp_path):
    wanted = fill(tmp_path)
    stop = threading.Event()
    engine = Counting(engine_of(tmp_path), after={2: stop.set})
    report = Claimer(one_part(tmp_path), stop, engine=engine).run()
    assert report["ok"] is True and report["errors"] == [], "a stop is not a failure"
    assert engine.requests == 2 and report["events"] == 2 * BATCH
    assert len(sequences(tmp_path)) == 2 * BATCH
    # How far it got is written down, and the part is free at once.
    recorded = state_of(tmp_path)
    assert sum(item[1] for item in recorded.values()) == 2 * BATCH
    assert [item[0] for item in recorded.values()].count("partial") == 1
    assert job_status(one_part(tmp_path))["held"] == 0
    # The next claimer goes on after those events.
    report = Claimer(one_part(tmp_path), threading.Event()).run()
    assert report["ok"] and report["events"] == len(wanted) - 2 * BATCH
    assert sequences(tmp_path) == wanted


@pytest.mark.skipif(not hasattr(signal, "SIGUSR1"), reason="needs a signal of its own")
def test_a_node_that_is_interrupted_waits_for_its_claimer(tmp_path):
    """Ctrl-C, and SIGTERM as the command line raises it, arrive while the node waits
    for its one claimer. The claimer finishes the request it is in, writes down how far
    it got and gives its lease back, and the node says what was done. With
    `Thread.join` for the wait, Python 3.12 took the claimer for ended at the
    interrupt: the node left with no report while a request was on its way."""
    fill(tmp_path)
    in_a_request = threading.Event()
    asked = []

    def interrupt(signum, frame):
        if not asked:
            asked.append(signum)
            raise KeyboardInterrupt()

    def slow():
        in_a_request.set()
        time.sleep(0.6)             # the interrupt arrives while this request runs

    def send():
        assert in_a_request.wait(30)
        time.sleep(0.1)
        os.kill(os.getpid(), signal.SIGUSR1)

    engine = Counting(engine_of(tmp_path), before={2: slow})
    previous = signal.signal(signal.SIGUSR1, interrupt)
    sender = threading.Thread(target=send, daemon=True)
    try:
        sender.start()
        report = run_node(one_part(tmp_path), engine=engine)
    finally:
        signal.signal(signal.SIGUSR1, previous)
        sender.join(30)
    assert asked == [signal.SIGUSR1], "the node was interrupted while it waited"
    assert report["ok"] is True and report["errors"] == [], report
    assert report["workers"] == 1 and report["events"] == 2 * BATCH
    assert engine.requests == 2, "the request on its way was finished, no other was sent"
    recorded = state_of(tmp_path)
    assert sum(item[1] for item in recorded.values()) == 2 * BATCH
    assert job_status(one_part(tmp_path))["held"] == 0, "the lease was given back"


def test_a_claimer_that_is_stopped_before_it_starts_does_nothing(tmp_path):
    fill(tmp_path, objects=3)
    stop = threading.Event()
    stop.set()
    report = Claimer(settings_of(tmp_path), stop).run()
    assert report["ok"] is True and report["events"] == 0


# --------------------------------------------------------------------------- dying


def one_part(tmp_path, **changes):
    """Settings with one part: every request but the last is full, in a known order."""
    return settings_of(tmp_path, partitions=1, **changes)


def killed_claimer(tmp_path, clock, **hooks):
    """A claimer whose process "dies" at a request: `(claimer, engine, store)`."""
    settings = one_part(tmp_path)
    root = str(tmp_path / "chunks")
    os.makedirs(root, exist_ok=True)
    store = Mortal(LocalStore(root))

    def die():
        store.dead = True
        raise Killed()

    def cut():
        store.dead = True

    engine = Counting(engine_of(tmp_path),
                      before=dict((number, die) for number in hooks.get("before", ())),
                      after=dict((number, cut) for number in hooks.get("after", ())))
    claimer = Claimer(settings, threading.Event(), engine=engine,
                      state=(store, "_ingest/%s/" % settings.job), clock=clock)
    return claimer, engine, store


def test_a_part_whose_claimer_died_is_taken_when_the_lease_has_run_out(tmp_path):
    wanted = fill(tmp_path)
    clock = Clock()
    claimer, engine, _ = killed_claimer(tmp_path, clock, before=[4])
    claimer.open()
    with pytest.raises(Killed):
        claimer._pass(ingestnode._new_report())
    assert engine.requests == 3 and len(sequences(tmp_path)) == 3 * BATCH
    before = state_of(tmp_path)
    assert sorted(item[0] for item in before.values()) == ["done", "done", "partial"]
    assert sum(item[1] for item in before.values()) == 3 * BATCH
    assert job_status(one_part(tmp_path), clock=clock)["holders"] == [
        {"owner": claimer.owner, "parts": 1}]

    # While the lease is in force nobody touches the part.
    clock.now += 30
    second = Claimer(one_part(tmp_path), threading.Event(), clock=clock)
    done = []
    thread = threading.Thread(target=lambda: done.append(second.run()))
    thread.start()
    time.sleep(2.5)         # it has looked more than once by now
    assert not done, "it waits for the part that is held"
    assert state_of(tmp_path) == before and len(sequences(tmp_path)) == 3 * BATCH
    # The lease runs out: the part is taken and finished from where it stood.
    clock.now += 40
    thread.join(60)
    assert done and done[0]["ok"] is True
    assert done[0]["events"] == len(wanted) - 3 * BATCH
    assert sequences(tmp_path) == wanted, "nothing twice: every request was written down"
    assert job_status(one_part(tmp_path))["held"] == 0


class Asked(object):
    """A store in front of another that writes down what is asked of it."""

    def __init__(self, store):
        self.store = store
        self.calls = []

    def __getattr__(self, name):
        inner = getattr(self.store, name)

        def call(*args, **options):
            self.calls.append((name, args[0] if args else ""))
            return inner(*args, **options)

        return call


def test_a_part_its_holder_let_go_of_is_looked_at_again_at_once(tmp_path):
    """A part that is held is left alone for five seconds, so that a claimer that waits
    asks little. When its holder is done it must not be left alone: a node of many
    worker processes on a handful of files would end five seconds after its work."""
    wanted = fill(tmp_path, objects=4)
    clock = Clock()
    settings = one_part(tmp_path)
    root = str(tmp_path / "chunks")
    os.makedirs(root, exist_ok=True)
    store = Asked(LocalStore(root))
    claimer = Claimer(settings, threading.Event(), clock=clock,
                      state=(store, "_ingest/%s/" % settings.job))
    claimer.open()
    other = Lease(LocalStore(root), claimer._part(0), "another-node", seconds=60.0, clock=clock)
    assert other.take()
    report = ingestnode._new_report()
    assert claimer._pass(report) == ingestnode._BUSY and report["events"] == 0

    # Held as before: the listing says so, and nothing else is asked.
    del store.calls[:]
    assert claimer._pass(report) == ingestnode._BUSY
    assert [name for name, _ in store.calls] == ["list"]
    # The holder writes its lease again, as it does while it works: one look, no more.
    assert other.renew()
    assert claimer._pass(report) == ingestnode._BUSY
    del store.calls[:]
    assert claimer._pass(report) == ingestnode._BUSY
    assert [name for name, _ in store.calls] == ["list"]

    # The holder lets go. No time has passed, and the next look takes the part.
    other.release()
    assert claimer._pass(report) == ingestnode._WORKED
    assert report["events"] == len(wanted) and sequences(tmp_path) == wanted


def test_after_publication_before_progress_recovers_from_receipt(tmp_path):
    wanted = fill(tmp_path)
    clock = Clock()
    # The engine accepts the third request, and the process is gone before it can say so.
    claimer, engine, _ = killed_claimer(tmp_path, clock, after=[3])
    claimer.open()
    with pytest.raises(Killed):
        claimer._pass(ingestnode._new_report())
    assert engine.requests == 3
    clock.now += 70
    report = Claimer(one_part(tmp_path), threading.Event(), clock=clock).run()
    assert report["ok"] is True
    found = sequences(tmp_path)
    assert found == wanted, "the takeover confirmed the last receipt before sending"


def test_a_holder_whose_lease_ran_out_sends_and_writes_nothing_more(tmp_path):
    wanted = fill(tmp_path)
    clock = Clock()
    settings = one_part(tmp_path)

    def held_up():
        clock.now += 100        # longer than the lease, as a machine that slept

    engine = Counting(engine_of(tmp_path), before={2: held_up})
    claimer = Claimer(settings, threading.Event(), engine=engine, clock=clock)
    claimer.open()
    report = ingestnode._new_report()
    assert claimer._pass(report) == "lost"
    assert "lease" in report["errors"][0]
    # The second request was in flight. The expired worker cannot publish it.
    assert engine.requests == 1
    assert sum(item[1] for item in state_of(tmp_path).values()) == BATCH
    other = Claimer(one_part(tmp_path), threading.Event(), clock=clock).run()
    assert other["ok"] is True
    found = sequences(tmp_path)
    assert found == wanted


class StopsWhenWaitedOn(threading.Event):
    """A node that is told to stop while it waits to try again: after a pass that did
    not go through, and before the next one."""

    def wait(self, timeout=None):
        self.set()
        return True


def test_a_node_that_lost_a_lease_and_is_then_told_to_stop_did_not_fail(tmp_path):
    """Never: a node that leaves with a failure, and its command with status 1, because
    it was held up for longer than its lease shortly before it was told to stop. The
    part is another node's and nothing is left to put right. A round of the failure
    drills froze a writer for 55 seconds half a minute before the end; every event was
    in the index once, and that writer said it had failed."""
    wanted = fill(tmp_path)
    clock = Clock()

    def held_up():
        clock.now += 100        # longer than the lease, as a container that was frozen

    engine = Counting(engine_of(tmp_path), before={2: held_up})
    report = Claimer(one_part(tmp_path), StopsWhenWaitedOn(), engine=engine, clock=clock).run()
    assert report["ok"] is True, report["errors"]
    assert len(report["errors"]) == 1 and "lease" in report["errors"][0], "it is still said"
    assert engine.requests == 1
    # Another node goes on from what is written down: every event is there once.
    other = Claimer(one_part(tmp_path), threading.Event(), clock=clock).run()
    assert other["ok"] is True and sequences(tmp_path) == wanted


def test_a_lease_that_was_seen_ended_is_lost_also_when_it_is_written_again(tmp_path,
                                                                            monkeypatch):
    """A node that was held up sees its lease ended and sends nothing more. When no
    other node took the part meanwhile, the thread that writes the lease again takes
    it once more a moment later. The pass has lost its lease all the same: that it
    holds one at the end does not make what stopped it a failure of the engine."""
    fill(tmp_path)
    clock = Clock()
    seen = []

    class TakenAgain(ingestnode.Renewer):
        @property
        def held(self):
            held = not self.lost and self.lease.clock() < self._good_until
            seen.append(held)
            if not held and not self.lost:
                # What `Renewer._run` does when its next look finds the lease free.
                self._good_until = self.lease.clock() + self.lease.seconds
            return held

    monkeypatch.setattr(ingestnode, "Renewer", TakenAgain)

    def held_up():
        clock.now += 100

    engine = Counting(engine_of(tmp_path), before={2: held_up})
    report = Claimer(one_part(tmp_path), StopsWhenWaitedOn(), engine=engine, clock=clock).run()
    assert False in seen and seen[-1] is True, "ended once, and held again at the end"
    assert report["ok"] is True, report["errors"]
    assert len(report["errors"]) == 1 and "lease" in report["errors"][0]
    assert engine.requests == 1


def test_a_node_that_is_told_to_stop_after_its_engine_failed_says_that_it_failed(tmp_path):
    """The other side: a failure with the lease held is one the node has not got past
    when it is sent away before a pass went through."""
    fill(tmp_path)

    class Away(Counting):
        def ingest(self, index, events):
            self.requests += 1
            if self.requests == 2:
                raise EngineError("the engine is away", status=503)
            return self.engine.ingest(index, events)

    report = Claimer(one_part(tmp_path), StopsWhenWaitedOn(),
                     engine=Away(engine_of(tmp_path))).run()
    assert report["ok"] is False
    assert len(report["errors"]) == 1 and "the engine is away" in report["errors"][0]


def test_a_node_that_loses_its_lease_again_and_again_gives_up(tmp_path, monkeypatch):
    """A lost lease is not a failure of the node, and five in a row with no pass that
    went through in between still end it: a process that is held up that often is
    better started again."""
    fill(tmp_path)
    monkeypatch.setattr(ingestnode, "RETRY_SECONDS", 0.0)
    passes = []

    def lost(self, report):
        passes.append(1)
        report["errors"].append("the lease of part 0 was lost")
        return "lost"

    monkeypatch.setattr(Claimer, "_pass", lost)
    report = Claimer(one_part(tmp_path), threading.Event()).run()
    assert report["ok"] is False and len(passes) == ingestnode.MAX_FAILURES
    assert len(report["errors"]) == ingestnode.MAX_FAILURES


def test_an_engine_that_fails_is_tried_again_and_then_given_up(tmp_path, monkeypatch):
    wanted = fill(tmp_path, objects=6)
    monkeypatch.setattr(ingestnode, "RETRY_SECONDS", 0.0)

    class Broken(Counting):
        def ingest(self, index, events):
            self.requests += 1
            if self.requests > 2:
                raise EngineError("the engine is away", status=503)
            return self.engine.ingest(index, events)

    engine = Broken(engine_of(tmp_path))
    report = Claimer(settings_of(tmp_path), threading.Event(), engine=engine).run()
    assert report["ok"] is False
    assert report["errors"] and all("the engine is away" in text for text in report["errors"])
    assert engine.requests == 2 + ingestnode.MAX_FAILURES
    assert job_status(settings_of(tmp_path))["held"] == 0
    # Nothing was lost or doubled: a claimer with an engine that works goes on.
    report = Claimer(settings_of(tmp_path), threading.Event()).run()
    assert report["ok"] is True
    assert sequences(tmp_path) == wanted


def test_a_request_the_engine_cannot_tell_of_is_asked_about_and_not_sent_again(tmp_path):
    """The built-in engine stores a batch and then cannot look whether the index is
    still the one it wrote to: it does not know whether the events are searchable
    (`EngineError.unknown`). The claimer asks the engine what became of them
    (`resolve`) before it sends anything again, hears that they are stored, and goes
    on. It used to send the batch a second time at once, and every event of it was
    stored twice."""
    wanted = fill(tmp_path, objects=1, per_object=6)
    inner = engine_of(tmp_path)
    inner.create_index(INDEX)
    inner.check_seconds = 0             # look at the index after every request
    folder = inner._folder(INDEX)
    unsure = []

    def away(*args, **options):
        raise EngineError("cannot look at the index just now", status=503)

    class Unsure(Counting):
        def ingest(self, index, events):
            self.requests += 1
            if unsure:
                return self.engine.ingest(index, events)
            folder.uid = away           # the look after the write fails, once
            try:
                return self.engine.ingest(index, events)
            except EngineError as err:
                unsure.append((err.unknown, sorted(err.pending or {})))
                raise
            finally:
                del folder.uid

    engine = Unsure(inner)
    report = Claimer(settings_of(tmp_path), threading.Event(), engine=engine).run()
    assert unsure == [(True, ["accepted", "index", "kind", "rejected", "segments", "uid"])]
    assert report["ok"] is True and not report["errors"]
    assert engine.requests == 1, "one request for the six events, and none again"
    assert sequences(tmp_path) == wanted
    assert Claimer(settings_of(tmp_path), threading.Event()).run()["ok"]
    assert sequences(tmp_path) == wanted, "and the next run has nothing left to send"


def test_a_claimer_that_has_to_stop_does_not_ask_what_became_of_a_request():
    asked = []

    class Engine(object):
        def resolve(self, index, pending):
            asked.append((index, pending))
            return True

    stopped = ingestnode._Guarded(Engine(), lambda: False)
    with pytest.raises(ingestnode._Halted):
        stopped.resolve(INDEX, {"kind": "index"})
    assert stopped.halted is True and asked == []
    going = ingestnode._Guarded(Engine(), lambda: True)
    assert going.resolve(INDEX, {"kind": "index"}) is True and going.halted is False
    assert asked == [(INDEX, {"kind": "index"})]


def test_an_object_that_cannot_be_read_is_tried_three_times(tmp_path):
    wanted = fill(tmp_path, objects=4)
    whole = cloudtrail_file([sample_event(number) for number in range(9000, 9050)])
    LocalStore(str(tmp_path / "source")).put("trail/2026/12/00/broken.json.gz",
                                             whole[:len(whole) // 2])   # cut off
    report = Claimer(settings_of(tmp_path), threading.Event()).run()
    assert report["ok"] is True, "a bad object is not a failure of the node"
    assert (report["objects"], report["failed"]) == (4, 3)
    assert state_of(tmp_path)["trail/2026/12/00/broken.json.gz"][0] == "failed"
    status = job_status(settings_of(tmp_path))
    assert (status["done"], status["failed"], status["left"]) == (4, 1, 0)
    found = sequences(tmp_path)
    assert [number for number in found if number < 9000] == wanted
    assert len(found) == len(set(found)), "what came before the damage is there once"


# --------------------------------------------------------------------------- the job


def test_every_node_of_a_job_has_to_have_its_settings(tmp_path, monkeypatch):
    fill(tmp_path, objects=2)
    assert Claimer(settings_of(tmp_path), threading.Event()).run()["ok"]
    for change, word in (({"partitions": 16}, "partitions"),
                         ({"rule": dict(RULE, prefix="trail/2026/")}, "rule"),
                         ({"source": "file://" + str(tmp_path / "elsewhere")}, "source")):
        report = Claimer(settings_of(tmp_path, **change), threading.Event()).run()
        assert report["ok"] is False and report["events"] == 0
        assert "another %s" % word in report["errors"][0] and "--job" in report["errors"][0]
    # Under another name it is another job, with its own state. The index holds the
    # events of its files, so it ingests them only when it is told not to ask (and
    # the events are there twice): tests/cluster/test_cluster_ingest_restore.py.
    second = settings_of(tmp_path, partitions=16, job="second")
    report = Claimer(second, threading.Event()).run()
    assert report["ok"] is False and report["objects"] == 0
    assert "already holds" in report["errors"][0]
    monkeypatch.setenv("TRAILGREP_INGEST_CHECK_INDEX", "0")
    report = Claimer(second, threading.Event()).run()
    assert report["ok"] is True and report["objects"] == 2


def test_what_the_job_looks_like_in_the_store(tmp_path):
    fill(tmp_path, objects=5)
    Claimer(settings_of(tmp_path), threading.Event()).run()
    root = str(tmp_path / "chunks" / "_ingest" / "trail-job")
    with open(os.path.join(root, "job.json")) as handle:
        job = json.load(handle)
    assert job["partitions"] == 8 and job["rule"]["source_type"] == "aws:cloudtrail"
    assert job["source"] == "file://" + str(tmp_path / "source")
    listed = sorted(os.listdir(os.path.join(root, "parts")))
    states = [name for name in listed if name.endswith(".state.json")]
    leases = [name for name in listed if ".lease." in name]
    assert states and len(states) == len(leases), listed
    assert all(name[:1] == "p" and name[1:5].isdigit() for name in listed)
    for name in leases:
        with open(os.path.join(root, "parts", name)) as handle:
            assert json.load(handle)["released"] is True
    # The engine does not take the folder for an index.
    assert engine_of(tmp_path).list_indexes() == [INDEX]


def test_the_job_can_be_kept_in_a_store_of_its_own(tmp_path):
    wanted = fill(tmp_path, objects=5)
    engine = FakeEngine()
    settings = settings_of(tmp_path, state="file://" + str(tmp_path / "state"))
    report = Claimer(settings, threading.Event(), engine=engine).run()
    assert report["ok"] is True and report["events"] == len(wanted)
    assert os.path.isfile(str(tmp_path / "state" / "ingest" / "trail-job" / "job.json"))
    assert not os.path.exists(str(tmp_path / "chunks" / "_ingest"))
    found = engine.search([INDEX], {"query": {"match_all": {}}, "size": 0,
                                    "track_total_hits": True})
    assert found["hits"]["total"]["value"] == len(wanted)


def test_two_nodes_that_create_the_index_in_the_same_moment(tmp_path):
    """Both find no index; the engine refuses the second create, as Quickwit does."""
    wanted = fill(tmp_path, objects=3)

    class Raced(Counting):
        asked = 0

        def index_exists(self, name):
            self.asked += 1
            return False if self.asked == 1 else self.engine.index_exists(name)

        def create_index(self, name, **options):
            self.engine.create_index(name, **options)       # the other node, first
            raise EngineError("index %s already exists" % name, status=400)

    engine = Raced(FakeEngine())
    settings = settings_of(tmp_path, state="file://" + str(tmp_path / "state"))
    report = Claimer(settings, threading.Event(), engine=engine).run()
    assert report["ok"] is True and report["events"] == len(wanted)

    class Refusing(Counting):
        def create_index(self, name, **options):
            raise EngineError("no room for an index", status=507)

    report = Claimer(settings_of(tmp_path, job="other", state="file://" + str(tmp_path / "s2")),
                     threading.Event(), engine=Refusing(FakeEngine())).run()
    assert report["ok"] is False and "no room for an index" in report["errors"][0]


def test_an_engine_without_files_needs_a_place_for_the_job(tmp_path):
    fill(tmp_path, objects=2)
    report = Claimer(settings_of(tmp_path), threading.Event(), engine=FakeEngine()).run()
    assert report["ok"] is False and "--state" in report["errors"][0]


def test_the_status_of_a_job_that_is_half_done(tmp_path):
    fill(tmp_path, objects=12)
    stop = threading.Event()
    engine = Counting(engine_of(tmp_path), after={5: stop.set})
    Claimer(one_part(tmp_path), stop, engine=engine).run()
    status = job_status(one_part(tmp_path))
    assert status["job"] == "trail-job" and status["partitions"] == 1
    assert status["objects"] == 12 and status["events"] == 5 * BATCH
    assert (status["done"], status["partial"], status["failed"]) == (4, 0, 0)
    assert status["left"] == 8
    assert status["held"] == 0 and status["holders"] == []


def test_the_part_of_an_object_is_the_same_everywhere():
    assert partition_of("a", 64) == 3
    assert partition_of("trail/2026/12/00/file-000.json.gz", 8) == \
        zlib.crc32(b"trail/2026/12/00/file-000.json.gz") % 8
    spread = [partition_of("AWSLogs/111122223333/CloudTrail/us-east-1/2026/12/20/%04d.json.gz"
                           % number, 16) for number in range(400)]
    assert len(set(spread)) == 16 and max(spread.count(part) for part in range(16)) < 60


@pytest.mark.parametrize("change", [{"job": "Has Capitals"}, {"job": ""}, {"job": "-dash"},
                                    {"job": "a" * 64}, {"partitions": 0}, {"partitions": 5000},
                                    {"workers": 0}, {"batch_events": 0}, {"batch_bytes": 0},
                                    {"lease_seconds": 1}])
def test_settings_that_cannot_be(tmp_path, change):
    with pytest.raises(ValueError):
        settings_of(tmp_path, **change).check()
    with pytest.raises(ValueError):
        run_node(settings_of(tmp_path, **change))


def test_a_lease_of_a_part_is_where_the_status_looks(tmp_path):
    fill(tmp_path, objects=3)
    settings = settings_of(tmp_path)
    Claimer(settings, threading.Event()).run()
    store = LocalStore(str(tmp_path / "chunks"))
    part = partition_of("trail/2026/12/00/file-000.json.gz", 8)
    lease = Lease(store, "_ingest/trail-job/parts/p%04d" % part, "someone")
    assert lease.take()
    status = job_status(settings)
    assert status["held"] == 1 and status["holders"] == [{"owner": "someone", "parts": 1}]


# --------------------------------------------------------------------------- watching


def test_a_claimer_that_keeps_watching_takes_what_arrives(tmp_path):
    wanted = fill(tmp_path, objects=4)
    stop = threading.Event()
    settings = settings_of(tmp_path, once=False, interval=0.05)
    done = []
    thread = threading.Thread(target=lambda: done.append(Claimer(settings, stop).run()))
    thread.start()
    try:
        deadline = time.time() + 30
        while job_status(settings_of(tmp_path))["done"] < 4 and time.time() < deadline:
            time.sleep(0.05)
        assert not done, "it does not end when nothing is left"
        wanted += fill(tmp_path, objects=3, start=4)
        while job_status(settings_of(tmp_path))["done"] < 7 and time.time() < deadline:
            time.sleep(0.05)
    finally:
        stop.set()
        thread.join(30)
    assert done and done[0]["ok"] is True and done[0]["objects"] == 7
    assert sequences(tmp_path) == wanted


def test_the_worker_processes_of_a_node_do_not_end_on_a_signal_to_the_group(monkeypatch):
    """Ctrl-C in a terminal and `systemctl stop` signal every process of the node at
    once. A worker process must not die of it in the middle of a request: the node
    tells it to stop, and it then writes down how far it got."""
    import signal

    from trailgrep.cluster import ingestnode

    set_to = {}
    monkeypatch.setattr(signal, "signal", lambda number, handler: set_to.update(
        {number: handler}))

    class Ended(Exception):
        pass

    def claimer(settings, halt, **options):
        raise Ended()

    monkeypatch.setattr(ingestnode, "Claimer", claimer)

    class Results(object):
        def __init__(self):
            self.items = []

        def put(self, item):
            self.items.append(item)

    results = Results()
    ingestnode._claimer_main(None, None, results)
    assert set_to[signal.SIGINT] is signal.SIG_IGN
    assert set_to[signal.SIGTERM] is signal.SIG_IGN
    assert results.items and results.items[0]["ok"] is False, "it still reports"


def test_the_claimers_of_a_node_share_its_processors_for_writing_chunks(monkeypatch):
    """Each claimer is a process, and the native writer of the chunk engine writes a
    large chunk on several threads: a node gives each claimer its share, so that all
    of them together take no more than the machine has."""
    import signal

    from trailgrep.engine.chunk import store
    assert ingestnode.WRITER_THREADS_VARIABLE == store.WRITE_THREADS_VARIABLE
    assert 1 <= ingestnode.WRITER_THREADS_MOST <= store.WRITE_THREADS_MOST
    monkeypatch.delenv(ingestnode.WRITER_THREADS_AUTO_VARIABLE, raising=False)
    shares = [ingestnode.writer_threads(workers, 8) for workers in (1, 2, 3, 4, 5, 8, 9, 64)]
    assert shares == [4, 4, 2, 2, 1, 1, 1, 1]
    assert ingestnode.writer_threads(1, 2) == 2 and ingestnode.writer_threads(1, 1) == 1
    assert ingestnode.writer_threads(0, 16) == 4 and ingestnode.writer_threads(3) >= 1
    # The most a claimer is given is the most a process on its own takes, which is a
    # setting of the engine: the node reads the same one.
    assert ingestnode.WRITER_THREADS_AUTO_VARIABLE == store.WRITE_AUTO_THREADS_VARIABLE
    assert ingestnode.WRITER_THREADS_MOST == store.WRITE_AUTO_THREADS
    assert ingestnode.writer_threads(2, 64, most=9) == 9
    monkeypatch.setenv(ingestnode.WRITER_THREADS_AUTO_VARIABLE, "16")
    assert [ingestnode.writer_threads(workers, 64) for workers in (1, 4, 8, 64)] == [16, 16, 8, 1]
    for unread in ("0", "many", "\u00b2", "-3", "9999"):
        monkeypatch.setenv(ingestnode.WRITER_THREADS_AUTO_VARIABLE, unread)
        assert ingestnode.writer_threads(1, 64) == ingestnode.WRITER_THREADS_MOST
    monkeypatch.delenv(ingestnode.WRITER_THREADS_AUTO_VARIABLE)
    # Without a number of processors, the node counts those it may use.
    monkeypatch.setattr(ingestnode, "usable_processors", lambda: 6)
    assert [ingestnode.writer_threads(workers) for workers in (1, 2, 3, 4, 6, 7)] \
        == [4, 3, 2, 1, 1, 1]

    monkeypatch.setattr(signal, "signal", lambda number, handler: None)
    seen = []

    class Told(object):
        def __init__(self, settings, halt, **options):
            pass

        def run(self):
            seen.append(os.environ.get(ingestnode.WRITER_THREADS_VARIABLE))
            return ingestnode._new_report()

    class Results(object):
        def put(self, item):
            pass

    monkeypatch.setattr(ingestnode, "Claimer", Told)
    # What the operator set is kept; a claimer that is given no share sets nothing.
    for before, share, after in (("", 2, "2"), ("  ", 1, "1"), ("auto", 2, "auto"),
                                 ("6", 2, "6"), ("", 0, "")):
        monkeypatch.setenv(ingestnode.WRITER_THREADS_VARIABLE, before)
        ingestnode._claimer_main(None, None, Results(), False, share)
        assert seen.pop() == after, (before, share)


def control_groups(folder, own, files):
    """A stand-in for `/sys/fs/cgroup` and `/proc/self/cgroup`."""
    for name, text in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="ascii")
    where = folder / "own-cgroup"
    where.write_text(own, encoding="ascii")
    return str(folder), str(where)


@pytest.mark.parametrize("own, files, quota", [
    # Version 2, as a container sees it: `docker run --cpus 4`.
    ("0::/\n", {"cpu.max": "400000 100000\n"}, 4),
    ("0::/\n", {"cpu.max": "max 100000\n"}, None),
    ("0::/\n", {"cpu.max": "250000 100000\n"}, 2),
    ("0::/\n", {"cpu.max": "50000 100000\n"}, 1),
    # A group inside others: the smallest quota on the way up counts.
    ("0::/a/b\n", {"a/b/cpu.max": "max 100000\n", "a/cpu.max": "200000 100000\n",
                   "cpu.max": "max 100000\n"}, 2),
    ("0::/a/b\n", {"a/b/cpu.max": "800000 100000\n", "a/cpu.max": "300000 100000\n"}, 3),
    ("0::/a/b\n", {"a/b/cpu.max": "100000 100000\n", "a/cpu.max": "300000 100000\n"}, 1),
    ("0::/../outside\n", {"cpu.max": "600000 100000\n"}, 6),
    # Version 1.
    ("12:cpu,cpuacct:/docker/abc\n3:memory:/docker/abc\n",
     {"cpu,cpuacct/docker/abc/cpu.cfs_quota_us": "350000\n",
      "cpu,cpuacct/docker/abc/cpu.cfs_period_us": "100000\n"}, 3),
    ("4:cpu:/\n", {"cpu/cpu.cfs_quota_us": "-1\n", "cpu/cpu.cfs_period_us": "100000\n"}, None),
    ("4:cpu:/x\n", {"cpu/cpu.cfs_quota_us": "200000\n", "cpu/cpu.cfs_period_us": "100000\n",
                    "cpu/x/cpu.cfs_quota_us": "-1\n", "cpu/x/cpu.cfs_period_us": "100000\n"}, 2),
    # Nothing that can be read is no quota.
    ("", {}, None), ("0::/\n", {}, None), ("0::/\n", {"cpu.max": "four\n"}, None),
    ("0::/\n", {"cpu.max": "400000 0\n"}, None),
    ("garbage\n", {"cpu.max": "400000 100000\n"}, None),
])
def test_a_node_counts_the_processors_its_container_may_use(tmp_path, monkeypatch, own, files,
                                                           quota):
    """From the review: in a container that may use four of the machine's ten
    processors, `os.cpu_count()` is ten, and four claimers were given two threads
    each. The node now reads the quota of its control group, as the library does
    when the number of threads is left to it."""
    folder, where = control_groups(tmp_path, own, files)
    assert ingestnode._cpu_quota(folder, where) == quota
    monkeypatch.setattr(os, "sched_getaffinity", lambda pid: set(range(10)), raising=False)
    usable = ingestnode.usable_processors(folder, where)
    assert usable == (10 if quota is None else quota)
    shares = [ingestnode.writer_threads(workers, usable, most=4) for workers in (1, 2, 4, 10)]
    if quota == 4:
        assert shares == [4, 2, 1, 1]
        assert 4 * shares[2] <= usable
    # Bound to fewer processors than the quota: those count.
    monkeypatch.setattr(os, "sched_getaffinity", lambda pid: {0, 1}, raising=False)
    assert ingestnode.usable_processors(folder, where) == (2 if quota is None else min(2, quota))


def test_a_node_without_control_groups_counts_the_machine(tmp_path, monkeypatch):
    missing = str(tmp_path / "nothing-here")
    assert ingestnode._cpu_quota(missing, missing) is None
    monkeypatch.delattr(os, "sched_getaffinity", raising=False)
    monkeypatch.setattr(os, "cpu_count", lambda: 12)
    assert ingestnode.usable_processors(missing, missing) == 12
    monkeypatch.setattr(os, "cpu_count", lambda: None)
    assert ingestnode.usable_processors(missing, missing) == 1
    assert ingestnode.usable_processors() >= 1


def test_unknown_request_survives_lease_handover_and_runner_timeout(tmp_path, monkeypatch):
    from trailgrep.ingest import runner
    monkeypatch.setattr(runner, "RESOLVE_SECONDS", 0.0)
    monkeypatch.setattr(ingestnode, "MAX_FAILURES", 1)
    expected = fill(tmp_path, objects=2, per_object=3)
    engine = engine_of(tmp_path)
    engine.create_index(INDEX)
    engine.check_seconds = 0
    folder = engine._folder(INDEX)
    ingest = engine.ingest
    settings = one_part(tmp_path)

    def unavailable(*args):
        raise EngineError("temporarily unable to verify the write")

    def unknown(*args, **kwargs):
        with monkeypatch.context() as patcher:
            patcher.setattr(folder, "uid", unavailable)
            return ingest(*args, **kwargs)

    with monkeypatch.context() as patcher:
        patcher.setattr(engine, "ingest", unknown)
        patcher.setattr(engine, "resolve", lambda *args: None)
        first = Claimer(settings, threading.Event(), engine=engine).run()
    assert not first["ok"] and sequences(tmp_path) == expected
    assert job_status(settings)["left"] == 2
    second = Claimer(settings, threading.Event()).run()
    assert second["ok"] and second["events"] == 0
    assert sequences(tmp_path) == expected and job_status(settings)["left"] == 0


@pytest.mark.parametrize("as_bucket", [False, True])
@pytest.mark.parametrize("published", [False, True])
def test_takeover_at_receipt_boundary(tmp_path, monkeypatch, as_bucket, published):
    """A worker dies on the second segment of a request spanning three files.

    At the cut, the first file has one settled and one uncertain position. A
    replacement must be free to change the request size and the segment layout.
    """
    from trailgrep.engine.chunk import maintain

    wanted = fill(tmp_path, objects=3, per_object=5)
    settings = one_part(tmp_path, batch_events=15)
    settings.options.update(as_bucket=as_bucket, cache_dir=str(tmp_path / "first"),
                            lease_settle=0, chunk_rows=3)
    clock = Clock()
    claimer = Claimer(settings, threading.Event(), clock=clock)
    claimer.open()
    folder = claimer.engine._folder(INDEX)
    original = folder._acknowledge
    calls = []

    def interrupt(*args):
        calls.append(args[0])
        if len(calls) == 2:
            if published:
                original(*args)
            raise Killed()
        original(*args)

    init = maintain.SegmentWriter.__init__

    def small(self, *args, **kwargs):
        init(self, *args, **kwargs)
        self.segment_chunks = 1

    with monkeypatch.context() as changed:
        changed.setattr(maintain.SegmentWriter, "__init__", small)
        changed.setattr(folder, "_acknowledge", interrupt)
        with pytest.raises(Killed):
            claimer._pass(ingestnode._new_report())
    assert len(calls) == 2
    settings.batch_events = 4
    settings.options.update(cache_dir=str(tmp_path / "second"), chunk_rows=100)
    clock.now += 70
    again = Claimer(settings, threading.Event(), clock=clock)
    assert again.run()["ok"]
    assert sequences(tmp_path) == wanted
    assert again.engine.search([INDEX], {"size": 0, "track_total_hits": True,
                                         "query": {"match_all": {}}}).get("partial") is not True


def test_recover_checkpointed_part_before_fresh_work(tmp_path, monkeypatch):
    """A dead writer can leave searches partial until its receipt is resolved.
    A backlog of never-started parts must not defer that check until the end."""
    fill(tmp_path, objects=16, per_object=3)
    claimer = Claimer(settings_of(tmp_path), threading.Event())
    claimer.open()
    parts, _ = claimer._parts()
    assert len(parts) > 1
    number = max(parts)
    info = parts[number][0]
    state = ingestnode._PartState(claimer.state_store, claimer._part(number) + ".state.json",
                                  claimer.rule.id, generation=1, epoch=claimer.epoch)
    state.progress([(info.key, info.etag, 0)])
    # The random order puts the interrupted part last.
    monkeypatch.setattr(ingestnode.random, "shuffle", lambda choices: choices.sort())
    taken = []

    def work(part, *args):
        taken.append(part)
        return ingestnode._WORKED

    monkeypatch.setattr(claimer, "_work", work)
    assert claimer._pass(ingestnode._new_report()) == ingestnode._WORKED
    assert taken == [number]


def test_a_node_tidies_on_a_thread_of_its_own_unless_it_is_told_not_to(tmp_path, monkeypatch):
    from trailgrep.engine.chunk.engine import MAINTENANCE_VARIABLE

    def opened(**changes):
        engine = ingestnode._open_engine(settings_of(tmp_path, **changes))
        try:
            return engine._maintenance is not None
        finally:
            engine.close()

    monkeypatch.delenv(MAINTENANCE_VARIABLE, raising=False)
    assert opened() is True
    monkeypatch.setenv(MAINTENANCE_VARIABLE, "1")
    assert opened() is True
    monkeypatch.setenv(MAINTENANCE_VARIABLE, "0")
    assert opened() is False
    # What the node is given as an option goes before what its environment says.
    assert opened(options={"scan_workers": 0, "background_maintenance": True}) is True
    assert opened(options={"scan_workers": 0, "background_maintenance": False}) is False
    # A value that is none is refused, whatever else the node was given.
    monkeypatch.setenv(MAINTENANCE_VARIABLE, "sometimes")
    for changes in ({}, {"options": {"scan_workers": 0, "background_maintenance": False}}):
        with pytest.raises(EngineError, match=MAINTENANCE_VARIABLE):
            opened(**changes)
    # The server and the tools open the engine without the option, and tidy in the call.
    monkeypatch.delenv(MAINTENANCE_VARIABLE)
    engine = engine_of(tmp_path)
    assert engine._maintenance is None
    engine.close()


@pytest.mark.parametrize("setting,value", [("workers", 65), ("lease_seconds", float("nan")),
                                           ("lease_seconds", float("inf")), ("interval", 0),
                                           ("interval", float("inf"))])
def test_unsafe_worker_limits_are_rejected(tmp_path, setting, value):
    with pytest.raises(ValueError):
        settings_of(tmp_path, **{setting: value}).check()


def test_a_node_shares_its_batch_allowance_among_workers(tmp_path, monkeypatch):
    from trailgrep.cluster import writerlimits
    settings = settings_of(tmp_path, workers=8)
    monkeypatch.setenv(writerlimits.MAX_INPUT, str(80 << 20))
    assert Claimer(settings, threading.Event()).batch_bytes == 10 << 20
    for key in (writerlimits.STALL, writerlimits.MAX_INPUT, writerlimits.MIN_FREE,
                writerlimits.MERGE_MEMORY, writerlimits.MERGE_FORCE):
        with monkeypatch.context() as isolated:
            isolated.setenv(key, "invalid")
            with pytest.raises(ValueError, match=key):
                settings.check()


@pytest.mark.parametrize("pressure", ["memory", "storage"])
def test_a_pressured_writer_yields_without_holding_a_part(tmp_path, monkeypatch, pressure):
    from trailgrep.cluster import telemetry, writerlimits
    wanted = fill(tmp_path, objects=3)
    settings = settings_of(tmp_path)
    with monkeypatch.context() as pressured:
        pressured.setenv("TRAILGREP_INGEST_PRESSURE_WAIT_SECONDS", "0")
        if pressure == "memory":
            pressured.setattr(telemetry, "pressure", lambda: True)
        else:
            pressured.setenv(writerlimits.MIN_FREE, str(1 << 50))
        # In a thread that is joined with a limit: a writer that never gives up is a
        # test that fails, and not one that hangs.
        stop, reports = threading.Event(), []
        writer = threading.Thread(
            target=lambda: reports.append(Claimer(settings, stop).run()), daemon=True)
        writer.start()
        writer.join(10)
        gave_up = not writer.is_alive()
        stop.set()
        writer.join(10)
        assert gave_up, "a pressured once-writer did not give up"
        report, = reports
        assert report["events"] == 0 and not report["ok"]
        assert job_status(settings)["held"] == 0
    report = Claimer(settings, threading.Event()).run()
    assert report["ok"] and sequences(tmp_path) == wanted


def test_monitor_all_writer_volumes_and_defer_background_merge(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from trailgrep.cluster import writerlimits
    volumes = set()
    low = set()

    def usage(path):
        volumes.add(path)
        return SimpleNamespace(free=1 if path in low else 1 << 40)

    monkeypatch.setattr(writerlimits.shutil, "disk_usage", usage)
    monkeypatch.setattr(writerlimits.telemetry, "pressure", lambda: False)
    folder = SimpleNamespace(path=str(tmp_path / "index"))
    state = SimpleNamespace(root=str(tmp_path / "state"))
    assert not writerlimits.disk_full(folder, state, 64)
    assert {folder.path, state.root, writerlimits.tempfile.gettempdir()} <= volumes
    low.add(folder.path)
    assert writerlimits.defer_merge(folder, 64)
    low.clear()
    assert not writerlimits.defer_merge(folder, 64)
    monkeypatch.setattr(writerlimits.telemetry, "pressure", lambda: True)
    assert writerlimits.defer_merge(folder, 64)


def test_writer_watch_observes_progress_not_just_lease_renewal():
    from trailgrep.cluster.writerwatch import Watch, shared_time
    watch = Watch(1, 30)
    progress = watch.workers[0]
    assert not watch.ready()
    assert not Watch(1, 3).workers[0].stale(shared_time() + 10)
    progress.touch(wait=600)
    assert watch.ready() and not progress.stale(shared_time() + 610)
    progress.acquired()
    assert watch.ready() and watch.stats()["writer_partitions_held"] == 1
    progress.set("deadline", shared_time() - 0.1)
    progress.inc("lease_renewals_total")
    assert not watch.ready()
    assert watch.stats()["writer_workers_stalled"] == 1
    progress.set("alive", 0)
    assert watch.stats()["writer_workers_alive"] == 0
    assert watch.stats()["writer_partitions_held"] == 0
    progress.reset()
    progress.touch()
    assert watch.ready() and watch.stats()["writer_lease_renewals_total"] == 1
    watch.stopping = True
    assert not watch.ready()


def test_writer_export_matches_confirmed_batches_and_no_object_names(tmp_path, monkeypatch):
    from trailgrep.cluster import telemetry, writerwatch
    wanted = fill(tmp_path, objects=3)
    watch = writerwatch.Watch(1, 30)
    report = Claimer(settings_of(tmp_path), threading.Event(), monitor=watch.workers[0]).run()
    stats = watch.stats()
    assert report["events"] == stats["writer_events_committed_total"] == len(wanted)
    assert stats["writer_index_bytes_total"] > 0
    assert stats["writer_raw_bytes_total"] > 0
    assert stats["writer_pending_receipts"] == stats["writer_pending_objects"] == 0
    assert stats["writer_pending_bytes"] == stats["writer_partitions_held"] == 0
    counts, total = stats["writer_batch_duration_seconds"]
    assert sorted(counts) == counts and counts[-1] == stats["writer_batch_count_total"] > 0
    assert total > 0
    token = "private-test-token"
    monkeypatch.setenv(telemetry.TOKEN, token)
    monitor = telemetry.NodeMetrics("writer", watch.stats, watch.ready)
    status, _, text = monitor.response("/metrics", "Bearer " + token)
    assert status == 200 and b"trailgrep_writer_batch_duration_seconds_bucket" in text
    assert b"trailgrep_writer_events_committed_total " in text
    assert token.encode() not in text and b".json.gz" not in text


@pytest.mark.skipif(not hasattr(signal, "SIGSTOP"), reason="requires POSIX process suspension")
def test_a_frozen_single_watch_worker_is_replaced_without_manual_restart(tmp_path, monkeypatch):
    from trailgrep.cluster import writerwatch
    monkeypatch.setenv(ingestnode.RESTARTS_VARIABLE, "2")
    monkeypatch.setenv("TRAILGREP_INGEST_STALL_SECONDS", "5")
    wanted = fill(tmp_path, objects=2)
    settings = settings_of(tmp_path, workers=1, once=False, interval=0.1, lease_seconds=3.0)
    # Observe the real supervisor without shortening a live worker's deadline.
    watches = []
    original = writerwatch.Watch

    def observe(*args, **kwargs):
        watch = original(*args, **kwargs)
        watches.append(watch)
        return watch

    monkeypatch.setattr(writerwatch, "Watch", observe)
    stop = threading.Event()
    seen = []

    def freeze():
        try:
            until = time.monotonic() + 45
            while time.monotonic() < until:
                for worker in _workers():
                    watch = watches[0]
                    if not watch.ready():
                        continue
                    if not seen and watch.stats()["writer_events_committed_total"] == len(wanted):
                        if watch.stats()["writer_partitions_held"]:
                            continue
                        os.kill(worker.pid, signal.SIGSTOP)
                        # Verify the process actually stopped. Only the supervisor
                        # can replace it once its configured deadline expires.
                        while time.monotonic() < until:
                            pid, status = os.waitpid(worker.pid, os.WUNTRACED | os.WNOHANG)
                            if pid:
                                assert os.WIFSTOPPED(status)
                                break
                            time.sleep(0.01)
                        else:
                            raise AssertionError("worker never acknowledged the stop signal")
                        seen.append(worker.pid)
                    elif seen and worker.pid != seen[0]:
                        seen.append(worker.pid)
                        return
                time.sleep(0.1)
        finally:
            stop.set()

    killer = threading.Thread(target=freeze, daemon=True)
    killer.start()
    report = run_node(settings, stop)
    killer.join(5)
    watch, = watches
    assert watch.workers[0].seconds == 5
    assert len(set(seen)) == 2, (seen, watch.stats(), report.get("errors"))
    assert watch.stalls == report["restarted"] == 1
    assert report["ok"] and sequences(tmp_path) == wanted


def test_stored_job_and_diagnostics_exclude_url_credentials(tmp_path):
    settings = settings_of(tmp_path, source="az://user:test-secret@logs/p?sig=x-secret",
                           state="s3://jobs?external_id=second-secret",
                           options={"authorization": "third-secret"})
    claimer = Claimer(settings, threading.Event())
    assert claimer._job()["source"] == "az://logs/p"
    report = ingestnode.settings_dict(settings)
    assert "secret" not in json.dumps(report)
    assert "secret" not in ingestnode.diagnostic(
        settings, ValueError("could not read %s or %s" % (settings.source, settings.state)))


def test_worker_watchdog_uses_one_clock_across_fresh_interpreters(monkeypatch):
    from types import SimpleNamespace

    from trailgrep.cluster import writerwatch

    boot = [1000.0]
    local = [150.0]
    fake = SimpleNamespace(CLOCK_MONOTONIC=1, clock_gettime=lambda _: boot[0],
                           monotonic=lambda: local[0], time=lambda: 1280000000.0)
    monkeypatch.setattr(writerwatch, "time", fake)
    watch = writerwatch.Watch(1, 30)
    child = watch.workers[0]
    local[0] = 0.1  # newly spawned worker
    child.touch()
    child.acquired()
    local[0] = 150.5  # supervisor
    boot[0] += 0.5
    assert watch.ready()
    assert child.get("since") == 1000.0
    assert not child.stale(writerwatch.shared_time())
    boot[0] += 30
    assert not watch.ready() and child.stale(writerwatch.shared_time())


def test_once_writer_resumes_after_transient_pressure(tmp_path, monkeypatch):
    from trailgrep.cluster import telemetry
    wanted = fill(tmp_path, objects=3)
    settings = settings_of(tmp_path)
    samples = iter([True, True])
    monkeypatch.setattr(telemetry, "pressure", lambda: next(samples, False))
    monkeypatch.setattr(ingestnode, "RETRY_SECONDS", 0.01)
    report = Claimer(settings, threading.Event()).run()
    assert report["ok"] and sequences(tmp_path) == wanted
    assert job_status(settings)["held"] == 0


def test_merge_backlog_overrides_cpu_but_never_disk_reserve(monkeypatch):
    from trailgrep.cluster import writerlimits
    monkeypatch.setenv("TRAILGREP_MERGE_FORCE_SEGMENTS", "5")
    monkeypatch.setattr(writerlimits.telemetry, "pressure", lambda: True)
    monkeypatch.setattr(writerlimits, "disk_full", lambda *a: False)
    assert writerlimits.defer_merge(None, 128, 4)
    assert not writerlimits.defer_merge(None, 128, 5)
    monkeypatch.setattr(writerlimits, "disk_full", lambda *a: True)
    assert writerlimits.defer_merge(None, 128, 99)


def test_once_writer_gets_a_fresh_pressure_budget_after_work(tmp_path, monkeypatch):
    from types import SimpleNamespace

    wanted = fill(tmp_path, objects=1, per_object=3)
    clock = Clock()
    pauses = []
    stop = threading.Event()

    def wait(delay):
        pauses.append(delay)
        clock.now += delay

    pressure = iter([True, False, True, False])
    monkeypatch.setattr(ingestnode.telemetry, "pressure", lambda: next(pressure, False))
    monkeypatch.setattr(ingestnode.writerlimits, "pressure_wait", lambda: 2)
    monkeypatch.setattr(ingestnode, "time", SimpleNamespace(monotonic=clock, time=clock))
    monkeypatch.setattr(stop, "wait", wait)
    report = Claimer(one_part(tmp_path), stop, clock=clock).run()
    assert pauses == [2, 2]
    assert report["ok"] and sequences(tmp_path) == wanted
