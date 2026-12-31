"""A worker of an ingest node that ends on its own is not lost for good
(`cluster.ingestnode`).

A review of the ingest node found that a worker process which met a store that failed
while it started said so, ended and left with status 0. The node starts a worker
again that left with any other status, so nothing took its place: the node went on
with one worker fewer for as long as it ran. Each test here says what must never
happen.
"""

import json
import os
import queue
import signal
import stat
import threading
import time
import types

import pytest

from trailgrep.cluster import ingestnode, writerlimits, writerwatch
from trailgrep.cluster.ingestnode import Claimer, StaleJob, job_status, run_node
from trailgrep.engine import EngineError
from trailgrep.objstore import LocalStore

from test_cluster_ingest import RULE, Clock, engine_of, fill, sequences, settings_of
from test_cluster_ingest_retries import Sleeper, watching

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PREFIX = "_ingest/trail-job/"
WINDOW = "TRAILGREP_INGEST_WORKER_RESTART_WINDOW_SECONDS"
STORE_FAILED = "ConnectionError: the store did not answer"


@pytest.fixture(autouse=True)
def default_restarts(monkeypatch):
    monkeypatch.delenv(ingestnode.RESTARTS_VARIABLE, raising=False)
    monkeypatch.delenv(WINDOW, raising=False)


class Away(object):
    """The store of a job, which fails every request while it is `down`, the way a
    store does that cannot be reached. `failed` counts the requests it failed."""

    def __init__(self, store, down=True):
        self.store = store
        self.down = down
        self.failed = 0
        self.error = ConnectionError("the store did not answer")

    def __getattr__(self, name):
        inner = getattr(self.store, name)
        if not callable(inner):
            return inner

        def call(*args, **options):
            if self.down:
                self.failed += 1
                raise self.error
            return inner(*args, **options)

        return call


class Results(object):
    """Where a worker process puts its report."""

    def __init__(self):
        self.items = []

    def put(self, item):
        self.items.append(item)


def state_of_job(tmp_path, **changes):
    return Away(LocalStore(str(tmp_path / "chunks")), **changes), PREFIX


def left(settings):
    try:
        return job_status(settings)["left"]
    except Exception:  # noqa: BLE001 - the job is not written down yet, or cannot be read
        return None


def until(what, deadline, pause=0.05):
    while time.monotonic() < deadline:
        if what():
            return True
        time.sleep(pause)
    return False


def _workers():
    import multiprocessing
    return [process for process in multiprocessing.active_children()
            if process.name.startswith("trailgrep-ingest-")]


# --------------------------------------------------------------------------- the claimer


def test_a_claimer_that_watches_outlives_a_store_that_fails_while_it_starts(tmp_path):
    """What the review found, in one claimer: it ended at once and for good."""
    wanted = fill(tmp_path, objects=6)
    clock = Clock()
    store, prefix = state_of_job(tmp_path)
    monitor = writerwatch.Progress(600)
    ready, said = [], []

    def then(stop):
        ready.append(monitor.get("ready"))
        if len(stop.waits) == 3:
            store.down = False              # the store answers from now on
        elif not store.down and left(settings_of(tmp_path)) == 0:
            stop.set()

    stop = Sleeper(clock, then)
    report = Claimer(watching(tmp_path), stop, state=(store, prefix), clock=clock,
                     monitor=monitor, trouble=said.append).run()
    assert len(stop.waits) > 3, "it ended on its own: %r" % (report["errors"],)
    assert report["ok"] is True and not report.get("refused"), report
    assert (report["objects"], report["events"]) == (6, len(wanted))
    assert sequences(tmp_path) == wanted
    # It asked again three times, with the waits of a pass that failed, and was not
    # ready for as long as it could not start.
    assert store.failed == 3
    for wait, most in zip(stop.waits[:3], (10, 20, 40)):
        assert ingestnode.RETRY_SECONDS <= wait <= most, stop.waits
    assert ready[:3] == [0, 0, 0] and ready[-1] == 1
    # It says so once, and says when it could start: its report is a long way off.
    assert len(said) == 2, said
    assert said[0].startswith("cannot start: " + STORE_FAILED + ". It asks again")
    assert said[1] == "started after 3 tries that failed"
    assert report["errors"] == [STORE_FAILED] * 3, "the report says it as well"


def test_the_waits_of_a_claimer_that_cannot_start_grow_to_a_minute(tmp_path, monkeypatch):
    seen = []

    def uniform(low, high):
        seen.append((low, high))
        return high

    monkeypatch.setattr(ingestnode.random, "uniform", uniform)
    clock = Clock()
    store, prefix = state_of_job(tmp_path)
    stop = Sleeper(clock, lambda stop: len(stop.waits) == 8 and stop.set())
    report = Claimer(watching(tmp_path), stop, state=(store, prefix), clock=clock).run()
    assert stop.waits == [10.0, 20.0, 40.0, 60, 60, 60, 60, 60]
    assert set(low for low, _ in seen) == {ingestnode.RETRY_SECONDS}
    # Sent away before it could start: it is not done, and was not refused.
    assert report["ok"] is False and not report.get("refused")
    assert report["errors"] == [STORE_FAILED] * 8


def test_an_engine_that_does_not_answer_while_a_claimer_starts(tmp_path):
    wanted = fill(tmp_path, objects=3)
    clock = Clock()

    class Silent(object):
        """An engine in front of another that does not answer its first requests."""

        def __init__(self, engine, failures):
            self.engine = engine
            self.failures = failures

        def index_exists(self, index):
            if self.failures:
                self.failures -= 1
                raise EngineError("the engine did not answer")
            return self.engine.index_exists(index)

        def __getattr__(self, name):
            return getattr(self.engine, name)

    engine = Silent(engine_of(tmp_path), 2)
    stop = Sleeper(clock, lambda stop: left(settings_of(tmp_path)) == 0 and stop.set())
    report = Claimer(watching(tmp_path), stop, engine=engine, clock=clock).run()
    assert engine.failures == 0 and report["ok"] is True, report
    assert report["events"] == len(wanted) and sequences(tmp_path) == wanted


def test_a_run_that_ends_when_nothing_is_left_ends_with_a_store_that_fails(tmp_path):
    """As it always did: whoever started it sees the failure and starts it again."""
    fill(tmp_path, objects=2)
    clock = Clock()
    store, prefix = state_of_job(tmp_path)
    said = []
    stop = Sleeper(clock)
    report = Claimer(settings_of(tmp_path), stop, state=(store, prefix), clock=clock,
                     trouble=said.append).run()
    assert report["ok"] is False and report["errors"] == [STORE_FAILED]
    assert not report.get("refused")
    assert stop.waits == [] and store.failed == 1 and said == []


def test_a_claimer_the_job_refuses_does_not_ask_again(tmp_path):
    """Other settings, another release, an index that is not the job's: asking again
    finds the same."""
    fill(tmp_path, objects=2)
    assert Claimer(settings_of(tmp_path), threading.Event()).run()["ok"] is True
    clock = Clock()

    def refused(**change):
        said = []
        stop = Sleeper(clock)
        report = Claimer(settings_of(tmp_path, once=False, interval=60.0, **change), stop,
                         clock=clock, trouble=said.append).run()
        assert report["ok"] is False and report["refused"] is True, report
        assert stop.waits == [] and said == [], "it asked again"
        return report["errors"][0]

    assert "another partitions" in refused(partitions=4)
    assert "another rule" in refused(rule=dict(RULE, prefix="other/"))
    # A job of a release this one does not know.
    path = tmp_path / "chunks" / "_ingest" / "trail-job" / "job.json"
    job = json.loads(path.read_text())
    path.write_text(json.dumps(dict(job, v=99)))
    assert "another release" in refused()
    path.write_text(json.dumps(job))
    # An index that is gone while the job has written down files as ingested.
    engine_of(tmp_path).delete_index("trail")
    assert refused().startswith("StaleJob: ")


def test_a_job_that_turns_stale_under_a_claimer_refuses_it(tmp_path, monkeypatch):
    fill(tmp_path, objects=2)
    clock = Clock()
    stop = Sleeper(clock)
    claimer = Claimer(watching(tmp_path), stop, clock=clock)

    def stale(report):
        raise StaleJob("the ingest job trail-job was forgotten")

    monkeypatch.setattr(claimer, "_pass", stale)
    report = claimer.run()
    assert report["ok"] is False and report["refused"] is True
    assert report["errors"] == ["StaleJob: the ingest job trail-job was forgotten"]
    assert stop.waits == []


def test_what_a_claimer_says_of_its_start_names_no_secret(tmp_path):
    fill(tmp_path, objects=1)
    clock = Clock()
    settings = watching(tmp_path, source="az://user:test-secret@logs/p?sig=x-secret")
    store, prefix = state_of_job(tmp_path)
    store.error = ConnectionError("could not read %s" % (settings.source,))
    said = []
    stop = Sleeper(clock, lambda stop: stop.set())
    report = Claimer(settings, stop, source=LocalStore(str(tmp_path / "source")),
                     state=(store, prefix), clock=clock, trouble=said.append).run()
    assert len(said) == 1 and "az://logs/p" in said[0]
    assert "secret" not in said[0] and "secret" not in json.dumps(report)


def test_a_node_of_one_claimer_says_that_it_cannot_start(tmp_path, monkeypatch):
    """The node of a test, or of a caller that brings its engine, runs its claimer in
    its own process: it says the same through its `notice`."""
    monkeypatch.setattr(ingestnode, "RETRY_SECONDS", 0.01)
    wanted = fill(tmp_path, objects=3)
    inner = engine_of(tmp_path)
    failures = [2]

    class Silent(object):
        def index_exists(self, index):
            if failures[0]:
                failures[0] -= 1
                raise EngineError("the engine did not answer")
            return inner.index_exists(index)

        def __getattr__(self, name):
            return getattr(inner, name)

    stop, said = threading.Event(), []
    settings = watching(tmp_path, interval=0.05)

    def watch():
        until(lambda: left(settings_of(tmp_path)) == 0, time.monotonic() + 60)
        stop.set()

    helper = threading.Thread(target=watch, daemon=True)
    helper.start()
    report = run_node(settings, stop, engine=Silent(), notice=said.append)
    helper.join(60)
    assert report["ok"] is True and report["events"] == len(wanted), report
    assert sequences(tmp_path) == wanted
    told = [text for text in said if text.startswith("this node ")]
    assert len(told) == 2, said
    assert told[0].startswith("this node cannot start: EngineError: the engine did not")
    assert told[1] == "this node started after 2 tries that failed"


# --------------------------------------------------------------------------- the process


def claimer_that_ends_with(monkeypatch, report=None, error=None):
    """Puts a claimer in the place of the real one that ends at once: with a report,
    or with an error it raises."""
    monkeypatch.setattr(signal, "signal", lambda number, handler: None)
    made = []

    class Ends(object):
        def __init__(self, settings, halt, **options):
            made.append(options)
            if isinstance(error, tuple):
                raise error[0]

        def run(self):
            if error is not None:
                raise error
            return dict(ingestnode._new_report(), **report)

    monkeypatch.setattr(ingestnode, "Claimer", Ends)
    return made


def test_a_worker_of_a_node_that_watches_asks_to_be_started_again(tmp_path, monkeypatch):
    """A worker process that ended with a failure nobody sent it away with left with
    status 0, as one that is done: the node took it for done."""
    claimer_that_ends_with(monkeypatch, dict(ok=False, errors=[STORE_FAILED]))
    results = Results()
    with pytest.raises(SystemExit) as ended:
        ingestnode._claimer_main(watching(tmp_path), threading.Event(), results, number=3)
    assert ended.value.code == ingestnode.EXIT_AGAIN == 75
    # It reports first: the node says why it starts another, and counts what it did.
    report, = results.items
    assert report["ok"] is False and report["again"] is True and report["worker"] == 4
    assert report["errors"] == [STORE_FAILED]


def test_a_worker_whose_claimer_broke_asks_to_be_started_again(tmp_path, monkeypatch):
    settings = watching(tmp_path, source="az://user:test-secret@logs/p?sig=x-secret")
    for error in (RuntimeError("broke at %s" % (settings.source,)),
                  (OSError("no room at %s" % (settings.source,)),)):
        claimer_that_ends_with(monkeypatch, error=error)
        results = Results()
        with pytest.raises(SystemExit) as ended:
            ingestnode._claimer_main(settings, threading.Event(), results)
        assert ended.value.code == ingestnode.EXIT_AGAIN
        report, = results.items
        assert report["ok"] is False and report["again"] is True
        assert "az://logs/p" in report["errors"][0] and "secret" not in report["errors"][0]


@pytest.mark.parametrize("report", [
    dict(ok=False, refused=True, errors=["StaleJob: the index trail does not exist"]),
    dict(ok=False, refused=True, errors=["ValueError: an ingest job named trail-job"])])
def test_a_worker_the_job_refused_leaves_as_one_that_is_done(tmp_path, monkeypatch, report):
    """Another in its place would be refused as well: the node starts none."""
    claimer_that_ends_with(monkeypatch, report)
    results = Results()
    ingestnode._claimer_main(watching(tmp_path), threading.Event(), results)
    assert results.items[0]["ok"] is False and "again" not in results.items[0]


def test_a_worker_that_cannot_be_made_is_refused(tmp_path, monkeypatch):
    """Settings a claimer cannot be made with are told as a `ValueError`."""
    claimer_that_ends_with(monkeypatch, error=(ValueError("partitions must be between"),))
    results = Results()
    ingestnode._claimer_main(watching(tmp_path), threading.Event(), results)
    report, = results.items
    assert report["ok"] is False and report["refused"] is True and "again" not in report


def test_a_worker_that_was_told_to_stop_leaves_as_one_that_is_done(tmp_path, monkeypatch):
    """Whatever it has to report: the node is stopping, and starts none."""
    claimer_that_ends_with(monkeypatch, dict(ok=False, errors=[STORE_FAILED]))
    stop = threading.Event()
    stop.set()
    results = Results()
    ingestnode._claimer_main(watching(tmp_path), stop, results)
    assert results.items[0]["ok"] is False and "again" not in results.items[0]


@pytest.mark.parametrize("report", [dict(ok=True), dict(ok=False, errors=[STORE_FAILED])])
def test_a_worker_of_a_run_that_ends_leaves_as_one_that_is_done(tmp_path, monkeypatch, report):
    """A run that ends when nothing is left is done when its claimers are, and says
    in its report whether one of them failed: nobody starts them again."""
    claimer_that_ends_with(monkeypatch, report)
    results = Results()
    ingestnode._claimer_main(settings_of(tmp_path), threading.Event(), results)
    assert results.items[0]["ok"] is report["ok"] and "again" not in results.items[0]


def test_how_a_worker_that_asks_to_be_started_again_is_said():
    assert ingestnode._how_ended(ingestnode.EXIT_AGAIN) == "status 75, after a failure"
    assert ingestnode._how_ended(1) == "status 1" and ingestnode._how_ended(0) == "status 0"
    assert ingestnode._how_ended(-9) == "signal SIGKILL"


# --------------------------------------------------------------------------- the reports


def test_the_report_of_a_worker_that_was_replaced_does_not_stand_for_its_place():
    good = dict(ingestnode._new_report(), ok=True, objects=2, events=20)
    again = dict(ingestnode._new_report(), ok=False, again=True, objects=1, events=7,
                 errors=[STORE_FAILED])
    # Replaced: the one in its place reports for the place, and the node is ok.
    summed = ingestnode._summed([good, again, dict(good)], 1.0, 2, restarted=1)
    assert summed["ok"] is True and summed["restarted"] == 1
    # What it did and said is not lost.
    assert (summed["objects"], summed["events"]) == (5, 47)
    assert summed["errors"] == [STORE_FAILED]
    # Not replaced: nobody reports for its place, and the node is not ok.
    assert ingestnode._summed([good, again], 1.0, 2, restarted=0)["ok"] is False
    # The one in its place failed as well.
    bad = dict(good, ok=False)
    assert ingestnode._summed([good, again, bad], 1.0, 2, restarted=1)["ok"] is False


# --------------------------------------------------------------------------- the supervisor


class Stage(object):
    """Stands for the processes of a node, on the clock of the test. What a worker
    does is written down for each start of its place, in order:

    ("runs",): it works until the node tells it to stop, and then reports that all
        went well.
    ("ends", status, report, seconds): it ends that long after its start, with that
        status, and sends the report first when there is one.

    started: the time and the place of every start.
    """

    def __init__(self, clock, parts):
        self.clock = clock
        self.parts = dict((place, list(roles)) for place, roles in parts.items())
        self.started = []
        self.items = []
        self.polls = 0
        self.each = None

    def RawValue(self, kind, value):
        return types.SimpleNamespace(value=value)

    def Queue(self):
        return self

    def Process(self, target, args, name):
        assert target is ingestnode._claimer_main
        return _Member(self, args, name)

    # -- the queue of the reports

    def get_nowait(self):
        if not self.items:
            raise queue.Empty()
        return self.items.pop(0)

    def get(self, timeout=None):
        if self.items:
            return self.items.pop(0)
        self.polls += 1
        assert self.polls < 20000, "the node does not end"
        self.clock.now += timeout
        if self.each is not None:
            self.each()
        raise queue.Empty()

    def close(self):
        pass

    def join_thread(self):
        pass


class _Member(object):
    def __init__(self, stage, args, name):
        self.stage = stage
        self.halt, self.monitor, self.place = args[1], args[5], args[7]
        self.name = name
        self.role = None
        self.code = None
        self.begun = None

    def start(self):
        self.role = self.stage.parts[self.place].pop(0)
        self.begun = self.stage.clock()
        self.stage.started.append((self.begun, self.place))
        if self.role[0] == "runs":
            self.monitor.touch()        # it is at work, and ready

    def _leave(self, code, report):
        self.code = code
        if report is not None:
            self.stage.items.append(dict(ingestnode._new_report(), worker=self.place + 1,
                                         **report))

    @property
    def exitcode(self):
        if self.code is None and self.role[0] == "runs" and self.halt.is_set():
            self._leave(0, dict(ok=True))
        elif self.code is None and self.role[0] == "ends" \
                and self.stage.clock() >= self.begun + self.role[3]:
            self._leave(self.role[1], self.role[2])
        return self.code

    def is_alive(self):
        return self.exitcode is None

    def kill(self):
        self.code = -9

    def join(self, timeout=None):
        pass


class At(object):
    """Tells a node to stop at a time of the clock."""

    def __init__(self, clock, when):
        self.clock, self.when = clock, when

    def is_set(self):
        return self.clock() >= self.when


AGAIN = ("ends", 75, dict(ok=False, again=True, errors=[STORE_FAILED]), 1.0)
KILLED = ("ends", -9, None, 10.0)
RUNS = ("runs",)


def supervised(tmp_path, parts, stop_at=None, **changes):
    clock = Clock(0.0)
    stage = Stage(clock, parts)
    values = dict(workers=len(parts), once=False)
    values.update(changes)
    settings = settings_of(tmp_path, **values)
    watch = writerwatch.Watch(settings.workers, 600)
    stop = None if stop_at is None else At(clock, stop_at)
    return settings, stop, watch, stage, clock


def test_a_worker_that_asks_for_it_is_started_again(tmp_path, capsys):
    settings, stop, watch, stage, clock = supervised(tmp_path, {0: [RUNS], 1: [AGAIN, RUNS]}, 20)
    report = ingestnode._supervise(settings, stop, watch, stage, clock=clock)
    assert stage.started == [(0.0, 0), (0.0, 1), (1.0, 1)]
    assert report["restarted"] == 1 and watch.restarts == 1
    assert report["ok"] is True, "the one in its place was there at the end"
    assert report["errors"] == [STORE_FAILED], "what the first one said is kept"
    said = capsys.readouterr().err
    assert said.count("\n") == 1, said
    assert "worker process 2 of this node ended on its own (status 75, after a failure: " \
        + STORE_FAILED + "); another was started in its place (1 of at most 5 times)" in said
    assert "the count covers the last 3600 seconds" in said


def test_a_worker_the_job_refused_is_not_started_again(tmp_path, capsys):
    refused = ("ends", 0, dict(ok=False, refused=True,
                               errors=["StaleJob: the index trail does not exist"]), 1.0)
    settings, stop, watch, stage, clock = supervised(tmp_path, {0: [RUNS], 1: [refused]}, 60)
    seen = {}

    def look():
        if clock() == 30.0:
            seen.update(ready=watch.ready(), alive=watch.stats()["writer_workers_alive"],
                        of=watch.stats()["writer_workers_configured"])

    stage.each = look
    report = ingestnode._supervise(settings, stop, watch, stage, clock=clock)
    assert stage.started == [(0.0, 0), (0.0, 1)], "nothing was started in its place"
    assert report["restarted"] == 0 and report["ok"] is False
    # The node is short of a worker, and its readiness and its metrics say so.
    assert seen == dict(ready=False, alive=1, of=2)
    # It says why once, when it is clear that the other worker goes on.
    said = capsys.readouterr().err
    assert said.count("\n") == 1, said
    assert "worker process 2 of this node ended on its own and is not started again: " \
        "StaleJob: the index trail does not exist. The node goes on" in said


def test_a_node_whose_workers_are_all_refused_ends_and_says_it_once(tmp_path, capsys):
    refused = ("ends", 0, dict(ok=False, refused=True, errors=["ValueError: other settings"]),
               1.0)
    settings, stop, watch, stage, clock = supervised(tmp_path, {0: [refused], 1: [refused]})
    report = ingestnode._supervise(settings, stop, watch, stage, clock=clock)
    assert clock() < 5 and report["ok"] is False and report["restarted"] == 0
    assert report["errors"] == ["ValueError: other settings"] * 2
    assert capsys.readouterr().err == "", "its report says it: no note for each worker"


def test_a_worker_of_a_run_that_ends_is_done_and_not_started_again(tmp_path, capsys):
    done = ("ends", 0, dict(ok=True, objects=3), 1.0)
    settings, stop, watch, stage, clock = supervised(tmp_path, {0: [done], 1: [done]},
                                                     once=True)
    report = ingestnode._supervise(settings, stop, watch, stage, clock=clock)
    assert stage.started == [(0.0, 0), (0.0, 1)]
    assert report["ok"] is True and report["restarted"] == 0 and report["objects"] == 6
    assert capsys.readouterr().err == ""


def test_what_a_node_may_start_again_comes_back(tmp_path, monkeypatch, capsys):
    """A node counted the workers it started again over its whole life: one that ran
    for weeks was left short for good by the fifth worker it lost."""
    monkeypatch.setenv(ingestnode.RESTARTS_VARIABLE, "2")
    monkeypatch.setenv(WINDOW, "600")
    settings, stop, watch, stage, clock = supervised(
        tmp_path, {0: [RUNS], 1: [KILLED, KILLED, KILLED, RUNS]}, 700)
    seen = {}

    def look():
        if clock() in (300.0, 650.0):
            stats = watch.stats()
            seen[clock()] = (watch.ready(), stats["writer_workers_alive"],
                             stats["writer_workers_configured"],
                             stats["writer_worker_restarts_total"])

    stage.each = look
    report = ingestnode._supervise(settings, stop, watch, stage, clock=clock)
    # Lost at 10, 20 and 30: the third is one too many for the moment, and is started
    # when the first start is 600 seconds ago.
    assert [at for at, place in stage.started if place == 1] == [0.0, 10.0, 20.0, 610.0]
    # Short of a worker meanwhile, as its readiness and its metrics say; whole after.
    assert seen == {300.0: (False, 1, 2, 2), 650.0: (True, 2, 2, 3)}
    assert report["restarted"] == 3 and report["ok"] is True
    said = capsys.readouterr().err.splitlines()
    assert len(said) == 4, said
    assert "(1 of at most 2 times); the count covers the last 600 seconds" in said[0]
    assert "(2 of at most 2 times)" in said[1]
    assert said[2] == (
        "note: worker process 2 of this node ended on its own (signal SIGKILL) and is not "
        "started again before one of the last 600 seconds is over: the node has started "
        "as many as it may (TRAILGREP_INGEST_WORKER_RESTARTS=2). It goes on with the "
        "workers it has and is not ready")
    assert "(2 of at most 2 times)" in said[3], "one start had left the count"


def test_a_node_can_count_the_starts_of_its_whole_life(tmp_path, monkeypatch, capsys):
    """`0` for the seconds: what every node did before."""
    monkeypatch.setenv(ingestnode.RESTARTS_VARIABLE, "2")
    monkeypatch.setenv(WINDOW, "0")
    settings, stop, watch, stage, clock = supervised(
        tmp_path, {0: [RUNS], 1: [KILLED, KILLED, KILLED, RUNS]}, 5000)
    report = ingestnode._supervise(settings, stop, watch, stage, clock=clock)
    assert [at for at, place in stage.started if place == 1] == [0.0, 10.0, 20.0]
    assert report["restarted"] == 2 and report["ok"] is False
    said = capsys.readouterr().err.splitlines()
    assert len(said) == 3 and said[0].endswith("(1 of at most 2 times)"), said
    assert "is not started again: the node has started as many as it may" in said[2]


def test_a_node_that_may_start_none_says_so_of_each_worker_it_loses(tmp_path, monkeypatch,
                                                                    capsys):
    monkeypatch.setenv(ingestnode.RESTARTS_VARIABLE, "0")
    settings, stop, watch, stage, clock = supervised(
        tmp_path, {0: [RUNS], 1: [KILLED], 2: [AGAIN]}, 100)
    report = ingestnode._supervise(settings, stop, watch, stage, clock=clock)
    assert len(stage.started) == 3 and report["restarted"] == 0 and report["ok"] is False
    said = capsys.readouterr().err.splitlines()
    assert len(said) == 2, said
    assert "worker process 3 of this node ended on its own (status 75, after a failure: " \
        + STORE_FAILED + ") and is not started again: the node has started" in said[0]
    assert "worker process 2 of this node ended on its own (signal SIGKILL) and is not " \
        "started again: " in said[1]
    assert "(TRAILGREP_INGEST_WORKER_RESTARTS=0)" in said[1]


def test_a_node_without_a_worker_that_may_start_none_ends(tmp_path, monkeypatch):
    """It does not wait for a start to be long enough ago with nothing at work: what
    started the node decides."""
    monkeypatch.setenv(ingestnode.RESTARTS_VARIABLE, "1")
    settings, stop, watch, stage, clock = supervised(tmp_path, {0: [AGAIN, AGAIN]})
    report = ingestnode._supervise(settings, stop, watch, stage, clock=clock)
    assert stage.started == [(0.0, 0), (1.0, 0)] and clock() < 10
    assert report["restarted"] == 1 and report["ok"] is False
    assert report["errors"] == [STORE_FAILED] * 2


def test_two_workers_are_not_started_again_in_the_same_moment(tmp_path):
    dies = ("ends", -9, None, 1.0)
    settings, stop, watch, stage, clock = supervised(
        tmp_path, {0: [RUNS], 1: [dies, RUNS], 2: [AGAIN, RUNS]}, 30)
    report = ingestnode._supervise(settings, stop, watch, stage, clock=clock)
    again = stage.started[3:]
    assert again == [(1.0, 1), (1.0 + ingestnode.RESTART_SECONDS, 2)]
    assert report["restarted"] == 2 and report["ok"] is True


# --------------------------------------------------------------------------- the node


def test_a_worker_that_ends_on_its_own_is_started_again_by_a_node(tmp_path, monkeypatch,
                                                                 capfd):
    """With the processes of a node: the report arrives before the status, the status
    is the one the node reads, and another worker is started. A rule no claimer can be
    made with ends every worker, so the node ends when it may start no more."""
    monkeypatch.setenv(ingestnode.RESTARTS_VARIABLE, "1")
    fill(tmp_path, objects=1)
    settings = settings_of(tmp_path, workers=1, once=False, interval=0.2,
                           rule=dict(RULE, no_such_field=1))
    report = run_node(settings)
    assert report["restarted"] == 1 and report["ok"] is False, report
    assert len(report["errors"]) == 2 and "no_such_field" in report["errors"][0]
    said = capfd.readouterr().err
    assert "worker process 1 of this node ended on its own (status 75, after a failure: " \
        "TypeError: " in said
    assert "another was started in its place (1 of at most 1 times)" in said
    assert "is not started again before one of the last 3600 seconds is over" in said


@pytest.mark.skipif(not hasattr(signal, "SIGKILL") or not hasattr(os, "geteuid")
                    or os.geteuid() == 0,
                    reason="needs a process to kill and a folder its owner cannot read")
def test_a_worker_that_starts_while_the_store_fails_does_not_leave_the_node_short(
        tmp_path, monkeypatch, capfd):
    """What the review found, with the processes of a node: one of two workers is
    started while the job cannot be read. It ended with status 0, and the node went
    on with the other one for as long as it ran."""
    monkeypatch.delenv("TRAILGREP_INGEST_STALL_SECONDS", raising=False)
    wanted = fill(tmp_path, objects=6)
    settings = settings_of(tmp_path, workers=2, once=False, interval=0.2, lease_seconds=3.0)
    job = str(tmp_path / "chunks" / "_ingest" / "trail-job")
    watches = []
    original = writerwatch.Watch

    def observe(*args, **kwargs):
        watch = original(*args, **kwargs)
        watches.append(watch)
        return watch

    monkeypatch.setattr(writerwatch, "Watch", observe)
    stop, seen, more = threading.Event(), {}, []

    def second(first):
        return [process for process in _workers()
                if process.name == "trailgrep-ingest-1" and process.pid != first]

    def play():
        mode = None
        try:
            deadline = time.monotonic() + 120
            assert until(lambda: len(_workers()) == 2 and watches and watches[0].ready()
                         and left(settings) == 0, deadline), "the node did not get going"
            first = [process.pid for process in _workers()
                     if process.name == "trailgrep-ingest-1"][0]
            # The store of the job fails from now on, and a worker is lost: the one in
            # its place starts while the store fails.
            mode = stat.S_IMODE(os.stat(job).st_mode)
            os.chmod(job, 0)
            os.kill(first, signal.SIGKILL)
            row = watches[0].workers[1]
            since = None
            while time.monotonic() < deadline:
                now = second(first)
                if now and since is None:
                    since = writerwatch.shared_time()
                elif since is not None and not now:
                    seen["ended"] = True        # it gave up
                    break
                elif since is not None and not row.get("ready") \
                        and row.get("deadline") > since + row.seconds + 2:
                    seen["waits"] = True        # it could not start, and asks again
                    break
                time.sleep(0.02)
            os.chmod(job, mode)
            mode = None
            # The store answers again, and files arrive.
            more.extend(fill(tmp_path, objects=4, start=6))
            patience = time.monotonic() + (90 if seen.get("waits") else 20)
            until(lambda: len(_workers()) == 2 and watches[0].ready()
                  and left(settings) == 0, patience)
            seen["after"] = sorted(process.name for process in _workers())
            seen["ready"] = watches[0].ready()
            seen["alive"] = watches[0].stats()["writer_workers_alive"]
        finally:
            if mode is not None:
                os.chmod(job, mode)
            stop.set()

    player = threading.Thread(target=play, daemon=True)
    player.start()
    report = run_node(settings, stop=stop)
    player.join(150)
    said = capfd.readouterr().err
    assert seen.get("after") == ["trailgrep-ingest-0", "trailgrep-ingest-1"], \
        "the node went on with one worker fewer: %r\n%s" % (seen, said)
    assert seen.get("waits") and not seen.get("ended"), seen
    assert seen["ready"] is True and seen["alive"] == 2
    assert report["restarted"] == 1 and report["workers"] == 2
    assert report["ok"] is True, report
    assert sequences(tmp_path) == wanted + more, "every event once"
    assert left(settings_of(tmp_path)) == 0
    assert "ended on its own (signal SIGKILL)" in said
    assert "worker process 2 of this node cannot start: PermissionError" in said
    assert "worker process 2 of this node started after " in said


# --------------------------------------------------------------------------- the setting


def test_the_seconds_a_start_counts_for_are_a_setting(monkeypatch):
    assert writerlimits.RESTART_WINDOW == WINDOW
    assert writerlimits.restart_window() == 3600
    for text, number in (("0", 0), (" 60 ", 60), ("604800", 604800)):
        monkeypatch.setenv(WINDOW, text)
        assert writerlimits.restart_window() == number


@pytest.mark.parametrize("text", ["soon", "-1", "604801", "2.5", "1h"])
def test_seconds_that_are_no_number_of_the_range_are_refused_when_the_node_starts(
        tmp_path, monkeypatch, text):
    monkeypatch.setenv(WINDOW, text)
    settings = settings_of(tmp_path)
    with pytest.raises(ValueError, match=WINDOW + " must be between 0 and 604800"):
        settings.check()
    with pytest.raises(ValueError, match=WINDOW):
        Claimer(settings, threading.Event())
    with pytest.raises(ValueError, match=WINDOW):
        run_node(settings)


def test_the_restarts_are_documented_as_the_code_reads_them():
    with open(os.path.join(ROOT, "docs", "architecture", "cluster-settings.json")) as handle:
        doc = json.load(handle)
    workers = doc["writers"]["worker_processes"]
    entry = workers[WINDOW]
    assert (entry["default"], entry["range"]) == (3600, [0, 604800])
    assert WINDOW in workers[ingestnode.RESTARTS_VARIABLE]["meaning"]
    assert workers["fixed_in_code"]["status_of_a_worker_to_start_again"] == \
        ingestnode.EXIT_AGAIN
    failures = doc["failures"]
    assert WINDOW in failures["worker_process_of_a_writer_killed"]
    assert "status 75" in failures["worker_process_of_a_writer_ends_on_its_own"]
    assert "%s (writers, 3600 s)" % (WINDOW,) in doc["failure_handling_you_can_set"]
    for name in ("several-machines.md", "configuration.md"):
        with open(os.path.join(ROOT, "docs", "site", "operations", name)) as handle:
            assert "`%s`" % (WINDOW,) in handle.read(), name
