"""A backfill worker process that does not end when it is told to.

When a backfill with worker processes ends early (a worker died, or the run met an
error of its own) the workers that are still busy are asked to stop, waited for, and
then terminated. A worker that does not end on that signal either (it is stopped, or
something it runs has made it deaf to the signal) was then waited for without a limit:
the command never came back.

What holds: such a worker is killed after `TRAILGREP_INGEST_WORKER_KILL_SECONDS`, the
run ends the way it would have ended, and the log names the worker that had to be
killed.

The workers here are real processes. The `on_event` hook takes one of them out of the
run for good and says so with a file before any other worker goes on: a barrier, not a
pause. A wait without a limit for a process that is alive is what hung; `joins` fails
the test at that wait, so the test ends by itself also where that fault is.
"""

import errno
import logging
import multiprocessing
import os
import signal
import threading
from multiprocessing.process import BaseProcess

import pytest

from trailgrep.ingest import runner as runner_module
from trailgrep.ingest.runner import IngestRunner, MemoryFileState, RunAborted
from trailgrep.objstore import LocalStore
from test_ingest_runner import fill, rule
from test_ingest_support import FileEngine

REAL_JOIN = BaseProcess.join
LOGGER = "trailgrep.ingest.runner"


class Unbounded(AssertionError):
    """A wait without a time limit for a process that is alive."""


class Stuck(object):
    """A picklable `on_event` hook that takes one worker out of the run for good.

    The first worker process that calls it writes its process id to the file `stuck`
    and never comes back. With `deaf` it ignores the signal `terminate` sends, from
    before the file is there. Every worker that calls the hook after that does `then`:
    it dies as a process that crashed (`die`), or it goes on with its work (`work`)."""

    def __init__(self, folder, deaf, then):
        self.folder, self.deaf, self.then = str(folder), deaf, then
        self.parent = os.getpid()

    def __call__(self, event):
        assert os.getpid() != self.parent, "the hook belongs in a worker process"
        if self.deaf:
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
        mine = os.path.join(self.folder, "%d.pid" % os.getpid())
        if not os.path.exists(mine):
            with open(mine, "w") as handle:
                handle.write(str(os.getpid()))
        try:
            os.link(mine, os.path.join(self.folder, "stuck"))    # one worker wins
        except FileExistsError:
            signal.signal(signal.SIGTERM, signal.SIG_DFL)
            if self.then == "die":
                os._exit(7)
            return
        threading.Event().wait()                         # for ever

    def pid(self):
        with open(os.path.join(self.folder, "stuck")) as handle:
            return int(handle.read())


class FullDisk(MemoryFileState):
    """A file state that cannot be written, as a database on a full disk."""

    def put(self, record):
        raise OSError(errno.ENOSPC, "No space left on device")


@pytest.fixture
def store(tmp_path):
    made = LocalStore(str(tmp_path / "store"))
    fill(made, files=4, per_file=10)
    return made


@pytest.fixture
def joins(monkeypatch):
    """Every wait for a worker process, as `(process id, time limit)`."""
    made = []

    def join(process, timeout=None):
        if timeout is None and process.is_alive():
            raise Unbounded("waited without a time limit for process %s, which is alive"
                            % (process.pid,))
        made.append((process.pid, timeout))
        return REAL_JOIN(process, timeout)
    monkeypatch.setattr(BaseProcess, "join", join)
    return made


@pytest.fixture(autouse=True)
def quick_to_notice(monkeypatch):
    """The backfill looks at its workers often, and gives a worker that is asked to
    stop no time to finish its object: the stuck one never would."""
    monkeypatch.setattr(runner_module, "WORKER_POLL_SECONDS", 0.05)
    monkeypatch.setattr(runner_module, "WORKER_EXIT_SECONDS", 0.0)


def runner_with(store, tmp_path, hook, state=None):
    """A runner whose every object is a chunk of its own, so that each of two workers
    is handed one, with an engine and a hook that work across processes."""
    os.mkdir(str(tmp_path / "engine"))
    engine = FileEngine(tmp_path / "engine")
    made = IngestRunner(store, engine, [], MemoryFileState() if state is None else state,
                        on_event=hook, batch_events=4, batch_bytes=100)
    return made, engine


def backfill(runner, workers=2):
    try:
        return runner.backfill(rule(), workers=workers)
    except PermissionError as err:      # a sandbox that forbids child processes
        pytest.skip("worker processes cannot start here: %s" % (err,))


def end_children():
    """Leave no worker process behind, whatever the test found."""
    for child in multiprocessing.active_children():
        child.kill()
        REAL_JOIN(child, 30)


def gone(pid):
    """Whether no process of ours has this id any more."""
    try:
        os.kill(pid, 0)
    except (ProcessLookupError, PermissionError):
        return True
    return False


def said_killed(caplog):
    return [record.getMessage() for record in caplog.records
            if record.name == LOGGER and "did not end when it was told to" in
            record.getMessage()]


def test_a_worker_that_ignores_terminate_is_killed_and_the_backfill_ends(
        store, tmp_path, monkeypatch, caplog, joins):
    monkeypatch.setattr(runner_module, "WORKER_KILL_SECONDS", 1.0, raising=False)
    hook = Stuck(tmp_path, deaf=True, then="die")
    runner, engine = runner_with(store, tmp_path, hook)
    try:
        with caplog.at_level(logging.WARNING, logger=LOGGER):
            with pytest.raises(RunAborted, match="worker process died"):
                backfill(runner)                         # it comes back
        stuck = hook.pid()
        assert gone(stuck) and multiprocessing.active_children() == []
        # Told to end, waited for as long as the setting says, killed, waited for.
        assert [limit for pid, limit in joins if pid == stuck] == [0.0, 1.0, 1.0]
        (line,) = said_killed(caplog)
        assert "(process %d)" % stuck in line and line.endswith(
            "was killed. The objects it had not answered for are not recorded, so the "
            "next run reads them.")
    finally:
        end_children()
    # And it does: nothing was recorded for what the two workers held.
    assert len(runner.state) == 0 and engine.events() == []
    runner.on_event = None
    assert backfill(runner, workers=1).events == 40
    assert len(engine.events()) == 40


def test_a_run_that_stops_for_an_error_of_its_own_ends_with_that_error(
        store, tmp_path, monkeypatch, caplog, joins):
    """The other way into the same wait: no worker died, the run itself met an error
    while one worker was deaf and another was at work."""
    monkeypatch.setattr(runner_module, "WORKER_KILL_SECONDS", 1.0, raising=False)
    hook = Stuck(tmp_path, deaf=True, then="work")
    runner, _ = runner_with(store, tmp_path, hook, state=FullDisk())
    try:
        with caplog.at_level(logging.WARNING, logger=LOGGER):
            with pytest.raises(OSError, match="No space left on device"):
                backfill(runner)                         # not hidden, and not hung
        stuck = hook.pid()
        assert gone(stuck) and multiprocessing.active_children() == []
        (line,) = said_killed(caplog)                    # the one at work ended when told
        assert "(process %d)" % stuck in line and "was killed" in line
    finally:
        end_children()


def test_a_worker_that_ends_when_it_is_terminated_is_not_killed(
        store, tmp_path, monkeypatch, caplog):
    """A worker that is busy for ever and hears the signal: terminating it is enough.
    It has all the time of the setting to end, and is neither killed nor reported."""
    monkeypatch.setattr(runner_module, "WORKER_KILL_SECONDS", 60.0, raising=False)
    kills = []
    monkeypatch.setattr(BaseProcess, "kill", lambda process: kills.append(process.pid))
    hook = Stuck(tmp_path, deaf=False, then="die")
    runner, _ = runner_with(store, tmp_path, hook)
    try:
        with caplog.at_level(logging.WARNING, logger=LOGGER):
            with pytest.raises(RunAborted, match="worker process died"):
                backfill(runner)
        assert gone(hook.pid()) and multiprocessing.active_children() == []
        assert kills == [] and said_killed(caplog) == []
    finally:
        monkeypatch.undo()
        end_children()


@pytest.mark.parametrize("text, expected", [
    (None, 5.0), ("", 5.0), ("12", 12.0), ("0.5", 0.5), (" 30 ", 30.0),
    ("0", 0.1), ("-3", 0.1), ("1e9", 600.0), ("inf", 600.0), ("nan", 5.0), ("soon", 5.0),
])
def test_the_time_a_terminated_worker_gets_is_a_setting(monkeypatch, text, expected):
    name = runner_module.WORKER_KILL_VARIABLE
    assert name == "TRAILGREP_INGEST_WORKER_KILL_SECONDS"
    if text is None:
        monkeypatch.delenv(name, raising=False)
    else:
        monkeypatch.setenv(name, text)
    assert runner_module._worker_kill_seconds() == expected
    assert runner_module.DEFAULT_WORKER_KILL_SECONDS == 5.0
    assert (runner_module.WORKER_KILL_LEAST, runner_module.WORKER_KILL_MOST) == (0.1, 600.0)
