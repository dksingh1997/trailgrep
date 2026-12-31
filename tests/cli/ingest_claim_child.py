"""One `trailgrep ingest` in a process of its own, which can be made to wait at one
point of its work. Not a test: the helper of test_cli_ingest_claim_kept.py, which
starts several of these on one data directory, stops, continues and ends them with
signals, and looks at what the index holds afterwards.

    python ingest_claim_child.py <folder> <point> [more words for the command]

The command is the real one, with the built-in engine and the state database of the
data directory `<folder>/data`, for the log files in `<folder>/logs`:

    trailgrep --data-dir <folder>/data ingest <folder>/logs --source custom:json \
        --index app-logs --json [more words]

`<point>` is where the process waits, once, the first time it gets there. It writes
the line `at <point>` to standard output and goes on when it is sent a line:

    read        a file is claimed and nothing of it was read yet
    hold        the run is about to look at its claims, before a request
    checkpoint  the run has looked at its claims, the request is with the engine,
                and the position it is to go on from is about to be saved
    publish     the events of a request are written, the position is saved, and the
                receipt that makes them part of the index is not written yet
    stored      the engine has stored the events of a request, and nothing of that
                is written down yet
    -           nowhere

Two things are not as in a command that is started by hand. The time a claim is made
and judged by is read from the file `<folder>/clock` (seconds, as text), so that the
test can let more time than `TRAILGREP_INGEST_CLAIM_SECONDS` go by without waiting
for it. And a run renews its claims every few milliseconds, not every few seconds.
"""

import os
import signal
import sys


def main() -> int:
    folder, point, more = sys.argv[1], sys.argv[2], sys.argv[3:]
    # As for a command that is started from a terminal, whatever started the tests.
    signal.signal(signal.SIGINT, signal.default_int_handler)
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    signal.signal(signal.SIGHUP, signal.SIG_DFL)
    signal.alarm(300)   # a test that went wrong does not leave this process behind

    from trailgrep.cli.main import main as trailgrep
    from trailgrep.engine.chunk.engine import ChunkEngine
    from trailgrep.engine.chunk.store import IndexFolder
    from trailgrep.ingest import runner as runner_module
    from trailgrep.ingest import state as state_module

    class Clock(object):
        """Stands in for the `time` module of the state: the time is in a file."""

        @staticmethod
        def time() -> float:
            with open(os.path.join(folder, "clock")) as handle:
                return float(handle.read())

    state_module.time = Clock
    state_module._beat_seconds = lambda: 0.005

    waited = []

    def wait(name: str) -> None:
        if name == point and not waited:
            waited.append(name)
            sys.stdout.write("at %s\n" % name)
            sys.stdout.flush()
            sys.stdin.readline()

    if point == "read":
        read = runner_module.process_object

        def process_object(*args, **options):
            wait("read")
            return read(*args, **options)

        runner_module.process_object = process_object
    elif point == "hold":
        look = runner_module.IngestRunner._hold

        def hold(self, plan, slots):
            wait("hold")
            return look(self, plan, slots)

        runner_module.IngestRunner._hold = hold
    elif point == "checkpoint":
        save = runner_module.IngestRunner._checkpoint

        def checkpoint(self, plan, affected):
            wait("checkpoint")
            return save(self, plan, affected)

        runner_module.IngestRunner._checkpoint = checkpoint
    elif point == "publish":
        acknowledge = IndexFolder._acknowledge

        def publish(self, segment_id, size, uid):
            wait("publish")
            return acknowledge(self, segment_id, size, uid)

        IndexFolder._acknowledge = publish
    elif point == "stored":
        ingest = ChunkEngine.ingest

        def stored(self, name, events, *args, **options):
            reply = ingest(self, name, events, *args, **options)
            wait("stored")
            return reply

        ChunkEngine.ingest = stored
    elif point != "-":
        raise SystemExit("no such point: %s" % point)

    return trailgrep(["--data-dir", os.path.join(folder, "data"), "ingest",
                      os.path.join(folder, "logs"), "--source", "custom:json",
                      "--index", "app-logs", "--json"] + more)


if __name__ == "__main__":
    sys.exit(main())
