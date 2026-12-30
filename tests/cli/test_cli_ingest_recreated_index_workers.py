"""`trailgrep ingest --workers 2` after its index was deleted, or deleted and created
again: the shapes of `test_cli_ingest_recreated_index.py`, with worker processes.

With `--workers` the files are read by worker processes and this process only writes
down what they report. What counts as "ingested before" must be the same thing on both
ways: the records of the index that is there now, and none of the one that is gone.

The engine is the chunk engine on disk, because the workers are real processes and
write to it themselves. `worker_runs` counts the runs that started workers, so that a
test cannot pass by quietly reading the files in this process.
"""

import json
import os
import sqlite3

import pytest
from cli_testlib import NOW, Cli

from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.ingest import runner as runner_module

INGEST = ("--source", "custom:json", "--index", "app-logs", "--json")
WORKERS = ("--workers", "2")
NINE = sorted("203.0.113.%d" % (minute + number) for number in range(3)
              for minute in (10, 20, 30))


class Setup(object):
    """A data directory with the chunk engine, and a folder of three log files."""

    def __init__(self, tmp_path, **parts):
        self.engine = ChunkEngine(str(tmp_path / "chunks"), scan_workers=0)
        self.cli = Cli(tmp_path, engine_factory=lambda url: self.engine, **parts)
        for number in range(3):
            self.folder = self.file("app-%d" % number,
                                    [minute + number for minute in (10, 20, 30)])

    def file(self, name, minutes):
        """One file of invented sign-in events, as JSON lines. Returns the folder."""
        lines = [json.dumps({"timestamp": "2026-12-24T09:%02d:00Z" % minute,
                             "msg": "sign-in", "user": "alice@example.com",
                             "src_ip": "203.0.113.%d" % minute}) for minute in minutes]
        path = self.cli.write("logs/%s.jsonl" % name, "\n".join(lines) + "\n")
        os.utime(path, (NOW - 1800, NOW - 1800))
        return str(self.cli.root / "logs")

    def ingest(self, *more):
        try:
            return self.cli.ok("ingest", self.folder, *(INGEST + more)).json()
        except PermissionError as err:  # a sandbox that forbids child processes
            pytest.skip("worker processes cannot start here: %s" % (err,))

    def stored(self):
        found = self.engine.search(["app-logs"], {"size": 100, "query": {"match_all": {}}})
        return sorted(hit["_source"]["src_ip"] for hit in found["hits"]["hits"])

    def database(self):
        return sqlite3.connect(os.path.join(self.cli.data_dir, "ingest.db"))


@pytest.fixture
def worker_runs(monkeypatch):
    """How many runs started worker processes: one entry for each."""
    made = []
    real = runner_module._Workers.__enter__

    def enter(pool):
        made.append(len(pool._processes))
        return real(pool)
    monkeypatch.setattr(runner_module._Workers, "__enter__", enter)
    return made


def test_ingest_with_workers_after_the_index_was_deleted_fills_the_new_index(
        tmp_path, worker_runs):
    """With what makes it hard: the records of a release before this one, which do not
    say which index they are for, and files that were read half before the deletion."""
    made = Setup(tmp_path)
    made.engine.create_index("app-logs")
    first = made.ingest(*WORKERS)
    assert (first["index_created"], first["objects"], first["events"]) == (False, 3, 9)
    assert "index_replaced" not in first and made.stored() == NINE
    with made.database() as db:                          # as a release before left it
        assert db.execute("DELETE FROM ingest_files WHERE key = ''").rowcount == 1
    again = made.ingest(*WORKERS)                        # nothing is ingested twice
    assert (again["objects"], again["events"]) == (0, 0) and "index_replaced" not in again
    assert made.stored() == NINE

    with made.database() as db:                          # some of their events were sent
        for name, sent in (("app-1", 2), ("app-2", 1)):
            assert db.execute("UPDATE ingest_files SET status = 'partial', events = ? "
                              "WHERE key LIKE ?", (sent, "%" + name + "%")).rowcount == 1
    made.engine.delete_index("app-logs")
    second = made.ingest(*WORKERS)                       # sent to the index that is gone
    assert (second["index_created"], second["index_replaced"]) == (True, True)
    assert (second["objects"], second["events"]) == (3, 9)
    assert made.stored() == NINE                         # all of them, in the new index
    assert worker_runs == [2, 2]                         # and the workers read them

    third = made.ingest(*WORKERS)                        # and once: the new index is known
    assert (third["index_created"], third["objects"], third["events"]) == (False, 0, 0)
    assert "index_replaced" not in third and made.stored() == NINE


def test_a_run_with_workers_goes_by_what_a_run_without_them_wrote_down(tmp_path,
                                                                       worker_runs):
    made = Setup(tmp_path)
    assert made.ingest()["events"] == 9                  # read in this process
    made.engine.delete_index("app-logs")
    made.engine.create_index("app-logs")                 # the name is back, the events not
    second = made.ingest(*WORKERS)
    assert (second["index_created"], second["index_replaced"]) == (False, True)
    assert (second["objects"], second["events"]) == (3, 9) and made.stored() == NINE
    assert worker_runs == [2]

    made.file("more", [40])                              # only what is new, from then on
    third = made.ingest(*WORKERS)
    assert (third["objects"], third["events"]) == (1, 1) and "index_replaced" not in third
    assert len(made.stored()) == 10


def test_watch_with_workers_ingests_again_into_an_index_created_again_meanwhile(
        tmp_path, worker_runs):
    naps = []

    def nap(seconds):
        naps.append(seconds)
        if len(naps) == 1:
            made.engine.delete_index("app-logs")
            made.engine.create_index("app-logs")
        else:
            raise KeyboardInterrupt()

    made = Setup(tmp_path, sleep=nap)
    try:
        result = made.cli.ok("ingest", made.folder, "--watch", "--interval", "2",
                             *(INGEST + WORKERS))
    except PermissionError as err:      # a sandbox that forbids child processes
        pytest.skip("worker processes cannot start here: %s" % (err,))
    assert len(naps) == 2 and worker_runs == [2, 2]
    assert result.json()["index_replaced"] is True and result.json()["events"] == 18
    assert "created again while this command was running" in result.err
    assert made.stored() == NINE
