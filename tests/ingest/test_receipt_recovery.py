"""Recover an interrupted chunk publication with SQLite state and a fresh process."""

import multiprocessing
import os

import pytest

from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.ingest.runner import DONE, PARTIAL, IngestRunner, RunAborted, SqliteFileState
from trailgrep.objstore import LocalStore
from test_ingest_runner import fill, records_of, rule


def engine_at(root):
    return ChunkEngine(str(root / "chunks"), scan_workers=0)


def reject_three(event):
    # One rejection before the interrupted request, one in it, and one after.
    if event["sequence"] in (1, 4, 8):
        event["_time"] = "invalid"


class InterruptedWriter:
    """Stop the writing process on either side of the second receipt."""

    def __init__(self, root, published):
        self.engine = engine_at(root)
        self.published = published
        self.calls = 0

    def checkpoint_publication(self, callback):
        return self.engine.checkpoint_publication(callback)

    def ingest(self, index, events):
        folder = self.engine._folder(index)
        publish = folder._acknowledge

        def interrupt(*args):
            self.calls += 1
            if self.calls == 2:
                if self.published:
                    publish(*args)
                os._exit(73)
            return publish(*args)

        folder._acknowledge = interrupt
        try:
            return self.engine.ingest(index, events)
        finally:
            folder._acknowledge = publish


def stopped_run(root, mode, published):
    store = LocalStore(str(root / "source"))
    state = SqliteFileState(str(root / "state.db"))
    runner = IngestRunner(store, InterruptedWriter(root, published), [rule()], state,
                          batch_events=3, on_event=reject_three)
    if mode == "watch":
        def ack(_):
            (root / "early-ack").touch()
        runner.watch(store.list("trail/"), ack=ack)
    else:
        runner.run_once()


@pytest.mark.parametrize("mode", ["run_once", "watch", "backfill"])
@pytest.mark.parametrize("published", [False, True])
def test_resume_after_death_at_receipt(tmp_path, mode, published):
    source = LocalStore(str(tmp_path / "source"))
    fill(source, files=2, per_file=5)
    engine_at(tmp_path).create_index("trail")
    path = str(tmp_path / "state.db")
    if mode == "backfill":
        state = SqliteFileState(path)
        runner = IngestRunner(source, InterruptedWriter(tmp_path, published), [], state,
                              batch_events=3, on_event=reject_three)
        with pytest.raises(RunAborted, match="worker process died"):
            runner.backfill(rule(), workers=2)
        state.close()
    else:
        child = multiprocessing.get_context("spawn").Process(
            target=stopped_run, args=(tmp_path, mode, published))
        child.start()
        child.join(60)
        if child.is_alive():
            child.terminate()
            child.join()
        assert child.exitcode == 73
        assert not (tmp_path / "early-ack").exists()

    # The second request spans two files. The first request is settled already.
    state = SqliteFileState(path)
    first, second = records_of(source, state).values()
    assert first.status == second.status == PARTIAL
    assert (first.events, first.rejected, first.pending["end"]) == (3, 1, 5)
    assert (second.events, second.rejected, second.pending["end"]) == (0, 0, 1)
    assert first.pending["request"] == second.pending["request"]
    engine = engine_at(tmp_path)
    runner = IngestRunner(source, engine, [rule()], state, batch_events=2, on_event=reject_three)
    if mode == "watch":
        acked = []
        notes = list(source.list("trail/"))
        runner.watch(notes, ack=acked.append)
        assert acked == notes
    elif mode == "backfill":
        runner.backfill(rule(), workers=2)
    else:
        runner.run_once()
    assert runner.run_once().events == 0
    finished = list(records_of(source, state).values())
    assert all(r.status == DONE and r.events == 5 and not r.pending for r in finished)
    assert sum(r.rejected for r in finished) == 3
    state.close()
    found = engine_at(tmp_path).search(["trail"], {"size": 20, "query": {"match_all": {}}})
    assert sorted(h["_source"]["sequence"] for h in found["hits"]["hits"]) == [0, 2, 3, 5, 6, 7, 9]


def test_parent_checkpoint_failure_does_not_let_worker_publish(tmp_path, monkeypatch):
    source = LocalStore(str(tmp_path / "source"))
    fill(source, files=2, per_file=5)
    engine = engine_at(tmp_path)
    engine.create_index("trail")
    state = SqliteFileState(str(tmp_path / "state.db"))

    def fail(records):
        raise OSError("checkpoint unavailable")

    monkeypatch.setattr(state, "checkpoint", fail)
    with pytest.raises(OSError, match="checkpoint unavailable"):
        IngestRunner(source, engine, [], state).backfill(rule(), workers=2)
    assert all(r is None for r in records_of(source, state).values())
    # A refused segment may have a non-empty cancellation marker, never a receipt.
    assert all(receipt.stat().st_size for receipt in (tmp_path / "chunks").rglob("added.*"))
    assert engine.storage("trail")["events"] == 0
    state.close()


@pytest.mark.parametrize("published", [False, True])
def test_checkpoint_in_second_segment_of_one_request(tmp_path, monkeypatch, published):
    class Interrupted(BaseException):
        pass

    source = LocalStore(str(tmp_path / "source"))
    fill(source, files=2, per_file=20)
    engine = ChunkEngine(str(tmp_path / "chunks"), chunk_rows=1, scan_workers=0)
    engine.create_index("trail")
    path = str(tmp_path / "state.db")
    state = SqliteFileState(path)
    folder = engine._folder("trail")
    original = folder._acknowledge
    calls = []

    def interrupt(*args):
        calls.append(args)
        if len(calls) == 2:
            if published:
                original(*args)
            raise Interrupted()
        original(*args)

    monkeypatch.setattr(folder, "_acknowledge", interrupt)
    with pytest.raises(Interrupted):
        IngestRunner(source, engine, [rule()], state, on_event=reject_three).run_once()
    state.close()
    state = SqliteFileState(path)
    first, second = records_of(source, state).values()
    # The first segment stored 16 events and settled 3 permanent rejections.
    assert (first.events, first.rejected, first.pending["end"]) == (19, 3, 20)
    assert (second.events, second.pending["end"]) == (0, 15)
    resumed = IngestRunner(source, engine_at(tmp_path), [rule()], state, batch_events=5,
                            on_event=reject_three).run_once()
    assert resumed.events == (5 if published else 21)
    assert sum(r.rejected for r in records_of(source, state).values()) == 3
    state.close()
    found = engine_at(tmp_path).search(["trail"], {"size": 45, "query": {"match_all": {}}})
    got = sorted(h["_source"]["sequence"] for h in found["hits"]["hits"])
    assert got == [n for n in range(40) if n not in (1, 4, 8)]


def test_worker_stops_when_parent_closes_checkpoint_channel(tmp_path):
    """A parent that cannot checkpoint must never release a writer to publish."""
    from trailgrep.ingest.runner import _worker_main

    source = LocalStore(str(tmp_path / "source"))
    fill(source, files=1, per_file=5)
    engine = engine_at(tmp_path)
    engine.create_index("trail")
    context = multiprocessing.get_context("spawn")
    tasks, results = context.Queue(), context.Queue()
    receiver, sender = context.Pipe(duplex=False)
    stop = context.Event()
    worker = context.Process(target=_worker_main, args=(
        tasks, results, stop, source, engine, rule(), None, 5, 100000,
        None, 0, 0, receiver))
    worker.start()
    receiver.close()
    try:
        tasks.put([(next(source.list("trail/")), 0)])
        number, affected = results.get(timeout=30)
        assert number == 0 and affected[0].pending["end"] == 5
        sender.close()  # never acknowledge, and never enqueue a sentinel
        worker.join(30)
        assert worker.exitcode == 0
        assert engine.storage("trail")["events"] == 0
    finally:
        sender.close()
        if worker.is_alive():
            worker.terminate()
            worker.join()
        tasks.close()
        results.close()
