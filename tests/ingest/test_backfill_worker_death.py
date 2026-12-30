"""A worker process of a connection backfill that dies after its engine published.

The workers of a backfill (`trailgrep.connections.parallel`) keep the file records of
their chunk to themselves and report them when the chunk is done. The positions the
runner writes down before the engine publishes a segment were among them: they lived in
the worker alone. A worker that died after the engine published left nothing behind to
say so, the backfill said "start the backfill again", and the next one sent the same
events a second time.

Now a worker process hands those positions to the backfill, which owns the record of
finished files, and waits for its word before the engine publishes.
"""

import os
from concurrent.futures import BrokenExecutor

import pytest

from trailgrep.connections import parallel
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.ingest import DONE, PARTIAL, compile_rule
from trailgrep.objstore import LocalStore
from test_ingest_runner import fill, rule


def engine_at(root):
    return ChunkEngine(str(root / "chunks"), scan_workers=0)


class DiesAfterPublishing(object):
    """A chunk engine whose process is gone the moment its first segment is published."""

    def __init__(self, root):
        self.engine = engine_at(root)

    def __getattr__(self, name):
        return getattr(self.engine, name)

    def ingest(self, index, events, *args, **more):
        folder = self.engine._folder(index)
        publish = folder._acknowledge

        def then_die(*given):
            publish(*given)
            os._exit(73)

        folder._acknowledge = then_die
        return self.engine.ingest(index, events, *args, **more)


def dying_worker(inbox, outbox, setup, number, saved):
    """A worker of the backfill, as `parallel._process_main` runs one, with that engine."""
    root = setup[0]
    parallel._WORKER.update(store=LocalStore(str(root / "source")),
                            plan=compile_rule(rule()), engine=DiesAfterPublishing(root))
    parallel._serve(inbox, outbox, number, saved if setup[1] else None)


def sequences(root):
    found = engine_at(root).search(["trail"], {"size": 100, "query": {"match_all": {}}})
    return sorted(hit["_source"]["sequence"] for hit in found["hits"]["hits"])


def backfill_with_a_worker_that_dies(tmp_path, checkpoints):
    """One chunk of two files given to one worker process, which publishes and dies.
    Returns `(the tasks, what the backfill was given to write down before that)`."""
    source = LocalStore(str(tmp_path / "source"))
    fill(source, files=2, per_file=5)
    engine_at(tmp_path).create_index("trail")
    tasks = [(info, None) for info in source.list("trail/")]
    written = {}
    try:
        pool = parallel._Processes(1, (tmp_path, checkpoints), main=dying_worker)
    except PermissionError as err:      # a sandbox that forbids child processes
        pytest.skip("worker processes cannot start here: %s" % (err,))
    try:
        pool.put((tasks, None, 0))
        with pytest.raises(BrokenExecutor):
            pool.get(lambda records: written.update((record.key, record) for record in records))
    finally:
        pool.close()
    assert sequences(tmp_path) == list(range(10)), "the worker published before it died"
    return source, tasks, written


def test_what_a_dead_worker_published_is_not_sent_again(tmp_path):
    source, tasks, written = backfill_with_a_worker_that_dies(tmp_path, checkpoints=True)
    # The backfill wrote down where each file goes on, before the engine published.
    assert sorted(written) == sorted(info.key for info, _ in tasks)
    assert all(record.status == PARTIAL and record.events == 0
               and record.pending["end"] == 5 for record in written.values())
    # The next backfill hands each file out with what is written down for it ...
    again = [(info, written[info.key]) for info, _ in tasks]
    report = parallel.run_chunk(source, engine_at(tmp_path), compile_rule(rule()), again)
    assert report["stopped"] is None
    last = dict((record.key, record) for record in report["records"])
    assert sorted(last) == sorted(written)
    assert all(record.status == DONE and record.events == 5 and not record.pending
               for record in last.values())
    # ... the engine is asked what became of the request, and nothing is sent again.
    # The worker that died never counted the ten events it stored. They are reported
    # now: one part, under the name the meter wrote into its receipt, for the two
    # files that ask about it, and as stored.
    assert [batch[:2] for batch in report["batches"]] == [("trail", 10)]
    assert report["batches"][0][5] and report["batches"][0][6] is False
    assert sequences(tmp_path) == list(range(10))


def test_without_the_checkpoint_the_same_events_are_stored_twice(tmp_path):
    """What the checkpoint is for: this is a worker that does not send it."""
    source, tasks, written = backfill_with_a_worker_that_dies(tmp_path, checkpoints=False)
    assert written == {}
    report = parallel.run_chunk(source, engine_at(tmp_path), compile_rule(rule()), tasks)
    assert report["stopped"] is None
    assert sequences(tmp_path) == sorted(list(range(10)) * 2)


def test_a_backfill_that_cannot_write_the_checkpoint_down_lets_nothing_be_published(tmp_path):
    source = LocalStore(str(tmp_path / "source"))
    fill(source, files=2, per_file=5)
    engine_at(tmp_path).create_index("trail")
    tasks = [(info, None) for info in source.list("trail/")]

    def refuse(records):
        raise OSError("the record of finished files cannot be written")

    try:
        pool = parallel._Processes(1, (tmp_path, True), main=dying_worker)
    except PermissionError as err:
        pytest.skip("worker processes cannot start here: %s" % (err,))
    try:
        pool.put((tasks, None, 0))
        with pytest.raises(OSError, match="cannot be written"):
            pool.get(refuse)
    finally:
        pool.close()
    assert sequences(tmp_path) == []


def test_the_crew_gives_the_backfills_checkpoint_to_its_worker_processes():
    class Pool(object):
        def get(self, save=None, take=None):
            self.save, self.take = save, take
            return {"records": []}

    crew = parallel.Crew.__new__(parallel.Crew)
    crew.mode, crew.outstanding, crew._pool = "processes", 1, Pool()
    crew.checkpoint = save = lambda records: None
    crew.so_far = None
    assert crew.take() == {"records": []}
    assert crew._pool.save is save and crew._pool.take is None
    # And what takes in the part of a chunk that a worker has finished so far.
    crew.so_far = take = lambda part: None
    crew.outstanding = 1
    assert crew.take() == {"records": []}
    assert crew._pool.save is save and crew._pool.take is take
