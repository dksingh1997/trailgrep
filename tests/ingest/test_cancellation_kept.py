"""A job that is started again long after its last publication was cancelled.

The job died between the reservation of a receipt and the receipt. Nobody started it
again, so maintenance cancelled the publication, removed its segment, and, when the
void receipt was older than a segment without a receipt is kept, put the receipt
away. Then the job is started. It asks what became of the publication before it
sends anything, and it has to be told "cancelled" however late it asks: it sends the
events again and every event is stored once. It used to be told "it cannot be told"
from the eighth day on, and stopped with "still unresolved: no events replayed" every
time it was started.
"""

import multiprocessing
import os
import time

import pytest

from trailgrep.engine.chunk import store
from trailgrep.ingest.runner import DONE, PARTIAL, IngestRunner, SqliteFileState
from trailgrep.objstore import LocalStore
from test_ingest_runner import fill, records_of, rule
from test_receipt_recovery import engine_at, reject_three, stopped_run


def age(root, seconds):
    """Make everything the index stores look `seconds` old."""
    then = time.time() - seconds
    for path in (root / "chunks").rglob("*"):
        if path.is_file():
            os.utime(str(path), (then, then))


def maintain(engine):
    """One maintenance pass: a sweep of the index with its lock held."""
    folder = engine._folder("trail")
    folder.refresh()
    with folder.locked():
        folder.sweep()
    folder.refresh()


def receipts(root):
    return sorted(path.name for path in (root / "chunks").rglob("added.*")
                  if not path.name.endswith(".tmp"))


@pytest.mark.parametrize("mode", ["run_once", "watch"])
@pytest.mark.parametrize("seconds", [store.DEFAULT_UNACKED_SECONDS + store.STALE_SECONDS,
                                     400 * 86400.0])
def test_a_job_started_again_long_after_the_cancellation_sends_its_events_again(
        tmp_path, mode, seconds):
    source = LocalStore(str(tmp_path / "source"))
    fill(source, files=2, per_file=5)
    engine_at(tmp_path).create_index("trail")
    child = multiprocessing.get_context("spawn").Process(
        target=stopped_run, args=(tmp_path, mode, False))
    child.start()
    child.join(60)
    if child.is_alive():
        child.terminate()
        child.join()
    assert child.exitcode == 73
    state = SqliteFileState(str(tmp_path / "state.db"))
    first, second = records_of(source, state).values()
    assert first.status == second.status == PARTIAL and first.pending and second.pending

    # Nobody starts the job. One pass cancels the reservation, the next removes the
    # segment, and the passes after `seconds` find a void receipt that is old.
    engine = engine_at(tmp_path)
    assert len(receipts(tmp_path)) == 1
    for quiet in (2 * store.STALE_SECONDS, 2 * store.STALE_SECONDS, seconds, seconds):
        age(tmp_path, quiet)
        maintain(engine)
    assert receipts(tmp_path) == [], "the void receipt is no file of its own any more"

    runner = IngestRunner(source, engine, [rule()], state, batch_events=2, on_event=reject_three)
    if mode == "watch":
        acked = []
        notes = list(source.list("trail/"))
        runner.watch(notes, ack=acked.append)
        assert acked == notes
    else:
        runner.run_once()
    assert runner.run_once().events == 0
    finished = list(records_of(source, state).values())
    assert all(r.status == DONE and r.events == 5 and not r.pending for r in finished)
    assert sum(r.rejected for r in finished) == 3
    state.close()
    found = engine_at(tmp_path).search(["trail"], {"size": 20, "query": {"match_all": {}}})
    assert sorted(h["_source"]["sequence"] for h in found["hits"]["hits"]) == [0, 2, 3, 5, 6, 7, 9]
