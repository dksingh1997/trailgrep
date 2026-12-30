"""A cancellation that was cut between its two writes is a cancellation.

A publication into a folder is a reservation (the receipt holds `PENDING`, 11 bytes),
the segment, and the receipt (the file is emptied). Whoever settles a publication that
nobody finishes cancels it (`IndexFolder._finish_receipt(name, VOID)`): it writes the
8 bytes of `VOID` over the beginning of the file and then cuts the file to 8 bytes.
A process that is killed between the two writes leaves 11 bytes, `VOID` and the end of
the reservation. By its length that was a reservation, by its content none: nobody
could publish it or cancel it, the question "what became of this publication" was
answered "it cannot be told" at every age, no sweep removed it, and the job that owned
the batch stopped at it every time it was started ("pending receipt ... is still
unresolved"). Only a cancellation writes those bytes: every reader now reads them as
`VOID`, and whoever holds the lock on the receipt finishes the cut.
"""

import multiprocessing
import os
import sys
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
INGEST = os.path.join(os.path.dirname(HERE), "ingest")
if INGEST not in sys.path:
    sys.path.insert(0, INGEST)

from trailgrep.engine.chunk import store  # noqa: E402
from trailgrep.engine.chunk.engine import ChunkEngine  # noqa: E402
from trailgrep.engine.chunk.receipt import PENDING, VOID, cancelled  # noqa: E402
from trailgrep.ingest.runner import DONE, PARTIAL, IngestRunner, SqliteFileState  # noqa: E402
from trailgrep.objstore import LocalStore  # noqa: E402
from test_ingest_runner import fill, records_of, rule  # noqa: E402
from test_receipt_recovery import engine_at, reject_three, stopped_run  # noqa: E402

#: What a cancellation that was killed between its two writes leaves.
TORN = VOID + PENDING[len(VOID):]
#: What one leaves whose cut reached the disk and whose bytes did not.
SHORT = PENDING[:len(VOID)]
#: Longer than anything of an index is kept as a file of its own.
LONG_AGO = 400 * 86400.0
#: The exit status of a process that died between the two writes.
CUT_STATUS = 74
#: The exit status `stopped_run` dies with before the receipt.
STOPPED_STATUS = 73
#: How long a process of a job may take here.
PROCESS_SECONDS = 120
BODY = {"size": 100, "track_total_hits": True, "query": {"match_all": {}}}


class Killed(BaseException):
    """The process was killed."""


def cut_cancellations(holder, die):
    """From here on whoever cancels a reservation is stopped (`die()`) between the two
    writes of the cancellation: the bytes of `VOID` are in the file, and the file still
    has the length of the reservation. A publication, which only empties the file, is
    not touched. `holder.open` is the name `store.py` opens files by."""
    real = open

    class Cut(object):
        def __init__(self, handle):
            self.handle = handle

        def __enter__(self):
            self.handle.__enter__()
            return self

        def __exit__(self, *failure):
            return self.handle.__exit__(*failure)

        def __getattr__(self, name):
            return getattr(self.handle, name)

        def truncate(self, size=None):
            if size == len(VOID):
                die()
            return self.handle.truncate(size)

    def opener(path, mode="r", *more, **options):
        handle = real(path, mode, *more, **options)
        if mode == "r+b" and os.path.basename(str(path)).startswith("added."):
            return Cut(handle)
        return handle

    holder.open = opener


def event(number):
    return {"_time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "_type": "custom:json", "_id": "e%d" % number, "n": number}


def engine_of(root):
    return ChunkEngine(str(root / "data"), scan_workers=0)


def receipts(folder):
    return sorted(name for name in os.listdir(str(folder))
                  if name.startswith("added.") and not name.endswith(".tmp"))


def content(folder, name):
    with open(os.path.join(str(folder), name), "rb") as handle:
        return handle.read()


def age(folder, seconds):
    """Everything the index stores was written `seconds` earlier."""
    for name in os.listdir(str(folder)):
        path = os.path.join(str(folder), name)
        found = os.stat(path)
        os.utime(path, (found.st_atime - seconds, found.st_mtime - seconds))


def maintain(engine, name):
    """One round of maintenance: a sweep with the lock of the index held."""
    folder = engine._folder(name)
    folder.refresh()
    with folder.locked():
        folder.sweep()
    folder.refresh()


def stopped_before_the_receipt(root):
    """A job stores one batch, then a second one, and is killed after it wrote down
    what it was about to publish and before the receipt. Returns the folder of the
    index, what the job wrote down, and the name of the reservation."""
    engine = engine_of(root)
    engine.create_index("t")
    assert engine.ingest("t", [event(0)]) == {"ingested": 1, "rejected": 0}
    saved = []

    def save(pending, known, rejected):
        saved.append(dict(pending))
        raise Killed()

    with pytest.raises(Killed):
        with engine.checkpoint_publication(save):
            engine.ingest("t", [event(1), event(2)])
    folder = root / "data" / "trailgrep-t"
    (name,) = receipts(folder)
    assert content(folder, name) == PENDING, "the reservation stands, as after a kill"
    assert saved[0]["kind"] == "receipt"
    return folder, saved[0], name


def cut_while_asked(root, monkeypatch):
    """`stopped_before_the_receipt`, and then the job is started again and killed
    between the two writes with which its question cancels the publication."""
    folder, pending, name = stopped_before_the_receipt(root)

    def die():
        raise Killed()

    with monkeypatch.context() as patch:
        patch.setattr(store, "open", None, raising=False)
        cut_cancellations(store, die)
        with pytest.raises(Killed):
            engine_of(root).resolve("t", pending)
    assert not hasattr(store, "open")
    assert content(folder, name) == TORN, "the cancellation was cut between its writes"
    return folder, pending, name


def ids(root):
    found = engine_of(root).search(["t"], dict(BODY))
    assert not found.get("partial")
    return sorted(hit["_source"]["_id"] for hit in found["hits"]["hits"])


def test_only_a_whole_reservation_is_one_that_can_be_published():
    assert not cancelled(PENDING) and not cancelled(b"")
    assert cancelled(VOID) and cancelled(TORN) and cancelled(SHORT)


def test_control_a_cancellation_that_finishes_is_answered_no_at_any_age(tmp_path):
    folder, pending, name = stopped_before_the_receipt(tmp_path)
    assert engine_of(tmp_path).resolve("t", pending) is False
    assert content(folder, name) == VOID
    engine = engine_of(tmp_path)
    for quiet in (2 * store.STALE_SECONDS, 2 * store.STALE_SECONDS,
                  store.DEFAULT_UNACKED_SECONDS + store.STALE_SECONDS,
                  store.DEFAULT_UNACKED_SECONDS + store.STALE_SECONDS):
        age(folder, quiet)
        maintain(engine, "t")
    assert receipts(folder) == [], "the void receipt was put away"
    assert engine_of(tmp_path).resolve("t", pending) is False
    assert engine_of(tmp_path).ingest("t", [event(1), event(2)]) == {"ingested": 2,
                                                                    "rejected": 0}
    assert ids(tmp_path) == ["e0", "e1", "e2"]


def test_a_cancellation_cut_between_its_two_writes_is_answered_no(tmp_path, monkeypatch):
    """Started a third time, the job asks again and is told "cancelled": it sends the
    batch again. The one who asked holds the lock on the receipt and finishes the cut."""
    folder, pending, name = cut_while_asked(tmp_path, monkeypatch)
    verdicts = [engine_of(tmp_path).resolve("t", pending) for _ in range(3)]
    assert verdicts == [False, False, False], (content(folder, name), verdicts)
    assert content(folder, name) == VOID
    assert engine_of(tmp_path).ingest("t", [event(1), event(2)]) == {"ingested": 2,
                                                                    "rejected": 0}
    assert ids(tmp_path) == ["e0", "e1", "e2"]


def test_a_cut_cancellation_is_no_reservation_to_a_look_or_to_its_writer(tmp_path,
                                                                        monkeypatch):
    """The look counts the receipt among the void ones, a search answers without its
    segment and calls its answer whole, and nobody can publish it any more."""
    folder, pending, name = cut_while_asked(tmp_path, monkeypatch)
    index = engine_of(tmp_path)._folder("t")
    found = index.survey()
    assert name in found.voids and not found.publishing and not found.unacked
    assert ids(tmp_path) == ["e0"]
    assert index._receipt_settled(name) and index._void(name)
    assert index._finish_receipt(name, b"") is False
    assert content(folder, name) == TORN, "a look and a publication leave it as it is"


def test_a_cut_cancellation_is_settled_by_maintenance(tmp_path, monkeypatch):
    """Nobody asks for a long time, and maintenance runs. The sweep holds the lock and
    finishes the cut, removes the segment, later puts the receipt away, and the job
    that comes back is told "cancelled"."""
    folder, pending, name = cut_while_asked(tmp_path, monkeypatch)
    engine = engine_of(tmp_path)
    age(folder, 2 * store.STALE_SECONDS)
    maintain(engine, "t")
    assert content(folder, name) == VOID, "the sweep finished the cut"
    for quiet in (2 * store.STALE_SECONDS,
                  store.DEFAULT_UNACKED_SECONDS + store.STALE_SECONDS, LONG_AGO):
        age(folder, quiet)
        maintain(engine, "t")
    left = sorted(found for found in os.listdir(str(folder))
                  if found.startswith(pending["segment"]) or found == name)
    assert left == []
    assert engine_of(tmp_path).resolve("t", pending) is False


def test_a_cut_whose_bytes_did_not_reach_the_disk_is_a_cancellation(tmp_path):
    """The other half of a power cut: the length of `VOID` reached the disk, its bytes
    did not. The file holds the beginning of the reservation, and only a cancellation
    cuts a reservation to that length."""
    folder, pending, name = stopped_before_the_receipt(tmp_path)
    with open(os.path.join(str(folder), name), "r+b") as handle:
        handle.truncate(len(VOID))
    assert content(folder, name) == SHORT
    assert engine_of(tmp_path).resolve("t", pending) is False
    assert content(folder, name) == VOID


# -- the same with the processes of a job --------------------------------------------


def started_again(root, cut):
    """The job in a process of its own, started after `stopped_run`. With `cut`, the
    process dies (`CUT_STATUS`) between the two writes of the cancellation."""
    if cut:
        cut_cancellations(store, lambda: os._exit(CUT_STATUS))
    state = SqliteFileState(str(root / "state.db"))
    runner = IngestRunner(LocalStore(str(root / "source")), engine_at(root), [rule()], state,
                          batch_events=2, on_event=reject_three)
    runner.run_once()
    state.close()
    os._exit(0)


def in_a_process(target, *args):
    child = multiprocessing.get_context("spawn").Process(target=target, args=args)
    child.start()
    child.join(PROCESS_SECONDS)
    if child.is_alive():
        child.terminate()
        child.join()
    return child.exitcode


def job_stopped_before_its_receipt(root):
    source = LocalStore(str(root / "source"))
    fill(source, files=2, per_file=5)
    engine_at(root).create_index("trail")
    assert in_a_process(stopped_run, root, "run_once", False) == STOPPED_STATUS
    state = SqliteFileState(str(root / "state.db"))
    first, second = records_of(source, state).values()
    assert first.status == second.status == PARTIAL and first.pending and second.pending
    state.close()
    return source


def finished(root, source):
    """Start the job once more, here: every file is done and every event stored once."""
    state = SqliteFileState(str(root / "state.db"))
    try:
        runner = IngestRunner(source, engine_at(root), [rule()], state, batch_events=2,
                              on_event=reject_three)
        runner.run_once()
        assert runner.run_once().events == 0
        records = list(records_of(source, state).values())
        assert all(r.status == DONE and r.events == 5 and not r.pending for r in records)
    finally:
        state.close()
    found = engine_at(root).search(["trail"], {"size": 20, "query": {"match_all": {}}})
    assert sorted(h["_source"]["sequence"] for h in found["hits"]["hits"]) == [0, 2, 3, 5, 6,
                                                                              7, 9]


def test_control_a_job_started_again_twice_stores_every_event_once(tmp_path):
    source = job_stopped_before_its_receipt(tmp_path)
    assert in_a_process(started_again, tmp_path, False) == 0
    finished(tmp_path, source)


def test_a_job_killed_while_it_cancels_its_publication_goes_on_when_started_again(tmp_path):
    """The job is killed before a receipt, is started again, and is killed a second
    time while it cancels the publication it found, between the two writes. Started a
    third time it finishes: every event stored once."""
    source = job_stopped_before_its_receipt(tmp_path)
    assert in_a_process(started_again, tmp_path, True) == CUT_STATUS
    folder = tmp_path / "chunks" / "trailgrep-trail"
    (name,) = receipts(folder)
    assert content(folder, name) == TORN
    finished(tmp_path, source)
