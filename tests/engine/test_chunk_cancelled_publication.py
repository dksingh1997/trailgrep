"""What a writer learns of a publication that maintenance cancelled before it asked.

A writer that dies between the reservation of a receipt and the receipt itself leaves
a pending receipt and, usually, the segment. Whoever takes its work asks `resolve`
what became of the publication. When nobody asks for a while, a sweep cancels the
reservation (the pending receipt becomes a void one) and a later sweep removes the
segment that is part of nothing.

The void receipt is the proof that the publication was cancelled: only one of
"publish" and "cancel" can replace a pending receipt. It has to stand, and to be
enough, for as long as a writer may still ask, and a writer may ask at any time: an
old void receipt is put away into the record of the index, never dropped
(`test_chunk_cancellation_kept.py`). A writer that asked after both sweeps used to
get "cannot be told" for ever, and its part of the job never went on.
"""

import os
import time

import pytest

from trailgrep.engine.chunk import store
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.query import execute, parse


#: Whether the index is in a bucket: both places are held to the same answers.
PLACES = [False, True]


class Killed(BaseException):
    """The process is gone: nothing after this line of the writer runs."""


def pair(root, bucket):
    def open_one(cache):
        return ChunkEngine(str(root / "data"), scan_workers=0, as_bucket=bucket,
                           cache_dir=str(root / cache), lease_settle=0, grace_seconds=0)

    writer, other = open_one("writer"), open_one("recovery")
    writer.create_index("t")
    return writer, other


def event(number):
    return {"_time": "2026-12-20T10:00:00Z", "_type": "custom:json",
            "_id": str(number), "n": number}


def ids(reader):
    found = reader.search(["t"], {"size": 100, "track_total_hits": True,
                                  "query": {"match_all": {}}})
    return sorted(hit["_source"]["_id"] for hit in found["hits"]["hits"])


def count(reader):
    return execute(parse("_index=t | stats count() as n"), reader, None, None)


def interrupted(root, bucket):
    """A publication whose writer died after its checkpoint was saved and before its
    receipt was written: `(the other engine, what the checkpoint holds)`."""
    writer, other = pair(root, bucket)
    saved = []

    def die(token, before, rejected):
        saved.append(token)
        raise Killed()

    with writer.checkpoint_publication(die), pytest.raises(Killed):
        writer.ingest("t", [event(1)])
    token, = saved
    return other, token


def age(root, seconds):
    """Make everything stored look `seconds` older than it is."""
    then = time.time() - seconds
    for path in (root / "data").rglob("*"):
        if path.is_file():
            os.utime(str(path), (then, then))


def left(root, token):
    """The names stored for the segment of the publication, without their folders."""
    return sorted(path.name for path in (root / "data").rglob("*" + token["segment"] + "*"))


def maintain(engine):
    """One maintenance pass as an ingest node's tidy or an operator's compaction
    makes it: a sweep of the index with its lock held."""
    folder = engine._folder("t")
    folder.refresh()
    with folder.locked():
        folder.sweep()
    folder.refresh()


@pytest.mark.parametrize("bucket", PLACES)
def test_a_writer_that_asks_after_two_maintenance_passes_gets_its_answer(tmp_path, bucket):
    other, token = interrupted(tmp_path, bucket)
    assert any(name.startswith("added.") for name in left(tmp_path, token))
    # Nobody asks for longer than a sweep waits. The first pass cancels the
    # reservation, the second removes the segment that is part of nothing.
    age(tmp_path, 2 * store.STALE_SECONDS)
    maintain(other)
    age(tmp_path, 2 * store.STALE_SECONDS)
    maintain(other)
    assert not [name for name in left(tmp_path, token) if not name.startswith("added.")], \
        "the segment of the cancelled publication is removed"
    # The writer's successor asks now, and again after a crash of its own.
    assert other.resolve("t", token) is False
    assert other.resolve("t", token) is False
    assert ids(other) == [] and count(other).meta["exact"]
    # It sends the events again: they are stored once.
    other.ingest("t", [event(1)])
    assert ids(other) == ["1"]
    assert other.resolve("t", token) is False


@pytest.mark.parametrize("bucket", PLACES)
def test_the_proof_of_a_cancellation_outlives_many_passes(tmp_path, bucket):
    other, token = interrupted(tmp_path, bucket)
    for _ in range(4):
        age(tmp_path, 2 * store.STALE_SECONDS)
        maintain(other)
    receipts = [name for name in left(tmp_path, token) if name.startswith("added.")]
    assert len(receipts) == 1, "the void receipt stands while a writer may ask"
    assert other.resolve("t", token) is False


@pytest.mark.parametrize("bucket", PLACES)
def test_the_proof_stays_when_its_receipt_is_put_away(tmp_path, monkeypatch, bucket):
    other, token = interrupted(tmp_path, bucket)
    age(tmp_path, 2 * store.STALE_SECONDS)
    maintain(other)
    age(tmp_path, 2 * store.STALE_SECONDS)
    maintain(other)
    assert left(tmp_path, token)
    age(tmp_path, store.VOID_SECONDS + store.STALE_SECONDS)
    maintain(other)
    # The void receipt is no file of its own any more: its name is in the record of
    # the cancelled publications of the index, and the answer is what it was. It
    # used to be dropped here, and the writer was told "it cannot be told" for ever.
    assert left(tmp_path, token) == []
    assert other.resolve("t", token) is False
    assert other.resolve("t", token) is False


@pytest.mark.parametrize("bucket", PLACES)
def test_a_publication_that_was_made_is_not_taken_for_a_cancelled_one(tmp_path, bucket):
    writer, other = pair(tmp_path, bucket)
    saved = []
    with writer.checkpoint_publication(lambda token, *_: saved.append(token)):
        writer.ingest("t", [event(1)])
    token, = saved
    for _ in range(3):
        age(tmp_path, 2 * store.STALE_SECONDS)
        maintain(other)
    assert other.resolve("t", token) is True
    assert ids(other) == ["1"]


@pytest.mark.parametrize("bucket", PLACES)
def test_a_writer_that_asks_before_any_pass_is_answered_as_before(tmp_path, bucket):
    other, token = interrupted(tmp_path, bucket)
    assert other.resolve("t", token) is False
    assert ids(other) == [] and count(other).meta["exact"]
    other.ingest("t", [event(1)])
    assert ids(other) == ["1"]


def test_the_time_a_void_receipt_is_kept_is_the_time_an_unsettled_segment_is():
    assert store.VOID_SECONDS >= store.UNACKED_SECONDS >= store.STALE_SECONDS
