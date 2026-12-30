"""A writer and the reservation of its own receipt, where the store hides it for a moment.

A writer reserves the receipt of a segment before the segment can be seen, and turns
the reservation into the receipt once the segment is stored (`receipt.py`). On a
shared folder (the shared folders of Docker Desktop do it about once in 1,500
publications) the file system answered "no such file" for a reservation the writer
had linked into the folder a few milliseconds before. The writer took that at its
word and asked what had become of its publication. That is the question a recovering
worker asks of a publication nobody finishes, and it settles such a publication by
cancelling it: the writer cancelled its own, and an ingest whose events were stored
failed with "cancelled during recovery". An eight-hour soak ended that way after
eleven minutes.

Now the writer looks again for its reservation, for a bounded time, before anything
may settle it. A bucket is asked again in the same way when it says "no" to the
replacement of a reservation that is there and unchanged.
"""

import builtins
import errno
import os
import time

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.chunk import store
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.chunk.receipt import PENDING, VOID
from trailgrep.query import execute, parse


#: Whether the index is in a bucket: both places are held to the same answers.
PLACES = [False, True]
#: Longer than any test here may take: a writer that waited this long would show.
LONG_WAIT = 30.0
#: What a call that does not wait stays well under.
NO_WAIT = 5.0


class Killed(BaseException):
    """The process is gone: nothing after this line of the writer runs."""


def pair(root, bucket=False):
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
    assert found["hits"]["total"]["value"] == len(found["hits"]["hits"])
    return sorted(hit["_source"]["_id"] for hit in found["hits"]["hits"])


def count(reader):
    return execute(parse("_index=t | stats count() as n"), reader, None, None)


def receipts(root):
    """What is stored under the names of receipts, by name."""
    return dict((path.name, path.read_bytes()) for path in (root / "data").rglob("added.*")
                if not path.name.endswith(".tmp"))


def stored_once(root, writer, other):
    """The event of the one ingest is part of the index, once, for both engines, and
    nothing is left of a reservation or of a cancellation."""
    for reader in (writer, other):
        assert ids(reader) == ["1"]
        answer = count(reader)
        assert answer.meta["exact"] and not answer.meta.get("partial")
    assert all(content == b"" for content in receipts(root).values()), receipts(root)
    looked = other._folder("t").survey()
    assert not looked.voids and not looked.publishing and not looked.loose
    assert len(looked.live()) == 1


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
    for path in (root / "data").rglob("*"):
        if path.is_file():
            then = path.stat().st_mtime - seconds
            os.utime(str(path), (then, then))


def maintain(engine):
    """One maintenance pass: a sweep of the index with its lock held."""
    folder = engine._folder("t")
    folder.refresh()
    with folder.locked():
        folder.sweep()
    folder.refresh()


def hide(monkeypatch, looks, error=None):
    """Make the folder fail the first `looks` attempts to open a reservation for
    changing it, as a shared folder does for a moment: with "no such file", or with
    `error`. Returns the names that were asked for, in order."""
    asked = []

    def opened(path, mode="r", *args, **kwargs):
        name = os.path.basename(str(path))
        if mode == "r+b" and name.startswith("added."):
            asked.append(name)
            if len(asked) <= looks:
                raise error or FileNotFoundError(errno.ENOENT, "No such file or directory",
                                                 str(path))
        return builtins.open(path, mode, *args, **kwargs)

    monkeypatch.setattr(store, "open", opened, raising=False)
    return asked


# -- a folder -------------------------------------------------------------------------


@pytest.mark.parametrize("looks", [1, 2, 6])
def test_a_reservation_the_folder_hides_for_a_moment_is_still_published(
        tmp_path, monkeypatch, looks):
    writer, other = pair(tmp_path)
    asked = hide(monkeypatch, looks)
    assert writer.ingest("t", [event(1)]) == {"ingested": 1, "rejected": 0}
    # It looked until the folder showed the file, and for that one file only.
    assert len(asked) == looks + 1 and len(set(asked)) == 1
    stored_once(tmp_path, writer, other)
    # And the next ingest is not held up by anything the first one left.
    writer.ingest("t", [event(2)])
    assert ids(other) == ["1", "2"]


def test_a_stale_handle_of_the_reservation_is_looked_at_again(tmp_path, monkeypatch):
    writer, other = pair(tmp_path)
    asked = hide(monkeypatch, 2, OSError(errno.ESTALE, "Stale file handle"))
    assert writer.ingest("t", [event(1)]) == {"ingested": 1, "rejected": 0}
    assert len(asked) == 3
    stored_once(tmp_path, writer, other)


def test_another_error_of_the_folder_is_not_waited_for(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT, raising=False)
    writer, other = pair(tmp_path)
    asked = hide(monkeypatch, 1, PermissionError(errno.EACCES, "Permission denied"))
    started = time.monotonic()
    with pytest.raises(EngineError) as unknown:
        writer.ingest("t", [event(1)])
    assert time.monotonic() - started < NO_WAIT
    # What it does not know it says, with what whoever asks later needs.
    assert unknown.value.unknown and unknown.value.pending["kind"] == "receipt"
    assert len(asked) == 1


@pytest.mark.parametrize("bucket", PLACES)
def test_a_publication_a_recovering_worker_cancelled_is_refused_without_waiting(
        tmp_path, monkeypatch, bucket):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT, raising=False)
    writer, other = pair(tmp_path, bucket)
    saved = []

    def recover(token, before, rejected):
        saved.append(token)
        assert other.resolve("t", token) is False

    started = time.monotonic()
    with writer.checkpoint_publication(recover), pytest.raises(EngineError) as refused:
        writer.ingest("t", [event(1)])
    # The void receipt is there to be read: there is nothing to wait for.
    assert time.monotonic() - started < NO_WAIT
    assert refused.value.status == 409 and refused.value.accepted == 0
    assert list(receipts(tmp_path).values()) == [VOID]
    assert ids(other) == [] and count(other).meta["exact"]
    assert other.resolve("t", saved[0]) is False
    other.ingest("t", [event(1)])
    assert ids(writer) == ["1"]


def test_a_reservation_that_is_gone_is_waited_for_and_then_it_cannot_be_told(
        tmp_path, monkeypatch):
    wait = 0.4
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", wait, raising=False)
    writer, other = pair(tmp_path)
    saved = []

    def lose(token, before, rejected):
        saved.append(token)
        for path in (tmp_path / "data").rglob("added.*"):
            path.unlink()

    started = time.monotonic()
    with writer.checkpoint_publication(lose), pytest.raises(EngineError) as unknown:
        writer.ingest("t", [event(1)])
    took = time.monotonic() - started
    assert wait <= took < wait + NO_WAIT
    assert unknown.value.status == 503 and unknown.value.unknown
    assert unknown.value.pending["kind"] == "receipt"
    assert unknown.value.pending["segment"] == saved[0]["segment"]
    # The segment is stored without a receipt of any kind: nothing says whether its
    # receipt was lost or never written, and nobody is told that it was either.
    assert receipts(tmp_path) == {}
    assert other.resolve("t", unknown.value.pending) is None
    assert ids(other) == []
    answer = count(other)
    assert answer.meta["partial"] and not answer.meta["exact"]


def test_a_reservation_hidden_for_longer_than_the_wait_is_settled_by_who_asks_later(
        tmp_path, monkeypatch):
    writer, other = pair(tmp_path)
    with monkeypatch.context() as hidden:
        hidden.setattr(store, "RECEIPT_WAIT_SECONDS", 0.2, raising=False)
        asked = hide(hidden, 10 ** 6)
        with pytest.raises(EngineError) as unknown:
            writer.ingest("t", [event(1)])
    assert unknown.value.status == 503 and unknown.value.unknown
    # It looked again and again, and the question after that found nothing either:
    # the reservation is as the writer made it.
    assert len(asked) > 4 and len(set(asked)) == 1
    assert list(receipts(tmp_path).values()) == [PENDING]
    assert ids(other) == []
    # The folder shows the file again. Whoever asks now cancels the publication and
    # is told so, and the events that are sent again are stored once.
    assert other.resolve("t", unknown.value.pending) is False
    assert list(receipts(tmp_path).values()) == [VOID]
    other.ingest("t", [event(1)])
    assert ids(writer) == ["1"] and count(writer).meta["exact"]


def test_with_no_wait_the_writer_looks_once_as_it_did(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", 0.0, raising=False)
    writer, other = pair(tmp_path)
    asked = hide(monkeypatch, 1)
    with pytest.raises(EngineError) as refused:
        writer.ingest("t", [event(1)])
    assert refused.value.status == 409
    # One look to publish, and the question that cancelled the publication.
    assert len(asked) == 2
    assert list(receipts(tmp_path).values()) == [VOID]
    assert ids(other) == []


@pytest.mark.parametrize("bucket", PLACES)
def test_who_settles_the_publication_of_another_does_not_wait(tmp_path, monkeypatch, bucket):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT, raising=False)
    other, token = interrupted(tmp_path, bucket)
    for path in (tmp_path / "data").rglob("added.*"):
        path.unlink()
    started = time.monotonic()
    assert other.resolve("t", token) is None
    assert time.monotonic() - started < NO_WAIT


def test_the_pauses_double_up_to_the_longest_and_end_with_the_wait(tmp_path, monkeypatch):
    writer, _ = pair(tmp_path)
    folder = writer._folder("t")
    clock, pauses = [1000.0], []

    def sleep(seconds):
        pauses.append(seconds)
        clock[0] += seconds

    with monkeypatch.context() as stopped:
        stopped.setattr(store, "RECEIPT_WAIT_SECONDS", 0.3, raising=False)
        stopped.setattr(store.time, "monotonic", lambda: clock[0])
        stopped.setattr(store.time, "sleep", sleep)
        looks = list(folder._receipt_looks())
    assert pauses == pytest.approx([0.001, 0.002, 0.004, 0.008, 0.016, 0.032,
                                    0.05, 0.05, 0.05, 0.05, 0.037])
    assert pauses[0] == store.RECEIPT_FIRST_PAUSE and max(pauses) == store.RECEIPT_LONGEST_PAUSE
    assert sum(pauses) == pytest.approx(0.3) and looks == [True] * len(pauses)
    with monkeypatch.context() as stopped:
        stopped.setattr(store, "RECEIPT_WAIT_SECONDS", 0.0, raising=False)
        assert list(folder._receipt_looks()) == []


# -- a bucket -------------------------------------------------------------------------


def refuse(monkeypatch, engine, refusals):
    """Make the store of `engine` say "no" to the first `refusals` requests that
    would turn a reservation into its receipt, without writing anything: what it
    says when another object is under the key, or none. Returns the keys asked for."""
    replace = engine.bucket.store.put_if_match
    asked = []

    def conditional(key, data, etag):
        if "added." in key and data == b"":
            asked.append(key)
            if len(asked) <= refusals:
                return False
        return replace(key, data, etag)

    monkeypatch.setattr(engine.bucket.store, "put_if_match", conditional)
    return asked


@pytest.mark.parametrize("refusals", [1, 3])
def test_a_bucket_that_says_no_to_an_unchanged_reservation_is_asked_again(
        tmp_path, monkeypatch, refusals):
    writer, other = pair(tmp_path, bucket=True)
    asked = refuse(monkeypatch, writer, refusals)
    assert writer.ingest("t", [event(1)]) == {"ingested": 1, "rejected": 0}
    assert len(asked) == refusals + 1 and len(set(asked)) == 1
    stored_once(tmp_path, writer, other)
    writer.ingest("t", [event(2)])
    assert ids(other) == ["1", "2"]


def test_a_bucket_that_hides_the_reservation_for_a_moment_is_looked_at_again(
        tmp_path, monkeypatch):
    writer, other = pair(tmp_path, bucket=True)
    asked = refuse(monkeypatch, writer, 1)
    read = writer.bucket.get_tagged
    missed = []

    def lag(key):
        # Only once the store has said no: the read that verifies the reservation
        # when it is made has pauses of its own.
        if "added." in key and asked and len(missed) < 2:
            missed.append(key)
            raise FileNotFoundError(key)
        return read(key)

    monkeypatch.setattr(writer.bucket, "get_tagged", lag)
    assert writer.ingest("t", [event(1)]) == {"ingested": 1, "rejected": 0}
    assert len(missed) == 2 and len(asked) == 2
    stored_once(tmp_path, writer, other)


def test_a_bucket_whose_no_stands_leaves_the_question_to_who_asks_later(tmp_path, monkeypatch):
    writer, other = pair(tmp_path, bucket=True)
    with monkeypatch.context() as refusing:
        refusing.setattr(store, "RECEIPT_WAIT_SECONDS", 0.2, raising=False)
        asked = refuse(refusing, writer, 10 ** 6)
        with pytest.raises(EngineError) as refused:
            writer.ingest("t", [event(1)])
    # It asked again and again. Then it asked what had become of the publication,
    # which cancels a reservation nobody publishes: the writer is told no, once.
    assert len(asked) > 4
    assert refused.value.status == 409 and refused.value.accepted == 0
    assert list(receipts(tmp_path).values()) == [VOID]
    assert ids(other) == [] and count(other).meta["exact"]
    other.ingest("t", [event(1)])
    assert ids(writer) == ["1"]


def test_with_no_wait_a_bucket_is_asked_once_as_it_was(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", 0.0, raising=False)
    writer, other = pair(tmp_path, bucket=True)
    asked = refuse(monkeypatch, writer, 1)
    with pytest.raises(EngineError) as refused:
        writer.ingest("t", [event(1)])
    assert refused.value.status == 409 and len(asked) == 1
    assert ids(other) == []


# -- the settings ---------------------------------------------------------------------


@pytest.mark.parametrize("text, seconds", [
    (None, 1.0), ("", 1.0), (" ", 1.0), ("0", 0.0), ("0.25", 0.25), (" 2 ", 2.0),
    ("-3", 0.0), ("1e9", 60.0), ("inf", 60.0), ("soon", 1.0), ("nan", 1.0)])
def test_how_long_a_writer_looks_is_read_from_its_variable(monkeypatch, text, seconds):
    assert store.RECEIPT_WAIT_VARIABLE == "TRAILGREP_CHUNK_RECEIPT_WAIT_SECONDS"
    if text is None:
        monkeypatch.delenv(store.RECEIPT_WAIT_VARIABLE, raising=False)
    else:
        monkeypatch.setenv(store.RECEIPT_WAIT_VARIABLE, text)
    assert store._receipt_wait_seconds() == seconds
    assert store.DEFAULT_RECEIPT_WAIT_SECONDS == 1.0 and store.RECEIPT_WAIT_MOST == 60.0


# -- how long the proof of a cancellation is kept ---------------------------------------


@pytest.mark.parametrize("bucket", PLACES)
def test_the_proof_of_a_cancellation_is_kept_for_as_long_as_its_setting_says(
        tmp_path, monkeypatch, bucket):
    longer = 3 * store.UNACKED_SECONDS
    monkeypatch.setattr(store, "VOID_SECONDS", longer)
    other, token = interrupted(tmp_path, bucket)
    # Nobody asks. One pass cancels the reservation, the next removes the segment.
    for _ in range(2):
        age(tmp_path, 2 * store.STALE_SECONDS)
        maintain(other)
    # Longer than a segment without a receipt is kept, the proof still stands.
    age(tmp_path, store.UNACKED_SECONDS + store.STALE_SECONDS)
    maintain(other)
    assert list(receipts(tmp_path).values()) == [VOID]
    assert other.resolve("t", token) is False
    # Once it is older than the setting says, it goes. From then on nothing that is
    # stored tells this publication from one that was published and emptied since,
    # and the engine does not guess: it cannot be told, and nothing is in the index.
    age(tmp_path, longer)
    maintain(other)
    assert receipts(tmp_path) == {}
    assert other.resolve("t", token) is None
    assert ids(other) == [] and count(other).meta["exact"]


def test_how_long_the_proof_is_kept_is_read_from_its_own_variable(monkeypatch):
    assert store.VOID_VARIABLE == "TRAILGREP_CHUNK_VOID_SECONDS"
    kept = store.UNACKED_SECONDS
    for text, seconds in [(None, kept), ("", kept), ("60", kept), (str(kept / 2), kept),
                          (str(2 * kept), 2 * kept), ("1e12", store.KEPT_MOST),
                          ("inf", store.KEPT_MOST), ("nan", kept), ("later", kept)]:
        if text is None:
            monkeypatch.delenv(store.VOID_VARIABLE, raising=False)
        else:
            monkeypatch.setenv(store.VOID_VARIABLE, text)
        assert store._void_seconds() == seconds, text
    # Never shorter than a segment without a receipt is kept, whatever that is set to.
    monkeypatch.setenv(store.VOID_VARIABLE, "7200")
    monkeypatch.setattr(store, "UNACKED_SECONDS", 86400.0)
    assert store._void_seconds() == 86400.0
    monkeypatch.setattr(store, "UNACKED_SECONDS", 3600.0)
    assert store._void_seconds() == 7200.0
    assert store.KEPT_MOST == 3650 * 86400.0
