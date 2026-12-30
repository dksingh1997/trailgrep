"""A segment of new events in an index that does not go by receipts
(`TRAILGREP_CHUNK_RECEIPTS=0`, or one made before there were receipts), when the call
that puts it in place is carried out and answered with an error.

In such an index a segment of new events is part of the index from the moment it is
stored. A shared folder can carry the rename out and answer it with an error, and a
bucket a request. The call said "cannot write", plainly, its caller sent the batch
again, and the index held every event twice.

What holds now: the answer does not say whether the segment is stored, the files do.
Stored, the call goes on as if it had been answered. Not stored, it fails plainly, as
before. When neither can be seen, the error says that it does not know
(`EngineError.unknown`) and carries what `resolve` asks by.
"""

import errno
import os

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.chunk import segment, store
from trailgrep.engine.chunk.engine import ChunkEngine


def event(number):
    return {"_time": "2026-12-20T10:00:00Z", "_type": "custom:json",
            "_id": "e%d" % number, "n": number}


def opened(root):
    return ChunkEngine(str(root), scan_workers=0)


def in_bucket(tmp_path):
    return ChunkEngine(str(tmp_path / "chunks"), scan_workers=0, as_bucket=True,
                       list_seconds=0, lease_settle=0, cache_dir=str(tmp_path / "cache"))


def ids(reader):
    found = reader.search(["t"], {"size": 5000, "track_total_hits": True,
                                  "query": {"match_all": {}}})
    return sorted(int(hit["_source"]["_id"][1:]) for hit in found["hits"]["hits"])


def io_error(path):
    return OSError(errno.EIO, "Input/output error", str(path))


def no_such_file(path):
    return FileNotFoundError(errno.ENOENT, "No such file or directory", str(path))


BATCH = [event(number) for number in range(3)]


@pytest.fixture
def writer(tmp_path, monkeypatch):
    """An engine on a folder with an index `t` that does not go by receipts."""
    monkeypatch.setattr(store, "RECEIPTS", False)
    made = opened(tmp_path)
    made.create_index("t")
    assert made.index_receipts("t") is False
    return made


class Rename(object):
    """Make the first rename of a segment into place misbehave: carried out or not,
    then `make(path)` is raised. `blind` also fails every look at the segment and at
    its temporary file from then on (`os.stat`, and the unlink of the temporary
    file), as a folder does that has stopped answering."""

    def __init__(self, patch, make, carried_out, blind=False):
        self.fired = None
        replace, stat, unlink = os.replace, os.stat, os.unlink

        def is_segment(path):
            return ".tgs" in os.path.basename(os.fspath(path))

        def replaced(source, target, *args, **kwargs):
            if self.fired is None and os.fspath(target).endswith(".tgs"):
                self.fired = os.fspath(target)
                if carried_out:
                    replace(source, target, *args, **kwargs)
                raise make(target)
            return replace(source, target, *args, **kwargs)

        def looked(path, *args, **kwargs):
            if blind and self.fired and isinstance(path, (str, os.PathLike)) \
                    and is_segment(path):
                raise io_error(path)
            return stat(path, *args, **kwargs)

        def unlinked(path, *args, **kwargs):
            if blind and self.fired and is_segment(path):
                raise io_error(path)
            return unlink(path, *args, **kwargs)

        patch.setattr(os, "replace", replaced)
        patch.setattr(os, "stat", looked)
        patch.setattr(os, "unlink", unlinked)


def sent(engine, patch_of, monkeypatch):
    """Send the batch with a fault; what the call raised, or None, and the fault."""
    said = None
    with monkeypatch.context() as patch:
        fault = patch_of(patch)
        try:
            assert engine.ingest("t", BATCH) == {"ingested": 3, "rejected": 0}
        except EngineError as err:
            said = err
    assert fault.fired
    return said, fault


@pytest.mark.parametrize("make", [io_error, no_such_file], ids=["an I/O error", "no such file"])
def test_a_rename_that_was_carried_out_is_a_segment_that_is_stored(
        tmp_path, monkeypatch, writer, make):
    said, _ = sent(writer, lambda patch: Rename(patch, make, True), monkeypatch)
    assert said is None, "the events are stored, and the call says so"
    assert ids(opened(tmp_path)) == [0, 1, 2]
    assert not [name for name in os.listdir(tmp_path / "trailgrep-t") if name.endswith(".tmp")]


def test_a_rename_that_was_not_carried_out_fails_plainly(tmp_path, monkeypatch, writer):
    said, _ = sent(writer, lambda patch: Rename(patch, io_error, False), monkeypatch)
    assert said is not None and said.unknown is False and said.pending is None
    assert (said.accepted, said.rejected) == (0, 0)
    assert ids(opened(tmp_path)) == []
    assert not [name for name in os.listdir(tmp_path / "trailgrep-t")
                if name.endswith((".tmp", ".tgs"))], "nothing of it is left"
    writer.ingest("t", BATCH)                       # a call that failed is sent again
    assert ids(opened(tmp_path)) == [0, 1, 2]


@pytest.mark.parametrize("carried_out", [True, False])
def test_a_rename_nobody_can_tell_of_is_an_unknown_outcome(
        tmp_path, monkeypatch, writer, carried_out):
    said, _ = sent(writer, lambda patch: Rename(patch, io_error, carried_out, blind=True),
                   monkeypatch)
    assert said is not None and said.unknown is True, "not a plain failure: no resend"
    assert said.pending["kind"] == "index" and len(said.pending["segments"]) == 1
    assert (said.accepted, said.rejected) == (0, 0) and said.pending["accepted"] == 3
    # The caller asks before it sends anything again, once the folder answers.
    verdict = writer.resolve("t", said.pending)
    assert verdict is (True if carried_out else None)
    assert ids(opened(tmp_path)) == ([0, 1, 2] if carried_out else [])


def test_with_receipts_the_same_rename_is_a_segment_that_is_stored(tmp_path, monkeypatch):
    writer = opened(tmp_path)
    writer.create_index("t")
    assert writer.index_receipts("t") is True
    said, _ = sent(writer, lambda patch: Rename(patch, io_error, True), monkeypatch)
    assert said is None and ids(opened(tmp_path)) == [0, 1, 2]


def test_with_receipts_a_rename_nobody_can_tell_of_is_a_plain_failure(tmp_path, monkeypatch):
    """The reservation keeps the segment out of the index wherever it is: the call
    fails plainly, and the batch that is sent again is stored once."""
    writer = opened(tmp_path)
    writer.create_index("t")
    said, _ = sent(writer, lambda patch: Rename(patch, io_error, True, blind=True),
                   monkeypatch)
    assert said is not None and said.unknown is False and said.pending is None
    assert ids(opened(tmp_path)) == []
    writer.ingest("t", BATCH)
    assert ids(opened(tmp_path)) == [0, 1, 2]


def test_a_merge_whose_segment_was_renamed_is_done(tmp_path, monkeypatch, writer):
    for call in range(4):
        writer.ingest("t", [event(call * 3 + number) for number in range(3)])
    with monkeypatch.context() as patch:
        fault = Rename(patch, io_error, True)
        assert writer.compact("t") == 1
    assert fault.fired
    reader = opened(tmp_path)
    assert ids(reader) == list(range(12)) and len(reader._folder("t").live()) == 1


@pytest.mark.parametrize("times", [1, 2], ids=["once", "both times"])
def test_a_folder_that_is_not_synced_after_the_rename_holds_the_segment(
        tmp_path, monkeypatch, writer, times):
    """The rename is done and the call after it fails, the one that has the folder
    written to disk. The segment is under its name: the call says so, also when the
    folder cannot be synced the second time either."""
    sync, asked = segment.sync_folder, []

    def fails(path):
        asked.append(path)
        if len(asked) <= times:
            raise io_error(path)
        return sync(path)

    with monkeypatch.context() as patch:
        patch.setattr(segment, "sync_folder", fails)
        assert writer.ingest("t", BATCH) == {"ingested": 3, "rejected": 0}
    assert len(asked) >= 2
    assert ids(opened(tmp_path)) == [0, 1, 2]


# ------------------------------------------------- in a bucket


@pytest.fixture
def bucket_writer(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "RECEIPTS", False)
    made = in_bucket(tmp_path)
    made.create_index("t")
    assert made.index_receipts("t") is False
    return made


class Put(object):
    """Make the first request that stores a segment misbehave: carried out or not,
    then it fails. `blind`: the look that follows fails as well."""

    def __init__(self, patch, bucket, carried_out, blind=False):
        self.fired = None
        put, exists = bucket.put, bucket.exists

        def stored(key, data):
            if self.fired is None and key.endswith(".tgs"):
                self.fired = key
                if carried_out:
                    put(key, data)
                raise EngineError("chunk engine: cannot write %s: no answer" % (key,))
            return put(key, data)

        def looked(key):
            if blind and key == self.fired:
                raise EngineError("chunk engine: cannot look for %s: no answer" % (key,))
            return exists(key)

        patch.setattr(bucket, "put", stored)
        patch.setattr(bucket, "exists", looked)


def test_a_request_that_was_carried_out_is_a_segment_that_is_stored(
        tmp_path, monkeypatch, bucket_writer):
    said, _ = sent(bucket_writer, lambda patch: Put(patch, bucket_writer.bucket, True),
                   monkeypatch)
    assert said is None
    assert ids(in_bucket(tmp_path)) == [0, 1, 2]


def test_a_request_that_was_not_carried_out_fails_plainly(tmp_path, monkeypatch, bucket_writer):
    said, _ = sent(bucket_writer, lambda patch: Put(patch, bucket_writer.bucket, False),
                   monkeypatch)
    assert said is not None and said.unknown is False and said.pending is None
    bucket_writer.ingest("t", BATCH)
    assert ids(in_bucket(tmp_path)) == [0, 1, 2]


def test_a_request_nobody_can_tell_of_is_an_unknown_outcome(
        tmp_path, monkeypatch, bucket_writer):
    said, _ = sent(bucket_writer,
                   lambda patch: Put(patch, bucket_writer.bucket, True, blind=True),
                   monkeypatch)
    assert said is not None and said.unknown is True
    assert said.pending["kind"] == "index" and said.pending["accepted"] == 3
    assert bucket_writer.resolve("t", said.pending) is True
    assert ids(in_bucket(tmp_path)) == [0, 1, 2]
