"""A look that is shown only the commit record before the newest does not go by it.

A commit writes the next commit record, then removes the record before it, then what
it replaced. The removal of the old record can fail (it is passed over: the next commit
or sweep removes it), and the writer can be stopped between the two writes. Both
records are stored then. An engine whose listing leaves the newer one out went by the
older one, and nothing in that look was odd: by the older record the segment of a merge
is a rewrite nobody committed, what it replaced is gone together with its receipts,
nothing is lost and nothing is without a receipt. A search answered "0 events, exactly"
for an index that held every event, and `verify` counted none and reported nothing.

What holds: no look goes by a commit record without having asked for the next number by
its name. When that one is stored the look is taken again, for as long as a writer
looks for its reservation, and then the call fails and names the record. And an engine
that stays does not go back below a record it has read.
"""

import errno
import os

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.chunk import store
from trailgrep.engine.chunk.commit import name_of, parts_of
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.chunk.segment import SUFFIX

PLACES = pytest.mark.parametrize("bucket", [False, True], ids=["folder", "bucket"])
BATCHES = 4
EVERY = sorted("%d" % number for number in range(3 * BATCHES))


def open_engine(root, bucket, cache):
    """An engine over the one data folder, as another machine opens it."""
    return ChunkEngine(str(root / "data"), scan_workers=0, as_bucket=bucket,
                       cache_dir=str(root / cache), lease_settle=0, grace_seconds=0)


def event(number):
    return {"_time": "2026-12-20T10:00:00Z", "_type": "custom:json",
            "_id": str(number), "n": number}


def search(reader):
    return reader.search(["t"], {"size": 100, "track_total_hits": True,
                                 "query": {"match_all": {}}})


def ids_of(found):
    return sorted(hit["_source"]["_id"] for hit in found["hits"]["hits"])


def stored(root, ending="", start=""):
    return sorted(path.name for path in (root / "data").rglob("*")
                  if path.is_file() and path.name.endswith(ending)
                  and path.name.startswith(start) and not path.name.endswith(".tmp"))


def one_removal_of_a_record_fails(monkeypatch, writer):
    """The next removal of a commit record fails with an I/O error, once: `os.unlink`
    in a folder, the delete request in a bucket. Returns the list its name goes to."""
    failed = []

    def refuse(name):
        if name.startswith("commit.") and not name.endswith(".tmp") and not failed:
            failed.append(name)
            raise OSError(errno.EIO, "Input/output error", name)

    if writer.bucket is not None:
        real_delete = writer.bucket.store.delete

        def delete(key):
            refuse(key.rsplit("/", 1)[-1])
            return real_delete(key)

        monkeypatch.setattr(writer.bucket.store, "delete", delete)
        return failed
    real_unlink = os.unlink

    def unlink(path, **options):
        refuse(os.path.basename(os.fspath(path)))
        return real_unlink(path, **options)

    monkeypatch.setattr(os, "unlink", unlink)
    return failed


def merged(root, monkeypatch, bucket, fail=True):
    """Twelve events in four batches, each answered as stored, then one merge that
    answers. With `fail`, the removal of the commit record before the merge's fails
    once. Returns the names of the commit records that are stored, oldest first."""
    monkeypatch.setattr(store, "SEAL_SECONDS", 86400.0)
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", 0.05)
    writer = open_engine(root, bucket, "writer")
    writer.create_index("t")
    for batch in range(BATCHES):
        events = [event(3 * batch + number) for number in range(3)]
        assert writer.ingest("t", events) == {"ingested": 3, "rejected": 0}
    with monkeypatch.context() as patch:
        failed = one_removal_of_a_record_fails(patch, writer) if fail else None
        assert writer.compact("t") == 1
    records = stored(root, start="commit.")
    if fail:
        assert len(failed) == 1 and len(records) == 2 and records[0] == failed[0]
    else:
        assert len(records) == 1
    assert len(stored(root, SUFFIX)) == 1, "the merged segments are removed"
    found = search(open_engine(root, bucket, "check"))
    assert ids_of(found) == EVERY and not found.get("partial")
    assert found["hits"]["total"] == {"value": 12, "relation": "eq"}
    return records


def leave_out(monkeypatch, reader, *hidden, **options):
    """The listings of this one engine leave the names `hidden` out, the first `times`
    of them when that is given. Returns one item for each listing that did."""
    asked = []
    times = options.get("times")
    if reader.bucket is not None:
        real = reader.bucket.list

        def objects(prefix, delimiter=None):
            found = real(prefix, delimiter)
            if times is not None and len(asked) >= times:
                return found
            if any(info.key.rsplit("/", 1)[-1] in hidden for info in found):
                asked.append(prefix)
            return [info for info in found if info.key.rsplit("/", 1)[-1] not in hidden]

        monkeypatch.setattr(reader.bucket, "list", objects)
        return asked
    folder = reader._folder("t")
    real_names = folder._names

    def names():
        found = real_names()
        if times is not None and len(asked) >= times:
            return found
        if any(name in hidden for name in found):
            asked.append(1)
        return [name for name in found if name not in hidden]

    monkeypatch.setattr(folder, "_names", names)
    return asked


def outcome_of(call, whole):
    """"whole", "partial" or "refused: ...": anything else fails here."""
    try:
        found = call()
    except EngineError as err:
        return "refused: %s" % (err,)
    if found.get("partial"):
        assert found["hits"]["total"].get("relation") != "eq"
        return "partial"
    assert ids_of(found) == whole, (
        "a search whose listing lacks the newest commit record answers %d of %d events "
        "with the total %r and partial=%r"
        % (len(ids_of(found)), len(whole), found["hits"]["total"], found.get("partial")))
    return "whole"


# -- controls ----------------------------------------------------------------------


@PLACES
def test_both_records_stored_and_a_whole_listing_is_the_whole_index(
        tmp_path, monkeypatch, bucket):
    merged(tmp_path, monkeypatch, bucket)
    reader = open_engine(tmp_path, bucket, "reader")
    assert outcome_of(lambda: search(reader), EVERY) == "whole"
    assert reader.verify_index("t", deep=True)["events"] == 12


@PLACES
def test_the_newest_record_left_out_with_no_older_one_stored_is_refused(
        tmp_path, monkeypatch, bucket):
    records = merged(tmp_path, monkeypatch, bucket, fail=False)
    reader = open_engine(tmp_path, bucket, "reader")
    asked = leave_out(monkeypatch, reader, records[-1])
    assert outcome_of(lambda: search(reader), EVERY).startswith("refused")
    assert asked


# -- the record before the newest ---------------------------------------------------


@PLACES
def test_a_search_shown_only_the_record_before_the_newest_names_the_newest(
        tmp_path, monkeypatch, bucket):
    records = merged(tmp_path, monkeypatch, bucket)
    reader = open_engine(tmp_path, bucket, "reader")
    asked = leave_out(monkeypatch, reader, records[-1])
    outcome = outcome_of(lambda: search(reader), EVERY)
    assert outcome.startswith("refused") and records[-1] in outcome, outcome
    assert "does not" in outcome and "damaged" not in outcome
    assert len(asked) >= 2, "it was looked at again before it was given up"


@PLACES
def test_a_listing_that_shows_the_newest_record_on_the_second_look_is_the_whole_index(
        tmp_path, monkeypatch, bucket):
    """A commit that was made while the index was looked at, or a name that is listed
    a moment late: the look is taken again, and nothing is refused."""
    records = merged(tmp_path, monkeypatch, bucket)
    reader = open_engine(tmp_path, bucket, "reader")
    asked = leave_out(monkeypatch, reader, records[-1], times=1)
    assert outcome_of(lambda: search(reader), EVERY) == "whole"
    assert len(asked) == 1


@PLACES
def test_a_reader_that_has_read_the_newest_record_does_not_go_back_to_the_one_before(
        tmp_path, monkeypatch, bucket):
    records = merged(tmp_path, monkeypatch, bucket)
    reader = open_engine(tmp_path, bucket, "reader")
    assert outcome_of(lambda: search(reader), EVERY) == "whole"
    asked = leave_out(monkeypatch, reader, records[-1])
    reader._folder("t").refresh()
    outcome = outcome_of(lambda: search(reader), EVERY)
    assert asked and outcome.startswith("refused") and records[-1] in outcome


@PLACES
def test_verify_shown_only_the_record_before_the_newest_does_not_pass(
        tmp_path, monkeypatch, bucket):
    records = merged(tmp_path, monkeypatch, bucket)
    reader = open_engine(tmp_path, bucket, "reader")
    asked = leave_out(monkeypatch, reader, records[-1])
    with pytest.raises(EngineError) as failure:
        reader.verify_index("t", deep=True)
    assert asked and records[-1] in str(failure.value)


@PLACES
@pytest.mark.parametrize("what", ["merge", "delete", "repair", "sweep", "count"])
def test_nothing_is_done_by_the_record_before_the_newest(tmp_path, monkeypatch, bucket, what):
    """Every caller of a look: none acts on, or answers from, the older record. A
    deletion that found nothing to delete by it would have answered that it was done."""
    records = merged(tmp_path, monkeypatch, bucket)
    before = stored(tmp_path)
    actor = open_engine(tmp_path, bucket, "actor")
    asked = leave_out(monkeypatch, actor, records[-1])
    folder = actor._folder("t")

    def sweep():
        with folder.locked():
            folder.sweep()

    call = {"merge": lambda: actor.compact("t"),
            "delete": lambda: actor.delete_matching("t", '_id:"1"'),
            "repair": lambda: actor.repair("t"),
            "sweep": sweep,
            "count": lambda: actor.describe("t")}[what]
    with pytest.raises(EngineError) as failure:
        call()
    assert asked and records[-1] in str(failure.value), str(failure.value)
    kept = [name for name in stored(tmp_path) if not name.startswith("rewrite.lease.")
            and name != "lock"]
    assert kept == [name for name in before if not name.startswith("rewrite.lease.")
                    and name != "lock"]
    found = search(open_engine(tmp_path, bucket, "after"))
    assert ids_of(found) == EVERY and not found.get("partial")


@PLACES
def test_the_next_commit_removes_the_record_that_was_left(tmp_path, monkeypatch, bucket):
    """It lasts until the next commit: after it one record is stored, and the reader
    whose listing left out the old newest is shown the new one."""
    records = merged(tmp_path, monkeypatch, bucket)
    writer = open_engine(tmp_path, bucket, "second")
    assert writer.ingest("t", [event(100)]) == {"ingested": 1, "rejected": 0}
    with writer._folder("t").locked():
        assert writer._folder("t").seal(force=True)
    assert len(stored(tmp_path, start="commit.")) == 1
    reader = open_engine(tmp_path, bucket, "reader")
    leave_out(monkeypatch, reader, records[-1])
    assert outcome_of(lambda: search(reader), sorted(EVERY + ["100"])) == "whole"


# -- what it costs -------------------------------------------------------------------


def test_a_look_at_a_bucket_asks_for_two_keys_side_by_side(tmp_path, monkeypatch):
    """The record after the one the look went by, and that record: two requests by
    key for a look, whatever number of segments the index has."""
    merged(tmp_path, monkeypatch, True, fail=False)
    reader = open_engine(tmp_path, True, "reader")
    search(reader)
    keys = []
    real = reader.bucket.exists
    monkeypatch.setattr(reader.bucket, "exists",
                        lambda key: keys.append(key.rsplit("/", 1)[-1]) or real(key))
    assert outcome_of(lambda: search(reader), EVERY) == "whole"
    record, = stored(tmp_path, start="commit.")
    number, tag = parts_of(record)
    assert sorted(keys) == sorted([record, name_of(number + 1, tag)])


# -- a reader does not go back --------------------------------------------------------


@PLACES
def test_a_reader_is_not_taken_back_by_a_gap_in_the_records(tmp_path, monkeypatch, bucket):
    """Three faults: the old record was left, a later commit did not remove it because
    its own listing left it out, and the reader's listing leaves out the newest. The
    record after the one the reader is shown is not stored then. The reader has read
    a newer one, asks for it and those after it by name, and is not taken back."""
    records = merged(tmp_path, monkeypatch, bucket)
    reader = open_engine(tmp_path, bucket, "reader")
    assert outcome_of(lambda: search(reader), EVERY) == "whole"
    writer = open_engine(tmp_path, bucket, "second")
    with monkeypatch.context() as patch:
        leave_out(patch, writer, records[0])
        assert writer.ingest("t", [event(100)]) == {"ingested": 1, "rejected": 0}
        with writer._folder("t").locked():
            assert writer._folder("t").seal(force=True)
    left = stored(tmp_path, start="commit.")
    assert len(left) == 2 and left[0] == records[0] and left[1] != records[1], left
    asked = leave_out(monkeypatch, reader, left[1])
    reader._folder("t").refresh()
    outcome = outcome_of(lambda: search(reader), sorted(EVERY + ["100"]))
    assert asked and outcome.startswith("refused") and left[1] in outcome, outcome


@PLACES
def test_a_reader_goes_on_with_an_index_that_was_put_back_from_a_copy(
        tmp_path, monkeypatch, bucket):
    """A lower record number is not always a listing that is behind: an index that is
    put back from a copy has the records of the copy. The records the reader has read
    are not stored then, and it reads the index as it is."""
    import shutil
    monkeypatch.setattr(store, "SEAL_SECONDS", 86400.0)
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", 0.05)
    writer = open_engine(tmp_path, bucket, "writer")
    writer.create_index("t")
    assert writer.ingest("t", [event(0), event(1)]) == {"ingested": 2, "rejected": 0}
    with writer._folder("t").locked():
        assert writer._folder("t").seal(force=True)
    index = tmp_path / "data" / "trailgrep-t"
    shutil.copytree(str(index), str(tmp_path / "copy"))
    for number in (2, 3):
        assert writer.ingest("t", [event(number)]) == {"ingested": 1, "rejected": 0}
        with writer._folder("t").locked():
            assert writer._folder("t").seal(force=True)
    reader = open_engine(tmp_path, bucket, "reader")
    assert ids_of(search(reader)) == ["0", "1", "2", "3"]
    shutil.rmtree(str(index))
    shutil.copytree(str(tmp_path / "copy"), str(index))
    reader._folder("t").refresh()
    found = search(reader)
    assert ids_of(found) == ["0", "1"] and not found.get("partial")
    assert ids_of(search(reader)) == ["0", "1"]


# -- the same after a kill, with no removal that failed --------------------------------


class Killed(BaseException):
    """The process was killed."""


def killed_before_the_old_record_is_removed(root, monkeypatch):
    """A folder. One batch, answered as stored and part of the index by its receipt.
    Then the commit that names its segment in a record is killed after it wrote the
    record and removed the receipt, before it removes the record before. Returns
    `(the newest record, the segment)`."""
    monkeypatch.setattr(store, "SEAL_SECONDS", 86400.0)
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", 0.05)
    writer = open_engine(root, False, "writer")
    writer.create_index("t")
    assert writer.ingest("t", [event(number) for number in range(3)]) == {
        "ingested": 3, "rejected": 0}
    real_unlink = os.unlink

    def unlink(path, **options):
        if os.path.basename(os.fspath(path)).startswith("commit.") \
                and not os.fspath(path).endswith(".tmp"):
            raise Killed()
        return real_unlink(path, **options)

    with monkeypatch.context() as patch:
        patch.setattr(os, "unlink", unlink)
        with pytest.raises(Killed):
            writer.compact("t")
    records = stored(root, start="commit.")
    segment, = stored(root, SUFFIX)
    assert len(records) == 2 and stored(root, start="added.") == []
    found = search(open_engine(root, False, "check"))
    assert ids_of(found) == ["0", "1", "2"] and not found.get("partial")
    return records[-1], segment


@pytest.mark.parametrize("both", [False, True], ids=["the record", "the record and the segment"])
def test_after_a_kill_between_a_record_and_the_removal_of_the_one_before_it(
        tmp_path, monkeypatch, both):
    """No removal fails: a writer is killed between the two writes of a commit. A
    search whose listing leaves out the new record, alone or with the segment it
    names, does not answer without the three events and call that exact."""
    newest, segment = killed_before_the_old_record_is_removed(tmp_path, monkeypatch)
    reader = open_engine(tmp_path, False, "reader")
    asked = leave_out(monkeypatch, reader, *([newest, segment] if both else [newest]))
    outcome = outcome_of(lambda: search(reader), ["0", "1", "2"])
    assert asked and outcome.startswith("refused") and newest in outcome, outcome
