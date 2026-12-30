"""`engine repair` and `engine verify` in a folder that lists a file late.

A folder that is shared into a virtual machine or mounted over a network can leave
out of a listing the name of a file that is there, and do so more than once in a row
(`test_chunk_listed_late.py`). A search asks the files themselves before it calls
the index damaged. `repair` is the command that acts on what a look finds, and it
went by the listing alone:

- a segment the folder did not list was given up: a commit record was written
  without it, and its events were gone from an index that had lost nothing;
- with the newest commit record not listed, the segments that record names looked
  like segments without a receipt, and `--unacknowledged drop` removed them;
- with no commit record listed, `--without-record` wrote a new one over an index
  that had its record;
- with the proof of a cancellation not listed, `--without-record` took the
  cancelled batch in.

Now `repair` asks for each of these files by its name, looks again for as long as
a writer looks for its reservation, and then stops and changes nothing. Where no
name can be asked for (no record is listed, and this process has read none), it
lists again for that long before it believes the listing.

`verify` counted an index without a published segment whose receipt was not listed,
and said ok. It now looks again, and says that the segment is not verified. With the
newest commit record not listed and the one before it still stored, it counted the
index as it was before a merge, without the events of the segments the merge had
taken in, and said ok. It now looks again, and says that the index is not verified;
`repair` says the same and changes nothing.
"""

import os
import time

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.chunk import maintain, store
from trailgrep.engine.chunk.commit import number_of
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.chunk.receipt import VOID
from trailgrep.engine.chunk.segment import SUFFIX

#: Longer than any test here may take: a look that waited this long would show.
LONG_WAIT = 30.0
#: What a call that does not wait stays well under.
NO_WAIT = 5.0
#: A wait that is short enough to be sat out by a test.
SHORT_WAIT = 0.05


def opened(root):
    """Another process on the folder of the test."""
    return ChunkEngine(str(root / "chunks"), scan_workers=0)


def event(number):
    return {"_time": "2026-12-20T10:00:00Z", "_type": "custom:json",
            "_id": str(number), "n": number}


def ids(engine):
    found = engine.search(["t"], {"size": 100, "track_total_hits": True,
                                  "query": {"match_all": {}}})
    assert found["hits"]["total"]["value"] == len(found["hits"]["hits"])
    assert not found.get("partial")
    return sorted(hit["_source"]["_id"] for hit in found["hits"]["hits"])


def named(engine, kind):
    """The names of the files of the index that are segments, commit records or
    receipts."""
    is_kind = {"segments": lambda name: name.endswith(SUFFIX),
               "records": lambda name: number_of(name) is not None,
               "receipts": lambda name: name.startswith("added.")}[kind]
    return sorted(name for name in os.listdir(engine._folder("t").path) if is_kind(name))


def stored(engine):
    """Every file of the index but its lock, with what it holds."""
    folder = engine._folder("t").path
    found = {}
    for name in os.listdir(folder):
        if name != "lock":
            with open(os.path.join(folder, name), "rb") as handle:
                found[name] = handle.read()
    return found


def late(monkeypatch, engine, looks, hidden):
    """Make the folder of the index list its names without `hidden` the first `looks`
    times it is listed, as a shared folder does for a moment; `looks` None: every
    time. Returns one item for each listing that was asked for."""
    folder = os.path.realpath(engine._folder("t").path)
    real = os.listdir
    asked = []

    def listed(path="."):
        names = real(path)
        if os.path.realpath(str(path)) != folder:
            return names
        asked.append(len(names))
        if looks is not None and len(asked) > looks:
            return names
        return [name for name in names if name not in hidden]

    monkeypatch.setattr(os, "listdir", listed)
    return asked


OPTIONS = [{}, {"unacknowledged": "adopt"}, {"unacknowledged": "drop"}, {"without_record": True}]
OPTION_IDS = ["plain", "adopt", "drop", "without-record"]


@pytest.fixture
def writer(tmp_path, monkeypatch):
    # No wait for a writer to finish: what protects a segment here is not its age.
    monkeypatch.setattr(store, "UNACKED_AFTER", 0.0)
    engine = opened(tmp_path)
    engine.create_index("t")
    return engine


# ----------------------------------------------------------- a segment that is not listed


@pytest.mark.parametrize("looks", [1, 2, 5])
def test_a_segment_the_folder_lists_late_is_not_given_up(tmp_path, monkeypatch, writer, looks):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT)
    writer.ingest("t", [event(1)])
    writer.ingest("t", [event(2)])
    before = stored(writer)
    repairer = opened(tmp_path)
    asked = late(monkeypatch, repairer, looks, named(writer, "segments")[:1])
    started = time.monotonic()
    done = repairer.repair("t")
    assert time.monotonic() - started < NO_WAIT and len(asked) > looks
    assert done["lost_segments"] == [] and not done["record_rewritten"]
    monkeypatch.undo()
    assert stored(writer) == before and ids(opened(tmp_path)) == ["1", "2"]


@pytest.mark.parametrize("options", OPTIONS, ids=OPTION_IDS)
def test_a_segment_the_folder_never_lists_stops_the_repair(tmp_path, monkeypatch, writer,
                                                           options):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", SHORT_WAIT)
    writer.ingest("t", [event(1)])
    writer.ingest("t", [event(2)])
    before = stored(writer)
    hidden = named(writer, "segments")[:1]
    repairer = opened(tmp_path)
    late(monkeypatch, repairer, None, hidden)
    with pytest.raises(EngineError, match="does not list") as stopped:
        repairer.repair("t", **options)
    assert hidden[0] in str(stopped.value)
    monkeypatch.undo()
    assert stored(writer) == before, "nothing was written, removed or changed"
    assert ids(opened(tmp_path)) == ["1", "2"]
    # In a folder that lists what it holds, the same command finds nothing to do.
    assert opened(tmp_path).repair("t", **options)["lost_segments"] == []
    assert ids(opened(tmp_path)) == ["1", "2"]


def test_a_segment_only_its_receipt_names_is_asked_for_as_well(tmp_path, monkeypatch, writer):
    monkeypatch.setattr(store, "SEAL_SECONDS", 60)      # no commit record names it yet
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", SHORT_WAIT)
    writer.ingest("t", [event(1)])
    assert len(named(writer, "receipts")) == 1
    before = stored(writer)
    repairer = opened(tmp_path)
    late(monkeypatch, repairer, None, named(writer, "segments"))
    with pytest.raises(EngineError, match="does not list"):
        repairer.repair("t")
    monkeypatch.undo()
    assert stored(writer) == before and ids(opened(tmp_path)) == ["1"]


def test_a_segment_that_is_gone_is_given_up_without_a_wait(tmp_path, monkeypatch, writer):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT)
    writer.ingest("t", [event(1)])
    writer.ingest("t", [event(2)])
    first = named(writer, "segments")[0]
    os.unlink(os.path.join(writer._folder("t").path, first))
    started = time.monotonic()
    done = opened(tmp_path).repair("t")
    assert time.monotonic() - started < NO_WAIT
    assert done["lost_segments"] == [first[:-len(SUFFIX)]] and done["record_rewritten"]
    assert len(ids(opened(tmp_path))) == 1


def test_one_segment_gone_beside_one_listed_late_gives_up_only_the_one(tmp_path, monkeypatch,
                                                                     writer):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT)
    writer.ingest("t", [event(1)])
    writer.ingest("t", [event(2)])
    first, second = named(writer, "segments")
    os.unlink(os.path.join(writer._folder("t").path, first))
    repairer = opened(tmp_path)
    late(monkeypatch, repairer, 4, [second])
    done = repairer.repair("t")
    assert done["lost_segments"] == [first[:-len(SUFFIX)]]
    monkeypatch.undo()
    assert named(writer, "segments") == [second] and len(ids(opened(tmp_path))) == 1


# ------------------------------------------------------------ a receipt that is not listed


@pytest.mark.parametrize("action", ["adopt", "drop"])
def test_a_published_segment_whose_receipt_is_not_listed_is_left_alone(tmp_path, monkeypatch,
                                                                     writer, action):
    monkeypatch.setattr(store, "SEAL_SECONDS", 60)      # published by its receipt alone
    writer.ingest("t", [event(1)])
    writer.ingest("t", [event(2)])
    before = stored(writer)
    repairer = opened(tmp_path)
    late(monkeypatch, repairer, None, named(writer, "receipts")[:1])
    done = repairer.repair("t", unacknowledged=action)
    assert done["unacknowledged"] == [] and done["unacknowledged_action"] is None
    assert done["lost_segments"] == [] and not done["record_rewritten"]
    monkeypatch.undo()
    assert stored(writer) == before and ids(opened(tmp_path)) == ["1", "2"]


def cancelled(writer):
    """Ingest event 2 twice: the first publication is cancelled, which leaves its
    segment and a void receipt, and the caller sends it again. Returns the name of
    the void receipt."""
    def refused(pending, accepted, rejected):
        raise RuntimeError("the checkpoint store does not answer")

    with pytest.raises(RuntimeError):
        with writer.checkpoint_publication(refused):
            writer.ingest("t", [event(2)])
    folder = writer._folder("t").path
    (void,) = [name for name in named(writer, "receipts")
               if os.path.getsize(os.path.join(folder, name)) == len(VOID)]
    writer.ingest("t", [event(2)])
    return void


def lose_the_record(engine):
    for name in named(engine, "records"):
        os.unlink(os.path.join(engine._folder("t").path, name))


def test_a_cancellation_that_is_not_listed_is_asked_for_before_its_batch_is_taken_in(
        tmp_path, monkeypatch, writer):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", SHORT_WAIT)
    writer.ingest("t", [event(1)])
    void = cancelled(writer)
    assert ids(opened(tmp_path)) == ["1", "2"]
    lose_the_record(writer)
    before = stored(writer)
    repairer = opened(tmp_path)
    late(monkeypatch, repairer, None, [void])
    with pytest.raises(EngineError, match="does not list") as stopped:
        repairer.repair("t", without_record=True)
    assert void in str(stopped.value)
    monkeypatch.undo()
    assert stored(writer) == before

    # Listed late and then listed: the cancelled batch stays out. The record is
    # gone, so the folder is listed again for the whole of the short wait.
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", SHORT_WAIT)
    repairer = opened(tmp_path)
    asked = late(monkeypatch, repairer, 2, [void])
    assert repairer.repair("t", without_record=True)["record_rewritten"]
    assert len(asked) > 2
    monkeypatch.undo()
    assert ids(opened(tmp_path)) == ["1", "2"]


# ------------------------------------------------------- a commit record that is not listed


def sealed_beside_the_record_before(writer):
    """Two segments that a commit record names, with the record before it still
    stored, as it is for a moment after every commit. Returns the newest record."""
    folder = writer._folder("t")
    (older,) = named(writer, "records")
    with open(os.path.join(folder.path, older), "rb") as handle:
        kept = handle.read()
    writer.ingest("t", [event(1)])
    writer.ingest("t", [event(2)])
    with folder.locked():
        folder.seal(force=True)
    (newest,) = named(writer, "records")
    assert newest != older and named(writer, "receipts") == []
    with open(os.path.join(folder.path, older), "wb") as out:
        out.write(kept)
    return newest


@pytest.mark.parametrize("action", [None, "adopt", "drop"])
def test_segments_of_a_record_that_is_not_listed_are_not_removed(tmp_path, monkeypatch, writer,
                                                                action):
    monkeypatch.setattr(store, "SEAL_SECONDS", 60)
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", SHORT_WAIT)
    newest = sealed_beside_the_record_before(writer)
    before = stored(writer)
    repairer = opened(tmp_path)
    late(monkeypatch, repairer, None, [newest])
    with pytest.raises(EngineError, match="does not list") as stopped:
        repairer.repair("t", unacknowledged=action)
    assert newest in str(stopped.value)
    monkeypatch.undo()
    assert stored(writer) == before and ids(opened(tmp_path)) == ["1", "2"]


def test_a_record_the_folder_lists_late_is_waited_for(tmp_path, monkeypatch, writer):
    monkeypatch.setattr(store, "SEAL_SECONDS", 60)
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT)
    newest = sealed_beside_the_record_before(writer)
    before = stored(writer)
    repairer = opened(tmp_path)
    asked = late(monkeypatch, repairer, 12, [newest])
    started = time.monotonic()
    done = repairer.repair("t", unacknowledged="drop")
    assert time.monotonic() - started < NO_WAIT and len(asked) > 12
    assert done["unacknowledged"] == [] and done["lost_segments"] == []
    monkeypatch.undo()
    assert dict(stored(writer), **before) == stored(writer), "nothing of before was removed"
    assert ids(opened(tmp_path)) == ["1", "2"]


@pytest.mark.parametrize("looks", [2, 5])
def test_no_record_listed_to_a_process_that_has_read_none_is_listed_again(
        tmp_path, monkeypatch, writer, looks):
    monkeypatch.setattr(store, "SEAL_SECONDS", 60)      # receipts that a new record takes
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT)
    writer.ingest("t", [event(1)])
    before = stored(writer)
    for options in ({}, {"without_record": True}):
        repairer = opened(tmp_path)                 # it has never read the record
        asked = late(monkeypatch, repairer, looks, named(writer, "records"))
        started = time.monotonic()
        done = repairer.repair("t", **options)
        assert time.monotonic() - started < NO_WAIT and len(asked) > looks
        assert done["lost_segments"] == [] and not done["record_rewritten"]
        monkeypatch.undo()
        monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT)
        assert stored(writer) == before


def test_no_record_listed_to_a_process_that_has_read_it_stops_the_repair(tmp_path, monkeypatch,
                                                                       writer):
    monkeypatch.setattr(store, "SEAL_SECONDS", 60)
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", SHORT_WAIT)
    writer.ingest("t", [event(1)])
    before = stored(writer)
    repairer = opened(tmp_path)
    assert ids(repairer) == ["1"]                   # it has read the record
    late(monkeypatch, repairer, None, named(writer, "records"))
    with pytest.raises(EngineError, match="does not list"):
        repairer.repair("t", without_record=True)
    monkeypatch.undo()
    assert stored(writer) == before and ids(opened(tmp_path)) == ["1"]


def test_a_record_that_is_gone_is_still_said_to_be_gone(tmp_path, monkeypatch, writer):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", SHORT_WAIT)
    writer.ingest("t", [event(1)])
    lose_the_record(writer)
    for repairer in (writer, opened(tmp_path)):     # one that has read it, one that has not
        with pytest.raises(EngineError, match="--without-record") as stopped:
            repairer.repair("t")
        assert stopped.value.status == 409
    assert opened(tmp_path).repair("t", without_record=True)["record_rewritten"]
    assert ids(opened(tmp_path)) == ["1"]


# --------------------------------------------------------------------------------- verify


def unasked(monkeypatch):
    """Take away the question a look asks by itself. A look asks for the receipt of a
    segment by its name when the folder lists none, and counts the segment
    (`IndexFolder._asked`), so a listing that leaves a receipt out no longer gives a
    look without a published segment. `verify` still looks for one, for the receipt
    that is published between that question and its own; here the look it must not
    pass is made by leaving the first question out."""
    monkeypatch.setattr(store.IndexFolder, "_asked", lambda self, found, receipts: None)


def test_verify_waits_for_a_receipt_the_folder_lists_late(tmp_path, monkeypatch, writer):
    monkeypatch.setattr(store, "SEAL_SECONDS", 60)
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT)
    writer.ingest("t", [event(1)])
    writer.ingest("t", [event(2)])
    checker = opened(tmp_path)
    unasked(monkeypatch)
    asked = late(monkeypatch, checker, 3, named(writer, "receipts")[:1])
    started = time.monotonic()
    verified = checker.verify_index("t", deep=True)
    assert time.monotonic() - started < NO_WAIT and len(asked) > 3
    assert (verified["events"], verified["segments"], verified["unresolved"]) == (2, 2, 0)


def test_verify_does_not_pass_an_index_it_counted_without_a_published_segment(
        tmp_path, monkeypatch, writer):
    monkeypatch.setattr(store, "SEAL_SECONDS", 60)
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", SHORT_WAIT)
    writer.ingest("t", [event(1)])
    writer.ingest("t", [event(2)])
    checker = opened(tmp_path)
    unasked(monkeypatch)
    late(monkeypatch, checker, None, named(writer, "receipts")[:1])
    verified = checker.verify_index("t")
    assert verified["events"] == 1, "the look is without the segment"
    assert verified["unresolved"] == 1, "and the verification says so"
    monkeypatch.undo()
    verified = opened(tmp_path).verify_index("t")
    assert (verified["events"], verified["unresolved"]) == (2, 0)


def merged_beside_the_record_before(writer):
    """Three events: the first in a segment the commit record names, the other two in
    one segment, which a merge wrote of two segments that no record had named yet.
    The record from before the merge is still stored, as it is for a moment after
    every commit. Returns the newest record."""
    folder = writer._folder("t")
    writer.ingest("t", [event(1)])
    with folder.locked():
        folder.seal(force=True)
    (older,) = named(writer, "records")
    with open(os.path.join(folder.path, older), "rb") as handle:
        kept = handle.read()
    writer.ingest("t", [event(2)])
    writer.ingest("t", [event(3)])
    with folder.locked():
        fresh = folder.survey().unsealed()
        assert len(fresh) == 2
        maintain._merge(folder, fresh)
    (newest,) = named(writer, "records")
    assert newest != older and named(writer, "receipts") == []
    assert len(named(writer, "segments")) == 2 and ids(writer) == ["1", "2", "3"]
    with open(os.path.join(folder.path, older), "wb") as out:
        out.write(kept)
    return newest


def test_verify_waits_for_a_commit_record_the_folder_lists_late(tmp_path, monkeypatch, writer):
    monkeypatch.setattr(store, "SEAL_SECONDS", 60)
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT)
    newest = merged_beside_the_record_before(writer)
    checker = opened(tmp_path)
    asked = late(monkeypatch, checker, 3, [newest])
    started = time.monotonic()
    verified = checker.verify_index("t", deep=True)
    assert time.monotonic() - started < NO_WAIT and len(asked) > 3
    assert (verified["events"], verified["segments"], verified["unresolved"]) == (3, 2, 0)


def test_verify_does_not_pass_an_index_it_read_by_a_record_that_is_not_the_newest(
        tmp_path, monkeypatch, writer):
    monkeypatch.setattr(store, "SEAL_SECONDS", 60)
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", SHORT_WAIT)
    newest = merged_beside_the_record_before(writer)
    before = stored(writer)
    checker = opened(tmp_path)
    late(monkeypatch, checker, None, [newest])
    # A look asks for the record after the one it went by, by its name. It is stored
    # and the folder does not list it: the look is not by the newest record, and no
    # call answers by it. Verify and repair say which record, and change nothing.
    with pytest.raises(EngineError, match="does not list") as refused:
        checker.verify_index("t")
    assert newest in str(refused.value)
    for options in OPTIONS:
        with pytest.raises(EngineError, match="does not list") as stopped:
            checker.repair("t", **options)
        assert newest in str(stopped.value)
    monkeypatch.undo()
    assert stored(writer) == before
    verified = opened(tmp_path).verify_index("t")
    assert (verified["events"], verified["unresolved"]) == (3, 0)
    assert "undecided" not in verified


def test_verify_stops_at_a_segment_the_folder_never_lists(tmp_path, monkeypatch, writer):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", SHORT_WAIT)
    writer.ingest("t", [event(1)])
    checker = opened(tmp_path)
    late(monkeypatch, checker, None, named(writer, "segments"))
    with pytest.raises(EngineError, match="does not list"):
        checker.verify_index("t", deep=True)


def test_an_index_whose_settings_are_listed_late_is_not_one_without_settings(
        tmp_path, monkeypatch, writer):
    writer.ingest("t", [event(1)])
    checker = opened(tmp_path)
    late(monkeypatch, checker, None, ["index.json"])
    assert checker.unlisted_indexes() == []
    monkeypatch.undo()
    os.unlink(os.path.join(writer._folder("t").path, "index.json"))
    assert opened(tmp_path).unlisted_indexes() == ["t"]


# ------------------------------------------------------------------------------- a bucket


def test_a_segment_a_bucket_does_not_list_is_asked_for_by_its_name(tmp_path, monkeypatch):
    def at(number):
        return ChunkEngine(str(tmp_path / "chunks"), as_bucket=True, scan_workers=0,
                           lease_settle=0, list_seconds=0,
                           cache_dir=str(tmp_path / ("cache-%d" % number)))

    writer = at(1)
    writer.create_index("t")
    writer.ingest("t", [event(1)])
    writer.ingest("t", [event(2)])
    objects = sorted(str(path.relative_to(tmp_path)) for path in (tmp_path / "chunks").rglob("*")
                     if path.is_file() and "lease" not in path.name)
    repairer = at(2)
    real = repairer.bucket.list
    hidden = [name for name in objects if name.endswith(SUFFIX)][0].rsplit("/", 1)[-1]

    def listed(prefix, *more):
        return [info for info in real(prefix, *more) if not info.key.endswith(hidden)]

    monkeypatch.setattr(repairer.bucket, "list", listed)
    with pytest.raises(EngineError, match="does not name") as stopped:
        repairer.repair("t")
    assert hidden in str(stopped.value)
    monkeypatch.undo()
    assert sorted(str(path.relative_to(tmp_path)) for path in (tmp_path / "chunks").rglob("*")
                  if path.is_file() and "lease" not in path.name) == objects
    assert ids(at(3)) == ["1", "2"]
    assert at(4).repair("t")["lost_segments"] == []
