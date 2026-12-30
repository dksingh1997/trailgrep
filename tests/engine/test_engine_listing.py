"""A listing is not the truth: what the chunk engine concludes from the names a folder
or a bucket lists, and from the sizes a listing gives.

A listing is what a store said at one moment about what it holds, and a store may say
it loosely. A folder that is shared into a virtual machine or mounted over a network
can list a file late, list a name twice while the folder changes, leave out a file
that is there, and give the size a file had before its last write. A bucket can list
an object late, and as it was a moment before.

The engine took one listing at its word:

- The look of a merge or a deletion that did not show the segment it had just written
  gave a commit record without that segment and without what it replaced. Every event
  of the merge was gone, and the call had answered.
- A segment that was listed twice was read twice: 15 events counted for 12, and the
  count called exact.
- A receipt whose size was given as it had been a moment before, or that the listing
  left out, kept its segment out of the look. Acknowledged events were missing from an
  answer that was called exact, a deletion passed them over, and a sweep removed the
  segment as one that nobody had published.
- A sweep whose listing left out the newest commit record removed the segment that
  record names, as a rewrite nobody had committed.
- A merge that read its segments from a listing of the index as it had been was
  committed beside the merge that had replaced the same segments already: every event
  was in the index twice.

Now a name that is listed twice is one file. What a writer wrote itself it knows
without a listing. A receipt is asked for by its name before a segment is taken to
have none, and one that reads as a reservation beside its segment is read itself. A
commit record is written only from a look that holds what its writer knows; the look
is taken again for a bounded time, and after that the rewrite fails and nothing is
changed. And a sweep removes nothing as abandoned while a newer record is stored.

Each test runs for an index in a folder and for one in a bucket, where that makes
sense. The bucket is the one the tests for several machines on one bucket use: a
folder opened as a bucket. Its listing is changed at `Bucket.list`, where the listing
of every store comes through; the folder's at `os.listdir`.
"""

import dataclasses
import os
import time

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.chunk import store
from trailgrep.engine.chunk.commit import number_of
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.chunk.segment import SUFFIX
from trailgrep.query import execute, parse


#: What the name of a receipt begins with.
RECEIPT = "added."
#: Longer than any test here may take: a look that waited this long would show.
LONG_WAIT = 30.0
#: What a call that does not wait stays well under.
NO_WAIT = 10.0
#: The receipts stand: no commit record names a segment of new events by itself.
NEVER_SEALED = 86400.0


@pytest.fixture(params=["folder", "bucket"])
def kind(request):
    return request.param


def open_at(root, kind, cache, **options):
    """An engine on the index store under `root`, as another process (a folder) or
    another machine (a bucket, with a cache of its own) would open it."""
    if kind == "folder":
        return ChunkEngine(str(root / "data"), scan_workers=0, **options)
    return ChunkEngine(str(root / "data"), scan_workers=0, as_bucket=True,
                       cache_dir=str(root / cache), lease_settle=0, **options)


def event(number):
    return {"_time": "2026-12-20T10:00:00Z", "_type": "custom:json",
            "_id": "e%d" % number, "n": number}


def fill(writer, calls, start=0, per=3):
    """Store `calls` batches of `per` events, numbered from `start`, each of them
    acknowledged. Returns the number after the last."""
    for call in range(calls):
        first = start + call * per
        assert writer.ingest("t", [event(first + number) for number in range(per)]) == {
            "ingested": per, "rejected": 0}
    return start + calls * per


def ids(reader):
    """The numbers of the events a search returns, in order, each as often as it came
    back. The answer must not be a partial one."""
    found = reader.search(["t"], {"size": 5000, "track_total_hits": True,
                                  "query": {"match_all": {}}})
    assert not found.get("partial") and not found.get("unacknowledged")
    return sorted(int(hit["_source"]["_id"][1:]) for hit in found["hits"]["hits"])


def count(reader):
    """`(count, whether it is called exact)` for a count over the index."""
    result = execute(parse("_index=t | stats count() as n"), reader, None, None)
    return result.rows[0][0], bool(result.meta.get("exact")) and not result.meta.get("partial")


def files_of(chunk):
    """The folder the files of the index are in, whichever kind of store it is."""
    folder = chunk._folder("t")
    if chunk.bucket is None:
        return folder.path
    return os.path.join(chunk.bucket.folder, folder.group)


def names_of(chunk):
    return sorted(os.listdir(files_of(chunk)))


def segments_of(chunk):
    return [name for name in names_of(chunk) if name.endswith(SUFFIX)]


def receipts_of(chunk):
    return [name for name in names_of(chunk) if name.startswith(RECEIPT)]


def records_of(chunk):
    """The names of the commit records that are stored, the oldest first."""
    return [name for _, name in sorted((number_of(name), name) for name in names_of(chunk)
                                       if number_of(name) is not None)]


def lists(monkeypatch, chunk, change):
    """Pass every listing the engine `chunk` reads of its index through
    `change(names, number)`: the names as the store has them and the number of the
    listing, from 1. What it returns is what is listed, a name as often as it is
    returned, and a name that is not stored any more as it was when it was last seen.
    Returns the list every listing is counted in.

    For a folder that is `os.listdir`, which every engine of the process lists with;
    for a bucket, the listing of this engine alone."""
    asked = []
    if chunk.bucket is None:
        real, where = os.listdir, os.path.realpath(chunk._folder("t").path)

        def listing(path="."):
            names = real(path)
            if os.path.realpath(os.fspath(path)) != where:
                return names
            asked.append(len(names))
            return list(change(list(names), len(asked)))

        monkeypatch.setattr(os, "listdir", listing)
        return asked
    real, prefix = chunk.bucket.list, chunk._folder("t").prefix
    known = dict((info.key[len(prefix):], info) for info in real(prefix))

    def objects(asked_for, delimiter=None):
        found = real(asked_for, delimiter)
        if asked_for != prefix:
            return found
        known.update((info.key[len(prefix):], info) for info in found)
        asked.append(len(found))
        return [known[name] for name in change([info.key[len(prefix):] for info in found],
                                               len(asked))]

    monkeypatch.setattr(chunk.bucket, "list", objects)
    return asked


def new_segments(names, before):
    return [name for name in names if name.endswith(SUFFIX) and name not in before]


def new_records(names, before):
    return [name for name in names if number_of(name) is not None and name not in before]


def without_receipts(names, number):
    return [name for name in names if not name.startswith(RECEIPT)]


def whole(root, kind, events):
    """Another reader finds every event once, and says so exactly."""
    reader = open_at(root, kind, "reader")
    assert ids(reader) == list(range(events))
    assert count(reader) == (events, True)


# -- a name that is listed twice ---------------------------------------------------


def test_a_name_that_is_listed_twice_is_one_file(tmp_path, monkeypatch, kind):
    writer = open_at(tmp_path, kind, "writer")
    writer.create_index("t")
    fill(writer, 4)
    reader = open_at(tmp_path, kind, "reader")
    assert count(reader) == (12, True)
    asked = lists(monkeypatch, reader, lambda names, number: names + names)
    assert count(reader) == (12, True)
    assert ids(reader) == list(range(12))
    assert asked


def test_a_merge_under_a_listing_that_shows_names_twice_stores_every_event_once(
        tmp_path, monkeypatch, kind):
    writer = open_at(tmp_path, kind, "writer")
    writer.create_index("t")
    fill(writer, 4)
    lists(monkeypatch, writer, lambda names, number: names + names[:3])
    assert writer.compact("t") == 1
    monkeypatch.undo()
    whole(tmp_path, kind, 12)


def test_an_index_without_events_is_empty_under_any_listing(tmp_path, monkeypatch, kind):
    writer = open_at(tmp_path, kind, "writer")
    writer.create_index("t")
    lists(monkeypatch, writer, lambda names, number: names + names if number % 2 else names)
    assert ids(writer) == []
    assert writer.compact("t") == 0
    assert ids(writer) == []
    monkeypatch.undo()
    assert ids(open_at(tmp_path, kind, "reader")) == []


# -- a receipt that is given as it was before ----------------------------------------


def test_a_receipt_whose_size_is_given_as_it_was_before_is_read_itself(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "SEAL_SECONDS", NEVER_SEALED)
    writer = open_at(tmp_path, "folder", "writer")
    writer.create_index("t")
    fill(writer, 1)
    receipt, = receipts_of(writer)
    assert os.path.getsize(os.path.join(files_of(writer), receipt)) == 0
    reader = open_at(tmp_path, "folder", "reader")       # another machine on the folder
    real, asked = os.stat, []

    def earlier(path, *args, **kwargs):
        # What `stat` said while the receipt was still its writer's reservation.
        found = real(path, *args, **kwargs)
        if not isinstance(path, (str, os.PathLike)) \
                or os.path.basename(os.fspath(path)) != receipt:
            return found
        asked.append(path)
        return os.stat_result((found.st_mode, found.st_ino, found.st_dev, found.st_nlink,
                               found.st_uid, found.st_gid, len(store.PENDING),
                               found.st_atime, found.st_mtime, found.st_ctime))

    monkeypatch.setattr(os, "stat", earlier)
    assert count(reader) == (3, True)
    assert ids(reader) == [0, 1, 2]
    assert asked


def test_a_receipt_a_bucket_lists_as_it_was_before_is_asked_for(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "SEAL_SECONDS", NEVER_SEALED)
    writer = open_at(tmp_path, "bucket", "writer")
    writer.create_index("t")
    fill(writer, 1)
    reader = open_at(tmp_path, "bucket", "reader")       # another machine on the bucket
    real, lagged = reader.bucket.list, []

    def earlier(prefix, delimiter=None):
        # Every listing shows the receipt as its writer's reservation, which it was.
        found = []
        for info in real(prefix, delimiter):
            if info.key.rsplit("/", 1)[-1].startswith(RECEIPT):
                assert info.size == 0                # it is published
                lagged.append(info.key)
                info = dataclasses.replace(info, size=len(store.PENDING))
            found.append(info)
        return found

    monkeypatch.setattr(reader.bucket, "list", earlier)
    assert count(reader) == (3, True)
    assert ids(reader) == [0, 1, 2]
    assert lagged


def test_a_reservation_that_stands_keeps_its_segment_out_of_an_exact_answer(
        tmp_path, monkeypatch, kind):
    """One step earlier: the receipt is the reservation it reads as. The segment is
    in its place, and its events are not acknowledged yet."""
    writer = open_at(tmp_path, kind, "writer")
    reader = open_at(tmp_path, kind, "reader")
    writer.create_index("t")
    fill(writer, 1)
    folder = writer._folder("t")
    acknowledge, seen = folder._acknowledge, []

    def publish(*args, **kwargs):
        seen.append((count(reader), len(segments_of(writer))))
        return acknowledge(*args, **kwargs)

    monkeypatch.setattr(folder, "_acknowledge", publish)
    fill(writer, 1, start=3)
    assert seen == [((3, True), 2)]
    assert count(reader) == (6, True)


# -- a receipt that is not listed -------------------------------------------------------


def test_a_search_asks_for_a_receipt_its_listing_leaves_out(tmp_path, monkeypatch, kind):
    monkeypatch.setattr(store, "SEAL_SECONDS", NEVER_SEALED)
    writer = open_at(tmp_path, kind, "writer")
    writer.create_index("t")
    fill(writer, 1)
    assert len(receipts_of(writer)) == 1
    reader = open_at(tmp_path, kind, "reader")
    asked = lists(monkeypatch, reader, without_receipts)
    assert count(reader) == (3, True)
    assert ids(reader) == [0, 1, 2]
    assert asked


def test_a_deletion_reaches_a_segment_whose_receipt_is_not_listed(tmp_path, monkeypatch, kind):
    monkeypatch.setattr(store, "SEAL_SECONDS", NEVER_SEALED)
    writer = open_at(tmp_path, kind, "writer")
    writer.create_index("t")
    fill(writer, 1)
    other = open_at(tmp_path, kind, "other")
    lists(monkeypatch, other, without_receipts)
    assert isinstance(other.delete_matching("t", '_id:"e1"'), dict)
    monkeypatch.undo()
    reader = open_at(tmp_path, kind, "reader")
    assert ids(reader) == [0, 2]
    assert count(reader) == (2, True)


def test_an_ingest_whose_merge_does_not_list_the_receipts_leaves_the_index_whole(
        tmp_path, monkeypatch, kind):
    """The listing that leaves the receipts out is the first of the call, then the
    second, and so on to the last. A receipt that outlived its segment made every
    look after it call the index damaged."""
    step, hits = 1, 0
    while True:
        root = tmp_path / ("step%d" % step)
        writer = open_at(root, kind, "writer", grace_seconds=0)
        writer.create_index("t")
        stored = fill(writer, 7)                 # the eighth batch sets off a merge
        missed = []

        def unlisted(names, number):
            if number != step:
                return names
            missed.extend(name for name in names if name.startswith(RECEIPT))
            return without_receipts(names, number)

        with monkeypatch.context() as patch:
            asked = lists(patch, writer, unlisted)
            assert writer.ingest("t", [event(stored + number) for number in range(3)]) == {
                "ingested": 3, "rejected": 0}
        if len(asked) < step:
            break
        if missed:
            hits += 1
            whole(root, kind, 24)
        step += 1
    assert hits > 1


@pytest.mark.parametrize("by", ["sweep", "compact", "retention"])
def test_a_sweep_keeps_a_published_segment_whose_receipt_is_not_listed(
        tmp_path, monkeypatch, kind, by):
    """A segment of new events without a receipt is what a writer left that was
    stopped, and is removed once it is old. One whose receipt the listing leaves out
    looked the same."""
    monkeypatch.setattr(store, "SEAL_SECONDS", NEVER_SEALED)
    writer = open_at(tmp_path, kind, "writer")
    writer.create_index("t")
    fill(writer, 1)
    segment, = segments_of(writer)
    receipt, = receipts_of(writer)
    path = os.path.join(files_of(writer), segment)
    then = time.time() - 8 * 86400               # older than any leftover is kept
    os.utime(path, (then, then))
    other = open_at(tmp_path, kind, "other")
    lists(monkeypatch, other, lambda names, number: [name for name in names if name != receipt])
    if by == "sweep":
        folder = other._folder("t")
        with folder.locked():
            folder.sweep()
    elif by == "compact":
        other.compact("t")
    else:
        other.apply_retention("t")               # the call that comes regularly
    monkeypatch.undo()
    assert os.path.exists(path)
    whole(tmp_path, kind, 3)
