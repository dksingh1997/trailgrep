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

Now a name that is listed twice is one file, and a key a bucket lists twice with two
sizes is listed again and then refused. What a writer wrote itself it knows without
a listing. A receipt is asked for by its name before a segment is taken to have
none, and one that reads as a reservation beside its segment is read itself. A
commit record is written only from a look that holds what its writer knows; the look
is taken again for a bounded time, and after that the rewrite fails and nothing is
changed. And a sweep removes nothing as abandoned while a newer record is stored.

Each test runs for an index in a folder and for one in a bucket, where that makes
sense. The bucket is the one the tests for several machines on one bucket use: a
folder opened as a bucket. Its listing is changed at `Bucket.list`, where the listing
of every store comes through; the folder's at `os.listdir`. The last tests have a
second process on the index, which is told what to do one step at a time and
answers each step, so that nothing depends on how fast either process is.
"""

import dataclasses
import datetime
import multiprocessing
import os
import pathlib
import queue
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
#: How long one process waits for the other to answer, before the test fails.
ANSWER_WAIT = 120.0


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
    back. The answer must not be a partial one, and its total is their number."""
    found = reader.search(["t"], {"size": 5000, "track_total_hits": True,
                                  "query": {"match_all": {}}})
    assert not found.get("partial") and not found.get("unacknowledged")
    # The total the search gives is the number of events it returns, and exact.
    assert found["hits"]["total"] == {"value": len(found["hits"]["hits"]), "relation": "eq"}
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


@pytest.mark.parametrize("which", ["every", "in turn"])
def test_an_ingest_whose_merge_reads_names_twice_stores_every_event_once(
        tmp_path, monkeypatch, kind, which):
    """The merge nobody asked for, which an ingest sets off: every listing of the call
    shows each name twice, or every second one shows some of them twice."""
    writer = open_at(tmp_path, kind, "writer", grace_seconds=0)
    writer.create_index("t")
    stored = fill(writer, 7)                     # the eighth batch sets off a merge
    doubled = []

    def twice(names, number):
        if which == "in turn" and number % 2 == 0:
            return names
        doubled.append(number)
        return names + (names if which == "every" else names[:3])

    lists(monkeypatch, writer, twice)
    assert writer.ingest("t", [event(stored + number) for number in range(3)]) == {
        "ingested": 3, "rejected": 0}
    assert ids(writer) == list(range(24)) and count(writer) == (24, True)
    assert len(doubled) > 1
    monkeypatch.undo()
    assert len(segments_of(writer)) < 8          # the merge was made
    whole(tmp_path, kind, 24)


def test_an_index_without_events_is_empty_under_any_listing(tmp_path, monkeypatch, kind):
    writer = open_at(tmp_path, kind, "writer")
    writer.create_index("t")
    lists(monkeypatch, writer, lambda names, number: names + names if number % 2 else names)
    assert ids(writer) == []
    assert writer.compact("t") == 0
    assert ids(writer) == []
    monkeypatch.undo()
    assert ids(open_at(tmp_path, kind, "reader")) == []


# -- a key that is listed twice, with two sizes -------------------------------------------

#: The object the listing of a bucket shows twice, by what it is.
TWICE = {"a segment": lambda names: [name for name in names if name.endswith(SUFFIX)][1],
         "a receipt": lambda names: [name for name in names if name.startswith(RECEIPT)][0],
         "a commit record": lambda names: [name for name in names
                                           if number_of(name) is not None][-1]}


def two_sizes(monkeypatch, chunk, what, start=1, times=None):
    """Make the listing of the index in the bucket of `chunk` show one object twice,
    the second time with another size, as a store does that lists an object as it is
    and as it was: from the `start`-th listing on, `times` times or every time. A
    receipt is shown published and reserved, which are its sizes. Returns two lists:
    one item for every listing, and one for every listing that showed the two."""
    real, prefix = chunk.bucket.list, chunk._folder("t").prefix
    asked, shown = [], []

    def objects(asked_for, delimiter=None):
        found = real(asked_for, delimiter)
        if asked_for != prefix:
            return found
        asked.append(len(found))
        if len(asked) < start or (times is not None and len(shown) >= times):
            return found
        name = TWICE[what]([info.key[len(prefix):] for info in found])
        shown.append(name)
        listed = []
        for info in found:
            listed.append(info)
            if info.key[len(prefix):] == name:
                other = len(store.PENDING) - info.size if what == "a receipt" else info.size + 1
                listed.append(dataclasses.replace(info, size=other))
        return listed

    monkeypatch.setattr(chunk.bucket, "list", objects)
    return asked, shown


@pytest.mark.parametrize("what", sorted(TWICE))
def test_a_key_that_is_listed_with_two_sizes_is_listed_again(tmp_path, monkeypatch, what):
    """A name that is listed twice is one object only when both say the same of it.
    With two sizes the listing shows the object in two states: taken as it came, the
    last one counted, whichever it was."""
    monkeypatch.setattr(store, "SEAL_SECONDS", NEVER_SEALED)
    writer = open_at(tmp_path, "bucket", "writer")
    writer.create_index("t")
    fill(writer, 4)
    reader = open_at(tmp_path, "bucket", "reader")
    asked, shown = two_sizes(monkeypatch, reader, what, times=1)
    assert count(reader) == (12, True)
    assert ids(reader) == list(range(12))
    assert len(shown) == 1 and len(asked) > 1


@pytest.mark.parametrize("what", sorted(TWICE))
def test_a_key_that_stays_listed_with_two_sizes_ends_the_call(tmp_path, monkeypatch, what):
    """The limit: the index is listed twice, and then nothing is concluded. Every
    way into the index says so, and none of them changes anything."""
    monkeypatch.setattr(store, "SEAL_SECONDS", NEVER_SEALED)
    writer = open_at(tmp_path, "bucket", "writer")
    writer.create_index("t")
    fill(writer, 4)
    before = names_of(writer)
    other = open_at(tmp_path, "bucket", "other")
    asked, shown = two_sizes(monkeypatch, other, what)
    calls = [lambda: count(other), lambda: ids(other), lambda: other.compact("t"),
             lambda: other.delete_matching("t", '_id:"e1"'),
             lambda: other.apply_retention("t"), lambda: other.verify_index("t"),
             lambda: other.ingest("t", [event(12)])]
    for number, call in enumerate(calls, 1):
        with pytest.raises(EngineError, match="twice, with different sizes") as failed:
            call()
        assert failed.value.status == 503 and shown[-1] in str(failed.value)
        assert len(asked) == 2 * number          # listed twice, and not for ever
    monkeypatch.undo()
    assert names_of(writer) == before
    whole(tmp_path, "bucket", 12)


def test_a_key_that_is_listed_twice_with_two_times_is_as_old_as_the_later(
        tmp_path, monkeypatch):
    """One size and two times is one object. What goes by its age does not go sooner
    for the earlier time: a segment without a receipt, which is kept for a time so
    that `repair` can take it in, is still there after a sweep."""
    monkeypatch.setattr(store, "SEAL_SECONDS", NEVER_SEALED)
    monkeypatch.setattr(store, "UNACKED_SECONDS", 3600.0)
    writer = open_at(tmp_path, "bucket", "writer")
    writer.create_index("t")
    fill(writer, 2)
    os.unlink(os.path.join(files_of(writer), receipts_of(writer)[-1]))      # a receipt is lost
    sweeper = open_at(tmp_path, "bucket", "sweeper")
    folder = sweeper._folder("t")
    real, prefix, doubled = sweeper.bucket.list, folder.prefix, []

    def objects(asked_for, delimiter=None):
        listed = []
        for info in real(asked_for, delimiter):
            if asked_for == prefix and info.key.endswith(SUFFIX):
                doubled.append(info.key)
                listed.append(dataclasses.replace(
                    info, last_modified=info.last_modified - datetime.timedelta(hours=2)))
            listed.append(info)
        return listed

    monkeypatch.setattr(sweeper.bucket, "list", objects)
    before = segments_of(writer)
    with folder.locked():
        assert len(folder.survey().unacked) == 1
        folder.sweep()
    monkeypatch.undo()
    assert doubled and segments_of(writer) == before


@pytest.mark.parametrize("merge", [False, True], ids=["ingest", "ingest and merge"])
def test_an_ingest_that_meets_two_sizes_stores_its_events_once_or_not_at_all(
        tmp_path, monkeypatch, merge):
    """The listing that starts to show a segment with two sizes is the first of an
    ingest, then the second, and so on to its last. A call that answers has stored
    its events, once. A call that fails has stored them once or not at all, and what
    was there before is there, once."""
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", 0.05, raising=False)
    step, failed, answered = 1, 0, 0
    while True:
        root = tmp_path / ("step%d" % step)
        # What became of a batch is asked for this long, and no longer.
        writer = open_at(root, "bucket", "writer", check_seconds=0.1)
        writer.create_index("t")
        stored = fill(writer, 7 if merge else 2)     # the eighth batch sets off a merge
        with monkeypatch.context() as patch:
            asked, shown = two_sizes(patch, writer, "a segment", start=step)
            try:
                answer = writer.ingest("t", [event(stored + number) for number in range(3)])
            except EngineError as err:
                assert err.status == 503
                answer = None
        if len(asked) < step:
            break
        found = ids(open_at(root, "bucket", "reader"))
        if answer is None:
            failed += 1
            assert found in (list(range(stored)), list(range(stored + 3)))
        else:
            answered += 1
            assert answer == {"ingested": 3, "rejected": 0}
            assert found == list(range(stored + 3))
        step += 1
    # An ingest without a merge lists the index twice; with one, it goes on listing.
    assert failed and (answered or not merge)


# -- a listing that does not show yet what its reader wrote --------------------------


def test_a_merge_keeps_every_event_whichever_listing_lacks_its_new_segment(
        tmp_path, monkeypatch, kind):
    """The listing that leaves the new segment out is the first of the merge, then the
    second, and so on to the last one the merge takes: one step before the commit
    record is written, the step it is written from, and the steps after it."""
    step, hits = 1, 0
    while True:
        root = tmp_path / ("step%d" % step)
        writer = open_at(root, kind, "writer")
        writer.create_index("t")
        fill(writer, 4)
        before = set(names_of(writer))
        hidden = []

        def late(names, number):
            new = new_segments(names, before)
            if number != step or not new:
                return names
            hidden.extend(new)
            return [name for name in names if name not in new]

        with monkeypatch.context() as patch:
            asked = lists(patch, writer, late)
            assert writer.compact("t") == 1
        if len(asked) < step:
            break
        hits += bool(hidden)
        whole(root, kind, 12)
        step += 1
    assert hits > 1


def test_a_merge_whose_new_segment_is_never_listed_loses_nothing(tmp_path, monkeypatch, kind):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", 0.05, raising=False)
    writer = open_at(tmp_path, kind, "writer")
    writer.create_index("t")
    fill(writer, 4)
    before = set(names_of(writer))
    lists(monkeypatch, writer,
          lambda names, number: [name for name in names
                                 if name not in new_segments(names, before)])
    # The record names the merged segment, and a later look of the same call, which
    # still does not list it, says so and ends the call.
    with pytest.raises(EngineError):
        writer.compact("t")
    monkeypatch.undo()
    assert len(segments_of(writer)) >= 1
    whole(tmp_path, kind, 12)


def test_an_ingest_whose_merge_is_listed_late_keeps_every_event(tmp_path, monkeypatch, kind):
    writer = open_at(tmp_path, kind, "writer")
    writer.create_index("t")
    stored = fill(writer, 7)                     # the eighth batch sets off a merge
    before = set(names_of(writer))
    first, hidden = [], []

    def late(names, number):
        new = new_segments(names, before)
        if len(new) == 1 and not first:
            first.extend(new)                    # the segment of the new events
        merged = [name for name in new if name not in first]
        if merged and not hidden:
            hidden.extend(merged)                # and the one the merge wrote
            return [name for name in names if name not in merged]
        return names

    lists(monkeypatch, writer, late)
    assert writer.ingest("t", [event(stored + number) for number in range(3)]) == {
        "ingested": 3, "rejected": 0}
    assert first and hidden
    monkeypatch.undo()
    whole(tmp_path, kind, 24)


def test_a_deletion_that_is_listed_late_removes_what_it_was_asked_to(tmp_path, monkeypatch, kind):
    writer = open_at(tmp_path, kind, "writer")
    writer.create_index("t")
    fill(writer, 4)
    before = set(names_of(writer))
    hidden = []

    def late(names, number):
        new = new_segments(names, before)
        if new and not hidden:
            hidden.extend(new)
            return [name for name in names if name not in new]
        return names

    lists(monkeypatch, writer, late)
    assert isinstance(writer.delete_matching("t", '_id:"e1"'), dict)
    assert hidden
    monkeypatch.undo()
    reader = open_at(tmp_path, kind, "reader")
    assert ids(reader) == [number for number in range(12) if number != 1]
    assert count(reader) == (11, True)


def test_a_batch_stored_while_a_merge_is_listed_late_is_kept(tmp_path, monkeypatch, kind):
    """Two writers: the second stores a batch while the first is at the listing its
    commit record is written from, which does not show the merged segment."""
    writer = open_at(tmp_path, kind, "writer")
    other = open_at(tmp_path, kind, "other")
    writer.create_index("t")
    fill(writer, 4)
    before = set(names_of(writer))
    hidden = []

    def late(names, number):
        new = new_segments(names, before)
        if not new or hidden:
            return names
        hidden.extend(new)
        fill(other, 1, start=12)
        return [name for name in names if name not in new]

    lists(monkeypatch, writer, late)
    assert writer.compact("t") >= 1
    assert hidden
    monkeypatch.undo()
    whole(tmp_path, kind, 15)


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


def test_a_verification_counts_a_segment_whose_receipt_is_not_listed(tmp_path, monkeypatch, kind):
    """`verify` counts the index through the same look. With a receipt left out of
    every listing it counted the index without that segment; now it counts the
    segment, and at once: it does not wait for a listing that shows the receipt."""
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT, raising=False)
    monkeypatch.setattr(store, "SEAL_SECONDS", NEVER_SEALED)
    writer = open_at(tmp_path, kind, "writer")
    writer.create_index("t")
    fill(writer, 2)
    receipt = receipts_of(writer)[0]
    checker = open_at(tmp_path, kind, "checker")
    asked = lists(monkeypatch, checker,
                  lambda names, number: [name for name in names if name != receipt])
    started = time.monotonic()
    verified = checker.verify_index("t", deep=True)
    assert time.monotonic() - started < NO_WAIT and asked
    assert (verified["events"], verified["segments"], verified["unresolved"]) == (6, 2, 0)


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


def test_a_commit_whose_listing_leaves_out_a_segment_it_takes_away_looks_again(
        tmp_path, monkeypatch, kind):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT, raising=False)
    monkeypatch.setattr(store, "SEAL_SECONDS", NEVER_SEALED)
    writer = open_at(tmp_path, kind, "writer", grace_seconds=0)
    writer.create_index("t")
    fill(writer, 4)
    before = set(names_of(writer))
    segment = segments_of(writer)[1]
    left_out = [segment] + [name for name in receipts_of(writer)
                            if name.startswith(RECEIPT + segment[:-len(SUFFIX)] + ".")]
    assert len(left_out) == 2
    hidden = []

    def without(names, number):
        if hidden or not new_segments(names, before):
            return names
        hidden.append(number)                    # the listing the record is written from
        return [name for name in names if name not in left_out]

    lists(monkeypatch, writer, without)
    started = time.monotonic()
    assert writer.compact("t") == 1
    assert time.monotonic() - started < NO_WAIT
    assert hidden
    monkeypatch.undo()
    assert not receipts_of(writer) and len(segments_of(writer)) == 1
    whole(tmp_path, kind, 12)
    fill(writer, 1, start=12)
    whole(tmp_path, kind, 15)


# -- a commit record that is not listed -------------------------------------------------


def merged_with_both_records(tmp_path, monkeypatch, kind):
    """An index of twelve events in one merged segment, with the commit record that
    names it and the one before, which could not be removed: `(the engine that merged,
    the names before the merge)`."""
    monkeypatch.setattr(store, "SEAL_SECONDS", NEVER_SEALED)
    writer = open_at(tmp_path, kind, "writer")
    writer.create_index("t")
    fill(writer, 4)
    before = set(names_of(writer))
    with monkeypatch.context() as patch:
        patch.setattr(writer._folder("t"), "_drop_records", lambda names: None)
        assert writer.compact("t") == 1
    assert len(records_of(writer)) == 2
    return writer, before


def test_a_sweep_keeps_a_rewrite_when_the_record_that_names_it_is_not_listed(
        tmp_path, monkeypatch, kind):
    writer, before = merged_with_both_records(tmp_path, monkeypatch, kind)
    merged, = new_segments(names_of(writer), before)
    newest = records_of(writer)[-1]
    path = os.path.join(files_of(writer), merged)
    then = time.time() - 2 * store.STALE_SECONDS
    os.utime(path, (then, then))
    other = open_at(tmp_path, kind, "other")
    asked = lists(monkeypatch, other,
                  lambda names, number: [name for name in names if name != newest])
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", 0.05, raising=False)
    folder = other._folder("t")
    # The look of the sweep asks for the record after the one it is shown, as every
    # look does now: the sweep ends there, names the record, and removes nothing.
    with pytest.raises(EngineError, match="does not (list|name) 1 of the") as failed:
        with folder.locked():
            folder.sweep()
    assert asked and newest in str(failed.value)
    monkeypatch.undo()
    assert os.path.exists(path)
    whole(tmp_path, kind, 12)


def test_a_rewrite_read_from_a_listing_of_the_index_as_it_was_is_not_committed(
        tmp_path, monkeypatch, kind):
    """One step earlier than the commit: the listing a second round of a forced merge
    reads its segments from is the one from before the first round. It shows the
    segments the first round merged, and neither the merged segment nor its record.
    The look asks for the record after the one it is shown, finds it, and is taken
    again: nothing is read from the listing of the index as it was."""
    writer = open_at(tmp_path, kind, "writer")
    writer.create_index("t")
    fill(writer, 4)
    before = names_of(writer)
    stale = []

    def as_it_was(names, number):
        if stale or not new_records(names, before):
            return names
        stale.append(number)
        return list(before)

    # The record before could not be removed: the stale listing still finds it.
    monkeypatch.setattr(writer._folder("t"), "_drop_records", lambda names: None)
    lists(monkeypatch, writer, as_it_was)
    writer.compact("t")
    assert stale
    monkeypatch.undo()
    whole(tmp_path, kind, 12)
    writer.compact("t")                          # run again, it goes through
    whole(tmp_path, kind, 12)


@pytest.mark.parametrize("looks", [1, 4])
def test_a_look_behind_the_record_its_holder_wrote_is_taken_again(
        tmp_path, monkeypatch, kind, looks):
    """One step later than the commit: the looks after it do not show its record."""
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT, raising=False)
    monkeypatch.setattr(store, "SEAL_SECONDS", NEVER_SEALED)
    writer = open_at(tmp_path, kind, "writer")
    writer.create_index("t")
    fill(writer, 4)
    before = set(names_of(writer))
    hidden = []

    def behind(names, number):
        new = new_records(names, before)
        if not new or len(hidden) >= looks:
            return names
        hidden.append(number)
        return [name for name in names if name not in new]

    monkeypatch.setattr(writer._folder("t"), "_drop_records", lambda names: None)
    lists(monkeypatch, writer, behind)
    started = time.monotonic()
    assert writer.compact("t") == 1
    assert time.monotonic() - started < NO_WAIT
    assert len(hidden) == looks
    monkeypatch.undo()
    whole(tmp_path, kind, 12)


def test_a_look_that_stays_behind_ends_the_rewrite_and_changes_nothing(
        tmp_path, monkeypatch, kind):
    """The limit: with no time to wait, the look is taken once and the call ends."""
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", 0.0, raising=False)
    monkeypatch.setattr(store, "SEAL_SECONDS", NEVER_SEALED)
    writer = open_at(tmp_path, kind, "writer")
    writer.create_index("t")
    fill(writer, 4)
    before = set(names_of(writer))
    hidden = []

    def behind(names, number):
        new = new_records(names, before)
        hidden.extend(new[:1])
        return [name for name in names if name not in new]

    monkeypatch.setattr(writer._folder("t"), "_drop_records", lambda names: None)
    lists(monkeypatch, writer, behind)
    # The look itself says it: the record after the one it is shown is stored.
    with pytest.raises(EngineError, match="does not (list|name) 1 of the") as failed:
        writer.compact("t")
    assert store.RECEIPT_WAIT_VARIABLE in str(failed.value)
    # Not looked at for ever. In a bucket the segments the merge replaced stay for a
    # while, and by the record before the merge they are segments without a receipt:
    # such a look is taken `LOOKS` times before it is given up (`_gaps`).
    assert 0 < len(hidden) <= 2 * store.LOOKS
    monkeypatch.undo()
    assert len(records_of(writer)) == 2          # the merge's, and the one before it
    whole(tmp_path, kind, 12)


def test_a_segment_that_is_taken_away_again_is_not_a_look_that_is_behind(
        tmp_path, monkeypatch, kind):
    """What a commit does not ask of its look: a segment that is taken away a second
    time, with nothing written in its place, is out of the index by the record, and
    after that it is not stored and no record speaks of it. Nothing is waited for and
    nothing fails, as before."""
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT, raising=False)
    writer = open_at(tmp_path, kind, "writer", grace_seconds=0)
    writer.create_index("t")
    fill(writer, 2)
    folder = writer._folder("t")
    started = time.monotonic()
    with folder.locked():
        first = folder.live()
        assert len(first) == 2
        folder.remove(first[:1])
        assert first[0].id in folder.survey().removed
        folder.remove(first[:1])                 # the record says that it is removed
        assert first[0].id not in folder.survey().removed
        folder.remove(first[:1])                 # and now nothing speaks of it
    assert time.monotonic() - started < NO_WAIT
    assert len(segments_of(writer)) == 1
    reader = open_at(tmp_path, kind, "reader")
    assert len(ids(reader)) == 3 and count(reader) == (3, True)


# -- segments that are removed without asking what the index holds --------------------


def test_a_receipt_a_discard_did_not_list_stands_for_nothing(tmp_path, monkeypatch):
    """Segments written for an index that was deleted meanwhile are removed by their
    ids, their receipts by one listing. A receipt that listing leaves out stays: it
    names the index that is gone, counts for nothing in the one that took its name,
    and the next sweep removes it."""
    monkeypatch.setattr(store, "SEAL_SECONDS", NEVER_SEALED)
    writer = open_at(tmp_path, "folder", "writer")
    other = open_at(tmp_path, "folder", "other")
    writer.create_index("t")
    folder = writer._folder("t")
    identity = folder.identity

    def replaced():
        found = identity()
        other.delete_index("t")
        other.create_index("t")
        return found

    monkeypatch.setattr(folder, "identity", replaced)
    lists(monkeypatch, writer, without_receipts)
    with pytest.raises(EngineError, match="created again") as failed:
        writer.ingest("t", [event(0)])
    assert failed.value.status == 409
    monkeypatch.undo()
    left = receipts_of(other)
    assert len(left) == 1 and not segments_of(other)
    reader = open_at(tmp_path, "folder", "reader")
    assert ids(reader) == [] and count(reader) == (0, True)
    fill(reader, 1)
    assert ids(reader) == [0, 1, 2]
    reader.compact("t")
    assert left[0] not in names_of(reader)
    whole(tmp_path, "folder", 3)


# -- two processes on one index ----------------------------------------------------------


class Plain(object):
    """What `lists` needs of `monkeypatch`, for a process that ends with its test."""

    @staticmethod
    def setattr(target, name, value):
        setattr(target, name, value)


def second_process(root, kind, steps, done):
    """What a second process does with the index store under `root`: it opens an
    engine of its own and does what it is told, one step at a time, and answers each
    step. A step that fails is answered with what failed."""
    store.SEAL_SECONDS = NEVER_SEALED
    engine = open_at(pathlib.Path(root), kind, "second")
    while True:
        step = steps.get(timeout=ANSWER_WAIT)
        if step[0] == "stop":
            return
        try:
            if step[0] == "ingest":
                answer = engine.ingest("t", [event(number) for number in step[1]])
            elif step[0] == "compact":
                answer = engine.compact("t")
            elif step[0] == "compact and wait":
                answer = compact_and_wait(engine, steps, done)
            elif step[0] == "a listing that is not the truth":
                # Every name twice, and no receipt, from here on.
                answer = len(lists(Plain, engine,
                                   lambda names, number: without_receipts(names + names, number)))
            elif step[0] == "read":
                answer = (ids(engine), count(engine))
            else:
                answer = "not a step: %r" % (step,)
        except Exception as err:  # noqa: BLE001 - the test says what it expected
            answer = "failed: %s: %s" % (type(err).__name__, err)
        done.put(answer)


def compact_and_wait(engine, steps, done):
    """A forced merge that stops where its commit record is about to be written,
    says so, and goes on when it is told to: the merged segment is stored, the lock
    is held, and no record names the segment yet."""
    commit, waited = store.IndexFolder.commit, []

    def waiting(self, removing=(), found=None):
        if removing and not waited:
            waited.append(1)
            done.put("at the commit record")
            assert steps.get(timeout=ANSWER_WAIT) == ("go on",)
        return commit(self, removing, found)

    store.IndexFolder.commit = waiting
    try:
        return engine.compact("t")
    finally:
        store.IndexFolder.commit = commit


class Second(object):
    """A second process on the index store of a test (`second_process`)."""

    def __init__(self, root, kind):
        context = multiprocessing.get_context("spawn")
        self.steps, self.done = context.Queue(), context.Queue()
        self.process = context.Process(target=second_process,
                                       args=(str(root), kind, self.steps, self.done))
        self.process.start()

    def tell(self, *step):
        """Give the process a step, without waiting for its answer."""
        self.steps.put(step)

    def answer(self):
        """The next answer of the process. Waits for it, not for ever, and not for a
        process that has ended."""
        waited = 0
        while True:
            try:
                return self.done.get(timeout=1.0)
            except queue.Empty:
                waited += 1
                assert self.process.is_alive(), "the second process ended without an answer"
                assert waited < ANSWER_WAIT, "the second process did not answer"

    def ask(self, *step):
        self.tell(*step)
        return self.answer()

    def stop(self):
        self.steps.put(("stop",))
        self.process.join(ANSWER_WAIT)
        if self.process.is_alive():
            self.process.terminate()
            self.process.join(ANSWER_WAIT)
        return self.process.exitcode


@pytest.fixture
def second(tmp_path, kind, monkeypatch):
    """A second process on the index `t`, which this process has created. The
    receipts stand in both."""
    monkeypatch.setattr(store, "SEAL_SECONDS", NEVER_SEALED)
    writer = open_at(tmp_path, kind, "writer")
    writer.create_index("t")
    fill(writer, 4)
    process = Second(tmp_path, kind)
    try:
        yield writer, process
    finally:
        process.stop()


def test_a_batch_another_process_stores_while_a_merge_is_listed_late_is_kept(
        tmp_path, monkeypatch, kind, second):
    """The second writer is a process of its own: it stores a batch while this one is
    at the listing its commit record is written from, which does not show the merged
    segment."""
    writer, process = second
    before = set(names_of(writer))
    hidden, answers = [], []

    def late(names, number):
        new = new_segments(names, before)
        if not new or hidden:
            return names
        hidden.extend(new)
        answers.append(process.ask("ingest", [12, 13, 14]))
        return [name for name in names if name not in new]

    with monkeypatch.context() as patch:
        lists(patch, writer, late)
        assert writer.compact("t") >= 1
    assert hidden and answers == [{"ingested": 3, "rejected": 0}]
    whole(tmp_path, kind, 15)
    assert process.ask("read") == (list(range(15)), (15, True))
    assert process.stop() == 0


def test_a_search_during_the_merge_of_another_process_finds_every_event_once(
        tmp_path, monkeypatch, kind, second):
    """The other process holds the lock and has written its merged segment, which no
    commit record names yet. This one searches meanwhile, and afterwards, under a
    listing that shows every name twice and no receipt."""
    writer, process = second
    process.tell("compact and wait")
    assert process.answer() == "at the commit record"
    reader = open_at(tmp_path, kind, "reader")
    with monkeypatch.context() as patch:
        asked = lists(patch, reader,
                      lambda names, number: without_receipts(names + names, number))
        assert count(reader) == (12, True)
        assert ids(reader) == list(range(12))
        process.tell("go on")
        assert process.answer() == 1             # one merge, and its record is written
        assert count(reader) == (12, True)
        assert ids(reader) == list(range(12))
    assert asked
    whole(tmp_path, kind, 12)
    assert process.stop() == 0


def test_a_process_whose_listing_is_not_the_truth_reads_and_merges_what_another_wrote(
        tmp_path, kind, second):
    """A process that starts later lists every name twice and no receipt, in every
    listing it takes: it finds every event once, merges them, and finds them again."""
    writer, process = second
    assert process.ask("a listing that is not the truth") == 0
    assert process.ask("read") == (list(range(12)), (12, True))
    assert process.ask("compact") == 1
    assert process.ask("read") == (list(range(12)), (12, True))
    assert process.ask("ingest", [12, 13, 14]) == {"ingested": 3, "rejected": 0}
    assert process.ask("read") == (list(range(15)), (15, True))
    whole(tmp_path, kind, 15)
    assert ids(writer) == list(range(15)) and count(writer) == (15, True)
    assert process.stop() == 0
