"""A listing that leaves out the receipt of a published segment.

What a user loses: events that were stored and answered as stored. A search answered
without them and called its answer whole, and a merge round removed them for good,
with no error anywhere.

A segment of new events is part of the index by its receipt until a commit record
names it. A folder that is shared into a virtual machine or mounted over a network
can list its names without a file that is in it (docs/site/operations/chunk-engine.md,
"Where the folder can be"). A look that went by such a listing had the segment and
not its receipt:

- It asked for the receipt by its name, found it, and concluded that the segment was
  being written while the folder was listed. The segment was left out of the answer
  and the answer was not called partial.
- The same look, taken by the sweep that starts every merge round, handed the segment
  over as one no commit record names. Once it was an hour old the sweep removed it,
  and removed the receipt that says it is published first, by its name.

The rule that is held to here, in a folder and in a bucket: no decision that removes
a segment or leaves it out of a search is taken from a listing alone. The receipt is
asked for by its name. One that is stored and says published means the listing was
short: the look is taken again, and while it stays short the segment stays, and a
search says that its answer is not whole.

The listing is forced: `os.listdir` of the index folder, or the listing of the
bucket, leaves the one name out, a set number of times.
"""

import os
import time

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.chunk import remote, store
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.chunk.receipt import PENDING, VOID
from trailgrep.engine.chunk.segment import SUFFIX

#: Whether the index is in a bucket: both places are held to the same rule.
PLACES = [False, True]
#: A listing that leaves the name out for as long as a call takes.
ALWAYS = 10 ** 6
#: How often a listing leaves the name out: once, twice, and every time.
OMISSIONS = [1, 2, ALWAYS]
#: How long ago the segment was written: just now, longer than a rewrite nobody
#: committed is kept, and longer than a segment without a receipt is kept.
AGES = [0.0, 2 * store.STALE_SECONDS, 2 * store.UNACKED_SECONDS]
#: The round of maintenance: one that was asked for, and the one the engine runs by
#: itself after the next events are stored.
ROUNDS = ["compact", "ingest"]


def open_engine(root, bucket, cache):
    """An engine over the one data folder, as another process opens it."""
    return ChunkEngine(str(root / "data"), scan_workers=0, as_bucket=bucket,
                       cache_dir=str(root / cache), lease_settle=0, grace_seconds=0)


def event(number):
    return {"_time": "2026-12-20T10:00:00Z", "_type": "custom:json",
            "_id": str(number), "n": number}


def search(reader):
    return reader.search(["t"], {"size": 100, "track_total_hits": True,
                                 "query": {"match_all": {}}})


def ids_of(found):
    """The identities of an answer, each as often as it is in it."""
    return sorted(hit["_source"]["_id"] for hit in found["hits"]["hits"])


def stored(root, ending="", start=""):
    """The files under the data folder by name: where each is."""
    return dict((path.name, str(path)) for path in (root / "data").rglob("*")
                if path.is_file() and path.name.endswith(ending)
                and path.name.startswith(start) and not path.name.endswith(".tmp"))


def published_by_receipt(root, monkeypatch, bucket):
    """An index with two batches. The first is named by a commit record. The second is
    published and answered as stored, and no commit record names it yet: its receipt
    does (the round of maintenance after it did not run, as when the lock of the index
    was taken or the round failed). Returns `(writer, the name of that receipt, the
    name of that segment file)`."""
    writer = open_engine(root, bucket, "writer")
    writer.create_index("t")
    writer.ingest("t", [event(1)])
    writer.compact("t")
    before = set(stored(root))
    with monkeypatch.context() as patch:
        patch.setattr(writer, "_maintain", lambda *args, **kwargs: None)
        answer = writer.ingest("t", [event(2)])
    assert answer["ingested"] == 1 and not answer["rejected"]
    receipts = stored(root, start="added.")
    receipt, = set(receipts) - before
    assert os.path.getsize(receipts[receipt]) == 0, "published: no reservation"
    segment, = set(stored(root, SUFFIX)) - before
    assert writer._folder("t").survey().record is not None, "a commit record is stored"
    return writer, receipt, segment


def leave_out(monkeypatch, bucket, hidden, looks):
    """Make the index list its names without `hidden` the first `looks` times it is
    listed, as a shared folder does for a moment. Returns one item for each listing
    that would have had the name."""
    asked = []

    def short(names, name_of):
        if not any(name_of(name) == hidden for name in names):
            return names
        asked.append(len(names))
        if len(asked) > looks:
            return names
        return [name for name in names if name_of(name) != hidden]

    if bucket:
        real_list = remote.Bucket.list

        def listed_objects(self, prefix, delimiter=None):
            return short(real_list(self, prefix, delimiter),
                         lambda info: info.key.rsplit("/", 1)[-1])

        monkeypatch.setattr(remote.Bucket, "list", listed_objects)
    else:
        real = os.listdir

        def listed(path="."):
            return short(real(path), lambda name: name)

        monkeypatch.setattr(os, "listdir", listed)
    return asked


def written(root, segment, seconds):
    """The segment was written `seconds` ago."""
    if seconds:
        when = time.time() - seconds
        os.utime(stored(root)[segment], (when, when))


def whole(root, bucket, wanted, cache):
    """Every identity is in the index exactly once, for a process that has just
    started and looks for the first time, and nothing is said to be left out."""
    found = search(open_engine(root, bucket, cache))
    assert ids_of(found) == wanted and not found.get("partial"), (
        "the index holds %r of %r, partial %r; the segment files are %r and the "
        "receipts %r" % (ids_of(found), wanted, found.get("partial"),
                         sorted(stored(root, SUFFIX)), sorted(stored(root, start="added."))))
    assert found["hits"]["total"] == {"value": len(wanted), "relation": "eq"}


# -- a search ----------------------------------------------------------------------------


@pytest.mark.parametrize("bucket", PLACES)
def test_a_search_over_a_whole_listing_finds_both_batches(tmp_path, monkeypatch, bucket):
    writer, _receipt, _segment = published_by_receipt(tmp_path, monkeypatch, bucket)
    for engine in (open_engine(tmp_path, bucket, "reader"), writer):
        found = search(engine)
        assert ids_of(found) == ["1", "2"]
        assert found["hits"]["total"] == {"value": 2, "relation": "eq"}
        assert not found.get("partial")


@pytest.mark.parametrize("looks", OMISSIONS)
@pytest.mark.parametrize("bucket", PLACES)
def test_a_search_does_not_call_an_answer_whole_that_lacks_a_published_segment(
        tmp_path, monkeypatch, bucket, looks):
    """The listing leaves the receipt of the second batch out `looks` times, for a
    process that looks for the first time. The search answers with both events, or
    says that its answer is partial, or fails. It answered with one event of two, an
    exact total of 1 and no word of anything left out."""
    _writer, receipt, _segment = published_by_receipt(tmp_path, monkeypatch, bucket)
    reader = open_engine(tmp_path, bucket, "reader")
    asked = leave_out(monkeypatch, bucket, receipt, looks)
    try:
        found = search(reader)
    except EngineError:
        return                      # it said that it could not answer: nothing is wrong
    assert asked, "the index was listed for this search"
    assert receipt in stored(tmp_path), "the receipt is stored all along"
    assert ids_of(found) == ["1", "2"] or found.get("partial"), (
        "the search answered %r of 2 stored events, total %r, partial %r"
        % (ids_of(found), found["hits"]["total"], found.get("partial")))
    if looks < store.LOOKS:
        assert ids_of(found) == ["1", "2"] and not found.get("partial"), (
            "the look is taken again until the listing is whole")
    else:
        assert found["hits"]["total"]["relation"] != "eq", "a short answer is not exact"


# -- the sweep of a merge round -----------------------------------------------------------


@pytest.mark.parametrize("seconds", AGES)
@pytest.mark.parametrize("bucket", PLACES)
def test_a_merge_round_over_a_whole_listing_keeps_a_published_segment(
        tmp_path, monkeypatch, bucket, seconds):
    writer, _receipt, segment = published_by_receipt(tmp_path, monkeypatch, bucket)
    written(tmp_path, segment, seconds)
    writer.compact("t")
    whole(tmp_path, bucket, ["1", "2"], "fresh")
    assert ids_of(search(writer)) == ["1", "2"]


@pytest.mark.parametrize("looks", OMISSIONS)
@pytest.mark.parametrize("through", ROUNDS)
@pytest.mark.parametrize("seconds", AGES)
@pytest.mark.parametrize("bucket", PLACES)
def test_a_merge_round_keeps_a_published_segment_whose_receipt_the_listing_leaves_out(
        tmp_path, monkeypatch, bucket, seconds, through, looks):
    """The second batch is published, no commit record names it yet, and its segment
    was written `seconds` ago. The listing leaves its receipt out `looks` times during
    one round of maintenance: a merge that was asked for, or the round the engine runs
    by itself after the next events are stored. Afterwards every name is listed again.
    Every identity is there exactly once after that round and after the next one, for
    a process that has just started. The segment and its receipt were removed, the
    event was gone from every later search, and no search and no call ever said so."""
    writer, receipt, segment = published_by_receipt(tmp_path, monkeypatch, bucket)
    written(tmp_path, segment, seconds)
    wanted = ["1", "2"]
    with monkeypatch.context() as patch:
        asked = leave_out(patch, bucket, receipt, looks)
        try:
            if through == "compact":
                writer.compact("t")
            else:
                answer = writer.ingest("t", [event(3)])
                assert answer["ingested"] == 1 and not answer["rejected"]
                wanted = ["1", "2", "3"]
        except EngineError:
            pass                    # a round that says it cannot go on removed nothing
        assert asked, "the index was listed in this round"
    # The index lists every name again, and every process looks afresh.
    whole(tmp_path, bucket, wanted, "fresh-1")
    writer.compact("t")
    whole(tmp_path, bucket, wanted, "fresh-2")
    found = search(writer)
    assert ids_of(found) == wanted and not found.get("partial")


@pytest.mark.parametrize("bucket", PLACES)
def test_a_reservation_the_listing_leaves_out_keeps_its_segment(tmp_path, monkeypatch, bucket):
    """A writer that put its segment in place and did not get to say that it is
    published: its receipt is still the reservation. The sweep cancels such a
    reservation first and removes the segment on a later look. A listing without the
    reservation is no reason to skip that order."""
    writer, receipt, segment = published_by_receipt(tmp_path, monkeypatch, bucket)
    with open(stored(tmp_path)[receipt], "wb") as handle:
        handle.write(PENDING)
    written(tmp_path, segment, 2 * store.UNACKED_SECONDS)
    with monkeypatch.context() as patch:
        asked = leave_out(patch, bucket, receipt, ALWAYS)
        writer.compact("t")
        assert asked
    assert segment in stored(tmp_path), "the segment of a writer nobody fenced stays"
    assert open(stored(tmp_path)[receipt], "rb").read() == PENDING


@pytest.mark.parametrize("bucket", PLACES)
def test_a_cancellation_the_listing_leaves_out_does_not_keep_its_segment(
        tmp_path, monkeypatch, bucket):
    """The segment of a cancelled publication is what a sweep is there to remove, and
    the void receipt stays: it is the answer for the writer that asks."""
    writer, receipt, segment = published_by_receipt(tmp_path, monkeypatch, bucket)
    with open(stored(tmp_path)[receipt], "wb") as handle:
        handle.write(VOID)
    written(tmp_path, segment, 2 * store.UNACKED_SECONDS)
    with monkeypatch.context() as patch:
        leave_out(patch, bucket, receipt, ALWAYS)
        writer.compact("t")
    assert segment not in stored(tmp_path)
    assert open(stored(tmp_path)[receipt], "rb").read() == VOID
    whole(tmp_path, bucket, ["1"], "fresh")


# -- the one question both go by ----------------------------------------------------------


@pytest.mark.parametrize("bucket", PLACES)
def test_the_receipt_of_a_segment_is_asked_for_by_its_name(tmp_path, monkeypatch, bucket):
    """What the receipt says, whatever is listed: published, a reservation, a
    cancellation, or that there is none."""
    writer, receipt, _segment = published_by_receipt(tmp_path, monkeypatch, bucket)
    folder = writer._folder("t")
    leave_out(monkeypatch, bucket, receipt, ALWAYS)
    folder.refresh()
    loose, = folder.survey().loose
    path = stored(tmp_path)[receipt]
    assert folder._receipt_said(loose) == 0 and folder._stands(loose)
    assert folder._left_out([loose])
    for content, stands in ((PENDING, True), (VOID, False)):
        with open(path, "wb") as handle:
            handle.write(content)
        assert folder._receipt_said(loose) == len(content)
        assert folder._stands(loose) is stands and not folder._left_out([loose])
    os.unlink(path)
    assert folder._receipt_said(loose) is None
    assert not folder._stands(loose) and not folder._left_out([loose])


@pytest.mark.parametrize("bucket", PLACES)
def test_a_receipt_that_cannot_be_asked_for_keeps_its_segment(tmp_path, monkeypatch, bucket):
    """When the question fails, nothing says that the segment was not published: it
    stays, and the look does not say that nothing is left out."""
    writer, receipt, segment = published_by_receipt(tmp_path, monkeypatch, bucket)
    written(tmp_path, segment, 2 * store.UNACKED_SECONDS)
    folder = writer._folder("t")

    def failing(item):
        raise EngineError("chunk engine: cannot read the receipt") if bucket \
            else OSError(5, "Input/output error")

    with monkeypatch.context() as patch:
        leave_out(patch, bucket, receipt, ALWAYS)
        patch.setattr(type(folder), "_receipt_said", lambda self, item: failing(item))
        folder.refresh()
        loose, = folder.survey().loose
        assert folder._stands(loose) and folder._left_out([loose])
        writer.compact("t")
    assert segment in stored(tmp_path)
    whole(tmp_path, bucket, ["1", "2"], "fresh")
