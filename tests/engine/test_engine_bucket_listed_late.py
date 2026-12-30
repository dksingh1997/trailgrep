"""A bucket that lists an object late, and the index that was called damaged for it.

A look at an index in a bucket goes by one listing of its objects. A segment that the
commit record or a receipt names and that the listing does not show means that the
index is damaged, and no search is run: it would answer without events and not say
so. A look that finds that lists once more.

For an index in a folder the files are then asked for by their names, because a
listing is not the truth about what is stored: a segment that is there was listed
late, and so was the commit record after the one the look went by, by which the
segments the look misses were merged away. The look is repeated for a bounded time,
and after that the call says that the listing is behind, not that the index is
damaged. `trailgrep engine repair` asks the same way before it goes on without a
segment, and before it takes in a segment without a receipt.

In a bucket two listings that agreed were believed. A store that listed an object
late twice had the index called damaged, with every object in its place, and the
way out the message named was `repair`. `repair --without-record` took in a segment
whose cancellation the listing had left out. Now the look of a bucket asks as the
look of a folder does, by the keys of the objects.

The listing is changed at `Bucket.list` of one engine, where the listing of every
store comes through. Nothing here depends on time: a listing is late for a number
of listings, and what is asserted is how often the index was listed.
"""

import os

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.chunk import store
from trailgrep.engine.chunk.commit import number_of
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.chunk.receipt import VOID
from trailgrep.engine.chunk.segment import SUFFIX

#: Longer than any test here may take: a look that waited this long would show.
LONG_WAIT = 30.0
#: A wait that is short enough to be sat out by a test.
SHORT_WAIT = 0.05
#: What the name of a receipt begins with.
RECEIPT = "added."


def opened(root, cache="reader"):
    """Another machine on the bucket of the test: a folder opened as a bucket."""
    return ChunkEngine(str(root / "data"), scan_workers=0, as_bucket=True,
                       cache_dir=str(root / cache), lease_settle=0, grace_seconds=0)


@pytest.fixture
def writer(tmp_path, monkeypatch):
    """The engine that writes the index `t`. A commit record names every batch at
    once, as it does in a folder, unless a test says otherwise; and `repair` does not
    wait for a writer to finish: what protects a segment here is not its age."""
    monkeypatch.setattr(store, "SEAL_SECONDS", 0.0)
    monkeypatch.setattr(store, "UNACKED_AFTER", 0.0)
    engine = opened(tmp_path, "writer")
    engine.create_index("t")
    return engine


def event(number):
    return {"_time": "2026-12-20T10:00:00Z", "_type": "custom:json",
            "_id": "e%d" % number, "n": number}


def ids(reader):
    """The numbers of the events a search returns. The answer is whole and exact."""
    found = reader.search(["t"], {"size": 100, "track_total_hits": True,
                                  "query": {"match_all": {}}})
    assert not found.get("partial")
    assert found["hits"]["total"] == {"value": len(found["hits"]["hits"]), "relation": "eq"}
    return sorted(int(hit["_source"]["_id"][1:]) for hit in found["hits"]["hits"])


def where(engine):
    """The folder behind the bucket that holds the objects of the index."""
    return os.path.join(engine.bucket.folder, engine._folder("t").group)


def named(engine, kind):
    """The names of the objects of the index that are segments, commit records or
    receipts."""
    is_kind = {"segments": lambda name: name.endswith(SUFFIX),
               "records": lambda name: number_of(name) is not None,
               "receipts": lambda name: name.startswith(RECEIPT)}[kind]
    return sorted(name for name in os.listdir(where(engine)) if is_kind(name))


def stored(engine):
    """Every object of the index with what it holds, but its leases and the object
    that holds the footers of its segments, which `repair` writes once more."""
    found = {}
    for name in os.listdir(where(engine)):
        if "lease" not in name and not name.startswith("footers."):
            with open(os.path.join(where(engine), name), "rb") as handle:
                found[name] = handle.read()
    return found


def late(monkeypatch, engine, looks, hidden):
    """Make the bucket list the index without the names `hidden` the first `looks`
    times this engine lists it, as a store does that lists an object late; `looks`
    None: every time. Returns one item for each listing that was asked for."""
    real, prefix = engine.bucket.list, engine._folder("t").prefix
    asked = []

    def listed(asked_for, delimiter=None):
        found = real(asked_for, delimiter)
        if asked_for != prefix:
            return found
        asked.append(len(found))
        if looks is not None and len(asked) > looks:
            return found
        return [info for info in found if info.key[len(prefix):] not in hidden]

    monkeypatch.setattr(engine.bucket, "list", listed)
    return asked


def remove(engine, names):
    for name in names:
        os.unlink(os.path.join(where(engine), name))


# -- a search --------------------------------------------------------------------------


@pytest.mark.parametrize("looks", [2, 3, 6])
def test_a_segment_the_bucket_lists_late_is_waited_for(tmp_path, monkeypatch, writer, looks):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT)
    writer.ingest("t", [event(1)])
    reader = opened(tmp_path)
    asked = late(monkeypatch, reader, looks, named(writer, "segments"))
    assert ids(reader) == [1]
    assert len(asked) == looks + 1                  # and not for the long wait
    assert ids(reader) == [1]


def test_a_segment_listed_late_once_needs_no_wait(tmp_path, monkeypatch, writer):
    """As before the change: the second look of a look that suspects damage."""
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", 0.0)
    writer.ingest("t", [event(1)])
    reader = opened(tmp_path)
    asked = late(monkeypatch, reader, 1, named(writer, "segments"))
    assert ids(reader) == [1]
    assert len(asked) == 2


def test_with_no_wait_a_segment_listed_late_twice_ends_the_look(tmp_path, monkeypatch, writer):
    """The limit: no time to wait, and the look ends after its second listing."""
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", 0.0)
    writer.ingest("t", [event(1)])
    reader = opened(tmp_path)
    asked = late(monkeypatch, reader, 2, named(writer, "segments"))
    with pytest.raises(EngineError, match="does not name") as caught:
        ids(reader)
    assert "is damaged" not in str(caught.value)
    assert len(asked) == 2
    assert ids(reader) == [1]


def test_a_bucket_that_stays_behind_is_said_to_be_behind(tmp_path, monkeypatch, writer):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", SHORT_WAIT)
    writer.ingest("t", [event(1)])
    name, = named(writer, "segments")
    before = stored(writer)
    reader = opened(tmp_path)
    asked = late(monkeypatch, reader, None, [name])
    with pytest.raises(EngineError, match="does not name") as caught:
        ids(reader)
    assert "is damaged" not in str(caught.value) and "repair" not in str(caught.value)
    assert name in str(caught.value) and store.RECEIPT_WAIT_VARIABLE in str(caught.value)
    assert len(asked) > 2
    # Nothing was changed by the look: once the bucket lists it, the event is found.
    monkeypatch.undo()
    assert stored(writer) == before
    assert ids(reader) == [1]


def test_a_segment_that_is_gone_is_damage_at_once(tmp_path, monkeypatch, writer):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT)
    writer.ingest("t", [event(1)])
    remove(writer, named(writer, "segments"))
    reader = opened(tmp_path)
    asked = late(monkeypatch, reader, 0, [])
    with pytest.raises(EngineError, match="is damaged"):
        ids(reader)
    assert len(asked) == 2                          # listed twice, and not waited for


def test_one_segment_gone_beside_one_listed_late_is_damage_once_the_other_is_listed(
        tmp_path, monkeypatch, writer):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT)
    writer.ingest("t", [event(1)])
    first, = named(writer, "segments")
    writer.ingest("t", [event(2)])
    second, = [name for name in named(writer, "segments") if name != first]
    remove(writer, [first])
    reader = opened(tmp_path)
    asked = late(monkeypatch, reader, 4, [second])
    with pytest.raises(EngineError, match="is damaged") as caught:
        ids(reader)
    # The one that is gone is named, and the one that was only listed late is not.
    assert first[:-len(SUFFIX)] in str(caught.value)
    assert second[:-len(SUFFIX)] not in str(caught.value)
    assert len(asked) == 6


def test_a_writer_whose_bucket_lists_late_still_stores_its_events(tmp_path, monkeypatch, writer):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT)
    writer.ingest("t", [event(1)])
    late(monkeypatch, writer, 3, named(writer, "segments"))
    assert writer.ingest("t", [event(2)]) == {"ingested": 1, "rejected": 0}
    assert ids(writer) == [1, 2]
    assert ids(opened(tmp_path)) == [1, 2]


def test_a_commit_record_the_bucket_lists_late_is_waited_for(tmp_path, monkeypatch, writer):
    """The listing shows the record before the newest, which is still stored, as it
    is for a moment after every commit: the segments it names were merged away."""
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT)
    writer.ingest("t", [event(1)])
    writer.ingest("t", [event(2)])
    older, = named(writer, "records")
    kept = stored(writer)[older]
    merged_away = named(writer, "segments")
    assert writer.compact("t") == 1
    newest, = named(writer, "records")
    assert newest != older and not set(merged_away) & set(named(writer, "segments"))
    with open(os.path.join(where(writer), older), "wb") as out:
        out.write(kept)
    reader = opened(tmp_path)
    asked = late(monkeypatch, reader, 3, [newest])
    assert ids(reader) == [1, 2]
    assert len(asked) == 4


@pytest.mark.parametrize("looks", [2, 5])
def test_a_listing_without_the_only_commit_record_is_waited_for(tmp_path, monkeypatch, writer,
                                                               looks):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT)
    writer.ingest("t", [event(1)])
    reader = opened(tmp_path)
    assert ids(reader) == [1]                       # the reader has read the record
    writer.ingest("t", [event(2)])                  # and is one record behind by now
    asked = late(monkeypatch, reader, looks, named(writer, "records"))
    assert ids(reader) == [1, 2]
    assert len(asked) == looks + 1


def test_a_commit_record_that_is_gone_is_damage_at_once(tmp_path, monkeypatch, writer):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT)
    writer.ingest("t", [event(1)])
    reader = opened(tmp_path)
    assert ids(reader) == [1]
    remove(writer, named(writer, "records"))
    asked = late(monkeypatch, reader, 0, [])
    with pytest.raises(EngineError, match="its commit record is not stored"):
        ids(reader)
    assert len(asked) == 2


# -- a repair --------------------------------------------------------------------------

OPTIONS = [{}, {"unacknowledged": "adopt"}, {"unacknowledged": "drop"}, {"without_record": True}]
OPTION_IDS = ["plain", "adopt", "drop", "without-record"]


@pytest.mark.parametrize("looks", [1, 2, 5])
def test_a_repair_does_not_give_up_a_segment_the_bucket_lists_late(tmp_path, monkeypatch,
                                                                  writer, looks):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT)
    writer.ingest("t", [event(1)])
    writer.ingest("t", [event(2)])
    before = stored(writer)
    repairer = opened(tmp_path, "repairer")
    asked = late(monkeypatch, repairer, looks, named(writer, "segments")[:1])
    done = repairer.repair("t")
    assert done["lost_segments"] == [] and not done["record_rewritten"]
    assert len(asked) > looks
    monkeypatch.undo()
    assert stored(writer) == before and ids(opened(tmp_path)) == [1, 2]


@pytest.mark.parametrize("options", OPTIONS, ids=OPTION_IDS)
def test_a_segment_the_bucket_never_lists_stops_the_repair(tmp_path, monkeypatch, writer,
                                                           options):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", SHORT_WAIT)
    writer.ingest("t", [event(1)])
    writer.ingest("t", [event(2)])
    before = stored(writer)
    hidden = named(writer, "segments")[:1]
    repairer = opened(tmp_path, "repairer")
    late(monkeypatch, repairer, None, hidden)
    with pytest.raises(EngineError, match="does not name") as stopped:
        repairer.repair("t", **options)
    assert hidden[0] in str(stopped.value)
    monkeypatch.undo()
    assert stored(writer) == before, "nothing was written, removed or changed"
    assert ids(opened(tmp_path)) == [1, 2]
    # In a bucket that lists what it holds, the same command finds nothing to do.
    assert opened(tmp_path, "again").repair("t", **options)["lost_segments"] == []
    assert ids(opened(tmp_path)) == [1, 2]


def test_a_repair_gives_up_a_segment_that_is_gone_without_a_wait(tmp_path, monkeypatch, writer):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT)
    writer.ingest("t", [event(1)])
    writer.ingest("t", [event(2)])
    first = named(writer, "segments")[0]
    remove(writer, [first])
    repairer = opened(tmp_path, "repairer")
    done = repairer.repair("t")
    assert done["lost_segments"] == [first[:-len(SUFFIX)]] and done["record_rewritten"]
    assert len(ids(opened(tmp_path))) == 1


def cancelled(writer):
    """Ingest event 2 twice: the first publication is cancelled, which leaves its
    segment and a void receipt, and the caller sends it again. Returns the name of
    the void receipt."""
    def refused(pending, accepted, rejected):
        raise RuntimeError("the checkpoint store does not answer")

    with pytest.raises(RuntimeError):
        with writer.checkpoint_publication(refused):
            writer.ingest("t", [event(2)])
    (void,) = [name for name in named(writer, "receipts")
               if os.path.getsize(os.path.join(where(writer), name)) == len(VOID)]
    writer.ingest("t", [event(2)])
    return void


def test_a_cancellation_that_is_not_listed_is_asked_for_before_its_batch_is_taken_in(
        tmp_path, monkeypatch, writer):
    """The commit record is lost, and `repair` is told to go on without it: it takes
    the segments of new events by what is stored. A void receipt says that its
    segment was cancelled and sent again. Left out of the listing, the cancelled
    batch was taken in beside the one that was sent again."""
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", SHORT_WAIT)
    writer.ingest("t", [event(1)])
    void = cancelled(writer)
    assert ids(opened(tmp_path)) == [1, 2]
    remove(writer, named(writer, "records"))
    before = stored(writer)
    repairer = opened(tmp_path, "repairer")
    late(monkeypatch, repairer, None, [void])
    with pytest.raises(EngineError, match="does not name") as stopped:
        repairer.repair("t", without_record=True)
    assert void in str(stopped.value)
    monkeypatch.undo()
    assert stored(writer) == before

    # Listed late and then listed: the cancelled batch stays out.
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", SHORT_WAIT)
    repairer = opened(tmp_path, "later")
    asked = late(monkeypatch, repairer, 2, [void])
    assert repairer.repair("t", without_record=True)["record_rewritten"]
    assert len(asked) > 2
    monkeypatch.undo()
    assert ids(opened(tmp_path)) == [1, 2]


@pytest.mark.parametrize("looks", [2, 5])
def test_no_record_listed_to_a_machine_that_has_read_none_is_listed_again(
        tmp_path, monkeypatch, writer, looks):
    monkeypatch.setattr(store, "SEAL_SECONDS", 60)      # receipts that a new record takes
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT)
    writer.ingest("t", [event(1)])
    before = stored(writer)
    for number, options in enumerate(({}, {"without_record": True})):
        repairer = opened(tmp_path, "repairer%d" % number)      # it has never read the record
        asked = late(monkeypatch, repairer, looks, named(writer, "records"))
        done = repairer.repair("t", **options)
        assert len(asked) > looks
        assert done["lost_segments"] == [] and not done["record_rewritten"]
        monkeypatch.undo()
        monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT)
        assert stored(writer) == before


def test_no_record_listed_to_a_machine_that_has_read_it_stops_the_repair(tmp_path, monkeypatch,
                                                                       writer):
    monkeypatch.setattr(store, "SEAL_SECONDS", 60)
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", SHORT_WAIT)
    writer.ingest("t", [event(1)])
    before = stored(writer)
    repairer = opened(tmp_path, "repairer")
    assert ids(repairer) == [1]                     # it has read the record
    late(monkeypatch, repairer, None, named(writer, "records"))
    with pytest.raises(EngineError, match="does not name"):
        repairer.repair("t", without_record=True)
    monkeypatch.undo()
    assert stored(writer) == before and ids(opened(tmp_path)) == [1]


def test_a_record_that_is_gone_is_still_said_to_be_gone(tmp_path, monkeypatch, writer):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", SHORT_WAIT)
    writer.ingest("t", [event(1)])
    remove(writer, named(writer, "records"))
    for repairer in (writer, opened(tmp_path, "repairer")):     # has read it, and has not
        with pytest.raises(EngineError, match="--without-record") as stopped:
            repairer.repair("t")
        assert stopped.value.status == 409
    assert opened(tmp_path, "again").repair("t", without_record=True)["record_rewritten"]
    assert ids(opened(tmp_path)) == [1]
