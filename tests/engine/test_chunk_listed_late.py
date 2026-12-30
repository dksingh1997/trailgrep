"""A folder that lists a segment late, and the index that was called damaged for it.

A look at the index goes by the names its folder lists. A segment that the commit
record or a receipt names and that is not listed means the index is damaged, and no
search is run: it would answer without events and not say so. A look that finds that
looks once more, because the listing may be from before the segment was put in place.

A folder that is shared into a virtual machine (the shared folders of Docker Desktop
did it twice in 17,240 searches beside four writers) can list the receipt of a
segment and not yet the segment, which was put in place before the receipt was
published, and can do so twice in a row. The search failed with "the index is
damaged" although every file was there.

Now the files are asked before the index is called damaged. A segment that is there
when it is asked for by its name was listed late: the look is repeated, for a
bounded time. So it is when the commit record after the one the look went by is
there: the segments the look misses were merged away by it. A segment that is not
there, with no newer record, is damage, at once, as before.

A listing that shows no commit record at all, of an index whose record this process
has read before, is treated the same way: that record, and those after it, are asked
for by their names.

A listing that leaves out the receipt of a published segment did worse. The one that
merged the segment away wrote a commit record that did not speak for it, removed
the segment, and left the receipt, which its look had not listed. From then on every
look found a published segment that is not stored: the index was called damaged for
good, with all its events in the merged segment. Now the receipt of a segment is
removed by its name before the segment is.
"""

import os
import time

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.chunk import store
from trailgrep.engine.chunk.commit import number_of
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.chunk.segment import SUFFIX


#: Longer than any test here may take: a look that waited this long would show.
LONG_WAIT = 30.0
#: What a call that does not wait stays well under.
NO_WAIT = 5.0
#: A wait that is short enough to be sat out by a test.
SHORT_WAIT = 0.05


def pair(root):
    def open_one(cache):
        return ChunkEngine(str(root / "data"), scan_workers=0,
                           cache_dir=str(root / cache), lease_settle=0, grace_seconds=0)

    writer, other = open_one("writer"), open_one("reader")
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


def segments(engine):
    """The names of the segment files of the index."""
    return sorted(name for name in os.listdir(engine._folder("t").path)
                  if name.endswith(SUFFIX))


def records(engine):
    """The names of the commit records of the index, oldest first."""
    return sorted(name for name in os.listdir(engine._folder("t").path)
                  if number_of(name) is not None)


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


@pytest.mark.parametrize("looks", [2, 3, 6])
def test_a_segment_the_folder_lists_late_is_waited_for(tmp_path, monkeypatch, looks):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT, raising=False)
    writer, other = pair(tmp_path)
    writer.ingest("t", [event(1)])
    asked = late(monkeypatch, other, looks, segments(writer))
    started = time.monotonic()
    assert ids(other) == ["1"]
    assert time.monotonic() - started < NO_WAIT
    assert len(asked) > looks
    assert ids(other) == ["1"]


def test_a_writer_whose_folder_lists_late_still_stores_its_events(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT, raising=False)
    writer, other = pair(tmp_path)
    writer.ingest("t", [event(1)])
    late(monkeypatch, writer, 3, segments(writer))
    answer = writer.ingest("t", [event(2)])
    assert answer["ingested"] == 1 and not answer["rejected"]
    assert ids(writer) == ["1", "2"]
    assert ids(other) == ["1", "2"]


def test_a_commit_record_the_folder_lists_late_is_waited_for(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT, raising=False)
    writer, other = pair(tmp_path)
    writer.ingest("t", [event(1)])
    writer.ingest("t", [event(2)])
    folder = writer._folder("t").path
    older, = records(writer)
    with open(os.path.join(folder, older), "rb") as handle:
        kept = handle.read()
    merged_away = segments(writer)
    assert writer.compact("t") == 1
    newest, = records(writer)
    assert newest != older and not set(merged_away) & set(segments(writer))
    # As while the record before is still kept: it names two segments that are gone.
    with open(os.path.join(folder, older), "wb") as out:
        out.write(kept)
    asked = late(monkeypatch, other, 3, [newest])
    started = time.monotonic()
    assert ids(other) == ["1", "2"]
    assert time.monotonic() - started < NO_WAIT
    assert len(asked) > 3


def test_a_segment_that_is_gone_is_damage_at_once(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT, raising=False)
    writer, other = pair(tmp_path)
    writer.ingest("t", [event(1)])
    name, = segments(writer)
    os.unlink(os.path.join(writer._folder("t").path, name))
    started = time.monotonic()
    with pytest.raises(EngineError, match="is damaged"):
        ids(other)
    assert time.monotonic() - started < NO_WAIT


def test_one_segment_gone_beside_one_listed_late_is_damage_once_the_other_is_listed(
        tmp_path, monkeypatch):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT, raising=False)
    writer, other = pair(tmp_path)
    writer.ingest("t", [event(1)])
    first, = segments(writer)
    writer.ingest("t", [event(2)])
    second, = [name for name in segments(writer) if name != first]
    os.unlink(os.path.join(writer._folder("t").path, first))
    late(monkeypatch, other, 4, [second])
    started = time.monotonic()
    with pytest.raises(EngineError, match="is damaged") as caught:
        ids(other)
    assert time.monotonic() - started < NO_WAIT
    # The one that is gone is named, and the one that was only listed late is not.
    assert first[:-len(SUFFIX)] in str(caught.value)
    assert second[:-len(SUFFIX)] not in str(caught.value)


def test_a_folder_that_stays_behind_is_said_to_be_behind(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", SHORT_WAIT, raising=False)
    writer, other = pair(tmp_path)
    writer.ingest("t", [event(1)])
    name, = segments(writer)
    asked = late(monkeypatch, other, None, [name])
    started = time.monotonic()
    with pytest.raises(EngineError, match="does not list") as caught:
        ids(other)
    assert time.monotonic() - started >= SHORT_WAIT
    assert "is damaged" not in str(caught.value)
    assert name[:-len(SUFFIX)] in str(caught.value)
    assert len(asked) > 2
    # Nothing was changed by the look: once the folder lists it, the event is found.
    monkeypatch.undo()
    assert ids(other) == ["1"]


def test_with_no_wait_a_segment_listed_late_twice_ends_the_look(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", 0.0, raising=False)
    writer, other = pair(tmp_path)
    writer.ingest("t", [event(1)])
    asked = late(monkeypatch, other, 2, segments(writer))
    with pytest.raises(EngineError, match="does not list"):
        ids(other)
    assert len(asked) == 2
    assert ids(other) == ["1"]


def test_a_segment_listed_late_once_needs_no_wait(tmp_path, monkeypatch):
    # As before the change: the second look of a look that suspects damage.
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", 0.0, raising=False)
    writer, other = pair(tmp_path)
    writer.ingest("t", [event(1)])
    late(monkeypatch, other, 1, segments(writer))
    assert ids(other) == ["1"]


def test_a_receipt_a_listing_left_out_does_not_outlive_its_segment(tmp_path, monkeypatch):
    writer, other = pair(tmp_path)
    writer.ingest("t", [event(1)])
    # The second batch is published and no commit record names it: its receipt does.
    monkeypatch.setattr(writer, "_maintain", lambda *args, **kwargs: None)
    writer.ingest("t", [event(2)])
    monkeypatch.undo()
    folder = os.path.realpath(writer._folder("t").path)
    receipt, = [name for name in os.listdir(folder) if name.startswith("added.")]
    assert os.path.getsize(os.path.join(folder, receipt)) == 0
    assert ids(other) == ["1", "2"]
    before = len(segments(writer))
    real = os.listdir

    def listed(path="."):
        names = real(path)
        if os.path.realpath(str(path)) != folder:
            return names
        if len([name for name in names if name.endswith(SUFFIX)]) <= before:
            return names
        # From the merged segment on, the listing leaves the receipt out.
        return [name for name in names if name != receipt]

    monkeypatch.setattr(os, "listdir", listed)
    assert writer.compact("t") == 1
    monkeypatch.undo()
    assert ids(other) == ["1", "2"]
    assert ids(writer) == ["1", "2"]
    assert not [name for name in os.listdir(folder) if name.startswith("added.")]
    writer.ingest("t", [event(3)])
    assert ids(other) == ["1", "2", "3"]


def test_the_receipt_of_a_cancelled_publication_stays_when_its_segment_is_removed(tmp_path):
    writer, other = pair(tmp_path)
    writer.ingest("t", [event(1)])
    folder = writer._folder("t")
    segment, = folder.survey().live()
    name = store.receipt_name(segment.id, segment.size, segment.index_uid)
    with open(os.path.join(folder.path, name), "wb") as out:
        out.write(store.VOID)
    folder._settle_one(segment)
    with open(os.path.join(folder.path, name), "rb") as handle:
        assert handle.read() == store.VOID


@pytest.mark.parametrize("looks", [2, 5])
def test_a_listing_without_the_only_commit_record_is_waited_for(tmp_path, monkeypatch, looks):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT, raising=False)
    writer, other = pair(tmp_path)
    writer.ingest("t", [event(1)])
    assert ids(other) == ["1"]              # the reader has read the record
    writer.ingest("t", [event(2)])          # and is one record behind by now
    asked = late(monkeypatch, other, looks, records(writer))
    started = time.monotonic()
    assert ids(other) == ["1", "2"]
    assert time.monotonic() - started < NO_WAIT
    assert len(asked) > looks


def test_a_commit_record_that_is_gone_is_damage_at_once(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT, raising=False)
    writer, other = pair(tmp_path)
    writer.ingest("t", [event(1)])
    assert ids(other) == ["1"]
    for name in records(writer):
        os.unlink(os.path.join(writer._folder("t").path, name))
    started = time.monotonic()
    with pytest.raises(EngineError, match="its commit record is not stored"):
        ids(other)
    assert time.monotonic() - started < NO_WAIT
