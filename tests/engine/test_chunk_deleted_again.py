"""Events that a deletion took out of an index and that are stored again.

A copy that keeps what the index removed stores a segment again, and its receipt
with it. Where a merge had taken the segment in, the merged segment says so and the
old one is left out (`test_chunk_repair_replaced.py`). A segment all of whose
events were deleted has no such witness: no segment of the index holds any of its
events. With its receipt it was a published segment like any other. A search
returned the deleted events, `engine verify --deep` said ok, and `engine repair`
said that nothing was lost. `engine repair --without-record` took such a segment in
without its receipt as well.

The settings of the index remember its deletions. A deletion takes the events that
match it out of every segment of the index, so a segment that was written before a
deletion and holds events that match it was no part of the index when the deletion
ran. `verify` and `repair` now ask the segments that no commit record names yet,
`verify --deep` asks every segment, and so does `repair` after it wrote a record
from the segments alone. They say which segment holds how many such events. Nothing
is removed: the deletion is made again, and that removes them.
"""

import os
import time

import pytest

from trailgrep.engine.chunk import store
from trailgrep.engine.chunk.commit import number_of
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.chunk.segment import SUFFIX

SECRET = 'tag:"secret"'


def events(tag, number, at="2026-12-20T10:00:%02dZ"):
    return [{"_time": at % (place % 60), "_type": "custom:json", "tag": tag, "n": place}
            for place in range(number)]


def rows(engine):
    """Every event a search of the index returns, as `(tag, n)`: an event that is
    returned twice is in the list twice. The answer has to be a whole one."""
    answer = engine.search(["main"], {"size": 1000, "track_total_hits": True,
                                      "query": {"match_all": {}}})
    assert answer["hits"]["total"]["relation"] == "eq" and not answer.get("partial")
    return sorted((hit["_source"]["tag"], hit["_source"]["n"])
                  for hit in answer["hits"]["hits"])


def of(tag, number):
    return [(tag, place) for place in range(number)]


FIFTEEN = sorted(of("a", 7) + of("b", 5) + of("c", 3))


class Spot(object):
    """Where an index is stored, a folder or a bucket (a folder opened as one), and
    engines on it: each `open` is another process, or another machine with a cache
    of its own."""

    def __init__(self, root, kind):
        self.root, self.kind, self.opened = root, kind, 0

    def open(self):
        self.opened += 1
        if self.kind == "folder":
            return ChunkEngine(str(self.root / "data"), scan_workers=0)
        return ChunkEngine(str(self.root / "data"), scan_workers=0, as_bucket=True,
                           cache_dir=str(self.root / ("cache-%d" % self.opened)),
                           lease_settle=0, grace_seconds=0)

    def files(self):
        """The folder the files of the index are in, whichever kind of store it is."""
        chunk = self.open()
        folder = chunk._folder("main", must_exist=False)
        if chunk.bucket is None:
            return folder.path
        return os.path.join(chunk.bucket.folder, folder.group)

    def names(self):
        return sorted(os.listdir(self.files()))

    def segments(self):
        return [name for name in self.names() if name.endswith(SUFFIX)]

    def kept(self, segment):
        """A segment and its receipt, as a copy that keeps them has them."""
        found = {}
        for name in self.names():
            if name == segment or name.startswith("added." + segment[:-len(SUFFIX)] + "."):
                with open(os.path.join(self.files(), name), "rb") as handle:
                    found[name] = handle.read()
        return found

    def put_back(self, kept):
        for name, data in kept.items():
            with open(os.path.join(self.files(), name), "wb") as out:
                out.write(data)

    def lose_the_record(self):
        for name in self.names():
            if number_of(name) is not None:
                os.unlink(os.path.join(self.files(), name))


@pytest.fixture(params=["folder", "bucket"])
def spot(request, tmp_path):
    return Spot(tmp_path, request.param)


@pytest.fixture(autouse=True)
def settings(monkeypatch):
    # A segment of new events keeps its receipt until a commit record names it, in
    # a folder as in a bucket, and one is "written before" a deletion by its time
    # alone: no two minutes are waited for here.
    monkeypatch.setattr(store, "SEAL_SECONDS", 60)
    monkeypatch.setattr(store, "UNACKED_AFTER", 0.0)
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", 0.02)


def past(segment):
    """Wait until the clock is past the millisecond this segment was written in:
    the ids of segments and the deletions are stamped in milliseconds."""
    while int(time.time() * 1000) <= int(segment[:13], 16) + 1:
        pass


def went_on(engine):
    """Two more batches and two merges: the commit record no longer says what the
    deletion removed, as it does for the two records after it."""
    for tag, number in (("b", 5), ("c", 3)):
        engine.ingest("main", events(tag, number))
        engine.compact("main")


def deleted_whole(spot):
    """An index of 15 events, after a deletion took all 4 events of its second
    segment out and the index went on. Returns `(the engine, the name of that
    segment, the segment and its receipt as they were)`."""
    engine = spot.open()
    engine.create_index("main")
    engine.ingest("main", events("a", 7))
    before = spot.segments()
    engine.ingest("main", events("secret", 4))
    (second,) = [name for name in spot.segments() if name not in before]
    kept = spot.kept(second)
    assert len(kept) == 2, "the segment and its receipt"
    past(second)
    engine.delete_matching("main", SECRET)
    went_on(engine)
    assert rows(engine) == FIFTEEN and not set(kept) & set(spot.names())
    return engine, second, kept


def test_deleted_events_that_a_copy_stores_again_are_not_verified(spot):
    engine, second, kept = deleted_whole(spot)
    spot.put_back(kept)
    verified = spot.open().verify_index("main")
    assert verified["unresolved"] == 1, "4 deleted events are searched again: %r" % (verified,)
    (found,) = verified["deleted_events"]
    assert (found["segment"], found["events"], found["query"]) == (
        second[:-len(SUFFIX)], 4, SECRET)
    assert spot.open().verify_index("main", deep=True)["unresolved"] == 1

    done = spot.open().repair("main")
    assert done["lost_segments"] == [] and not done["record_rewritten"]
    assert [(item["segment"], item["events"]) for item in done["deleted_events"]] == [
        (second[:-len(SUFFIX)], 4)]
    assert set(kept) <= set(spot.names()), "repair removes nothing of it"

    # What there is to do: the deletion is made again.
    spot.open().delete_matching("main", SECRET)
    for deep in (False, True):
        verified = spot.open().verify_index("main", deep=deep)
        assert (verified["events"], verified["unresolved"]) == (15, 0)
        assert "deleted_events" not in verified
    assert "deleted_events" not in spot.open().repair("main")
    assert rows(spot.open()) == FIFTEEN


def test_a_deep_verification_finds_them_after_a_commit_record_named_the_segment(spot):
    engine, second, kept = deleted_whole(spot)
    spot.put_back(kept)
    sealer = spot.open()
    sealer.compact("main")                  # the next commit record names the segment
    sealer.close()
    assert spot.open().verify_index("main")["unresolved"] == 0, \
        "without --deep only the segments no record names are asked"
    verified = spot.open().verify_index("main", deep=True)
    assert verified["unresolved"] == 1
    assert [item["events"] for item in verified["deleted_events"]] == [4]
    spot.open().delete_matching("main", SECRET)
    verified = spot.open().verify_index("main", deep=True)
    assert (verified["events"], verified["unresolved"]) == (15, 0)
    assert rows(spot.open()) == FIFTEEN


def test_repair_without_the_record_says_which_deleted_events_it_brought_back(spot):
    """The copy came without the commit record and without the receipt: the segment
    is one `--without-record` keeps in the index, because the lost record may have
    named it."""
    engine, second, kept = deleted_whole(spot)
    spot.put_back(dict((name, data) for name, data in kept.items() if name == second))
    spot.lose_the_record()
    done = spot.open().repair("main", without_record=True)
    assert done["record_rewritten"]
    assert second[:-len(SUFFIX)] in [item["segment"] for item in done["assumed"]]
    assert [(item["segment"], item["events"], item["query"])
            for item in done["deleted_events"]] == [(second[:-len(SUFFIX)], 4, SECRET)]
    spot.open().delete_matching("main", SECRET)
    assert rows(spot.open()) == FIFTEEN
    assert spot.open().verify_index("main", deep=True)["unresolved"] == 0


# ------------------------------------------------------------- what is no such segment


def whole(spot, expected):
    for deep in (False, True):
        verified = spot.open().verify_index("main", deep=deep)
        assert verified["unresolved"] == 0 and "deleted_events" not in verified, verified
    done = spot.open().repair("main")
    assert "deleted_events" not in done and done["lost_segments"] == []
    assert rows(spot.open()) == sorted(expected)


def test_an_index_after_a_deletion_verifies(spot):
    engine, second, kept = deleted_whole(spot)
    whole(spot, FIFTEEN)


def test_events_that_were_written_after_the_deletion_are_not_such_events(spot):
    """The same events sent again after the deletion are new events: the deletion
    was of what the index held then."""
    engine, second, kept = deleted_whole(spot)
    engine.ingest("main", events("secret", 2))
    whole(spot, FIFTEEN + of("secret", 2))
    engine.compact("main")
    whole(spot, FIFTEEN + of("secret", 2))


def test_a_deletion_that_left_events_in_a_segment_is_not_found_in_it(spot):
    """A segment that lost some of its events is written again: what is left of it
    matches no deletion, and its first form stored again is told by the merged
    segment (`test_chunk_repair_replaced.py`)."""
    engine = spot.open()
    engine.create_index("main")
    engine.ingest("main", events("a", 7) + events("secret", 4))
    (first,) = spot.segments()
    kept = spot.kept(first)
    past(first)
    engine.delete_matching("main", SECRET)
    went_on(engine)
    whole(spot, FIFTEEN)
    spot.put_back(kept)
    whole(spot, FIFTEEN)


def test_a_deletion_that_was_begun_and_not_finished_says_nothing(spot):
    engine, second, kept = deleted_whole(spot)
    spot.put_back(kept)
    folder = engine._folder("main")
    with folder.locked():
        meta = folder.meta()
        for task in meta["delete_tasks"]:
            task["state"] = "started"
        folder.write_meta(meta)
    verified = spot.open().verify_index("main", deep=True)
    assert verified["unresolved"] == 0 and "deleted_events" not in verified


def test_a_deletion_of_a_time_range_is_asked_for_that_range(spot):
    """Two deletions of the same filter, each for one day, took the 6 events of a
    segment out: each of them is asked for the events of its day."""
    engine = spot.open()
    engine.create_index("main")
    engine.ingest("main", events("a", 7))
    before = spot.segments()
    engine.ingest("main", events("secret", 4)
                  + events("secret", 2, at="2026-12-21T10:00:%02dZ"))
    (second,) = [name for name in spot.segments() if name not in before]
    kept = spot.kept(second)
    past(second)
    day = 1797760800                         # 2026-12-20T10:00:00Z, in seconds
    engine.delete_matching("main", SECRET, start=day, end=day + 3600)
    assert rows(engine) == sorted(of("a", 7) + of("secret", 2))
    engine.delete_matching("main", SECRET, start=day + 86400, end=day + 90000)
    went_on(engine)
    whole(spot, FIFTEEN)
    spot.put_back(kept)
    verified = spot.open().verify_index("main")
    assert verified["unresolved"] == 1, "one segment"
    assert sorted(item["events"] for item in verified["deleted_events"]) == [2, 4]
