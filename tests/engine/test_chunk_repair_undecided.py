"""`engine repair` and `engine verify` where what is stored can be read two ways.

A copy of an index can hold more than the index did at any one moment: a segment
the index had replaced and removed, an older commit record without the newest one.
Most of that the engine can tell (`test_chunk_repair_replaced.py`). Two states it
cannot, and it took one reading of each for the truth:

- **The record is lost, and two segments hold the same events.** `repair
  --without-record` writes a record from what the stored segments say of each other.
  A segment that was written in the place of others says which ones it replaced, one
  step back and no further. An old one from two steps back, stored again, is replaced
  by nothing that is stored, so it was taken in beside the segment that holds its
  events: a search counted 22 events for 15, called the count exact, and `engine
  verify --deep` said ok.

- **The record is not the newest.** A copy that holds an older commit record and
  the merged segment of a newer one, and not the newer record, was read as the index
  at the older record. The merged segment was a rewrite nobody had committed: `verify`
  said ok for 7 of 15 events, `repair` said that nothing was lost, and an hour later
  a sweep removed the merged segment, with the only copy of the other 8. Where the
  segment the older record names was not in the copy, `repair` gave that one up and
  left an index of no events, exact, beside a stored segment that held all 15.

The engine can see both. A merge or a deletion writes all the events of a segment
into one other segment, so the segments an index is read by never share a segment
of origin (`Segment.origin_numbers`): two that do hold events twice. And what a
rewrite replaced is removed only after a commit record names the rewrite: a rewrite
that was written after the record, whose sources are gone and whose events the index
does not hold, was named by a record that is not here.

Which of the two readings is the index, nothing that is stored says. So `repair`
changes nothing, says what it found and what there is to choose, and `verify` does
not say ok. The sweep leaves the segment that says the record is behind.
"""

import os
import time

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.chunk import maintain, store
from trailgrep.engine.chunk.commit import Commit, number_of
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.chunk.segment import SUFFIX

FIFTEEN = sorted([("a", place) for place in range(7)] + [("b", place) for place in range(5)]
                 + [("c", place) for place in range(3)])


def events(tag, number):
    return [{"_time": "2026-12-20T10:00:%02dZ" % (place % 60), "_type": "custom:json",
             "tag": tag, "n": place} for place in range(number)]


def rows(engine):
    """Every event a search of the index returns, as `(tag, n)`: an event that is
    returned twice is in the list twice. The answer has to be a whole one."""
    answer = engine.search(["main"], {"size": 1000, "track_total_hits": True,
                                      "query": {"match_all": {}}})
    assert answer["hits"]["total"]["relation"] == "eq" and not answer.get("partial")
    return sorted((hit["_source"]["tag"], hit["_source"]["n"])
                  for hit in answer["hits"]["hits"])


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

    def records(self):
        return [name for name in self.names() if number_of(name) is not None]

    def read(self, name):
        with open(os.path.join(self.files(), name), "rb") as handle:
            return handle.read()

    def put(self, name, data, age=7200):
        """The file is in the index again, with an old time, as a copy that keeps
        times leaves it."""
        path = os.path.join(self.files(), name)
        with open(path, "wb") as out:
            out.write(data)
        old = time.time() - age
        os.utime(path, (old, old))

    def take_out(self, name):
        os.unlink(os.path.join(self.files(), name))

    def age(self, seconds=7200):
        """Every segment was written two hours ago: what nobody committed is stale."""
        old = time.time() - seconds
        for name in self.segments():
            os.utime(os.path.join(self.files(), name), (old, old))

    def state(self):
        """What is stored, to see that nothing was changed: the names and sizes of
        the segments, the receipts and the commit records."""
        return sorted((name, os.path.getsize(os.path.join(self.files(), name)))
                      for name in self.names()
                      if name.endswith(SUFFIX) or name.startswith("added.")
                      or number_of(name) is not None)


@pytest.fixture(params=["folder", "bucket"])
def spot(request, tmp_path):
    return Spot(tmp_path, request.param)


@pytest.fixture(autouse=True)
def no_long_wait(monkeypatch):
    """A repair that finds a record or a segment gone lists the folder again for a
    while before it believes that (`test_chunk_repair_listed_late.py`). Here they
    are gone."""
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", 0.02)


def refused(call):
    with pytest.raises(EngineError) as told:
        call()
    assert told.value.status == 409 and "Nothing was changed" in str(told.value)
    return str(told.value)


#: Whatever `repair` is told to do, it does none of it.
OPTIONS = [{}, {"unacknowledged": "adopt"}, {"unacknowledged": "drop"}, {"without_record": True}]


# ----------------------------------------------------------- two segments, the same events


def an_old_rewrite_beside_the_merged_segment(spot):
    """15 events in one segment after a deletion and two merges, and the segment the
    deletion wrote, two steps back, stored again. Returns its name."""
    engine = spot.open()
    engine.create_index("main")
    engine.ingest("main", events("a", 7) + events("gone", 4))
    engine.delete_matching("main", 'tag:"gone"')
    (first,) = spot.segments()
    data = spot.read(first)
    engine.ingest("main", events("b", 5))
    assert engine.compact("main") == 1
    engine.ingest("main", events("c", 3))
    assert engine.compact("main") == 1
    assert rows(engine) == FIFTEEN and first not in spot.segments()
    engine.close()
    spot.put(first, data)
    return first


def test_with_its_record_the_index_is_the_merged_segment(spot):
    """The record says which of the two is the index: nothing is undecided."""
    first = an_old_rewrite_beside_the_merged_segment(spot)
    verified = spot.open().verify_index("main", deep=True)
    assert (verified["events"], verified["unresolved"]) == (15, 0)
    assert "undecided" not in verified
    done = spot.open().repair("main")
    assert done["lost_segments"] == [] and not done["record_rewritten"]
    assert rows(spot.open()) == FIFTEEN and first in spot.segments()


def test_repair_without_the_record_does_not_take_two_segments_with_the_same_events(spot):
    first = an_old_rewrite_beside_the_merged_segment(spot)
    (merged,) = [name for name in spot.segments() if name != first]
    for name in spot.records():
        spot.take_out(name)
    before = spot.state()
    said = refused(lambda: spot.open().repair("main", without_record=True))
    assert first[:-len(SUFFIX)] in said and merged[:-len(SUFFIX)] in said, said
    assert "7 events" in said and "15 events" in said, "it says what it found: %s" % said
    assert spot.state() == before and not spot.records(), "and nothing was changed"
    # What there is to choose: the one that is not part of the index is taken out.
    spot.take_out(first)
    done = spot.open().repair("main", without_record=True)
    assert done["record_rewritten"] and done["lost_segments"] == []
    for reader in (spot.open(), spot.open()):
        assert rows(reader) == FIFTEEN, "each of the 15 once, after the repair"


def test_verify_and_repair_do_not_pass_a_record_that_names_both(spot):
    """An index that already is in that state: its record was written from the two
    segments, as `repair --without-record` wrote it before."""
    first = an_old_rewrite_beside_the_merged_segment(spot)
    for name in spot.records():
        spot.take_out(name)
    engine = spot.open()
    folder = engine._folder("main")
    with folder.locked():
        assert folder.commit(found=folder.survey(go_on=True))
    engine.close()
    assert len(spot.records()) == 1

    verified = spot.open().verify_index("main", deep=True)
    assert verified["unresolved"] == 1, "22 events for 15 are not verified: %r" % (verified,)
    assert len(verified["undecided"]) == 1 and first[:-len(SUFFIX)] in verified["undecided"][0]
    before = spot.state()
    for options in OPTIONS:
        said = refused(lambda: spot.open().repair("main", **options))
        assert first[:-len(SUFFIX)] in said and spot.state() == before
    # The one that is taken out is a segment the record names: `repair` goes on
    # without it, and the index holds every event once.
    spot.take_out(first)
    done = spot.open().repair("main")
    assert done["lost_segments"] == [first[:-len(SUFFIX)]] and done["record_rewritten"]
    verified = spot.open().verify_index("main", deep=True)
    assert (verified["events"], verified["unresolved"]) == (15, 0)
    assert rows(spot.open()) == FIFTEEN


# ------------------------------------------------------------- a record that is behind


def an_older_record_beside_a_newer_segment(spot, with_its_segment):
    """A copy of an index of 15 events that holds the commit record from when the
    index held 7, and the merged segment of the newest record, and not that record.
    With `with_its_segment` it also holds the segment of 7 the older record names.
    Returns `(the name of the older record, the names of the segments it names)`."""
    engine = spot.open()
    engine.create_index("main")
    engine.ingest("main", events("a", 7))
    engine.compact("main")                  # a commit record names the first segment
    older = dict((name, spot.read(name)) for name in spot.records())
    named = dict((name, spot.read(name)) for name in spot.segments())
    assert len(older) == 1 and len(named) == 1
    engine.ingest("main", events("b", 5))
    engine.compact("main")
    engine.ingest("main", events("c", 3))
    engine.compact("main")
    assert rows(engine) == FIFTEEN and len(spot.segments()) == 1
    assert not set(named) & set(spot.segments())
    engine.close()
    for name in spot.records():
        spot.take_out(name)
    for name, data in older.items():
        spot.put(name, data, age=0)
    if with_its_segment:
        for name, data in named.items():
            spot.put(name, data)
    return list(older)[0], sorted(named)


def test_repair_does_not_give_up_a_segment_whose_events_a_newer_segment_holds(spot):
    record, named = an_older_record_beside_a_newer_segment(spot, with_its_segment=False)
    (merged,) = spot.segments()
    before = spot.state()
    said = refused(lambda: spot.open().repair("main"))
    assert merged[:-len(SUFFIX)] in said and record in said, said
    assert "15 events" in said and "--without-record" in said, said
    assert spot.state() == before, "nothing was given up, and no record was written"
    with pytest.raises(EngineError):
        rows(spot.open())                   # a search still says the index is damaged
    # What there is to choose: go on with the segments by what they say.
    spot.take_out(record)
    done = spot.open().repair("main", without_record=True)
    assert done["record_rewritten"] and "assumed" not in done
    for reader in (spot.open(), spot.open()):
        assert rows(reader) == FIFTEEN


def test_verify_and_repair_say_that_the_record_is_behind_and_a_sweep_keeps_the_segment(spot):
    record, named = an_older_record_beside_a_newer_segment(spot, with_its_segment=True)
    (merged,) = [name for name in spot.segments() if name not in named]
    verified = spot.open().verify_index("main", deep=True)
    assert verified["unresolved"] == 1, "7 of 15 events are not a verified index: %r" % (
        verified,)
    assert merged[:-len(SUFFIX)] in verified["undecided"][0]
    before = spot.state()
    for options in OPTIONS:
        said = refused(lambda: spot.open().repair("main", **options))
        assert merged[:-len(SUFFIX)] in said and record in said and spot.state() == before
    # An hour later, the round that removes what nobody committed.
    spot.age()
    sweeper = spot.open()
    sweeper.compact("main")
    sweeper.close()
    assert merged in spot.segments(), "the only copy of 8 events was removed"
    # What there is to choose.
    spot.take_out(record)
    done = spot.open().repair("main", without_record=True)
    assert done["record_rewritten"] and "assumed" not in done
    verified = spot.open().verify_index("main", deep=True)
    assert (verified["events"], verified["unresolved"]) == (15, 0)
    assert rows(spot.open()) == FIFTEEN


def test_a_record_from_a_clock_that_was_ahead_is_seen_to_be_behind_all_the_same(spot):
    """The time in a commit record and the time in the id of a segment are set by the
    clocks of the machines that wrote them. Where the record names a segment that is
    not stored, and a stored segment holds its events, no clock is asked."""
    record, named = an_older_record_beside_a_newer_segment(spot, with_its_segment=False)
    (merged,) = spot.segments()
    ahead = Commit.read(spot.read(record))
    ahead.written = time.time() + 86400.0
    spot.put(record, ahead.pack(), age=0)
    before = spot.state()
    said = refused(lambda: spot.open().repair("main"))
    assert merged[:-len(SUFFIX)] in said and named[0][:-len(SUFFIX)] not in said
    assert spot.state() == before


def test_the_other_choice_is_the_index_as_the_record_has_it(spot):
    record, named = an_older_record_beside_a_newer_segment(spot, with_its_segment=True)
    (merged,) = [name for name in spot.segments() if name not in named]
    refused(lambda: spot.open().repair("main"))
    spot.take_out(merged)
    done = spot.open().repair("main")
    assert done["lost_segments"] == [] and not done["record_rewritten"]
    verified = spot.open().verify_index("main", deep=True)
    assert (verified["events"], verified["unresolved"]) == (7, 0)
    assert rows(spot.open()) == sorted(("a", place) for place in range(7))


# --------------------------------------------- what is no sign of a record that is behind


def failing(monkeypatch, folder):
    """The merge of this folder stops after it has written its segment and before
    its commit record, and its process with it: what it wrote stays where it is."""
    def stopped(segments):
        raise RuntimeError("stopped before the commit record")

    monkeypatch.setattr(folder, "retire", stopped)
    monkeypatch.setattr(folder, "discard", lambda segment_ids: sorted(segment_ids))


def whole(spot, expected):
    """Nothing is undecided: `verify` passes, `repair` has nothing to do, and a
    search returns what the index holds."""
    verified = spot.open().verify_index("main", deep=True)
    assert verified["unresolved"] == 0 and "undecided" not in verified, verified
    done = spot.open().repair("main")
    assert done["lost_segments"] == [] and not done["record_rewritten"]
    assert rows(spot.open()) == expected


def swept(spot):
    spot.age()
    sweeper = spot.open()
    sweeper.compact("main")
    sweeper.close()


def test_a_merge_that_was_never_committed_is_still_swept(spot, monkeypatch):
    """Its segment was written after the record and the record does not name it.
    What it replaced is all still stored: nobody committed it."""
    monkeypatch.setattr(store, "SEAL_SECONDS", 0)
    engine = spot.open()
    engine.create_index("main")
    engine.ingest("main", events("a", 7))
    engine.ingest("main", events("b", 5))
    engine.compact("main")
    engine.ingest("main", events("c", 3))
    before = spot.segments()
    failing(monkeypatch, engine._folder("main"))
    with pytest.raises(RuntimeError):
        engine.compact("main")
    engine.close()
    (left,) = [name for name in spot.segments() if name not in before]
    whole(spot, FIFTEEN)
    swept(spot)
    assert left not in spot.segments() and rows(spot.open()) == FIFTEEN


def test_an_old_rewrite_that_holds_deleted_events_is_still_swept(spot):
    """A merged segment from before a deletion took every event of one of its
    segments out, stored again after the index went on. It holds events the index
    does not hold, and what it replaced is gone: it is older than the record."""
    engine = spot.open()
    engine.create_index("main")
    engine.ingest("main", events("a", 7))
    engine.ingest("main", events("gone", 4))
    assert engine.compact("main") == 1
    (merged,) = spot.segments()
    data = spot.read(merged)
    engine.delete_matching("main", 'tag:"gone"')
    engine.ingest("main", events("b", 5))
    engine.compact("main")
    engine.ingest("main", events("c", 3))
    engine.compact("main")
    assert rows(engine) == FIFTEEN and merged not in spot.segments()
    engine.close()
    spot.put(merged, data)
    looked = spot.open()._folder("main").survey()
    assert [segment.id + SUFFIX for segment in looked.loose] == [merged], \
        "no record speaks of it any more"
    whole(spot, FIFTEEN)
    swept(spot)
    assert merged not in spot.segments(), "4 deleted events stay stored"
    assert rows(spot.open()) == FIFTEEN


def test_a_rewrite_of_segments_that_were_merged_already_is_still_swept(spot, monkeypatch):
    """A merge that read its segments from a listing of the index as it had been
    is refused, and leaves its segment: written after the record, what it replaced
    gone. Every event of it is in the index, so the record is not behind."""
    engine = spot.open()
    engine.create_index("main")
    engine.ingest("main", events("a", 7))
    engine.ingest("main", events("b", 5))
    sources = dict((name, spot.read(name)) for name in spot.segments())
    assert len(sources) == 2 and engine.compact("main") == 1
    engine.ingest("main", events("c", 3))
    engine.compact("main")
    assert rows(engine) == FIFTEEN
    engine.close()
    before = spot.segments()
    for name, data in sources.items():
        spot.put(name, data)
    late = spot.open()
    folder = late._folder("main")
    failing(monkeypatch, folder)
    with folder.locked():
        group = [segment for segment in folder.survey().found
                 if segment.id + SUFFIX in sources]
        assert len(group) == 2
        with pytest.raises(RuntimeError):
            maintain._merge(folder, group)
    late.close()
    for name in sources:
        spot.take_out(name)
    (left,) = [name for name in spot.segments() if name not in before]
    whole(spot, FIFTEEN)
    swept(spot)
    assert left not in spot.segments() and rows(spot.open()) == FIFTEEN
