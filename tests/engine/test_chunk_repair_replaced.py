"""A segment that is stored again after a merge took its place.

The index removes a segment of new events once a merge or a deletion has written its
events into another one, and two commits later the commit record no longer names
it. A copy that keeps what the index removed has it again: a folder copied in two
passes without removing what the source removed, a copy laid over the folder, a
replica that does not carry deletions, one object put back.

Such a segment looked like one of new events. With its receipt (which such a copy
keeps as well) it was read beside the segment that holds its events: a search of
the copy counted them twice and said the count was exact, and `engine verify --deep`
said ok. Without a receipt, `engine repair` called it "not part of the index" and
offered to take it in, and `--unacknowledged adopt` then stored its events a second
time, those a deletion had removed included.

The chunks of a segment say in which segment their events were first written. A
segment of new events whose events a segment of the index holds is now out of the
index, like one the record says is removed: it is not read, not counted, not offered
and not taken in, and the next sweep removes it. A segment all of whose events were
deleted leaves no such trace; `adopt` applies to it every deletion that is younger
than the segment.
"""

import os
import shutil
import time

import pytest

from trailgrep.engine.chunk import store
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.chunk.segment import SUFFIX

NO_BARE = {"unacknowledged": [], "unacknowledged_action": None}


def events(tag, number):
    return [{"_time": "2026-12-20T10:00:%02dZ" % (place % 60), "_type": "custom:json",
             "tag": tag, "n": place} for place in range(number)]


def total(engine, tag=None):
    """The number of events of the index, or of those with `tag`: exact, or None."""
    query = {"match_all": {}} if tag is None else {"term": {"tag": tag}}
    answer = engine.search(["main"], {"size": 0, "track_total_hits": True, "query": query})
    if answer["hits"]["total"]["relation"] != "eq" or answer.get("partial"):
        return None
    return answer["hits"]["total"]["value"]


def rows(engine):
    """Every event a search of the index returns, as `(tag, n)`: an event that is
    returned twice is in the list twice."""
    answer = engine.search(["main"], {"size": 1000, "track_total_hits": True,
                                      "query": {"match_all": {}}})
    return sorted((hit["_source"]["tag"], hit["_source"]["n"])
                  for hit in answer["hits"]["hits"])


FIFTEEN = sorted([("a", place) for place in range(7)] + [("b", place) for place in range(5)]
                 + [("c", place) for place in range(3)])


def opened(tmp_path):
    engine = ChunkEngine(str(tmp_path / "chunks"), scan_workers=0)
    engine.create_index("main")
    return engine, engine._folder("main").path


def segment_files(folder):
    return sorted(name for name in os.listdir(folder) if name.endswith(SUFFIX))


def kept(folder, name):
    with open(os.path.join(folder, name), "rb") as handle:
        return handle.read()


def put_back(folder, name, data):
    """The file is in the folder again with an old time, as a copy that keeps times
    leaves it: `repair` passes over a segment that was written a moment ago."""
    path = os.path.join(folder, name)
    with open(path, "wb") as out:
        out.write(data)
    old = time.time() - 3600
    os.utime(path, (old, old))


def other(tmp_path):
    """Another process on the same folder."""
    return ChunkEngine(str(tmp_path / "chunks"), scan_workers=0)


def merged_twice(tmp_path):
    """`(engine, folder, name, bytes)`: 15 events in one segment after two merges,
    and the first segment of 7 as it was before them."""
    engine, folder = opened(tmp_path)
    engine.ingest("main", events("a", 7))
    (first,) = segment_files(folder)
    data = kept(folder, first)
    engine.ingest("main", events("b", 5))
    assert engine.compact("main") == 1
    engine.ingest("main", events("c", 3))
    assert engine.compact("main") == 1
    assert first not in segment_files(folder) and len(segment_files(folder)) == 1
    assert total(engine) == 15 and total(engine, "a") == 7
    return engine, folder, first, data


@pytest.mark.parametrize("action", [None, "adopt", "drop"])
def test_a_merged_segment_that_is_stored_again_is_not_taken_in(tmp_path, action):
    engine, folder, first, data = merged_twice(tmp_path)
    put_back(folder, first, data)
    for reader in (engine, other(tmp_path)):
        assert total(reader) == 15 and total(reader, "a") == 7
    verified = other(tmp_path).verify_index("main", deep=True)
    assert (verified["events"], verified["segments"], verified["unresolved"]) == (15, 1, 0)

    done = other(tmp_path).repair("main", unacknowledged=action)
    assert done == {"index": "main", "lost_segments": [], "record_rewritten": False,
                    **NO_BARE}, "nothing is offered, taken in or removed as a segment of new events"
    for reader in (engine, other(tmp_path)):
        assert total(reader) == 15 and total(reader, "a") == 7
        assert rows(reader) == FIFTEEN, "each of the 15 once, in a newly opened engine too"


def test_a_segment_one_merge_ago_is_not_said_to_be_taken_in(tmp_path, monkeypatch):
    """One merge and one more commit: the live segment still names the old one, so
    the commit of an adoption left it out, and the command said it had taken it in."""
    monkeypatch.setattr(store, "SEAL_SECONDS", 0)
    engine, folder = opened(tmp_path)
    engine.ingest("main", events("a", 7))
    (first,) = segment_files(folder)
    data = kept(folder, first)
    engine.ingest("main", events("b", 5))
    assert engine.compact("main") == 1
    engine.ingest("main", events("c", 3))           # one more commit record
    put_back(folder, first, data)
    assert other(tmp_path).repair("main")["unacknowledged"] == []
    done = other(tmp_path).repair("main", unacknowledged="adopt")
    assert done["unacknowledged"] == [] and done["unacknowledged_action"] is None
    assert total(other(tmp_path)) == 15


def deleted_and_merged(tmp_path):
    """12 events after a deletion took 4 out of the first segment, and that segment
    as it was before."""
    engine, folder = opened(tmp_path)
    engine.ingest("main", events("a", 7) + events("secret", 4))
    (first,) = segment_files(folder)
    data = kept(folder, first)
    engine.delete_matching("main", 'tag:"secret"')
    assert total(engine) == 7 and total(engine, "secret") == 0
    engine.ingest("main", events("b", 5))
    engine.compact("main")
    assert total(engine) == 12 and total(engine, "secret") == 0
    assert first not in segment_files(folder)
    return engine, folder, first, data


def test_adopt_does_not_bring_back_what_a_deletion_removed(tmp_path):
    engine, folder, first, data = deleted_and_merged(tmp_path)
    put_back(folder, first, data)
    assert other(tmp_path).verify_index("main", deep=True)["events"] == 12
    done = other(tmp_path).repair("main", unacknowledged="adopt")
    assert done["unacknowledged"] == [] and "excluded_events" not in done
    for reader in (engine, other(tmp_path)):
        assert total(reader) == 12 and total(reader, "secret") == 0


def test_adopt_applies_a_deletion_to_a_segment_all_of_whose_events_it_removed(tmp_path):
    """Nothing in the index says that this segment was part of it: none of its events
    is left. It is a segment without a receipt, and `adopt` takes it in. The
    deletion is younger than the segment, so it is applied, although the deletion
    does not name the segment among those it found without a receipt."""
    engine, folder = opened(tmp_path)
    engine.ingest("main", events("a", 7))
    before = segment_files(folder)
    engine.ingest("main", events("secret", 4))
    (second,) = [name for name in segment_files(folder) if name not in before]
    data = kept(folder, second)
    engine.delete_matching("main", 'tag:"secret"')
    assert total(engine) == 7
    engine.ingest("main", events("b", 5))
    engine.compact("main")
    engine.ingest("main", events("c", 3))
    engine.compact("main")
    assert total(engine) == 15 and second not in segment_files(folder)
    (task,) = engine._meta("main")["delete_tasks"]
    assert not task.get("unacknowledged") and not task.get("state")

    put_back(folder, second, data)
    assert total(other(tmp_path)) is None, "a search says that a segment has no receipt"
    counted = other(tmp_path).repair("main")
    assert [item["events"] for item in counted["unacknowledged"]] == [4]
    done = other(tmp_path).repair("main", unacknowledged="adopt")
    assert done["unacknowledged_action"] == "adopt" and done["excluded_events"] == 4
    for reader in (engine, other(tmp_path)):
        assert total(reader) == 15 and total(reader, "secret") == 0


def test_a_segment_without_a_receipt_that_no_merge_holds_is_still_offered(tmp_path, monkeypatch):
    """The other side: beside merged segments, a segment of new events whose receipt
    is lost is no part of any of them. It is counted, and taken in when that is
    asked for."""
    monkeypatch.setattr(store, "SEAL_SECONDS", 60)      # the receipt stays for a while
    engine, folder, first, data = merged_twice(tmp_path)
    engine.ingest("main", events("d", 4))
    (receipt,) = [name for name in os.listdir(folder) if name.startswith("added.")]
    os.unlink(os.path.join(folder, receipt))
    for name in segment_files(folder):
        old = time.time() - 3600
        os.utime(os.path.join(folder, name), (old, old))
    assert total(other(tmp_path)) is None
    counted = other(tmp_path).repair("main")
    assert [item["events"] for item in counted["unacknowledged"]] == [4]
    done = other(tmp_path).repair("main", unacknowledged="adopt")
    assert done["unacknowledged_action"] == "adopt"
    assert total(other(tmp_path)) == 19 and total(other(tmp_path), "d") == 4


def test_what_is_stored_again_is_removed_by_the_next_sweep(tmp_path):
    engine, folder, first, data = merged_twice(tmp_path)
    put_back(folder, first, data)
    writer = other(tmp_path)
    writer.ingest("main", events("d", 4))
    assert writer.compact("main") == 1, "the merge takes the two segments of the index"
    assert first not in segment_files(folder) and len(segment_files(folder)) == 1
    assert total(other(tmp_path)) == 19 and total(other(tmp_path), "a") == 7


def copy_pass(source, target):
    """Bring over every file of the index that the copy does not hold yet, with its
    times, and remove nothing from the copy. The lock and files that are being
    written are no part of an index."""
    os.makedirs(target, exist_ok=True)
    for name in sorted(os.listdir(source)):
        if name == "lock" or name.endswith(".tmp"):
            continue
        if not os.path.exists(os.path.join(target, name)):
            shutil.copy2(os.path.join(source, name), os.path.join(target, name))


def copied_in_two_passes(tmp_path):
    """The folder of a copy that was made in two passes around two merges of the
    source, which held 7, then 12, then 15 events."""
    live = ChunkEngine(str(tmp_path / "live"), scan_workers=0)
    live.create_index("main")
    source = live._folder("main").path
    target = os.path.join(str(tmp_path / "chunks"), os.path.basename(source))
    live.ingest("main", events("a", 7))
    copy_pass(source, target)
    live.ingest("main", events("b", 5))
    live.compact("main")
    live.ingest("main", events("c", 3))
    live.compact("main")
    assert total(live) == 15
    copy_pass(source, target)
    live.close()
    return target


def test_a_copy_made_in_two_passes_counts_every_event_once(tmp_path, monkeypatch):
    # As in a bucket, and in a folder with TRAILGREP_CHUNK_SEAL_SECONDS set: the
    # receipt of a segment stays until a commit record names the segment.
    monkeypatch.setattr(store, "SEAL_SECONDS", 60)
    target = copied_in_two_passes(tmp_path)
    assert len(segment_files(target)) == 2, "the copy holds the segment the source removed"
    assert [name for name in os.listdir(target) if name.startswith("added.")], \
        "and its receipt"
    copy = other(tmp_path)
    verified = copy.verify_index("main", deep=True)
    assert (verified["events"], verified["segments"], verified["unresolved"]) == (15, 1, 0)
    assert total(copy) == 15 and total(copy, "a") == 7
    assert copy.repair("main") == {"index": "main", "lost_segments": [],
                                   "record_rewritten": False, **NO_BARE}
    assert rows(other(tmp_path)) == FIFTEEN, "each of the 15 once after the repair"
    # The copy is an index like any other from here on.
    copy.ingest("main", events("d", 4))
    copy.compact("main")
    assert total(other(tmp_path)) == 19 and len(segment_files(target)) == 1
    assert not [name for name in os.listdir(target) if name.startswith("added.")]


def test_such_a_copy_without_its_commit_record_is_not_repaired_into_two_of_each(
        tmp_path, monkeypatch):
    monkeypatch.setattr(store, "SEAL_SECONDS", 60)
    target = copied_in_two_passes(tmp_path)
    for name in os.listdir(target):
        if name.startswith("commit."):
            os.unlink(os.path.join(target, name))
    done = other(tmp_path).repair("main", without_record=True)
    assert done["record_rewritten"] and "assumed" not in done
    assert total(other(tmp_path)) == 15 and total(other(tmp_path), "a") == 7
    assert rows(other(tmp_path)) == FIFTEEN, "each of the 15 once after the repair"


def objects(root):
    found = []
    for folder, _, names in os.walk(root):
        found.extend(os.path.relpath(os.path.join(folder, name), root) for name in names)
    return sorted(found)


def test_a_replica_that_keeps_removed_objects_counts_every_event_once(tmp_path):
    """The same in a bucket, at its own settings: a replica to which every object is
    brought and from which none is removed."""
    bucket, replica = str(tmp_path / "bucket"), str(tmp_path / "replica")
    live = ChunkEngine(bucket, as_bucket=True, cache_dir=str(tmp_path / "cache-1"),
                       lease_settle=0, scan_workers=0,
                       grace_seconds=0)     # what a merge replaced goes at once
    live.create_index("main")
    for number, (tag, size) in enumerate((("a", 7), ("b", 5), ("c", 3))):
        live.ingest("main", events(tag, size))
        if number:
            live.compact("main")
        for key in objects(bucket):
            os.makedirs(os.path.dirname(os.path.join(replica, key)), exist_ok=True)
            shutil.copy2(os.path.join(bucket, key), os.path.join(replica, key))
    assert total(live) == 15
    live.close()
    assert len([key for key in objects(bucket) if key.endswith(SUFFIX)]) == 1
    assert len([key for key in objects(replica) if key.endswith(SUFFIX)]) > 1

    copy = ChunkEngine(replica, as_bucket=True, cache_dir=str(tmp_path / "cache-2"),
                       lease_settle=0, scan_workers=0)
    verified = copy.verify_index("main", deep=True)
    assert (verified["events"], verified["unresolved"]) == (15, 0)
    assert total(copy) == 15 and total(copy, "a") == 7
    done = copy.repair("main", unacknowledged="adopt")
    assert done["lost_segments"] == [] and done["unacknowledged"] == []
    assert total(copy) == 15
    copy.close()
    again = ChunkEngine(replica, as_bucket=True, cache_dir=str(tmp_path / "cache-3"),
                        lease_settle=0, scan_workers=0)
    assert rows(again) == FIFTEEN, "each of the 15 once after the repair, opened again"
