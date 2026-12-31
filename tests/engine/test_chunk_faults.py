"""The chunk engine when things go wrong around it: an index that is deleted and made
again while someone still writes to it, a write that fails halfway, a merge or a change
of settings made from an old view of the index, a deletion that stops in the middle.

Every test here is a fault a review found (26 Dec 2026) and the fix for it: the test
keeps it fixed. Most run twice, on a folder and on a folder behind the bucket code
(`as_bucket`), which is how the bucket is tested without one.

The second half is the commit record of an index (`trailgrep/engine/chunk/commit.py`),
which a second review led to: a rewrite counts only once a record names it, a writer
that lost its turn cannot publish one, and a segment a record names has to be there.
"""

import calendar
import contextlib
import json
import os
import threading
import time
import types
import zlib

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.chunk import commit, maintain, remote, search, segment, store
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.chunk.receipt import PENDING
from trailgrep.engine.chunk.store import LOCK_FILE, IndexFolder

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

#: Five days after the events of these tests.
LATER = calendar.timegm((2026, 12, 25, 10, 0, 0))
#: What `repair` says when it found no segment without a receipt.
NO_BARE = {"unacknowledged": [], "unacknowledged_action": None}


def event(number):
    return {"_time": "2026-12-20T10:00:00Z", "_type": "custom:json", "_id": str(number),
            "n": number}


def ids(engine, index="t"):
    """The ids of every event of the index, in order; an event stored twice is there twice."""
    found = engine.search([index], {"size": 1000, "track_total_hits": True,
                                    "query": {"match_all": {}}})
    assert found["hits"]["total"]["value"] == len(found["hits"]["hits"])
    return sorted(hit["_source"]["_id"] for hit in found["hits"]["hits"])


class Place(object):
    """One place where indexes are kept. `open()` gives another engine on it each time,
    as another process or another machine would be."""

    def __init__(self, tmp_path, kind):
        self.root, self.kind, self.count = tmp_path, kind, 0

    def open(self, list_seconds=0, **options):
        self.count += 1
        options.setdefault("scan_workers", 0)
        if self.kind == "bucket":
            options.update(as_bucket=True, list_seconds=list_seconds, lease_settle=0,
                           cache_dir=str(self.root / ("cache-%d" % self.count)))
        return ChunkEngine(str(self.root / "chunks"), **options)

    def segment_files(self):
        """`{path: bytes}` of every segment file there is."""
        found = {}
        for path in sorted((self.root / "chunks").rglob("*.tgs")):
            found[str(path)] = path.read_bytes()
        return found

    def records(self):
        """The commit records there are, in order."""
        return [commit.Commit.read(path.read_bytes())
                for path in sorted((self.root / "chunks").rglob(commit.PREFIX + "*"))]


@pytest.fixture(params=["folder", "bucket"])
def place(request, tmp_path):
    return Place(tmp_path, request.param)


@pytest.fixture
def bucket(tmp_path):
    return Place(tmp_path, "bucket")


# ------------------------------------------------------------ the identity of an index


def test_an_index_made_again_is_another_index(place):
    engine = place.open()
    engine.create_index("t")
    first = engine.index_uid("t")
    assert first and engine._meta("t")["uid"] == first
    engine.ingest("t", [event(1)])
    assert [segment.index_uid for segment in engine._folder("t").live()] == [first], \
        "every segment names the index it was written for"
    assert place.open().index_uid("t") == first, "and every reader finds the same"

    engine.delete_index("t")
    with pytest.raises(EngineError) as missing:
        engine.index_uid("t")
    assert missing.value.status == 404
    engine.create_index("t")
    assert engine.index_uid("t") not in (None, first)
    assert ids(engine) == []


def test_an_index_from_before_indexes_had_an_identity_works_as_it_did(place):
    engine = place.open()
    engine.create_index("t")
    folder = engine._folder("t")
    with folder.locked():
        meta = folder.meta()
        del meta["uid"]
        del meta["commits"]             # nor did it go by commit records
        folder.write_meta(meta)
    for path in sorted((place.root / "chunks").rglob(commit.PREFIX + "*")):
        path.unlink()

    old = place.open()
    assert old.index_uid("t") == "created-%d" % meta["created"], \
        "told by the second it was made in, which is all there is"
    for number in (1, 2, 3):
        old.ingest("t", [event(number)])
    assert [segment.index_uid for segment in old._folder("t").live()] == [None] * 3
    assert ids(place.open()) == ["1", "2", "3"]
    old.delete_matching("t", '_id:"2"')
    assert old.compact("t") >= 1
    assert ids(place.open()) == ["1", "3"]
    assert old._folder("t").strangers() == []


def test_segments_of_an_earlier_index_of_the_name_are_not_read_and_are_removed(place):
    """Review item C04. The cleanup of a deleted index can fail after its settings are
    gone. What it left must not become events of the next index of that name."""
    first = place.open()
    first.create_index("t")
    first.ingest("t", [event(1)])
    left = place.segment_files()
    assert len(left) == 1
    first.delete_index("t")
    assert place.segment_files() == {}

    second = place.open()
    second.create_index("t")
    for path, data in left.items():          # the cleanup that failed
        with open(path, "wb") as handle:
            handle.write(data)
    assert ids(second) == [] and ids(place.open()) == []
    assert len(place.open()._folder("t").strangers()) == 1

    # The next writer removes it, with the lock, while it tidies up.
    second.ingest("t", [event(2)])
    assert ids(place.open()) == ["2"]
    assert place.open()._folder("t").strangers() == []
    assert not any(path in place.segment_files() for path in left)


def test_a_writer_from_before_the_index_was_made_again_stores_nothing(place):
    """Review item C03. A writer holds no lock. One that began before the index was
    deleted and made again must not add its events to the new index."""
    old, new = place.open(), place.open()
    old.create_index("t")

    def source():
        yield event(1)
        new.delete_index("t")
        new.create_index("t")
        new.ingest("t", [event(2)])

    with pytest.raises(EngineError) as refused:
        old.ingest("t", source())
    assert refused.value.status == 409 and "created again" in str(refused.value)
    assert (refused.value.accepted, refused.value.rejected) == (0, 0), \
        "none of the events of the call is stored: the caller sends them all again"
    assert ids(new) == ["2"] and ids(place.open()) == ["2"]
    assert new._folder("t").strangers() == [], "what the late writer wrote is gone"
    assert len(place.segment_files()) == 1

    # The writer goes on, with the index as it is now.
    assert old.ingest("t", [event(3)]) == {"ingested": 1, "rejected": 0}
    assert ids(place.open()) == ["2", "3"]


def test_a_writer_whose_index_was_deleted_meanwhile_is_told(place):
    old, other = place.open(), place.open()
    old.create_index("t")

    def source():
        yield event(1)
        other.delete_index("t")

    with pytest.raises(EngineError) as refused:
        old.ingest("t", source())
    assert (refused.value.accepted, refused.value.rejected) == (0, 0)
    assert not place.open().index_exists("t")
    assert place.segment_files() == {}, "and nothing of it is left behind"


def test_a_late_segment_that_stayed_is_not_read_by_the_new_index(place, monkeypatch):
    """The writer of the test above, stopped right after its write: nobody removed
    what it wrote. The segment names the index that is gone, and no search reads it."""

    class Stopped(Exception):
        pass

    def stop(*args, **kwargs):
        raise Stopped()

    old, new = place.open(), place.open()
    old.create_index("t")

    def source():
        yield event(1)
        new.delete_index("t")
        new.create_index("t")
        new.ingest("t", [event(2)])

    monkeypatch.setattr(old, "_same_index", stop)       # the late writer alone
    with pytest.raises(Stopped):
        old.ingest("t", source())
    monkeypatch.undo()

    assert len(place.segment_files()) == 2
    reader = place.open()
    assert ids(reader) == ["2"]
    assert len(reader._folder("t").strangers()) == 1
    reader.compact("t")                     # anything that holds the lock sweeps
    assert place.open()._folder("t").strangers() == []
    assert len(place.segment_files()) == 1 and ids(place.open()) == ["2"]


# ------------------------------------------------------------ a write that fails


def one_event_chunks(place):
    engine = place.open(chunk_rows=1)
    engine.create_index("t")
    return engine


def test_a_write_that_fails_says_which_events_are_settled(place, monkeypatch):
    """Review item C09. A segment is 16 chunks. With one event in a chunk, 40 events
    are two whole segments and a rest."""
    assert maintain.SEGMENT_CHUNKS == 16
    engine = one_event_chunks(place)
    folder = engine._folder("t")
    rows = [event(number) for number in range(40)]
    rows.insert(5, {"_id": "no time"})          # rejected for good, among the first 16
    real, calls = folder.write, []

    def the_second_fails(*args, **kwargs):
        calls.append(args[0])
        if len(calls) == 2:
            raise EngineError("the disk is full")
        return real(*args, **kwargs)

    monkeypatch.setattr(folder, "write", the_second_fails)
    with pytest.raises(EngineError, match="the disk is full") as failed:
        engine.ingest("t", rows)
    assert (failed.value.accepted, failed.value.rejected) == (17, 1)
    assert ids(place.open()) == sorted(str(number) for number in range(16)), \
        "the first segment, and nothing of what was taken after it"

    # The caller sends the others again: every event is there once.
    assert engine.ingest("t", rows[failed.value.accepted:]) == {"ingested": 24, "rejected": 0}
    assert ids(place.open()) == sorted(str(number) for number in range(40))


def test_a_first_write_that_fails_stores_nothing(place, monkeypatch):
    engine = one_event_chunks(place)
    folder = engine._folder("t")
    real, calls = folder.write, []

    def the_first_fails(*args, **kwargs):
        calls.append(args[0])
        if len(calls) == 1:
            raise EngineError("the disk is full")
        return real(*args, **kwargs)

    rows = [event(number) for number in range(16)]
    monkeypatch.setattr(folder, "write", the_first_fails)
    with pytest.raises(EngineError) as failed:
        engine.ingest("t", rows)
    assert (failed.value.accepted, failed.value.rejected) == (0, 0)
    assert ids(place.open()) == []
    # Sent again as a whole, as a caller that knows nothing of `accepted` would.
    engine.ingest("t", rows)
    assert ids(place.open()) == sorted(str(number) for number in range(16))


def test_events_taken_before_their_source_failed_are_not_written_on_the_way_out(place):
    engine = one_event_chunks(place)

    def source():
        for number in range(20):
            yield event(number)
        raise RuntimeError("the source broke")

    with pytest.raises(RuntimeError) as failed:
        engine.ingest("t", source())
    assert (failed.value.accepted, failed.value.rejected) == (16, 0)
    assert ids(place.open()) == sorted(str(number) for number in range(16))


# ------------------------------------------------------------ an old view of the index


def test_a_merge_from_an_old_listing_does_not_store_events_twice(bucket):
    """Review item C15. `stale` keeps its listings for a minute. Another engine merges
    the two segments; a merge by `stale` must not merge them a second time."""
    writer, stale = bucket.open(), bucket.open(list_seconds=60)
    writer.create_index("t")
    for number in (1, 2):
        writer.ingest("t", [event(number)])
    assert ids(stale) == ["1", "2"]
    assert writer.compact("t") >= 1
    stale.compact("t")
    assert ids(bucket.open()) == ["1", "2"]
    assert ids(writer) == ["1", "2"] and ids(stale) == ["1", "2"]


def test_a_merge_from_an_old_listing_does_not_bring_deleted_events_back(bucket):
    """Review item C16."""
    writer, stale = bucket.open(), bucket.open(list_seconds=60)
    writer.create_index("t")
    for number in (1, 2):
        writer.ingest("t", [event(number)])
    assert ids(stale) == ["1", "2"]
    writer.delete_matching("t", "*")
    assert ids(writer) == []
    stale.compact("t")
    assert ids(bucket.open()) == []
    assert ids(stale) == [], "whoever held the lock has looked again"


def test_a_deletion_is_seen_at_once_by_every_reader(bucket):
    """Second review, item 7. A reader that keeps its listing
    (`TRAILGREP_CHUNK_LIST_SECONDS`) went on answering with a deleted event until it
    listed again. The setting trades when new events are seen, and nothing else."""
    writer, usual, keeps = bucket.open(), bucket.open(), bucket.open(list_seconds=60)
    writer.create_index("t")
    for number in (1, 2):
        writer.ingest("t", [event(number)])
    assert ids(usual) == ["1", "2"] and ids(keeps) == ["1", "2"]
    writer.delete_matching("t", '_id:"1"')
    assert ids(usual) == ["2"]
    assert ids(keeps) == ["2"], "with the listing it kept"
    writer.delete_matching("t", "*")
    assert ids(keeps) == [], "and with the one it kept after that"


def test_a_reader_that_keeps_its_listing_sees_new_events_later(bucket):
    """What the setting does trade, so that nobody takes the test above for more."""
    writer, keeps = bucket.open(), bucket.open(list_seconds=60)
    writer.create_index("t")
    writer.ingest("t", [event(1)])
    assert ids(keeps) == ["1"]
    writer.ingest("t", [event(2)])
    assert ids(keeps) == ["1"]
    keeps._folder("t").refresh()
    assert ids(keeps) == ["1", "2"]


def test_settings_written_from_an_old_copy_keep_the_deletions_on_record(bucket):
    """Review item C17. Settings are one object: read, changed, written whole. A
    writer that changed a copy from before a deletion wrote the deletion away."""
    writer, stale = bucket.open(), bucket.open(list_seconds=60)
    writer.create_index("t")
    writer.ingest("t", [event(1)])
    assert stale.retention("t") is None      # `stale` has the settings now
    writer.delete_matching("t", "*")
    assert len(writer.delete_tasks("t")) == 1
    stale.set_retention("t", 5)
    fresh = bucket.open()
    assert fresh.retention("t") == 5
    assert len(fresh.delete_tasks("t")) == 1, fresh.delete_tasks("t")


def test_a_view_keeps_its_listing_whatever_other_threads_do(bucket):
    """Review item C22. Inside `snapshot()` a thread sees the index as it was when it
    first looked. A search by another thread of the same engine lists again, and that
    must not change what the first one sees."""
    writer, reader = bucket.open(), bucket.open()
    writer.create_index("t")
    writer.ingest("t", [event(1)])
    with reader.snapshot():
        assert ids(reader) == ["1"]
        writer.ingest("t", [event(2)])
        assert ids(reader) == ["1"]
        seen = []
        thread = threading.Thread(target=lambda: seen.append(ids(reader)))
        thread.start()
        thread.join(30)
        assert seen == [["1", "2"]], "a thread outside the view sees what is there"
        assert ids(reader) == ["1"], "and the view is still what it was"
    assert ids(reader) == ["1", "2"]


# ------------------------------------------------------------ retention


def test_old_events_go_by_the_period_as_it_is_when_they_go(place, monkeypatch):
    """Review item C18. The period was read, then the lock was taken, then the events
    went: a period switched off in between did not count."""
    engine, other = place.open(), place.open()
    engine.create_index("t", retention_days=1)
    engine.ingest("t", [event(1)])
    asked = engine.retention

    def then_switched_off(name):
        days = asked(name)
        other.set_retention(name, None)     # between the look and the removal
        return days

    monkeypatch.setattr(engine, "retention", then_switched_off)
    assert engine.apply_retention("t", now=LATER) == 0
    monkeypatch.undo()
    assert other.retention("t") is None and ids(place.open()) == ["1"]

    # With the period back, the same call removes the event.
    other.set_retention("t", 1)
    assert place.open().apply_retention("t", now=LATER) == 1
    assert ids(place.open()) == []


# ------------------------------------------------------------ a deletion that stops


def test_a_deletion_that_stopped_halfway_is_on_record(place, monkeypatch):
    """Review item C19. A deletion that stops before it is done must not be a state
    nobody can see: the task is written down first, as begun. It removed segment
    after segment then, and one that stopped had taken some events out and not
    others. It is one commit record now (the last tests of this file), so one that
    stops before the record has taken nothing out; that it was begun is on record
    all the same."""
    engine = place.open()
    engine.create_index("t")
    for number in (1, 2):
        engine.ingest("t", [event(number)])
    folder = engine._folder("t")

    def stop(segments):
        assert len(segments) == 2, "both segments in one step"
        raise EngineError("the machine stopped")

    monkeypatch.setattr(folder, "remove", stop)
    with pytest.raises(EngineError, match="the machine stopped"):
        engine.delete_matching("t", "*")
    monkeypatch.undo()

    seen = place.open()
    assert ids(seen) == ["1", "2"], "nothing went"
    assert [(task["query"], task.get("state")) for task in seen.delete_tasks("t")] == \
        [("*", "started")]

    # Another deletion, of other events, finishes, and the first is still not done.
    seen.delete_matching("t", '_id:"nobody"')
    assert [task.get("state") for task in seen.delete_tasks("t")] == ["started", None]

    # The same deletion again finishes what was begun.
    done = seen.delete_matching("t", "*")
    assert ids(place.open()) == []
    tasks = place.open().delete_tasks("t")
    assert [task.get("state") for task in tasks] == [None, None, None]
    assert tasks[-1]["opstamp"] == done["opstamp"]
    assert [task["opstamp"] for task in tasks] == sorted(task["opstamp"] for task in tasks)


# ------------------------------------------------------------ the lock and the lease


def test_an_index_is_not_deleted_under_the_one_that_rewrites_it(place):
    """A merge, a deletion and the expiry hold the lock while they rewrite an index.
    Deleting the index waits for them, where it used to remove the files under them."""
    engine, other = place.open(), place.open()
    engine.create_index("t")
    engine.ingest("t", [event(1)])
    with engine._folder("t").locked() as held:
        assert held is True
        thread = threading.Thread(target=other.delete_index, args=("t",))
        thread.start()
        thread.join(0.5)
        assert thread.is_alive(), "the deletion waits for the lock"
        assert place.open().index_exists("t") and ids(place.open()) == ["1"]
    thread.join(30)
    assert not thread.is_alive()
    assert not place.open().index_exists("t") and place.segment_files() == {}


@pytest.mark.skipif(fcntl is None, reason="no file locks on this system")
def test_a_lock_that_was_waited_for_is_the_lock_of_the_index_as_it_is_now(tmp_path):
    """The lock of a folder is a lock on a file in it. A process that waited for it
    while the index was deleted and made again held, in the end, the lock of a file
    that was gone, beside whoever locked the new one."""
    engine = ChunkEngine(str(tmp_path / "chunks"), scan_workers=0)
    engine.create_index("t")
    folder = engine._folder("t")
    if type(folder) is not IndexFolder:
        pytest.skip("the lock of a folder; a bucket has a lease")
    path = os.path.join(folder.path, LOCK_FILE)
    inside, release, found = threading.Event(), threading.Event(), []

    def holder():
        with folder.locked():
            inside.set()
            release.wait(30)

    def waiter():
        with folder.locked() as held:
            assert held is True
            # Whoever opens the lock file of the index now must find it taken.
            with open(path, "a+") as probe:
                try:
                    fcntl.flock(probe.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    found.append("free")
                except OSError:
                    found.append("taken")

    first = threading.Thread(target=holder)
    first.start()
    assert inside.wait(30)
    second = threading.Thread(target=waiter)
    second.start()
    time.sleep(0.3)                 # `second` waits for the lock file as it is
    os.unlink(path)                 # the index is deleted and made again
    with open(path, "a"):
        pass
    release.set()
    first.join(30)
    second.join(30)
    assert found == ["taken"]


def test_settings_are_not_written_once_the_lease_is_lost(bucket):
    """Review item C21. Whoever lost the lease of an index writes no segment and
    removes none. The settings are written under the same lease, and stop as well."""
    engine = bucket.open()
    engine.create_index("t")
    engine.ingest("t", [event(1)])
    folder = engine._folder("t")
    with folder.locked() as held:
        assert held is True
        settings = folder.meta()
        folder._kept._good_until = time.time() - 1     # held up for longer than the lease
        with pytest.raises(EngineError) as stopped:
            folder.write_meta(dict(settings, retention_days=3))
        assert "ran out" in str(stopped.value)
    assert bucket.open().retention("t") is None
    # With the lease again, it is written.
    assert engine.set_retention("t", 3) == 3
    assert bucket.open().retention("t") == 3


# ------------------------------------------------------------ an index made again meanwhile


def made_again_while_waiting(place, monkeypatch, engine, name="t"):
    """Make the next call of `engine` that takes the lock of the index wait, and have
    another machine delete the index, make it again and ingest event 2 meanwhile."""
    other = place.open()
    folder = engine._folder(name)
    real = folder.locked

    @contextlib.contextmanager
    def waits(wait=True):
        other.delete_index(name)
        other.create_index(name)
        other.ingest(name, [event(2)])
        with real(wait) as held:
            yield held

    monkeypatch.setattr(folder, "locked", waits)


def test_a_deletion_that_waited_does_not_delete_the_index_made_again(place, monkeypatch):
    """Second review, item 1. A call is for the index that is there when it is made.
    One that waited for the lock while that index was deleted and made again used to
    go on and delete the new one, with the events it had by then."""
    engine = place.open()
    engine.create_index("t")
    engine.ingest("t", [event(1)])
    made_again_while_waiting(place, monkeypatch, engine)
    engine.delete_index("t")                 # the index it meant is gone: nothing to do
    assert place.open().index_exists("t") and ids(place.open()) == ["2"]


def test_a_deletion_of_events_that_waited_leaves_the_index_made_again_alone(place,
                                                                             monkeypatch):
    engine = place.open()
    engine.create_index("t")
    engine.ingest("t", [event(1)])
    made_again_while_waiting(place, monkeypatch, engine)
    with pytest.raises(EngineError) as refused:
        engine.delete_matching("t", "*")
    assert refused.value.status == 409 and "created again" in str(refused.value)
    assert ids(place.open()) == ["2"] and place.open().delete_tasks("t") == []
    # Asked again, it is asked of the index as it is now.
    monkeypatch.undo()
    place.open().delete_matching("t", "*")
    assert ids(place.open()) == []


def test_a_period_that_waited_is_not_set_on_the_index_made_again(place, monkeypatch):
    engine = place.open()
    engine.create_index("t")
    made_again_while_waiting(place, monkeypatch, engine)
    with pytest.raises(EngineError) as refused:
        engine.set_retention("t", 1)
    assert refused.value.status == 409
    assert place.open().retention("t") is None and ids(place.open()) == ["2"]


def test_an_index_someone_else_deleted_meanwhile_is_deleted(place, monkeypatch):
    engine, other = place.open(), place.open()
    engine.create_index("t")
    folder = engine._folder("t")
    real = folder.locked

    @contextlib.contextmanager
    def waits(wait=True):
        other.delete_index("t")
        with real(wait) as held:
            yield held

    monkeypatch.setattr(folder, "locked", waits)
    engine.delete_index("t", missing_ok=False)       # gone, which is what was asked
    assert not place.open().index_exists("t")


# ------------------------------------------------------------ the look after a write


def looks_that_fail(monkeypatch, folder, failures=None):
    """From here on the look at the identity of the index fails: `failures` times, or
    every time. Returns the list the looks are counted in."""
    real, looks = folder.uid, []

    def look():
        looks.append(1)
        if failures is None or len(looks) <= failures:
            raise EngineError("the store did not answer")
        return real()

    monkeypatch.setattr(folder, "uid", look)
    return looks


def test_a_look_at_the_index_that_fails_at_first_is_made_again(place, monkeypatch):
    """Second review, item 5. After its segments are written, `ingest` looks whether the
    index is still the one they were written for. A look that fails (the store does
    not answer) is made again, and the call does not fail for it: a call that failed
    then had its caller send the events again, and they were there twice."""
    engine = place.open(check_seconds=30)
    engine.create_index("t")
    looks = looks_that_fail(monkeypatch, engine._folder("t"), failures=5)
    monkeypatch.setattr(time, "sleep", lambda seconds: None)
    assert engine.ingest("t", [event(0), event(1)]) == {"ingested": 2, "rejected": 0}
    assert len(looks) == 6, "asked until the store answered"
    monkeypatch.undo()
    assert ids(place.open()) == ["0", "1"]


def test_a_write_whose_index_cannot_be_looked_at_does_not_say_ingested(place, monkeypatch):
    """Third review, item 3. When the look keeps failing, the call said `ingested` all
    the same. That was wrong for an index that had been deleted and made again just
    before: the events were written for an index that was gone, and no search found
    them. Now it is asked for `TRAILGREP_CHUNK_CHECK_SECONDS`, and then the call fails
    and says that it does not know."""
    engine = place.open(check_seconds=0.3)
    engine.create_index("t")
    looks = looks_that_fail(monkeypatch, engine._folder("t"))
    began = time.monotonic()
    with pytest.raises(EngineError) as unknown:
        engine.ingest("t", [event(0), event(1)])
    assert 0.3 <= time.monotonic() - began < 5, "asked for as long as the setting says"
    assert len(looks) >= 4, "and more than once"
    assert unknown.value.unknown is True and unknown.value.status == 503
    assert (unknown.value.accepted, unknown.value.rejected) == (0, 0), \
        "none of the events is settled: the caller is not told to skip any"
    assert "Sending them again stores them a second time if they are" in str(unknown.value)
    monkeypatch.undo()
    # Here the index was the same all along, so the events are in it: `unknown` is
    # the truth, where a plain failure would have been as wrong as `ingested` was.
    assert ids(place.open()) == ["0", "1"]


def test_events_written_for_an_index_that_was_made_again_are_not_called_ingested(
        place, monkeypatch):
    """Third review, item 3, as it was reproduced: the index is deleted and made again
    after the call began, and then the store stops answering the look."""
    engine, other = place.open(check_seconds=0.2), place.open()
    engine.create_index("t")
    folder = engine._folder("t")
    real = folder.identity

    def made_again_meanwhile():
        found = real()
        other.delete_index("t")
        other.create_index("t")
        return found

    monkeypatch.setattr(folder, "identity", made_again_meanwhile)
    looks_that_fail(monkeypatch, folder)
    with pytest.raises(EngineError) as unknown:
        engine.ingest("t", [event(7)])
    assert unknown.value.unknown is True and unknown.value.accepted == 0
    monkeypatch.undo()
    assert ids(place.open()) == [], "and they are in no index"


def test_an_error_that_is_not_about_the_outcome_does_not_say_unknown(place):
    engine = place.open()
    with pytest.raises(EngineError) as missing:
        engine.ingest("nowhere", [event(1)])
    assert missing.value.status == 404 and missing.value.unknown is False
    assert EngineError("x").unknown is False


def test_the_seconds_the_look_is_made_for_are_a_setting(place, monkeypatch):
    from trailgrep.engine.chunk import engine as engine_module

    assert engine_module.CHECK_VARIABLE == "TRAILGREP_CHUNK_CHECK_SECONDS"
    assert engine_module.DEFAULT_CHECK_SECONDS == 8.0
    monkeypatch.delenv(engine_module.CHECK_VARIABLE, raising=False)
    assert place.open().check_seconds == 8.0
    monkeypatch.setenv(engine_module.CHECK_VARIABLE, "2.5")
    assert place.open().check_seconds == 2.5
    assert place.open(check_seconds=0).check_seconds == 0.0
    monkeypatch.setenv(engine_module.CHECK_VARIABLE, "soon")
    with pytest.raises(EngineError) as wrong:
        place.open()
    assert engine_module.CHECK_VARIABLE in str(wrong.value)


# ------------------------------------------------------------ the numbers of chunks


def in_one_microsecond(monkeypatch, moment=1800000000.123456):
    """Every number is made at `moment` from here on, as by processes that happen to
    write at once. Returns `drawn(random)`: the number a process that has given none
    yet makes then, with `random` as its random bytes (or what the system gives)."""
    clock = types.SimpleNamespace(time=lambda: moment)
    monkeypatch.setattr(segment, "time", clock)

    def drawn(random=None):
        monkeypatch.setattr(segment, "_LAST_UID", [0])
        source = os.urandom if random is None else (lambda size: random * size)
        monkeypatch.setattr(segment, "os", types.SimpleNamespace(urandom=source))
        return segment.new_chunk_uid()
    return drawn


def test_processes_that_write_in_one_microsecond_number_their_chunks_apart(monkeypatch):
    """Never: two chunks of an index with one number. The number and the row are what
    tell two events with the same time apart, so a search read in pages would pass
    over one of them. The numbers had 13 random bits, which a hundred chunks a second
    repeat about once in three weeks."""
    drawn = in_one_microsecond(monkeypatch)
    lowest, highest = drawn(b"\x00"), drawn(b"\xff")
    assert highest - lowest == 2 ** 63 - 1, "63 bits of the number are random"
    assert lowest >> 63 == highest >> 63 == 1800000000123456 - 1767225600 * 10 ** 6, \
        "and the microsecond is in front of them"
    assert highest < 2 ** 112
    assert len(set(drawn() for _ in range(2000))) == 2000
    # A number of the first kind, however late it was made, sorts before these.
    assert lowest > 2 ** 62


def test_one_process_numbers_its_chunks_in_the_order_it_writes_them(monkeypatch):
    drawn = in_one_microsecond(monkeypatch)
    first = drawn(b"\xff")                  # the largest number of this microsecond
    later = [segment.new_chunk_uid() for _ in range(50)]
    assert [first] + later == sorted(set([first] + later))


def test_a_search_read_in_pages_passes_over_nothing(place, monkeypatch):
    """Two writers, each with one chunk made in the same microsecond, and every event
    at the same time: read one event a page, each event comes once."""
    drawn = in_one_microsecond(monkeypatch)
    numbers = iter([drawn(), drawn()])
    monkeypatch.undo()                      # only the numbers are of that microsecond
    monkeypatch.setattr(maintain, "new_chunk_uid", lambda: next(numbers))
    first = place.open()
    first.create_index("t")
    first.ingest("t", [event(number) for number in range(3)])
    place.open().ingest("t", [event(number) for number in range(3, 6)])
    reader = place.open()
    body = {"size": 1, "query": {"match_all": {}}, "track_total_hits": True,
            "sort": [{"_time": {"order": "desc"}}, {"_shard_doc": {"order": "desc"}}]}
    seen = []
    while True:
        hits = reader.search(["t"], body)["hits"]["hits"]
        if not hits:
            break
        seen.append(hits[0]["_source"]["_id"])
        body["search_after"] = hits[0]["sort"]
        assert len(seen) <= 6
    assert sorted(seen) == ["0", "1", "2", "3", "4", "5"]
    assert len(body["search_after"][1]) > len("t:") + 28, "the wide number is in the mark"



# ------------------------------------------------------------ the commit record


def late(engine, monkeypatch):
    """The next segment `engine` uploads does not get an answer: the writer is told
    the request failed, and the bucket has not stored it. Returns `arrive()`, which
    stores it after all, as a bucket does with a request that was on its way."""
    held = []
    real = engine.bucket.put

    def put(key, data):
        if key.endswith(".tgs") and not held:
            held.append((key, bytes(data)))
            raise EngineError("chunk engine: cannot write %s: timed out" % (key,))
        return real(key, data)

    monkeypatch.setattr(engine.bucket, "put", put)

    def arrive():
        (key, data), = held
        real(key, data)
    return arrive


def test_a_rewrite_that_is_stored_late_does_not_bring_deleted_events_back(bucket, monkeypatch):
    """Second review, item 2. A merge uploads its segment, gets no answer and gives
    up. Another machine deletes an event. Then the upload arrives: a segment made of
    the index as it was before the deletion."""
    first, second = bucket.open(), bucket.open()
    first.create_index("t")
    for number in (1, 2):
        first.ingest("t", [event(number)])
    arrive = late(first, monkeypatch)
    with pytest.raises(EngineError):
        first.compact("t")
    second.delete_matching("t", '_id:"1"')
    assert ids(second) == ["2"]
    arrive()
    assert ids(bucket.open()) == ["2"], "the deleted event is back"
    assert ids(first) == ["2"] and ids(second) == ["2"]


def test_a_rewrite_that_is_stored_late_does_not_store_events_twice(bucket, monkeypatch):
    """Second review, item 3. Two merges of the same segments, the first of which got
    no answer for its upload: [1, 2] became [1, 1, 2, 2]."""
    first, second = bucket.open(), bucket.open()
    first.create_index("t")
    for number in (1, 2):
        first.ingest("t", [event(number)])
    arrive = late(first, monkeypatch)
    with pytest.raises(EngineError):
        first.compact("t")
    assert second.compact("t") >= 1
    stored = set(bucket.segment_files())
    arrive()
    assert ids(bucket.open()) == ["1", "2"]
    assert ids(first) == ["1", "2"] and ids(second) == ["1", "2"]
    # It stays until it is old, in case its writer is still about to commit it; then
    # whoever holds the lock removes it.
    (came,) = set(bucket.segment_files()) - stored
    second.compact("t")
    assert came in bucket.segment_files()
    os.utime(came, (time.time() - 2 * store.STALE_SECONDS,) * 2)
    second.compact("t")
    assert came not in bucket.segment_files() and ids(bucket.open()) == ["1", "2"]


def test_a_writer_whose_lease_ended_cannot_put_its_rewrite_into_the_index(bucket, monkeypatch):
    """A machine is held up between writing a merged segment and saying so. Its lease
    runs out, another machine takes it and deletes an event. The first one wakes up
    and does not know: what it wrote is of the index as it was."""
    first, second = bucket.open(), bucket.open()
    first.create_index("t")
    for number in (1, 2, 3):
        first.ingest("t", [event(number)])
    folder = first._folder("t")
    real, woke = folder.commit, []

    def commit(*given, **more):
        if not woke:
            woke.append(True)
            folder._kept.lease.release()            # its time is over, and it sleeps
            second.delete_matching("t", '_id:"1"')
        return real(*given, **more)

    monkeypatch.setattr(folder, "commit", commit)
    with pytest.raises(EngineError) as overtaken:
        first.compact("t")
    assert overtaken.value.status == 409 and "rewritten by another writer" in str(overtaken.value)
    assert ids(bucket.open()) == ["2", "3"]
    assert ids(first) == ["2", "3"] and ids(second) == ["2", "3"]
    assert len(bucket.segment_files()) == 2, "what the first wrote is removed"
    # It runs again from the index as it is now.
    monkeypatch.undo()
    assert first.compact("t") == 1 and ids(bucket.open()) == ["2", "3"]


def test_a_commit_record_names_what_is_part_of_the_index(place, monkeypatch):
    monkeypatch.setattr(store, "SEAL_SECONDS", 60)       # as in a bucket
    engine = place.open()
    engine.create_index("t")
    for number in (1, 2, 3):
        engine.ingest("t", [event(number)])
    (record,) = place.records()
    assert (record.number, record.segments) == (1, {}), "new events are stored without it"
    assert engine.compact("t") == 1
    (record,) = place.records()
    (merged,) = engine._folder("t").live()
    assert record.number == 2 and record.index == engine.index_uid("t")
    assert record.segments == {merged.id: merged.size}

    # Events that come in are named by the next record: at the latest when the index
    # is next rewritten, and without that once they are `SEAL_SECONDS` old.
    engine.ingest("t", [event(4)])
    assert [found.number for found in place.records()] == [2]
    monkeypatch.setattr(store, "SEAL_SECONDS", 0)
    engine.ingest("t", [event(5)])
    (record,) = place.records()
    assert record.number == 3
    assert sorted(record.segments) == sorted(found.id for found in engine._folder("t").live())
    assert len(record.segments) == 3 and ids(place.open()) == ["1", "2", "3", "4", "5"]

    # A deletion takes a segment out and says so.
    engine.delete_matching("t", '_id:"4"')
    (record,) = place.records()
    assert record.number == 4 and len(record.segments) == 2
    assert ids(place.open()) == ["1", "2", "3", "5"]


def test_an_index_that_lost_a_segment_does_not_answer_with_the_rest(place, monkeypatch):
    """Second review, item 4. A segment file is gone (a disk, a lifecycle rule of the
    bucket, a person). The search answered with what was left and called its count
    exact; a count of everything said 0 for an index that had held events."""
    monkeypatch.setattr(store, "SEAL_SECONDS", 0)
    engine = place.open()
    engine.create_index("t")
    # A fast filesystem can publish both segments in the same millisecond.
    # Their random suffixes do not identify which one contains event 1.
    engine.ingest("t", [event(1)])
    lost, = place.segment_files()
    engine.ingest("t", [event(2)])
    assert len(place.records()) == 1 and len(place.records()[0].segments) == 2
    os.unlink(lost)
    name = os.path.basename(lost)[:-len(".tgs")]
    count = {"size": 0, "track_total_hits": True, "query": {"match_all": {}}}
    for reader in (place.open(), engine):
        with pytest.raises(EngineError) as damaged:
            reader.search(["t"], count)
        assert "damaged" in str(damaged.value) and name in str(damaged.value)
        assert "engine repair --index t" in str(damaged.value)
    # Nothing is rewritten on top of it either.
    for change in (lambda: engine.compact("t"),
                   lambda: engine.delete_matching("t", '_id:"2"')):
        with pytest.raises(EngineError) as stopped:
            change()
        assert "damaged" in str(stopped.value)
    # New events are still taken: they are not what is lost.
    engine.ingest("t", [event(3)])

    # The owner decides to go on without it.
    assert engine.repair("t") == {"index": "t", "lost_segments": [name],
                                  "record_rewritten": True, **NO_BARE}
    assert ids(place.open()) == ["2", "3"] and ids(engine) == ["2", "3"]
    assert engine.repair("t") == {"index": "t", "lost_segments": [],
                                  "record_rewritten": False, **NO_BARE}
    assert engine.compact("t") == 1 and ids(place.open()) == ["2", "3"]


def test_a_record_that_cannot_be_read_stops_the_search(place, monkeypatch):
    monkeypatch.setattr(store, "SEAL_SECONDS", 60)       # as in a bucket: fewer records
    engine = place.open()
    engine.create_index("t")
    for number in (1, 2):
        engine.ingest("t", [event(number)])
    assert engine.compact("t") == 1                 # a merged segment, and a record of it
    engine.ingest("t", [event(3)])
    (path,) = sorted((place.root / "chunks").rglob(commit.PREFIX + "*"))
    whole = path.read_bytes()
    path.write_bytes(whole[:len(whole) // 2])
    for reader in (place.open(), engine):
        with pytest.raises(EngineError) as unread:
            ids(reader)
        assert "commit record" in str(unread.value)
        assert "engine repair --index t" in str(unread.value)
    # Repair does not guess either (third review, item 2): it stops, changes nothing
    # and says how to go on.
    before = place.segment_files()
    with pytest.raises(EngineError) as refused:
        engine.repair("t")
    assert refused.value.status == 409 and "--without-record" in str(refused.value)
    assert place.segment_files() == before and path.read_bytes() == whole[:len(whole) // 2]
    # Told to go on without the record, it takes the segments by what they say of
    # each other: the merged one is part of the index, as its record said.
    assert engine.repair("t", without_record=True) == {
        "index": "t", "lost_segments": [], "record_rewritten": True, **NO_BARE}
    reader = place.open()
    assert ids(reader) == ["1", "2", "3"] and len(reader._folder("t").live()) == 2
    (record,) = place.records()
    assert record.number == 3 and len(record.segments) == 2


def test_an_index_whose_record_is_gone_is_not_read_by_guessing(place, monkeypatch):
    """Without its record nothing tells a merged segment that is part of the index from
    one that never was. Reading the segments that name no other would answer with the
    events that came in since the last merge, and no others."""
    engine = place.open()
    engine.create_index("t")
    for number in (1, 2):
        engine.ingest("t", [event(number)])
    assert engine.compact("t") == 1
    engine.ingest("t", [event(3)])
    for path in sorted((place.root / "chunks").rglob(commit.PREFIX + "*")):
        path.unlink()
    for reader in (place.open(), engine):
        with pytest.raises(EngineError) as gone:
            ids(reader)
        assert "its commit record is not stored" in str(gone.value)
        assert "engine repair --index t" in str(gone.value)
    for change in (lambda: engine.compact("t"),
                   lambda: engine.delete_matching("t", '_id:"3"')):
        with pytest.raises(EngineError):
            change()
    assert len(place.segment_files()) >= 2, "nothing is removed from such an index"
    engine.ingest("t", [event(4)])                   # new events are still taken
    with pytest.raises(EngineError) as refused:
        engine.repair("t")
    assert refused.value.status == 409 and place.records() == []
    answer = engine.repair("t", without_record=True)
    # In a folder the record that is gone had named the segment of event 3, and its
    # receipt went with that: it is taken without one, and the answer says so.
    taken = answer.pop("assumed", [])
    assert [item["events"] for item in taken] == ([1] if place.kind == "folder" else [])
    assert answer == {
        "index": "t", "lost_segments": [], "record_rewritten": True, **NO_BARE}
    reader = place.open()
    assert ids(reader) == ["1", "2", "3", "4"] and len(reader._folder("t").live()) == 3


def test_a_new_index_has_a_record_before_it_has_settings(place, monkeypatch):
    engine = place.open()
    engine.create_index("t")
    (record,) = place.records()
    assert (record.number, record.segments, record.removed) == (1, {}, frozenset())
    assert record.index == engine.index_uid("t")
    assert json.loads(settings_path(place).read_text())["commits"] == 2
    assert ids(place.open()) == []
    # A creation that got as far as the record and no further leaves a record of an
    # index that never was; the next creation gives its own record that number, under
    # its own name, and removes the one that was left (`IndexFolder.start`).
    engine.delete_index("t")
    settings_path(place).parent.mkdir(parents=True, exist_ok=True)
    (settings_path(place).parent / commit.name_of(7)).write_bytes(
        commit.Commit(7, "never-was", {}).pack())
    engine = place.open()
    engine.create_index("t")
    (record,) = place.records()
    assert record.index == engine.index_uid("t")
    assert record.number == (1 if place.kind == "bucket" else 7), \
        "a bucket is cleared of what a deleted index left before the name is used again"
    engine.ingest("t", [event(1)])
    assert ids(place.open()) == ["1"]


def test_a_record_of_another_index_does_not_hide_the_one_of_this_index(place, monkeypatch):
    """A record for an index of this name that is gone can have a higher number than
    the newest of this index: a writer that outlived the deleted one wrote it. The
    index is read by its own record all the same."""
    monkeypatch.setattr(store, "SEAL_SECONDS", 60)       # as in a bucket: fewer records
    engine = place.open()
    engine.create_index("t")
    for number in (1, 2):
        engine.ingest("t", [event(number)])
    assert engine.compact("t") == 1
    (path,) = sorted((place.root / "chunks").rglob(commit.PREFIX + "*"))
    (own,) = place.records()
    other = commit.Commit(own.number + 3, "another-index", {"gone": 5}).pack()
    (path.parent / commit.name_of(own.number + 3)).write_bytes(other)
    reader = place.open()
    assert ids(reader) == ["1", "2"] and len(reader._folder("t").live()) == 1
    # The next record of this index has the number after it, and it goes.
    engine.ingest("t", [event(3)])
    engine.delete_matching("t", '_id:"1"')
    (record,) = place.records()
    assert record.number == own.number + 4 and record.index == engine.index_uid("t")
    assert ids(place.open()) == ["2", "3"]


def test_a_record_left_by_an_index_that_was_deleted_is_not_the_new_one_s(place, monkeypatch):
    monkeypatch.setattr(store, "SEAL_SECONDS", 60)       # as in a bucket: fewer records
    engine = place.open()
    engine.create_index("t")
    for number in (1, 2):
        engine.ingest("t", [event(number)])
    engine.compact("t")
    (path,) = sorted((place.root / "chunks").rglob(commit.PREFIX + "*"))
    left = path.read_bytes()
    engine.delete_index("t")
    engine.create_index("t")
    path.write_bytes(left)                  # what the deletion could not remove
    for number in (5, 6):
        engine.ingest("t", [event(number)])
    assert ids(place.open()) == ["5", "6"]
    assert engine.compact("t") == 1
    (record,) = place.records()
    assert record.number == 3 and record.index == engine.index_uid("t")
    assert ids(place.open()) == ["5", "6"]


def test_a_record_whose_answer_was_lost_counts_when_it_was_stored(bucket, monkeypatch):
    """The request that writes a record can be done and its answer lost. The writer
    reads what is there: it is its own record, and the rewrite is done. Had it taken
    the error for a failure, it would have removed the segment the record names."""
    engine = bucket.open()
    engine.create_index("t")
    for number in (1, 2):
        engine.ingest("t", [event(number)])
    real = engine.bucket.put_if_absent

    def put_if_absent(key, data):
        done = real(key, data)
        if commit.PREFIX in key:
            raise EngineError("chunk engine: cannot write %s: no answer" % (key,))
        return done

    monkeypatch.setattr(engine.bucket, "put_if_absent", put_if_absent)
    assert engine.compact("t") == 1
    assert ids(bucket.open()) == ["1", "2"] and len(bucket.records()) == 1
    assert len(bucket.open()._folder("t").live()) == 1


def test_a_record_that_may_or_may_not_be_stored_removes_nothing(bucket, monkeypatch):
    """No answer, and nothing there when the writer looks: the request may still be
    on its way. What the writer wrote stays, because the record would name it; the
    index is read as it was, and the operation says it did not finish."""
    engine = bucket.open()
    engine.create_index("t")
    for number in (1, 2):
        engine.ingest("t", [event(number)])
    real, kept = engine.bucket.put_if_absent, []

    def put_if_absent(key, data):
        if commit.PREFIX in key:
            kept.append((key, bytes(data)))
            raise EngineError("chunk engine: cannot write %s: no answer" % (key,))
        return real(key, data)

    monkeypatch.setattr(engine.bucket, "put_if_absent", put_if_absent)
    with pytest.raises(EngineError) as unknown:
        engine.compact("t")
    assert "cannot be told" in str(unknown.value)
    assert len(bucket.segment_files()) == 3, "the merged segment is still there"
    assert ids(bucket.open()) == ["1", "2"] and len(bucket.open()._folder("t").live()) == 2
    # The record arrives after all: the index is the merged one, whole.
    monkeypatch.undo()
    real(*kept[0])
    reader = bucket.open()
    assert ids(reader) == ["1", "2"] and len(reader._folder("t").live()) == 1


def died_while_merging(engine, monkeypatch):
    """Merge the segments of `t` as a process does that dies after it wrote the merged
    segment and before it said so: the segment stays, and no record names it."""
    folder = engine._folder("t")

    def gone(*given, **more):
        raise EngineError("the process is gone")

    with monkeypatch.context() as patched:
        patched.setattr(folder, "commit", gone)
        patched.setattr(folder, "discard", lambda segment_ids: None)
        with pytest.raises(EngineError):
            engine.compact("t")


def settings_path(place):
    return place.root / "chunks" / "trailgrep-t" / "index.json"


def test_a_rewrite_whose_writer_died_before_it_said_so_is_part_of_nothing(place, monkeypatch):
    engine = place.open()
    engine.create_index("t")
    for number in (1, 2):
        engine.ingest("t", [event(number)])
    before = set(place.segment_files())
    died_while_merging(engine, monkeypatch)
    (left,) = set(place.segment_files()) - before
    other = place.open()
    assert ids(other) == ["1", "2"] and len(other._folder("t").live()) == 2
    # The index is changed as what it is: the two segments.
    other.delete_matching("t", '_id:"1"')
    assert ids(place.open()) == ["2"]
    # What was left is kept while it is new (its writer may be about to say so), and
    # removed by whoever holds the lock once it is old.
    other.compact("t")
    assert left in place.segment_files()
    os.utime(left, (time.time() - 2 * store.STALE_SECONDS,) * 2)
    other.compact("t")
    assert left not in place.segment_files() and ids(place.open()) == ["2"]


def test_an_index_from_before_commit_records_is_read_as_it_always_was(place, monkeypatch):
    """Such an index has segments that replace others and no record, and its settings
    do not say that it goes by records: what its segments say is all there is."""
    engine = place.open()
    engine.create_index("t")
    for number in (1, 2, 3):
        engine.ingest("t", [event(number)])
    settings = json.loads(settings_path(place).read_text())
    assert settings.pop("commits") == 2
    settings_path(place).write_text(json.dumps(settings))
    for path in sorted((place.root / "chunks").rglob(commit.PREFIX + "*")):
        path.unlink()
    engine = place.open()
    died_while_merging(engine, monkeypatch)       # what a merge of that time left
    old = place.open()
    assert ids(old) == ["1", "2", "3"] and len(old._folder("t").live()) == 1
    assert place.records() == []
    # Its first rewrite writes a record, and from there it goes by records.
    old.delete_matching("t", '_id:"1"')
    (record,) = place.records()
    assert record.number == 1 and len(record.segments) == 1
    assert ids(place.open()) == ["2", "3"]
    old.ingest("t", [event(4)])
    before = set(place.segment_files())
    died_while_merging(old, monkeypatch)
    assert len(set(place.segment_files()) - before) == 1
    reader = place.open()
    assert ids(reader) == ["2", "3", "4"] and len(reader._folder("t").live()) == 2


def test_a_segment_of_another_size_than_the_record_says_is_damage(place, monkeypatch):
    monkeypatch.setattr(store, "SEAL_SECONDS", 0)
    engine = place.open()
    engine.create_index("t")
    engine.ingest("t", [event(1)])
    (record,) = place.records()
    ((name, size),) = record.segments.items()
    (path,) = sorted((place.root / "chunks").rglob(commit.PREFIX + "*"))
    path.write_bytes(commit.Commit(record.number, record.index, {name: size + 1}).pack())
    for reader in (place.open(), engine):
        with pytest.raises(EngineError) as damaged:
            ids(reader)
        assert "not of the size its commit record or their receipt says" in str(damaged.value)
        assert name in str(damaged.value)
    assert engine.repair("t") == {"index": "t", "lost_segments": [],
                                  "record_rewritten": True, **NO_BARE}
    assert ids(place.open()) == ["1"] and place.records()[0].segments == {name: size}


def test_a_commit_record_is_read_back_as_it_was_written():
    record = commit.Commit(7, "abc", {"s1": 10, "s2": 20}, ["s0"], 1.5, "me")
    again = commit.Commit.read(record.pack())
    assert (again.number, again.index, again.segments, again.removed, again.written,
            again.by) == (7, "abc", {"s1": 10, "s2": 20}, frozenset(["s0"]), 1.5, "me")
    assert commit.Commit.read(commit.Commit(1, None, {}).pack()).index is None
    assert commit.name_of(7) == "commit.000000000007"
    assert commit.number_of("commit.000000000007") == 7
    # The names sort as the numbers do: the newest is the last of a listing.
    assert sorted(commit.name_of(number) for number in (100, 9, 10)) \
        == [commit.name_of(number) for number in (9, 10, 100)]
    for name in ("commit.7", "commit.00000000000x", "commit.000000000007.tmp", "index.json",
                 "commit.000000000007.123.ab.tmp", "xcommit.000000000007", "commit."):
        assert commit.number_of(name) is None, name


def packed(body):
    return commit.MAGIC + zlib.compress(json.dumps(body).encode("utf-8"))


WHOLE = commit.Commit(1, "abc", {"s1": 10}).pack()
GOOD = {"v": 1, "number": 1, "index": "abc", "segments": {"s1": 10}, "removed": []}


@pytest.mark.parametrize("data", [
    b"", WHOLE[:-3], b"X" + WHOLE[1:], WHOLE[:15] + bytes([WHOLE[15] ^ 0xFF]) + WHOLE[16:],
    commit.MAGIC + b"not compressed", packed([1, 2]), packed(dict(GOOD, v=2)),
    packed(dict(GOOD, number=0)), packed(dict(GOOD, number=True)),
    packed(dict(GOOD, number="1")), packed(dict(GOOD, index=5)),
    packed(dict(GOOD, segments=["s1"])), packed(dict(GOOD, segments={"s1": "10"})),
    packed(dict(GOOD, segments={"s1": True})), packed(dict(GOOD, removed="s0")),
    packed(dict(GOOD, removed=[1]))])
def test_a_commit_record_that_is_damaged_is_not_read(data):
    with pytest.raises(ValueError):
        commit.Commit.read(data)


def test_what_a_good_commit_record_says_is_read():
    assert commit.Commit.read(packed(GOOD)).segments == {"s1": 10}


@pytest.mark.parametrize("text, seconds", [
    ("", None), ("0", 0.0), ("15", 15.0), ("2.5", 2.5), (" 30 ", 30.0), ("soon", None),
    ("-3", 0.0), ("1e9", 86400.0), ("inf", 86400.0), ("nan", None)])
def test_how_soon_new_segments_are_named_in_a_record_is_a_setting(monkeypatch, text, seconds):
    monkeypatch.setenv(store.SEAL_VARIABLE, text)
    assert store._seal_seconds() == seconds
    assert store.SEAL_VARIABLE == "TRAILGREP_CHUNK_SEAL_SECONDS"


def test_new_segments_are_named_at_once_in_a_folder_and_in_a_minute_in_a_bucket(
        place, monkeypatch):
    """In a folder the record is one small file, written by the call that stored the
    events: a segment that is lost a moment later is missed. In a bucket it takes the
    lease of the index and three requests, so it waits."""
    assert store.SEAL_SECONDS is None, "the variable is not set in the tests"
    assert (store.FOLDER_SEAL_SECONDS, store.DEFAULT_SEAL_SECONDS) == (0.0, 60.0)
    engine = place.open()
    engine.create_index("t")
    engine.ingest("t", [event(1)])
    (record,) = place.records()
    if place.kind == "bucket":
        assert record.segments == {} and record.number == 1
        return
    assert len(record.segments) == 1 and record.number == 2
    os.unlink(sorted(place.segment_files())[0])
    with pytest.raises(EngineError) as damaged:
        ids(place.open())
    assert "damaged" in str(damaged.value)
    # The variable decides for both.
    monkeypatch.setattr(store, "SEAL_SECONDS", 3600)
    assert engine.repair("t")["record_rewritten"] is True
    engine.ingest("t", [event(2)])
    assert [len(found.segments) for found in place.records()] == [0]


# ------------------------------------------------- a deletion is one commit record


def kinds(count):
    """`count` events, the even ones of kind x, two to an ingest call."""
    return [dict(event(number), kind="x" if number % 2 == 0 else "y")
            for number in range(count)]


def in_four_segments(place):
    engine = place.open()
    engine.create_index("t")
    events = kinds(8)
    for at in range(0, 8, 2):
        engine.ingest("t", events[at:at + 2])
    assert len(place.segment_files()) == 4
    return engine


EVERY = [str(number) for number in range(8)]
ODD = ["1", "3", "5", "7"]


def test_a_deletion_is_one_commit_record_whatever_it_touches(place, monkeypatch):
    """A search beside a deletion sees the index before it or after it, never a part
    of it. There was a record, and a removed segment, for every segment the deletion
    rewrote: a search that was reading met one after the other, and gave up after
    four ("the segment is gone: it was merged or deleted while it was read")."""
    engine = in_four_segments(place)
    before = place.records()[-1].number
    folder = engine._folder("t")
    seen = []
    real = folder.write

    def write(*args, **kwargs):
        path = real(*args, **kwargs)
        seen.append(ids(place.open()))      # another machine, while it is under way
        return path

    monkeypatch.setattr(folder, "write", write)
    engine.delete_matching("t", 'kind:"x"')
    assert seen == [EVERY] * 4, "nothing is taken out before all of it is"
    assert ids(place.open()) == ODD
    assert place.records()[-1].number == before + 1, "one record for the four segments"
    assert len(place.segment_files()) == 4, "the old segments went with it, at once"


def test_a_deletion_that_fails_on_the_way_takes_nothing_out(place, monkeypatch):
    engine = in_four_segments(place)
    before = place.records()[-1].number
    stored = sorted(place.segment_files())
    folder = engine._folder("t")
    calls = []
    real = folder.write

    def write(*args, **kwargs):
        calls.append(1)
        if len(calls) == 3:
            raise EngineError("chunk engine: cannot write the segment: no space left")
        return real(*args, **kwargs)

    monkeypatch.setattr(folder, "write", write)
    with pytest.raises(EngineError) as failed:
        engine.delete_matching("t", 'kind:"x"')
    assert "no space left" in str(failed.value)
    assert ids(place.open()) == EVERY, "not the two segments it had got to either"
    assert place.records()[-1].number == before
    assert sorted(place.segment_files()) == stored, "what it had written is removed"

    monkeypatch.undo()
    engine.delete_matching("t", 'kind:"x"')
    assert ids(place.open()) == ODD


def test_a_deletion_that_stopped_after_its_record_has_taken_everything_out(place, monkeypatch):
    """The other half of a deletion that stops: the record is written and the machine
    stops before the old segments are removed. The events are out of the index for
    every reader; the task still says it was begun, and what is left of the old
    segments is removed by whoever rewrites the index next."""
    engine = in_four_segments(place)
    folder = engine._folder("t")

    def stop(segments):
        if segments:
            raise EngineError("the machine stopped")

    monkeypatch.setattr(folder, "_delete", stop)
    with pytest.raises(EngineError, match="the machine stopped"):
        engine.delete_matching("t", 'kind:"x"')
    monkeypatch.undo()

    seen = place.open()
    assert ids(seen) == ODD, "the record says so, whatever is still stored"
    assert len(place.segment_files()) == 8, "the four old ones are still there"
    assert [task.get("state") for task in seen.delete_tasks("t")] == ["started"]
    seen.delete_matching("t", 'kind:"x"')
    assert [task.get("state") for task in seen.delete_tasks("t")] == [None, None]
    assert ids(place.open()) == ODD
    if place.kind == "folder":
        # In a bucket they stay for the grace period, as what a merge replaced does.
        assert len(place.segment_files()) == 4


def test_a_search_beside_a_deletion_is_run_again_once_and_answers(bucket, monkeypatch):
    """In a bucket a deletion removes the old objects at once. A search that listed
    the index before the deletion finds one gone, looks again, and then reads by the
    record of the deletion: nothing it reads now can go from under it."""
    # A reader keeps the end of an object it has opened, which is all of an object as
    # small as these: with that it would answer from before the deletion, which is
    # as good. Here it keeps next to nothing, as with segments of a real size.
    monkeypatch.setattr(remote, "TAIL_BYTES", 64)
    engine = in_four_segments(bucket)
    reader = bucket.open()
    runs = []
    real = search.run

    def run(*args, **kwargs):
        runs.append(1)
        if len(runs) == 1:
            # After the search has listed the index, before it reads a chunk.
            engine.delete_matching("t", 'kind:"x"')
        return real(*args, **kwargs)

    monkeypatch.setattr(search, "run", run)
    assert ids(reader) == ODD
    assert len(runs) == 2, "once more, and no more than that"


# ============================================================ the third review
#
# What a third review found (26 Dec 2026), and what keeps each fixed:
#
#   1. a settings write that arrives late puts old settings back
#   2. `repair` brings deleted events back when the commit record is gone
#   3. `ingest` says `ingested` when it could not look at the index (further up)
#   4. a segment that is lost before a record names it is not missed
#   5. an upload that arrives after its call failed stores the events twice
#   6. a machine that kept its listing reads an index that was deleted and made again
#
# A request "arrives late" when its sender has given up on it (a timeout) and the store
# does it afterwards all the same. `Late` holds such a request back and does it when
# the test says so.


class Late(object):
    """The writes of `engine` to its store whose key `wanted(key)` picks are held back:
    the call fails as a request does that timed out, and `arrive()` has the store do
    it after all. `times`: how many are held back; the ones after go through."""

    def __init__(self, monkeypatch, engine, wanted, times=1):
        self.kept, self.answers, self.times = [], [], times
        held = engine.bucket.store
        for name in ("put", "put_if_absent", "put_if_match"):
            real = getattr(held, name, None)
            if real is not None:
                monkeypatch.setattr(held, name, self._held(real, wanted))

    def _held(self, real, wanted):
        def write(key, *rest):
            if wanted(key) and rest[0] != PENDING and len(self.kept) < self.times:
                self.kept.append((real, key) + rest)
                raise OSError("the request timed out")
            return real(key, *rest)
        return write

    def arrive(self, which=0):
        request = self.kept[which]
        self.answers.append(request[0](*request[1:]))
        return self.answers[-1]


def is_settings(key):
    return key.endswith(store.META_FILE)


def is_segment(key):
    return key.endswith(segment.SUFFIX)


def is_receipt(key):
    return os.path.basename(key).startswith("added.")


def receipts(place):
    """The names of the receipts there are."""
    return sorted(path.name for path in (place.root / "chunks").rglob("added.*"))


def record_names(place):
    return sorted(path.name for path in (place.root / "chunks").rglob(commit.PREFIX + "*"))


# ------------------------------------------------------------ 1: the settings


def test_a_settings_write_that_arrives_late_does_not_put_old_settings_back(
        bucket, monkeypatch):
    """Worker A sets a day of retention and its request times out. Worker B sets a
    year. Then the store does A's request. The settings went back to a day, and the
    next expiry removed a year of events."""
    a, b = bucket.open(), bucket.open()
    a.create_index("t")
    late = Late(monkeypatch, a, is_settings)
    with pytest.raises(EngineError):
        a.set_retention("t", 1)
    assert len(late.kept) == 1
    assert b.set_retention("t", 365) == 365
    late.arrive()
    for reader in (bucket.open(), a, b):
        assert reader.retention("t") == 365
    assert late.answers == [False], "the store refused it: not the settings it had read"


def test_the_settings_are_written_only_on_the_ones_that_were_read(bucket):
    """A writer that goes on after its turn was over (its lease ran out while it
    stood still) writes from settings that someone has changed since."""
    engine = bucket.open()
    engine.create_index("t")
    folder = engine._folder("t")
    with folder.locked():
        meta = folder.meta()
        changed = dict(meta, retention_days=365)
        engine.bucket.store.put(folder.prefix + store.META_FILE,
                                json.dumps(changed, sort_keys=True).encode("utf-8"))
        meta["retention_days"] = 1
        with pytest.raises(EngineError) as refused:
            folder.write_meta(meta)
    assert refused.value.status == 409
    assert "changed by another writer" in str(refused.value)
    assert bucket.open().retention("t") == 365
    # And the next change starts from the settings as they are.
    assert engine.set_retention("t", 30) == 30 and bucket.open().retention("t") == 30


def test_a_settings_write_that_was_done_and_not_answered_is_no_refusal(bucket, monkeypatch):
    """The client of a store sends a request again when no answer came. If the first
    one was done, the second is refused: the settings are no longer the ones that
    were read, they are the ones this call wrote."""
    engine = bucket.open()
    engine.create_index("t")
    real, sent = engine.bucket.put_if_match, []

    def sent_twice(key, data, tag):
        sent.append(real(key, data, tag))
        sent.append(real(key, data, tag))
        return sent[-1]

    monkeypatch.setattr(engine.bucket, "put_if_match", sent_twice)
    assert engine.set_retention("t", 7) == 7
    assert sent == [True, False] and bucket.open().retention("t") == 7


def test_the_first_settings_of_an_index_do_not_replace_those_of_a_later_one(
        bucket, monkeypatch):
    """A creation whose settings write times out, and an index of the same name that
    is created and filled before that write gets to the store."""
    a, b = bucket.open(), bucket.open()
    late = Late(monkeypatch, a, is_settings)
    with pytest.raises(EngineError):
        a.create_index("t")
    b.create_index("t")
    b.ingest("t", [event(1)])
    uid = b.index_uid("t")
    late.arrive()
    reader = bucket.open()
    assert reader.index_uid("t") == uid and ids(reader) == ["1"]
    assert late.answers == [False]


def test_a_store_that_cannot_write_on_a_condition_is_written_to_as_it_was(tmp_path):
    from trailgrep.objstore import LocalStore

    class Plain(object):
        """A store with the methods every store has and no more, as one of a plugin."""

        def __init__(self, root):
            self._store = LocalStore(root)

        def __getattr__(self, name):
            if name in ("put_if_match", "read_tagged"):
                raise AttributeError(name)
            return getattr(self._store, name)

    engine = ChunkEngine("store://plain", store=Plain(str(tmp_path / "data")),
                         cache_dir=str(tmp_path / "cache"), lease_settle=0, scan_workers=0)
    engine.create_index("t")
    assert engine.set_retention("t", 30) == 30 and engine.retention("t") == 30
    engine.ingest("t", [event(1)])
    engine.delete_matching("t", '_id:"1"')
    assert ids(engine) == [] and engine.set_retention("t", None) is None


# ------------------------------------------------------------ 2: repair


def test_repair_does_not_bring_deleted_events_back_by_itself(bucket, monkeypatch):
    """A merge whose upload times out; everything is deleted; the upload arrives and
    is rightly not read; then the commit record is lost. `repair` wrote a record of
    the segments that were stored, the late one among them, and the deleted events
    were back."""
    a, b = bucket.open(), bucket.open()
    a.create_index("t")
    for number in (1, 2):
        a.ingest("t", [event(number)])
    late = Late(monkeypatch, a, is_segment)
    with pytest.raises(EngineError):
        a.compact("t")
    b.delete_matching("t", "*")
    late.arrive()
    assert ids(bucket.open()) == []
    for path in sorted((bucket.root / "chunks").rglob(commit.PREFIX + "*")):
        path.unlink()
    fresh = bucket.open()
    with pytest.raises(EngineError):
        ids(fresh)
    before = bucket.segment_files()
    with pytest.raises(EngineError) as refused:
        fresh.repair("t")
    assert refused.value.status == 409
    assert "trailgrep engine repair --index t --without-record" in str(refused.value)
    assert "bring back events that were deleted" in str(refused.value)
    assert bucket.segment_files() == before and record_names(bucket) == [], \
        "nothing was changed"
    with pytest.raises(EngineError):
        ids(bucket.open())              # still not searched: no event came back


def test_a_copy_of_the_record_put_back_is_all_repair_needs(place, monkeypatch):
    """What the refusal tells the administrator to do first."""
    monkeypatch.setattr(store, "SEAL_SECONDS", 0)
    engine = place.open()
    engine.create_index("t")
    for number in (1, 2, 3):
        engine.ingest("t", [event(number)])
    engine.delete_matching("t", '_id:"2"')
    (path,) = sorted((place.root / "chunks").rglob(commit.PREFIX + "*"))
    kept = path.read_bytes()
    path.unlink()
    with pytest.raises(EngineError):
        ids(place.open())
    path.write_bytes(kept)
    reader = place.open()
    assert ids(reader) == ["1", "3"]
    assert reader.repair("t") == {"index": "t", "lost_segments": [],
                                  "record_rewritten": False, **NO_BARE}


# ------------------------------------------------------------ 4: a segment that is lost


def test_a_segment_that_is_lost_before_a_record_names_it_is_missed(place, monkeypatch):
    """A segment of new events is named in the commit record a minute after it was
    written (in a bucket). Until then nothing said that it had to be there: when it
    was lost, a count came back zero and called itself exact."""
    from trailgrep.query import execute, parse

    monkeypatch.setattr(store, "SEAL_SECONDS", 60)
    engine = place.open()
    engine.create_index("t")
    for number in (1, 2):
        engine.ingest("t", [event(number)])
    (record,) = place.records()
    assert record.segments == {}, "no record names them yet"
    uid = engine.index_uid("t")
    assert len(receipts(place)) == 2 and all(name.endswith("." + uid) for name in receipts(place))
    lost = sorted(place.segment_files())[0]
    lost_id = os.path.basename(lost)[:-len(segment.SUFFIX)]
    os.unlink(lost)
    for reader in (place.open(), engine):
        with pytest.raises(EngineError) as damaged:
            ids(reader)
        assert "have a receipt and are not stored" in str(damaged.value)
        assert lost_id in str(damaged.value)
        assert "trailgrep engine repair --index t" in str(damaged.value)
    with pytest.raises(EngineError):
        execute(parse("_index=t | stats count() as n"), place.open(), None, None)
    # The administrator goes on without it, and is told what went.
    assert engine.repair("t") == {"index": "t", "lost_segments": [lost_id],
                                  "record_rewritten": True, **NO_BARE}
    reader = place.open()
    assert len(ids(reader)) == 1 and receipts(place) == []
    assert list(place.records()[-1].segments) != [lost_id]


def test_a_segment_written_while_someone_held_the_lock_is_missed_too(place):
    """In a folder a segment is named in the record by the call that wrote it, when
    the lock is free. When it is not, the segment was as unknown as in a bucket."""
    engine, other = place.open(), place.open()
    engine.create_index("t")
    with other._folder("t").locked():
        assert engine.ingest("t", [event(1)]) == {"ingested": 1, "rejected": 0}
    assert place.records()[-1].segments == {} and len(receipts(place)) == 1
    assert ids(place.open()) == ["1"]
    (path,) = place.segment_files()
    os.unlink(path)
    with pytest.raises(EngineError) as damaged:
        ids(place.open())
    assert "have a receipt and are not stored" in str(damaged.value)


def test_a_segment_of_another_size_than_its_receipt_says_is_damage(place, monkeypatch):
    monkeypatch.setattr(store, "SEAL_SECONDS", 60)
    engine = place.open()
    engine.create_index("t")
    engine.ingest("t", [event(1)])
    (path,) = place.segment_files()
    (name,) = receipts(place)
    size = os.path.getsize(path)
    assert name.split(".")[2] == str(size), "the receipt says the size"
    # The object under the name of the segment is not the one the receipt was for.
    folder = place.root / "chunks" / "trailgrep-t"
    parts = name.split(".")
    (folder / name).rename(folder / ".".join(parts[:2] + [str(size + 1)] + parts[3:]))
    for reader in (place.open(), engine):
        with pytest.raises(EngineError) as damaged:
            ids(reader)
        assert "not of the size its commit record or their receipt says" in str(damaged.value)
    # Told to go on, the index takes the segment as it is now.
    assert engine.repair("t") == {"index": "t", "lost_segments": [],
                                  "record_rewritten": True, **NO_BARE}
    assert ids(place.open()) == ["1"] and receipts(place) == []


def test_the_receipt_goes_once_a_record_names_the_segment(place, monkeypatch):
    monkeypatch.setattr(store, "SEAL_SECONDS", 60)
    engine = place.open()
    engine.create_index("t")
    engine.ingest("t", [event(1)])
    assert len(receipts(place)) == 1 and place.records()[-1].segments == {}
    monkeypatch.setattr(store, "SEAL_SECONDS", 0)
    engine.ingest("t", [event(2)])
    record = place.records()[-1]
    assert len(record.segments) == 2 and receipts(place) == [], \
        "the record speaks for both now"
    assert ids(place.open()) == ["1", "2"]
    # A lost segment is missed as before, by the record.
    os.unlink(sorted(place.segment_files())[0])
    with pytest.raises(EngineError):
        ids(place.open())


def test_a_receipt_stays_until_the_record_that_names_its_segment_is_stored(
        place, monkeypatch):
    """The record first, then the receipt: at no moment is a segment that is part of
    the index named by neither."""
    monkeypatch.setattr(store, "SEAL_SECONDS", 0)
    engine = place.open()
    engine.create_index("t")
    folder = engine._folder("t")

    def not_stored(record):
        raise EngineError("the record could not be stored")

    monkeypatch.setattr(folder, "_publish", not_stored)
    assert engine.ingest("t", [event(1)]) == {"ingested": 1, "rejected": 0}
    monkeypatch.undo()
    assert len(receipts(place)) == 1 and place.records()[-1].segments == {}
    assert ids(place.open()) == ["1"]


def test_an_index_made_with_receipts_switched_off_is_as_indexes_were(place, monkeypatch):
    """`TRAILGREP_CHUNK_RECEIPTS=0`: one request less for each segment, and a segment
    that is lost before a record names it is not missed. An index keeps what it was
    created with."""
    assert store.RECEIPTS_VARIABLE == "TRAILGREP_CHUNK_RECEIPTS"
    assert store.RECEIPTS is True and store.COMMITS() == 2
    monkeypatch.setattr(store, "RECEIPTS", False)
    monkeypatch.setattr(store, "SEAL_SECONDS", 60)
    engine = place.open()
    engine.create_index("t")
    assert json.loads(settings_path(place).read_text())["commits"] == 1
    engine.ingest("t", [event(1)])
    assert receipts(place) == [] and ids(place.open()) == ["1"]
    monkeypatch.setattr(store, "RECEIPTS", True)
    other = place.open()
    other.ingest("t", [event(2)])
    assert receipts(place) == [] and ids(place.open()) == ["1", "2"], "it stays as it was made"
    other.create_index("u")
    other.ingest("u", [event(3)])
    assert len(receipts(place)) == 1


@pytest.mark.parametrize("text, expected", [
    ("", True), ("1", True), ("on", True), ("0", False), ("off", False), ("No", False),
    (" false ", False)])
def test_the_setting_that_switches_receipts_off(monkeypatch, text, expected):
    monkeypatch.setenv(store.RECEIPTS_VARIABLE, text)
    assert store._receipts() is expected


# ------------------------------------------------------------ 5: an upload that arrives late


def test_an_upload_that_arrives_after_its_call_failed_is_not_read(bucket, monkeypatch):
    """Worker A uploads an event and the request times out: zero accepted. The caller
    sends it again, to worker B. Then the store finishes A's upload. The event was
    there twice."""
    a, b = bucket.open(), bucket.open()
    a.create_index("t")
    late = Late(monkeypatch, a, is_segment)
    with pytest.raises(EngineError) as failed:
        a.ingest("t", [event(1)])
    assert failed.value.accepted == 0 and failed.value.unknown is False
    assert b.ingest("t", [event(1)]) == {"ingested": 1, "rejected": 0}
    late.arrive()
    assert len(bucket.segment_files()) == 2, "both uploads are stored"
    for reader in (bucket.open(), a, b):
        assert ids(reader) == ["1"], "and one of them is part of the index"
    # A merge, a deletion and a seal leave it out as well.
    b.ingest("t", [event(2)])
    assert b.compact("t") >= 0
    b.delete_matching("t", '_id:"2"')
    assert ids(bucket.open()) == ["1"]
    # It is nobody's. It stays while it is new, and goes when it is old.
    (left,) = [path for path, data in bucket.segment_files().items()
               if data == late.kept[0][2]]
    b.compact("t")
    assert left in bucket.segment_files()
    os.utime(left, (time.time() - 2 * store.STALE_SECONDS,) * 2)
    b.compact("t")
    assert left not in bucket.segment_files() and ids(bucket.open()) == ["1"]


def test_a_segment_whose_writer_died_before_its_receipt_is_part_of_nothing(
        place, monkeypatch):
    engine = place.open()
    engine.create_index("t")
    engine.ingest("t", [event(1)])
    folder = engine._folder("t")

    def died(*given):
        raise EngineError("the process is gone")

    monkeypatch.setattr(folder, "_acknowledge", died)
    with pytest.raises(EngineError) as failed:
        engine.ingest("t", [event(2)])
    monkeypatch.undo()
    assert failed.value.accepted == 0
    assert len(place.segment_files()) == 2
    for reader in (place.open(), engine):
        assert ids(reader) == ["1"]
    engine.ingest("t", [event(2)])                   # sent again
    assert ids(place.open()) == ["1", "2"]


def test_a_receipt_that_was_not_stored_is_a_plain_failure(bucket, monkeypatch):
    """The segment is stored and the request for its receipt times out. A void
    receipt is written under the same name, which only one of the two can have: the
    call knows that its events are not part of the index, and the receipt that
    arrives late finds its name taken."""
    engine = bucket.open()
    engine.create_index("t")
    late = Late(monkeypatch, engine, is_receipt)
    with pytest.raises(EngineError) as failed:
        engine.ingest("t", [event(1)])
    assert failed.value.unknown is False and failed.value.accepted == 0
    assert "send them again" in str(failed.value)
    assert ids(bucket.open()) == []
    assert late.arrive() is False, "the name is taken: the late receipt is refused"
    assert ids(bucket.open()) == []
    engine.ingest("t", [event(1)])                   # sent again
    for reader in (bucket.open(), engine):
        assert ids(reader) == ["1"]
    assert len(bucket.segment_files()) == 2


def test_a_receipt_that_was_stored_and_not_answered_is_success(bucket, monkeypatch):
    engine = bucket.open()
    engine.create_index("t")
    held = engine.bucket.store
    real, lost = held.put_if_match, []

    def answer_lost(key, data, tag):
        done = real(key, data, tag)
        if is_receipt(key) and not lost:
            lost.append(key)
            raise OSError("the answer did not come")
        return done

    monkeypatch.setattr(held, "put_if_match", answer_lost)
    assert engine.ingest("t", [event(1)]) == {"ingested": 1, "rejected": 0}
    assert len(lost) == 1
    for reader in (bucket.open(), engine):
        assert ids(reader) == ["1"]


def test_a_receipt_nobody_can_tell_of_is_an_unknown_outcome(bucket, monkeypatch):
    """Neither the receipt nor the void one gets an answer: the call cannot know, and
    says so. Here the receipt arrives afterwards, and the events are in the index."""
    engine = bucket.open()
    engine.create_index("t")
    engine.ingest("t", [event(0)])
    late = Late(monkeypatch, engine, is_receipt, times=2)
    with pytest.raises(EngineError) as unknown:
        engine.ingest("t", [event(1), event(2)])
    assert unknown.value.unknown is True and unknown.value.accepted == 0
    assert "cannot be told whether the receipt" in str(unknown.value)
    assert ids(bucket.open()) == ["0"]
    assert late.arrive(0) is True
    assert ids(bucket.open()) == ["0", "1", "2"]
    assert late.arrive(1) is False, "and the void one is refused in its turn"
    assert ids(bucket.open()) == ["0", "1", "2"]


def test_void_receipts_are_removed_when_they_are_old(bucket, monkeypatch):
    engine = bucket.open()
    engine.create_index("t")
    late = Late(monkeypatch, engine, is_receipt)
    with pytest.raises(EngineError):
        engine.ingest("t", [event(1)])
    (void,) = sorted((bucket.root / "chunks").rglob("added.*"))
    assert void.read_bytes() == b"TGVOID1\n"
    engine.ingest("t", [event(2)])
    engine.compact("t")
    assert void.exists(), "while the receipt it keeps out may still arrive"
    old = time.time() - 2 * store.STALE_SECONDS
    os.utime(str(void), (old, old))
    for path in bucket.segment_files():
        os.utime(path, (old, old))
    engine.ingest("t", [event(3)])
    engine.compact("t")
    assert void.exists(), "while the writer of the cancelled publication may still ask"
    old = time.time() - store.VOID_SECONDS - store.STALE_SECONDS
    os.utime(str(void), (old, old))
    engine.ingest("t", [event(4)])
    engine.compact("t")
    assert not void.exists() and ids(bucket.open()) == ["2", "3", "4"]
    assert late.kept, "the receipt never arrived"


def test_an_index_from_before_receipts_gets_none_and_reads_as_it_did(place, monkeypatch):
    monkeypatch.setattr(store, "SEAL_SECONDS", 60)
    engine = place.open()
    engine.create_index("t")
    folder = engine._folder("t")
    with folder.locked():
        meta = folder.meta()
        meta["commits"] = 1
        folder.write_meta(meta)
    old = place.open()
    for number in (1, 2):
        old.ingest("t", [event(number)])
    assert receipts(place) == [] and ids(place.open()) == ["1", "2"]
    assert old.compact("t") == 1 and ids(place.open()) == ["1", "2"]


def test_the_names_of_receipts():
    from trailgrep.engine.chunk import receipt

    name = receipt.name_of("0193f0a1b2c3d-0a1b2c3d4e5f", 4096, "00112233aabbccdd")
    assert name == "added.0193f0a1b2c3d-0a1b2c3d4e5f.4096.00112233aabbccdd"
    assert receipt.parts_of(name) == ("0193f0a1b2c3d-0a1b2c3d4e5f", 4096, "00112233aabbccdd")
    assert receipt.name_of("abc", 0) == "added.abc.0"
    assert receipt.parts_of("added.abc.0") == ("abc", 0, "")
    # An identity that is no plain word is carried as a digest of it.
    other = receipt.name_of("abc", 7, "created-1766224800")
    assert receipt.parts_of(other) == ("abc", 7, commit.tag_of("created-1766224800"))
    for wrong in ("added.", "added.abc", "added.abc.x", "added.abc.1.2.3", "added.a/b.1",
                  "added..1", "added.abc.-1", "added.abc.1.", "commit.000000000001",
                  "abc.tgs", "added.abc.1.a-b"):
        assert receipt.parts_of(wrong) is None, wrong
    with pytest.raises(ValueError):
        receipt.name_of("a.b", 1)
    with pytest.raises(ValueError):
        receipt.name_of("", 1)


# ------------------------------------------------------------ 6: a kept listing


def test_a_kept_listing_is_not_taken_for_an_index_that_was_made_again(bucket):
    """A machine that keeps its listing (`TRAILGREP_CHUNK_LIST_SECONDS`) asks whether
    the commit record it read by is still the newest. The index was deleted and made
    again, and the first record of the new one had the number of the old one's: the
    machine went on reading the deleted index from its cache."""
    writer, reader = bucket.open(), bucket.open(list_seconds=60)
    writer.create_index("t")
    writer.ingest("t", [event(1)])
    assert ids(reader) == ["1"]
    writer.delete_index("t")
    writer.create_index("t")
    writer.ingest("t", [event(2)])
    assert ids(bucket.open()) == ["2"]
    assert ids(reader) == ["2"]
    # And once more, with a record of a higher number in the old index.
    writer.delete_matching("t", '_id:"2"')
    writer.ingest("t", [event(3)])
    assert ids(reader) == ["3"]
    writer.delete_index("t")
    writer.create_index("t")
    assert ids(reader) == []


def test_a_kept_listing_is_still_kept_while_nothing_was_rewritten(bucket):
    writer, reader = bucket.open(), bucket.open(list_seconds=60)
    writer.create_index("t")
    writer.ingest("t", [event(1)])
    assert ids(reader) == ["1"]
    lists = reader.bucket.stats()["lists"]
    assert ids(reader) == ["1"]
    assert reader.bucket.stats()["lists"] == lists, "read by the listing it kept"


def test_the_name_of_a_record_carries_the_identity_of_its_index(place):
    engine = place.open()
    engine.create_index("t")
    uid = engine.index_uid("t")
    assert record_names(place) == ["commit.000000000001-" + uid]
    assert commit.name_of(1, uid) == "commit.000000000001-" + uid
    assert commit.parts_of("commit.000000000001-" + uid) == (1, uid)
    assert commit.number_of("commit.000000000001-" + uid) == 1
    assert commit.after("commit.000000000001-" + uid) == "commit.000000000002-" + uid
    # Without an identity, and as records were named before: the number alone.
    assert commit.name_of(7) == "commit.000000000007" == commit.name_of(7, None)
    assert commit.parts_of("commit.000000000007") == (7, "")
    assert commit.after("commit.000000000007") == "commit.000000000008"
    # An identity that is no plain word (an index from before indexes had one is told
    # by the second it was made in) is carried as a digest.
    tag = commit.tag_of("created-1766224800")
    assert len(tag) == 16 and tag != commit.tag_of("created-1766224801")
    assert commit.name_of(2, "created-1766224800") == "commit.000000000002-" + tag
    assert commit.tag_of(None) == "" == commit.tag_of("")
    for wrong in ("commit.1", "commit.00000000000a", "commit.000000000001-", "commit.",
                  "commit.000000000001-a.b", "commit.000000000001x", "added.abc.1",
                  "commit.000000000001-" + "a" * 65):
        assert commit.parts_of(wrong) is None and commit.number_of(wrong) is None, wrong
    with pytest.raises(ValueError):
        commit.after("index.json")
    # Another creation of the index has records of other names.
    engine.delete_index("t")
    engine.create_index("t")
    assert record_names(place) == ["commit.000000000001-" + engine.index_uid("t")]
    assert engine.index_uid("t") != uid


def test_a_record_named_by_its_number_alone_is_still_read(place, monkeypatch):
    """An index whose record was written before names carried the identity."""
    monkeypatch.setattr(store, "SEAL_SECONDS", 0)
    engine = place.open()
    engine.create_index("t")
    engine.ingest("t", [event(1)])
    uid = engine.index_uid("t")
    (path,) = sorted((place.root / "chunks").rglob(commit.PREFIX + "*"))
    number = commit.number_of(path.name)
    path.rename(path.with_name(commit.name_of(number)))
    reader = place.open()
    assert ids(reader) == ["1"]
    reader.ingest("t", [event(2)])
    assert record_names(place) == [commit.name_of(number + 1, uid)], \
        "the next one has the identity in its name, and the old one went"
    assert ids(place.open()) == ["1", "2"]


def test_a_record_of_another_creation_is_passed_over_by_its_name(place, monkeypatch):
    """What a deleted index left behind: its record is not read, whatever its number,
    and not even opened."""
    monkeypatch.setattr(store, "SEAL_SECONDS", 0)
    engine = place.open()
    engine.create_index("t")
    engine.ingest("t", [event(1)])
    folder = place.root / "chunks" / "trailgrep-t"
    (folder / commit.name_of(99, "00000000deadbeef")).write_bytes(b"not a record at all")
    for reader in (place.open(), engine):
        assert ids(reader) == ["1"]
    engine.ingest("t", [event(2)])
    assert ids(place.open()) == ["1", "2"]
    assert all(name.endswith(engine.index_uid("t")) for name in record_names(place)), \
        "and the next sweep took it away"


def test_a_store_without_conditions_that_fails_on_a_receipt_says_unknown(tmp_path, monkeypatch):
    """Such a store cannot write a void receipt, so a receipt whose write failed may
    be stored or not: the call does not call that a plain failure."""
    from trailgrep.objstore import LocalStore

    class Plain(object):
        def __init__(self, root):
            self._store = LocalStore(root)

        def __getattr__(self, name):
            if name in ("put_if_match", "put_if_absent", "read_tagged"):
                raise AttributeError(name)
            return getattr(self._store, name)

    plain = Plain(str(tmp_path / "data"))
    engine = ChunkEngine("store://plain", store=plain, cache_dir=str(tmp_path / "cache"),
                         lease_settle=0, scan_workers=0)
    engine.create_index("t")
    engine.ingest("t", [event(1)])
    assert ids(engine) == ["1"]
    real = plain._store.put

    def fails(key, data):
        if is_receipt(key):
            raise OSError("the request timed out")
        return real(key, data)

    monkeypatch.setattr(plain._store, "put", fails)
    with pytest.raises(EngineError) as unknown:
        engine.ingest("t", [event(2)])
    assert unknown.value.unknown is True and unknown.value.accepted == 0
    monkeypatch.undo()
    assert ids(engine) == ["1"]


# ============================================================ the fourth review
#
# What a fourth review found (26 Dec 2026), and what keeps each fixed:
#
#   1. a request to delete the settings that arrives late takes the index made again
#   2. a receipt that a merge took before its answer came is called a failure
#   3. a segment that lost its receipt is removed without a word
#   4. the caller of `ingest` sends events again whose outcome was not known
#      (the engine's part is here; the runner's is in tests/ingest and tests/cluster)


class Lost(object):
    """The writes of `engine` to its store whose key `wanted(key)` picks are done, and
    then fail as a request does whose answer got lost. `then()` runs between the two:
    what another machine did meanwhile. `times`: how many; the ones after go through."""

    def __init__(self, monkeypatch, engine, wanted, then=None, times=1):
        self.keys, self.times, self.then = [], times, then
        held = engine.bucket.store
        for name in ("put", "put_if_absent", "put_if_match"):
            real = getattr(held, name, None)
            if real is not None:
                monkeypatch.setattr(held, name, self._lost(real, wanted))

    def _lost(self, real, wanted):
        def write(key, *rest):
            if not wanted(key) or rest[0] == PENDING or len(self.keys) >= self.times:
                return real(key, *rest)
            self.keys.append(key)
            assert real(key, *rest) is not False
            if self.then is not None:
                self.then()
            raise OSError("the answer got lost")
        return write


def settings_file(place, name="t"):
    return place.root / "chunks" / ("trailgrep-" + name) / store.META_FILE


# ------------------------------------------------------------ 1: a late request to delete


def test_a_delete_request_that_arrives_late_leaves_the_index_made_again(bucket, monkeypatch):
    """Worker A deletes the index and its request for the settings times out. Worker B
    deletes the index, makes it again and stores events. Then the bucket does A's
    request. It took the settings of the new index, and the index with them."""
    a, b = bucket.open(), bucket.open()
    a.create_index("t")
    a.ingest("t", [event(1)])
    deleted = []
    real = a.bucket.store.delete
    monkeypatch.setattr(a.bucket.store, "delete",
                        lambda key, *rest: deleted.append(key) or real(key, *rest))
    late = Late(monkeypatch, a, is_settings)
    with pytest.raises(EngineError):
        a.delete_index("t")
    assert len(late.kept) == 1 and ids(b) == ["1"], "nothing went: it did not arrive"
    b.delete_index("t")
    b.create_index("t")
    b.ingest("t", [event(2)])
    assert late.arrive() is False, "the bucket refuses it: the settings are others now"
    fresh = bucket.open()
    assert fresh.index_exists("t") and fresh.list_indexes() == ["t"] and ids(fresh) == ["2"]
    # And no request to delete the settings was made at all: one cannot arrive late.
    assert not [key for key in deleted if is_settings(key)]


def test_a_deleted_index_leaves_a_mark_and_is_gone(bucket):
    engine = bucket.open()
    engine.create_index("t", retention_days=7)
    engine.ingest("t", [event(1)])
    engine.delete_index("t")
    folder = settings_file(bucket).parent
    assert sorted(os.listdir(str(folder))) == [store.META_FILE]
    mark = settings_file(bucket).read_bytes()
    assert remote.is_gone(mark) and len(mark) == remote.GONE_SIZE
    for reader in (engine, bucket.open()):
        assert not reader.index_exists("t") and reader.list_indexes() == []
        for call in (lambda: reader.search(["t"], {"query": {"match_all": {}}}),
                     lambda: reader.retention("t"), lambda: reader.ingest("t", [event(2)]),
                     lambda: reader.delete_index("t", missing_ok=False)):
            with pytest.raises(EngineError) as missing:
                call()
            assert missing.value.status == 404
        reader.delete_index("t")                     # gone is what was asked
    assert remote.gone_mark() != remote.gone_mark(), "no two marks are the same"


def test_an_index_is_made_again_on_the_mark_of_the_deleted_one(bucket):
    engine = bucket.open()
    engine.create_index("t", retention_days=7)
    engine.ingest("t", [event(1)])
    first = engine.index_uid("t")
    engine.delete_index("t")
    other = bucket.open()
    other.create_index("t")
    assert other.index_uid("t") != first and other.retention("t") is None
    assert ids(other) == [] and ids(bucket.open()) == []
    other.ingest("t", [event(3)])
    assert ids(bucket.open()) == ["3"]
    assert other.set_retention("t", 30) == 30         # written on what is there now


def test_a_creation_that_arrives_late_does_not_replace_the_index_made_since(
        bucket, monkeypatch):
    """The first settings of an index are written on the mark of the deleted one, and
    only on that: a creation whose request arrives after someone else made the index
    is refused."""
    a, b = bucket.open(), bucket.open()
    a.create_index("t")
    a.delete_index("t")
    held = []
    real = a.bucket.store.put_if_match

    def hold(key, *rest):
        if is_settings(key) and not held:
            held.append((key,) + rest)
            raise OSError("the request timed out")
        return real(key, *rest)

    monkeypatch.setattr(a.bucket.store, "put_if_match", hold)
    with pytest.raises(EngineError):
        a.create_index("t")
    assert len(held) == 1 and not b.index_exists("t")
    b.create_index("t")
    b.ingest("t", [event(2)])
    mine = b.index_uid("t")
    assert real(*held[0]) is False
    fresh = bucket.open()
    assert fresh.index_uid("t") == mine and ids(fresh) == ["2"]


def test_a_deletion_does_not_mark_an_index_that_is_another_one_by_now(bucket):
    """`destroy` is told which index is meant, and looks at the settings it writes
    over: the settings of another index of the name are left alone."""
    engine = bucket.open()
    engine.create_index("t")
    engine.ingest("t", [event(1)])
    folder = engine._folder("t")
    with folder.locked():
        folder.destroy("an index that was here before")
    assert ids(bucket.open()) == ["1"]
    with folder.locked():
        folder.destroy(folder.uid())
    assert not bucket.open().index_exists("t")


def test_a_store_without_conditions_has_its_settings_deleted_as_before(tmp_path):
    from trailgrep.objstore import LocalStore

    class Plain(object):
        def __init__(self, root):
            self._store = LocalStore(root)

        def __getattr__(self, name):
            if name in ("put_if_match", "read_tagged", "put_if_absent"):
                raise AttributeError(name)
            return getattr(self._store, name)

    engine = ChunkEngine("store://plain", store=Plain(str(tmp_path / "data")),
                         cache_dir=str(tmp_path / "cache"), lease_settle=0, scan_workers=0)
    engine.create_index("t")
    engine.ingest("t", [event(1)])
    engine.delete_index("t")
    assert not engine.index_exists("t") and engine.list_indexes() == []
    assert not list((tmp_path / "data").rglob(store.META_FILE))
    engine.create_index("t")
    engine.ingest("t", [event(2)])
    assert ids(engine) == ["2"]


# ------------------------------------------------------------ 2: a receipt a merge took


def test_a_receipt_a_seal_took_before_its_answer_came_is_not_a_failure(bucket, monkeypatch):
    """The receipt is stored. Before the writer has its answer, another machine names
    the segment in a commit record and removes the receipt. The writer's request
    times out, its void receipt finds the name free, and it told its caller to send
    the events again: they were there twice."""
    a, b = bucket.open(), bucket.open()
    a.create_index("t")

    def meanwhile():
        assert ids(b) == ["1"]
        b.compact("t")
        assert receipts(bucket) == [], "the record speaks for the segment now"

    lost = Lost(monkeypatch, a, is_receipt, then=meanwhile)
    assert a.ingest("t", [event(1)]) == {"ingested": 1, "rejected": 0}
    assert len(lost.keys) == 1
    assert ids(bucket.open()) == ["1"]


def test_a_segment_that_was_merged_away_before_the_answer_came_is_not_a_failure(
        bucket, monkeypatch):
    """As above, and the merge has removed the segment itself by then: the record
    does not know its name any more. Only a rewrite that had it as a part of the
    index takes a segment away that soon."""
    a = bucket.open(grace_seconds=0)
    b = bucket.open(grace_seconds=0)
    a.create_index("t")
    a.ingest("t", [event(1)])
    before = set(bucket.segment_files())

    def meanwhile():
        assert b.compact("t") >= 1
        assert not before & set(bucket.segment_files()), "both were merged away"

    Lost(monkeypatch, a, is_receipt, then=meanwhile)
    assert a.ingest("t", [event(2)]) == {"ingested": 1, "rejected": 0}
    assert ids(bucket.open()) == ["1", "2"]


def test_a_receipt_that_did_not_arrive_is_still_a_failure_after_a_seal(bucket, monkeypatch):
    """The other way round: the receipt never arrived, and a seal ran meanwhile. The
    record does not name the segment, so the call says what it always said."""
    a, b = bucket.open(), bucket.open()
    a.create_index("t")
    a.ingest("t", [event(1)])
    late = Late(monkeypatch, a, is_receipt)
    with pytest.raises(EngineError) as failed:
        a.ingest("t", [event(2)])
    b.compact("t")
    assert failed.value.unknown is False and "send them again" in str(failed.value)
    assert late.arrive() is False
    assert ids(bucket.open()) == ["1"]


# ------------------------------------------------------------ 4: asking again


def test_an_unknown_receipt_is_settled_by_asking_again(bucket, monkeypatch):
    """Neither the receipt nor the void one got an answer. `resolve` writes the void
    one again: stored now, the events are not part of the index and never will be."""
    engine = bucket.open()
    engine.create_index("t")
    late = Late(monkeypatch, engine, is_receipt, times=2)
    with pytest.raises(EngineError) as failed:
        engine.ingest("t", [event(1), event(2)])
    pending = failed.value.pending
    assert failed.value.unknown is True and pending["kind"] == "receipt"
    assert (pending["index"], pending["accepted"], pending["rejected"]) == ("t", 2, 0)
    assert json.loads(json.dumps(pending)) == pending, "plain values: it can be kept"
    assert engine.resolve("t", pending) is False
    assert late.arrive(0) is False, "the receipt that arrives now is refused"
    assert engine.resolve("t", pending) is False and ids(bucket.open()) == []


def test_an_unknown_receipt_that_had_arrived_is_found_stored(bucket, monkeypatch):
    engine = bucket.open()
    engine.create_index("t")
    real, calls = engine.bucket.store.put_if_match, []

    def write(key, *rest):
        if not is_receipt(key) or len(calls) >= 2:
            return real(key, *rest)
        calls.append(key)
        if len(calls) == 1:
            assert real(key, *rest) is True                  # stored, the answer lost
        raise OSError("no answer")                           # the void one: not stored

    monkeypatch.setattr(engine.bucket.store, "put_if_match", write)
    with pytest.raises(EngineError) as failed:
        engine.ingest("t", [event(1)])
    assert failed.value.unknown is True
    assert engine.resolve("t", failed.value.pending) is True
    assert ids(bucket.open()) == ["1"]
    bucket.open().compact("t")                               # and after a seal as well
    assert receipts(bucket) == []
    assert engine.resolve("t", failed.value.pending) is True


def test_an_unknown_receipt_stays_unknown_while_the_store_is_away(bucket, monkeypatch):
    engine = bucket.open()
    engine.create_index("t")
    Late(monkeypatch, engine, is_receipt, times=3)
    with pytest.raises(EngineError) as failed:
        engine.ingest("t", [event(1)])
    assert engine.resolve("t", failed.value.pending) is None     # the third one held back
    assert engine.resolve("t", failed.value.pending) is False    # the store is back


def test_a_look_that_failed_after_a_write_is_settled_by_asking_again(place, monkeypatch):
    engine = place.open(check_seconds=0)
    engine.create_index("t")
    looks_that_fail(monkeypatch, engine._folder("t"), failures=2)
    with pytest.raises(EngineError) as failed:
        engine.ingest("t", [event(1), {"no": "time"}, event(2)])
    pending = failed.value.pending
    assert failed.value.unknown is True and pending["kind"] == "index"
    assert (pending["accepted"], pending["rejected"]) == (3, 1)
    assert engine.resolve("t", pending) is None, "the index still cannot be looked at"
    assert engine.resolve("t", pending) is True
    assert ids(place.open()) == ["1", "2"]


def test_what_was_written_for_an_index_made_again_is_found_not_stored(place, monkeypatch):
    engine = place.open(check_seconds=0)
    engine.create_index("t")
    looks_that_fail(monkeypatch, engine._folder("t"), failures=1)
    with pytest.raises(EngineError) as failed:
        engine.ingest("t", [event(1)])
    other = place.open()
    other.delete_index("t")
    assert engine.resolve("t", failed.value.pending) is False    # no such index
    other.create_index("t")
    other.ingest("t", [event(2)])
    assert engine.resolve("t", failed.value.pending) is False    # another one by now
    assert ids(place.open()) == ["2"]
    with pytest.raises(EngineError) as refused:
        engine.resolve("u", failed.value.pending)
    assert refused.value.status == 400


def test_an_error_that_knows_carries_nothing_to_ask(place):
    engine = place.open()
    with pytest.raises(EngineError) as failed:
        engine.ingest("none", [event(1)])
    assert failed.value.unknown is False and failed.value.pending is None


# ------------------------------------------------------------ 3: a segment without a receipt


def without_receipt(bucket, monkeypatch, age=0.0):
    """An index with one event whose segment has lost its receipt, `age` seconds ago."""
    engine = bucket.open()
    engine.create_index("t")
    engine.ingest("t", [event(1)])
    for path in (bucket.root / "chunks").rglob("added.*"):
        path.unlink()
    (path,) = bucket.segment_files()
    then = time.time() - age
    os.utime(path, (then, then))
    monkeypatch.setattr(store, "UNACKED_AFTER", 0.0)
    return path


def test_a_segment_that_lost_its_receipt_is_found_and_taken_in_by_repair(bucket, monkeypatch):
    """Only the receipt says that a segment of new events is part of the index, so a
    segment that lost it reads as an upload that never finished. It was removed with
    those after an hour. Now it is kept, `repair` counts it, and takes it in when
    told to."""
    path = without_receipt(bucket, monkeypatch)
    size = os.path.getsize(path)
    name = os.path.basename(path)[:-len(segment.SUFFIX)]
    engine = bucket.open()
    assert ids(engine) == [], "a reader cannot tell it from an upload in flight"
    found = engine.repair("t")
    assert found["unacknowledged"] == [{"segment": name, "events": 1, "bytes": size}]
    assert found["unacknowledged_action"] is None and found["record_rewritten"] is False
    assert ids(bucket.open()) == [] and list(bucket.segment_files()) == [path]
    done = engine.repair("t", unacknowledged="adopt")
    assert done["unacknowledged_action"] == "adopt" and done["record_rewritten"] is True
    assert name in bucket.records()[-1].segments and receipts(bucket) == []
    assert ids(bucket.open()) == ["1"]
    assert engine.repair("t") == {"index": "t", "lost_segments": [],
                                  "record_rewritten": False, **NO_BARE}


def test_a_segment_without_a_receipt_is_removed_when_repair_is_told_to(bucket, monkeypatch):
    without_receipt(bucket, monkeypatch)
    engine = bucket.open()
    done = engine.repair("t", unacknowledged="drop")
    assert done["unacknowledged_action"] == "drop" and len(done["unacknowledged"]) == 1
    assert bucket.segment_files() == {} and ids(bucket.open()) == []
    with pytest.raises(EngineError) as refused:
        engine.repair("t", unacknowledged="keep")
    assert refused.value.status == 400


def test_a_segment_that_is_being_written_is_left_alone_by_repair(bucket, monkeypatch):
    """Between the segment and its receipt a writer has a segment without one. It is
    young; `repair` neither counts nor touches it."""
    without_receipt(bucket, monkeypatch)
    monkeypatch.setattr(store, "UNACKED_AFTER", 120.0)
    engine = bucket.open()
    for told in (None, "adopt", "drop"):
        assert engine.repair("t", unacknowledged=told)["unacknowledged"] == []
    assert len(bucket.segment_files()) == 1 and ids(bucket.open()) == []


@pytest.mark.parametrize("age, kept", [(2 * 3600.0, True), (8 * 86400.0, False)])
def test_a_segment_without_a_receipt_is_kept_for_days_not_an_hour(bucket, monkeypatch, age,
                                                                  kept):
    without_receipt(bucket, monkeypatch, age=age)
    engine = bucket.open()
    engine.compact("t")                                      # sweeps
    assert (len(bucket.segment_files()) == 1) is kept
    assert store.STALE_SECONDS < store.UNACKED_SECONDS == store.DEFAULT_UNACKED_SECONDS


def test_an_upload_that_failed_is_marked_and_goes_after_an_hour(bucket, monkeypatch):
    """A segment whose upload timed out gets a void receipt. When the upload arrives
    after all it is known for what it is: `repair` does not count it among the
    segments that may have lost a receipt, and it goes with other leftovers."""
    engine = bucket.open()
    engine.create_index("t")
    late = Late(monkeypatch, engine, is_segment)
    with pytest.raises(EngineError) as failed:
        engine.ingest("t", [event(1)])
    assert failed.value.unknown is False
    (name,) = receipts(bucket)
    (void,) = (bucket.root / "chunks").rglob("added.*")
    assert void.read_bytes() == remote.VOID
    late.arrive()
    (path,) = bucket.segment_files()
    monkeypatch.setattr(store, "UNACKED_AFTER", 0.0)
    assert engine.repair("t")["unacknowledged"] == [] and ids(bucket.open()) == []
    then = time.time() - 2 * 3600.0
    os.utime(path, (then, then))
    os.utime(str(void), (then, then))
    engine.compact("t")
    # The segment goes with other leftovers after an hour. The void receipt stays while
    # the writer of the cancelled publication may still ask, and goes after that.
    assert bucket.segment_files() == {} and receipts(bucket) == [name]
    then = time.time() - store.VOID_SECONDS - store.STALE_SECONDS
    os.utime(str(void), (then, then))
    bucket.open().compact("t")
    assert receipts(bucket) == []


def test_the_days_a_segment_without_a_receipt_is_kept_are_a_setting(monkeypatch):
    for text, seconds in (("", store.DEFAULT_UNACKED_SECONDS), ("86400", 86400.0),
                          ("60", store.STALE_SECONDS), ("soon", store.DEFAULT_UNACKED_SECONDS)):
        monkeypatch.setenv(store.UNACKED_VARIABLE, text)
        assert store._unacked_seconds() == seconds
