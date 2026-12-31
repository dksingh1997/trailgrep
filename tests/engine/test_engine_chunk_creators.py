"""Chunk engine: two creators of one index at the same moment end with one index.

Two nodes that start on an empty folder or bucket both make sure that their index is
there. The lock of a folder and the lease of a bucket keep them apart where both see
it. Where they do not (a folder that two machines mount, each with locks of its own;
two machines whose clocks disagree about a lease), or where a look was answered
wrongly, the second creator was inside the gap of the first, between its look and its
settings. The first settings were written over whatever was there, and each creator
removed the commit records it found: the index got the identity of the one that wrote
last, events the other had stored under its own were no longer read, or the index was
left with settings and no record and every search called it damaged.

The second creator is put into the gap at a named step: nothing here waits or races.
"""

import errno
import os
import shutil
import subprocess
import sys
import threading

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.chunk import commit, store
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.objstore import LocalStore
from trailgrep.objstore import lease as leases

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_chunk_faults import event, ids  # noqa: E402

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

pytestmark = pytest.mark.skipif(fcntl is None, reason="no file locks on this system")

SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                   "src")


class Plain(object):
    """A store with the methods every store has and no more: it cannot write on a
    condition."""

    def __init__(self, root):
        self._store = LocalStore(root)

    def __getattr__(self, name):
        if name in ("put_if_match", "put_if_absent", "read_tagged"):
            raise AttributeError(name)
        return getattr(self._store, name)


class Spot(object):
    """One place where indexes are kept. `open()` gives another engine on it each
    time, as another process or another machine would be."""

    def __init__(self, root, kind):
        self.root, self.kind, self.count = root, kind, 0

    def open(self):
        self.count += 1
        cache = str(self.root / ("cache-%d" % self.count))
        if self.kind == "folder":
            return ChunkEngine(str(self.root / "chunks"), scan_workers=0)
        if self.kind == "bucket":
            return ChunkEngine(str(self.root / "chunks"), scan_workers=0, as_bucket=True,
                               list_seconds=0, lease_settle=0, cache_dir=cache)
        made = LocalStore if self.kind == "lake" else Plain
        return ChunkEngine("store://lake", store=made(str(self.root / "chunks")),
                           cache_dir=cache, lease_settle=0, list_seconds=0, scan_workers=0)

    def records(self):
        """The names of the commit records there are."""
        return sorted(path.name for path in (self.root / "chunks").rglob(commit.PREFIX + "*"))


@pytest.fixture(params=["folder", "bucket", "lake", "plain"])
def spot(request, tmp_path):
    return Spot(tmp_path, request.param)


def inside(monkeypatch, engine, step, act):
    """Have `act()` run once inside the creation of the index `t` by `engine`: after
    its look with the lock held (`look`), or after its first commit record and before
    its settings (`record`)."""
    folder = engine._folder("t", must_exist=False)
    name = {"look": "start", "record": "write_meta"}[step]
    real, ran = getattr(folder, name), []

    def hooked(*args, **kwargs):
        if not ran:
            ran.append(True)
            act()
        return real(*args, **kwargs)

    monkeypatch.setattr(folder, name, hooked)
    return ran


def unseen(patch):
    """Inside `patch`, a creator or a writer does not see what another one holds: the
    lock of a folder each of them mounts, a lease that has run out by its clock."""
    patch.setattr(fcntl, "flock", lambda *args: None)
    patch.setattr(leases.Lease, "_in_force", lambda self, held: False)


@pytest.mark.parametrize("step", ["look", "record"])
def test_a_creator_inside_the_gap_of_another_leaves_one_whole_index(spot, monkeypatch, step):
    first, second = spot.open(), spot.open()

    def meanwhile():
        with monkeypatch.context() as patch:
            unseen(patch)
            second.create_index("t")
        # And it has stored an event under its own index before the first goes on.
        assert second.ingest("t", [event(1)]) == {"ingested": 1, "rejected": 0}

    ran = inside(monkeypatch, first, step, meanwhile)
    first.create_index("t")              # no error for the one that was too late
    assert ran
    uid = second.index_uid("t")
    assert first.index_uid("t") == uid and spot.open().index_uid("t") == uid, \
        "the two creators do not have the same index"
    assert first.ingest("t", [event(2)]) == {"ingested": 1, "rejected": 0}
    assert second.ingest("t", [event(3)]) == {"ingested": 1, "rejected": 0}
    assert ids(spot.open()) == ["1", "2", "3"]
    assert spot.records() and all(name.endswith(uid) for name in spot.records()), \
        "a commit record of the creator that was too late is left: %r" % (spot.records(),)
    assert spot.open().compact("t") >= 0 and ids(spot.open()) == ["1", "2", "3"]


@pytest.mark.parametrize("step", ["look", "record"])
def test_a_creator_that_was_too_late_is_told_so_only_when_it_asked(spot, monkeypatch, step):
    """`exist_ok=False` asks to be told when the index is there, and it is."""
    first, second = spot.open(), spot.open()

    def meanwhile():
        with monkeypatch.context() as patch:
            unseen(patch)
            second.create_index("t")

    inside(monkeypatch, first, step, meanwhile)
    with pytest.raises(EngineError) as told:
        first.create_index("t", exist_ok=False)
    assert told.value.status == 400 and "already exists" in str(told.value)
    assert second.ingest("t", [event(1)]) == {"ingested": 1, "rejected": 0}
    assert ids(spot.open()) == ["1"] and first.index_uid("t") == second.index_uid("t")


def newest(spot, uid):
    """The number of the newest commit record of the index with this identity."""
    return max(commit.number_of(name) for name in spot.records() if name.endswith(uid))


@pytest.mark.parametrize("moments", ["stands", "listed", "listed and stands"])
@pytest.mark.parametrize("kind", ["folder", "bucket", "lake"])
def test_a_creator_that_is_too_late_takes_no_number_from_the_index(tmp_path, monkeypatch, kind,
                                                                   moments):
    """The first commit record of a creator stands until its settings are refused. It
    had the number after the newest record there was, which is a number of the index
    of the other creator: a commit of that index at that moment took the number after
    it, and the numbers of the index had a gap. A reader takes a record for the newest
    when the next number is not stored, so a gap hides the commits after it.

    The index is committed while the record of the late creator stands (`stands`),
    after the late creator has listed the records and before it writes its own
    (`listed`), or both."""
    spot = Spot(tmp_path, kind)
    late, winner = spot.open(), spot.open()
    numbers, stood = [], []

    def first():
        with monkeypatch.context() as patch:
            unseen(patch)
            winner.create_index("t")

    def commits():
        uid = winner.index_uid("t")
        stood.append(bool([name for name in spot.records() if not name.endswith(uid)]))
        assert winner.ingest("t", [event(len(numbers) + 1)]) == {"ingested": 1, "rejected": 0}
        before = newest(spot, uid)
        folder = winner._folder("t")
        with monkeypatch.context() as patch:
            unseen(patch)
            with folder.locked():
                assert folder.seal(force=True)
        numbers.append((before, newest(spot, uid)))

    folder = late._folder("t", must_exist=False)
    publish, published = folder._publish, []

    def then_publish(*args, **kwargs):
        if not published:
            published.append(True)
            commits()
        return publish(*args, **kwargs)

    inside(monkeypatch, late, "look", first)
    if "listed" in moments:
        monkeypatch.setattr(folder, "_publish", then_publish)
    if "stands" in moments:
        inside(monkeypatch, late, "record", commits)
    late.create_index("t")
    assert stood == [word == "stands" for word in moments.split(" and ")], \
        "the index was not committed at the moments this test is about"
    for before, after in numbers:
        assert after == before + 1, \
            "the commit after record %d of the index is record %d" % (before, after)
    uid = winner.index_uid("t")
    stored = sorted(str(number + 1) for number in range(len(numbers)))
    assert late.index_uid("t") == uid and ids(spot.open()) == stored
    assert all(name.endswith(uid) for name in spot.records())
    assert late.ingest("t", [event(9)]) == {"ingested": 1, "rejected": 0}
    assert spot.open().compact("t") >= 0 and ids(spot.open()) == stored + ["9"]


def test_an_index_made_where_a_record_was_left_is_whole(tmp_path):
    """A deletion that did not get as far as the commit record of its index leaves
    it in the folder. The first record of the index made next has its number, under
    its own name, and the one that was left goes."""
    spot = Spot(tmp_path, "folder")
    old = spot.open()
    old.create_index("t")
    for number in (1, 2, 3):
        assert old.ingest("t", [event(number)]) == {"ingested": 1, "rejected": 0}
    left = spot.records()
    assert len(left) == 1 and commit.number_of(left[0]) > 1
    for item in (tmp_path / "chunks" / "trailgrep-t").iterdir():
        if not item.name.startswith(commit.PREFIX):
            item.unlink()
    creator = spot.open()
    creator.create_index("t")
    uid = creator.index_uid("t")
    assert [name for name in spot.records() if not name.endswith(uid)] == []
    assert ids(spot.open()) == []
    for number in (4, 5):
        assert creator.ingest("t", [event(number)]) == {"ingested": 1, "rejected": 0}
    assert spot.open().compact("t") >= 0 and ids(spot.open()) == ["4", "5"]
    assert len(spot.records()) == 1 and spot.records()[0].endswith(uid)


def deleted(spot):
    """An index `t` that held an event was deleted: in a bucket the mark of that
    deletion has the name of its settings from then on."""
    old = spot.open()
    old.create_index("t")
    assert old.ingest("t", [event(7)]) == {"ingested": 1, "rejected": 0}
    old.delete_index("t")
    assert not spot.open().index_exists("t") and spot.records() == []


def whole(spot, creator):
    """The index `t` is there and is the one `creator` has. It has a commit record,
    takes an event and gives it back, and holds nothing of an index before it."""
    assert spot.open().index_exists("t"), "create_index answered, and there is no index"
    uid = creator.index_uid("t")
    assert spot.open().index_uid("t") == uid
    assert [name for name in spot.records() if name.endswith(uid)], \
        "the index has settings and no commit record"
    assert creator.ingest("t", [event(1)]) == {"ingested": 1, "rejected": 0}
    assert ids(spot.open()) == ["1"]
    assert all(name.endswith(uid) for name in spot.records())


@pytest.mark.parametrize("before", ["nothing", "a deleted index"])
@pytest.mark.parametrize("kind", ["bucket", "lake", "plain"])
def test_settings_are_not_written_on_the_mark_of_another_creator(tmp_path, monkeypatch, kind,
                                                                 before):
    """A creator in a bucket that finds a commit record and no settings takes it for
    what an unfinished creation left. It writes a mark in the place of the settings,
    so that a late request of that creation is refused, and removes the record. The
    first settings of an index are written on such a mark. The creator whose record
    was removed was still at work here (it counts a lease as its own that has ended
    for the other one), and wrote its settings on the mark that was to keep them
    out: the index had settings and no commit record, and every search called it
    damaged.

    A store that cannot write on a condition (`plain`) gets no mark. There the
    record was removed and the settings were written all the same, with the same
    end. Now the creator whose settings stand stores its record again."""
    spot = Spot(tmp_path, kind)
    if before != "nothing":
        deleted(spot)
    first, second = spot.open(), spot.open()
    one = first._folder("t", must_exist=False)
    two = second._folder("t", must_exist=False)
    write, start = one.write_meta, two.start
    at_settings, cleared, done = threading.Event(), threading.Event(), threading.Event()
    told = []

    def wait_for_the_other(*args, **kwargs):
        # The first creator has written its record. The second one clears it away.
        if not at_settings.is_set():
            at_settings.set()
            assert cleared.wait(30)
        return write(*args, **kwargs)

    def wait_for_the_first(*args, **kwargs):
        # The second creator has written its mark and removed the record. The first
        # one goes on to its settings now, and the second one after it.
        if not cleared.is_set():
            cleared.set()
            assert done.wait(30)
        return start(*args, **kwargs)

    def create_first():
        try:
            first.create_index("t")
        except Exception as err:  # noqa: BLE001 - whatever it is, the test says it
            told.append(err)
        finally:
            done.set()

    monkeypatch.setattr(one, "write_meta", wait_for_the_other)
    monkeypatch.setattr(two, "start", wait_for_the_first)
    worker = threading.Thread(target=create_first)
    worker.start()
    try:
        assert at_settings.wait(30)
        with monkeypatch.context() as patch:
            unseen(patch)
            second.create_index("t")
    finally:
        cleared.set()
        worker.join(60)
    assert not worker.is_alive() and not told, "the first creator failed: %s" % (told,)
    uid = first.index_uid("t")
    assert second.index_uid("t") == uid
    assert [name for name in spot.records() if name.endswith(uid)], \
        "the index has settings and no commit record"
    assert first.ingest("t", [event(1)]) == {"ingested": 1, "rejected": 0}
    assert second.ingest("t", [event(2)]) == {"ingested": 1, "rejected": 0}
    assert ids(spot.open()) == ["1", "2"]
    assert all(name.endswith(uid) for name in spot.records())


def refused(monkeypatch, folder, answer):
    """Inside `write_meta` of `folder`, once: the read of what has the name of the
    settings, which follows a write that was refused, is answered with what
    `answer(data, tag)` gives or raises."""
    write, read = folder.write_meta, folder.bucket.get_tagged
    state = {"writing": False, "fired": False}

    def writing(*args, **kwargs):
        state["writing"] = True
        try:
            return write(*args, **kwargs)
        finally:
            state["writing"] = False

    def reading(key):
        found = read(key)
        if state["writing"] and not state["fired"] and key.endswith(store.META_FILE):
            state["fired"] = True
            return answer(*found)
        return found

    monkeypatch.setattr(folder, "write_meta", writing)
    monkeypatch.setattr(folder.bucket, "get_tagged", reading)
    return state


@pytest.mark.parametrize("kind", ["bucket", "lake"])
def test_a_creator_that_is_refused_by_a_mark_makes_the_index(tmp_path, monkeypatch, kind):
    """Where an index was deleted, the first settings of the next one are written on
    the mark of the deletion. A creator read that mark. Before it wrote, another
    creator took its commit record for what an unfinished creation left, put a mark
    of its own there, removed the record and stopped. The write was refused, the
    creator took that for the settings of another creator, and its call answered as
    for an index that exists. There was none."""
    spot = Spot(tmp_path, kind)
    deleted(spot)
    creator, other = spot.open(), spot.open()

    def stops(*args, **kwargs):
        raise RuntimeError("the machine of the other creator stops here")

    def cleared(data, tag):
        monkeypatch.setattr(other._folder("t", must_exist=False), "start", stops)
        with monkeypatch.context() as patch:
            unseen(patch)
            with pytest.raises(RuntimeError):
                other.create_index("t")
        return data, tag

    state = refused(monkeypatch, creator._folder("t", must_exist=False), cleared)
    creator.create_index("t")
    assert state["fired"]
    whole(spot, creator)


@pytest.mark.parametrize("answer", ["an error", "no such object"])
@pytest.mark.parametrize("kind", ["bucket", "lake"])
def test_a_creator_that_cannot_read_what_refused_it_makes_the_index(tmp_path, monkeypatch,
                                                                    kind, answer):
    """The same place, and nobody else at work: the one read of what has the name of
    the settings fails, or is answered "not there". That was taken for the settings
    of another creator too, and the call answered without an index."""
    spot = Spot(tmp_path, kind)
    deleted(spot)
    creator = spot.open()

    def wrong(data, tag):
        if answer == "an error":
            raise EngineError("chunk engine: cannot read the settings: no answer in time")
        raise FileNotFoundError(errno.ENOENT, "No such file or directory", store.META_FILE)

    state = refused(monkeypatch, creator._folder("t", must_exist=False), wrong)
    creator.create_index("t")
    assert state["fired"]
    whole(spot, creator)


@pytest.mark.parametrize("kind", ["bucket", "lake"])
def test_two_creators_that_write_on_one_mark_end_with_one_index(tmp_path, monkeypatch, kind):
    """Both read the mark of the deletion, and both write on it: the bucket does one
    of the two writes. The other creator looks again, finds settings, and has that
    index."""
    spot = Spot(tmp_path, kind)
    deleted(spot)
    first, second = spot.open(), spot.open()

    def meanwhile(data, tag):
        with monkeypatch.context() as patch:
            unseen(patch)
            second.create_index("t")
        return data, tag

    state = refused(monkeypatch, first._folder("t", must_exist=False), meanwhile)
    first.create_index("t")
    assert state["fired"] and first.index_uid("t") == second.index_uid("t")
    whole(spot, second)


# ------------------------------------- a store that cannot write on a condition


@pytest.mark.parametrize("exist_ok", [True, False])
def test_a_creator_whose_first_settings_are_replaced_has_the_index_that_stands(
        tmp_path, monkeypatch, exist_ok):
    """Two creators look for settings, find none, and write theirs: the ones that
    are written last stand. The creator that wrote first did not look again. It
    took itself for the one that made the index, and it had removed the commit
    record of the other one as what an unfinished creation left: the index had
    settings and no commit record."""
    spot = Spot(tmp_path, "plain")
    first, second = spot.open(), spot.open()
    one_put, two_put = first.bucket.put, second.bucket.put
    looked, written, replaced = threading.Event(), threading.Event(), threading.Event()
    told = []

    def second_writes_last(key, data):
        # The second creator has looked. It writes when the first one has written.
        if not key.endswith(store.META_FILE) or looked.is_set():
            return two_put(key, data)
        looked.set()
        assert written.wait(30)
        two_put(key, data)
        replaced.set()

    def first_writes(key, data):
        one_put(key, data)
        if key.endswith(store.META_FILE) and not written.is_set():
            # ...and the first one goes on when its settings are replaced.
            written.set()
            assert replaced.wait(30)

    def create_second():
        try:
            second.create_index("t")
        except Exception as err:  # noqa: BLE001 - whatever it is, the test says it
            told.append(err)
        finally:
            looked.set()
            replaced.set()

    monkeypatch.setattr(second.bucket, "put", second_writes_last)
    monkeypatch.setattr(first.bucket, "put", first_writes)
    worker = threading.Thread(target=create_second)
    worker.start()
    try:
        assert looked.wait(30)
        with monkeypatch.context() as patch:
            unseen(patch)
            if exist_ok:
                first.create_index("t")
            else:
                with pytest.raises(EngineError) as late:
                    first.create_index("t", exist_ok=False)
                assert late.value.status == 400 and "already exists" in str(late.value)
    finally:
        written.set()
        worker.join(60)
    assert not worker.is_alive() and not told, "the second creator failed: %s" % (told,)
    assert first.index_uid("t") == second.index_uid("t")
    whole(spot, second)


@pytest.mark.parametrize("answer", ["an error", "no such object"])
def test_first_settings_do_not_replace_settings_that_one_look_did_not_show(
        tmp_path, monkeypatch, answer):
    """Such a store is looked at before the first settings are written. That look
    was one request. When it failed, or was answered "not there" for settings that
    are there, the first settings were written over those of the index another
    creator had made a moment before, and what that one had stored was not read
    any more."""
    spot = Spot(tmp_path, "plain")
    first, second = spot.open(), spot.open()
    read, state = first.bucket.get, {"armed": False, "fired": 0}

    def meanwhile():
        with monkeypatch.context() as patch:
            unseen(patch)
            second.create_index("t")
        assert second.ingest("t", [event(1)]) == {"ingested": 1, "rejected": 0}
        state["armed"] = True

    def wrong(key):
        if state["armed"] and not state["fired"] and key.endswith(store.META_FILE):
            state["fired"] += 1
            if answer == "an error":
                raise EngineError("chunk engine: cannot read the settings: no answer in time")
            raise FileNotFoundError(errno.ENOENT, "No such file or directory", key)
        return read(key)

    monkeypatch.setattr(first.bucket, "get", wrong)
    inside(monkeypatch, first, "record", meanwhile)
    if answer == "an error":
        # Nothing is concluded from a look that failed, and nothing is written.
        with pytest.raises(EngineError) as told:
            first.create_index("t")
        assert told.value.status is None and "no answer in time" in str(told.value)
    else:
        first.create_index("t")          # asked again: the index of the other one
    assert state["fired"] == 1
    uid = second.index_uid("t")
    assert first.index_uid("t") == uid and spot.open().index_uid("t") == uid
    assert ids(spot.open()) == ["1"], "what the other creator stored is not read"
    assert all(name.endswith(uid) for name in spot.records())


def test_first_settings_that_a_late_deletion_takes_away_are_written_again(tmp_path,
                                                                          monkeypatch):
    """Such a store deletes the settings of an index that is deleted, and a request
    to delete an object deletes whatever has the name when the store gets to it. One
    that arrives late takes the settings of the index that was made since. The
    creator did not look after its write, and answered with an index that was not
    there."""
    spot = Spot(tmp_path, "plain")
    deleted(spot)
    creator = spot.open()
    put, late = creator.bucket.put, []

    def then_deleted(key, data):
        put(key, data)
        if key.endswith(store.META_FILE) and not late:
            late.append(key)
            creator.bucket.delete(key)   # the request of the deletion arrives now

    monkeypatch.setattr(creator.bucket, "put", then_deleted)
    creator.create_index("t")
    assert late
    whole(spot, creator)


def test_a_second_look_that_fails_says_that_the_settings_were_written(tmp_path, monkeypatch):
    """The look after the write fails. The call does not answer that it made the
    index, and does not say that nothing was changed: the settings are written, the
    first record is stored, and the next call finds the index."""
    spot = Spot(tmp_path, "plain")
    creator = spot.open()
    put, read, state = creator.bucket.put, creator.bucket.get, {"written": False, "fired": 0}

    def written(key, data):
        put(key, data)
        state["written"] = state["written"] or key.endswith(store.META_FILE)

    def fails(key):
        if state["written"] and not state["fired"] and key.endswith(store.META_FILE):
            state["fired"] += 1
            raise EngineError("chunk engine: cannot read the settings: no answer in time")
        return read(key)

    monkeypatch.setattr(creator.bucket, "put", written)
    monkeypatch.setattr(creator.bucket, "get", fails)
    with pytest.raises(EngineError) as told:
        creator.create_index("t")
    assert told.value.status is None and "were written" in str(told.value)
    assert "no answer in time" in str(told.value) and state["fired"] == 1
    creator.create_index("t")
    whole(spot, creator)


# ------------------------------------------------- a creation that is overtaken


def test_a_creation_that_meets_the_end_of_a_deletion_makes_the_index(tmp_path, monkeypatch):
    """A deletion removes the settings of its index and then the folder. A creator
    that looked after the first and locked after the second had made a folder that
    was there, found no folder to lock, and failed with "index not found" for the
    index it was asked to make."""
    spot = Spot(tmp_path, "folder")
    old = spot.open()
    old.create_index("t")
    assert old.ingest("t", [event(1)]) == {"ingested": 1, "rejected": 0}
    gone = old.index_uid("t")
    creator = spot.open()
    folder = creator._folder("t", must_exist=False)
    rmtree, locked = shutil.rmtree, folder.locked
    removed, told = [], []

    def created_meanwhile(path, *args, **kwargs):
        if os.fspath(path) != folder.path or removed:
            return rmtree(path, *args, **kwargs)

        def then_locked(*inner, **options):
            # The creator has looked and has made the folder, which was there.
            # The deletion ends now, before the creator locks.
            if not removed:
                removed.append(True)
                rmtree(path, *args, **kwargs)
            return locked(*inner, **options)

        monkeypatch.setattr(folder, "locked", then_locked)
        try:
            creator.create_index("t")
        except EngineError as err:
            told.append(err)

    monkeypatch.setattr(shutil, "rmtree", created_meanwhile)
    old.delete_index("t")
    assert removed and not told, "the creation failed: %s" % (told,)
    reader = spot.open()
    assert reader.index_exists("t") and reader.index_uid("t") != gone
    assert ids(reader) == [], "the events of the deleted index are read"
    assert creator.ingest("t", [event(2)]) == {"ingested": 1, "rejected": 0}
    assert ids(spot.open()) == ["2"] and len(spot.records()) == 1


@pytest.mark.parametrize("step", ["look", "record"])
@pytest.mark.parametrize("kind", ["bucket", "lake"])
def test_a_creator_whose_lease_ran_out_starts_over(tmp_path, monkeypatch, kind, step):
    """A creator that notices that its lease ended (the machine was held up, the
    bucket did not answer) stops writing. Its call failed with that, and left its
    first record without settings where it had written one."""
    spot = Spot(tmp_path, kind)
    creator = spot.open()
    folder = creator._folder("t", must_exist=False)

    def ran_out():
        folder._kept.lost = True         # what the thread that renews the lease says

    ran = inside(monkeypatch, creator, step, ran_out)
    creator.create_index("t")
    assert ran
    assert creator.ingest("t", [event(1)]) == {"ingested": 1, "rejected": 0}
    uid = creator.index_uid("t")
    assert ids(spot.open()) == ["1"]
    assert len(spot.records()) == 1 and spot.records()[0].endswith(uid)


@pytest.mark.parametrize("exist_ok", [True, False])
@pytest.mark.parametrize("kind", ["bucket", "lake"])
def test_a_creator_whose_cleanup_finds_settings_has_that_index(tmp_path, monkeypatch, kind,
                                                               exist_ok):
    """In a bucket a creator that finds a commit record and no settings takes them
    for what an unfinished creation left, and clears them away. When the settings of
    that creation were written between its look and its cleanup, it failed with a 409
    that speaks of a rewrite, for an index that was there."""
    spot = Spot(tmp_path, kind)
    first, second = spot.open(), spot.open()
    one = first._folder("t", must_exist=False)
    two = second._folder("t", must_exist=False)
    write, clear = one.write_meta, two.create
    written, told = [], []

    def second_meanwhile(*args, **kwargs):
        # The first creator has written its record and not its settings.
        def settings_first(*inner, **options):
            # The second one has looked. The settings are written before it clears.
            if not written:
                written.append(write(*args, **kwargs))
            return clear(*inner, **options)

        monkeypatch.setattr(two, "create", settings_first)
        with monkeypatch.context() as patch:
            unseen(patch)
            try:
                second.create_index("t", exist_ok=exist_ok)
            except EngineError as err:
                told.append(err)
        return written[0] if written else write(*args, **kwargs)

    monkeypatch.setattr(one, "write_meta", second_meanwhile)
    first.create_index("t")
    assert written == [True]
    if exist_ok:
        assert not told, "the creator that was too late is told: %s" % (told,)
    else:
        assert [err.status for err in told] == [400] and "already exists" in str(told[0])
    uid = first.index_uid("t")
    assert second.index_uid("t") == uid
    assert second.ingest("t", [event(1)]) == {"ingested": 1, "rejected": 0}
    assert first.ingest("t", [event(2)]) == {"ingested": 1, "rejected": 0}
    assert ids(spot.open()) == ["1", "2"]
    assert spot.records() and all(name.endswith(uid) for name in spot.records())


@pytest.mark.parametrize("kind", ["folder", "bucket"])
def test_a_creation_that_is_overtaken_every_time_says_so_and_stops(tmp_path, monkeypatch, kind):
    """Not for ever: a creation starts as many times as the settings of an index are
    asked for. After that the call fails, and says what happened: not that there is
    no such index, and not that an index was rewritten."""
    spot = Spot(tmp_path, kind)
    creator = spot.open()
    folder = creator._folder("t", must_exist=False)
    step = "locked" if kind == "folder" else "start"
    real, starts = getattr(folder, step), []

    def overtaken(*args, **kwargs):
        starts.append(True)
        if kind == "folder":
            shutil.rmtree(folder.path)   # the folder is taken away before it is locked
        else:
            folder._kept.lost = True     # the lease ends before the record is written
        return real(*args, **kwargs)

    monkeypatch.setattr(folder, step, overtaken)
    with pytest.raises(EngineError) as told:
        creator.create_index("t")
    assert len(starts) == store.SETTINGS_LOOKS
    assert told.value.status == 503 and "was not created" in str(told.value)
    assert not spot.open().index_exists("t")
    monkeypatch.undo()
    spot.open().create_index("t")
    assert spot.open().ingest("t", [event(1)]) == {"ingested": 1, "rejected": 0}
    assert ids(spot.open()) == ["1"]


#: What a second process does: it does not see the lock of the first one, creates the
#: index, stores an event and says which index it has.
CHILD = """
import fcntl, sys
fcntl.flock = lambda *args: None
from trailgrep.engine.chunk.engine import ChunkEngine
engine = ChunkEngine(sys.argv[1], scan_workers=0)
engine.create_index("t")
done = engine.ingest("t", [{"_time": "2026-12-20T10:00:00Z", "_type": "custom:json",
                            "_id": "1", "n": 1}])
assert done == {"ingested": 1, "rejected": 0}, done
print(engine.index_uid("t"))
"""


@pytest.mark.parametrize("step", ["look", "record"])
def test_a_second_process_inside_the_gap_leaves_one_whole_index(tmp_path, monkeypatch, step):
    spot = Spot(tmp_path, "folder")
    first, seen = spot.open(), []

    def meanwhile():
        done = subprocess.run([sys.executable, "-c", CHILD, str(tmp_path / "chunks")],
                              env=dict(os.environ, PYTHONPATH=SRC), capture_output=True,
                              text=True, timeout=120)
        assert done.returncode == 0, done.stderr
        seen.append(done.stdout.strip())

    inside(monkeypatch, first, step, meanwhile)
    first.create_index("t")
    assert seen and first.index_uid("t") == seen[0], \
        "the index is not the one the second process made and stored an event in"
    assert first.ingest("t", [event(2)]) == {"ingested": 1, "rejected": 0}
    assert ids(spot.open()) == ["1", "2"]
    assert all(name.endswith(seen[0]) for name in spot.records())


# ------------------------------------------------ real processes on real locks

#: What each of several processes does. Nothing is replaced in it: the lock of the
#: folder and the lease of the bucket are the real ones. It says when it is ready,
#: waits for the word, makes sure that the index is there, stores an event of its
#: own and says which index it has.
RACER = """
import sys
from trailgrep.engine.chunk.engine import ChunkEngine
kind, root, cache, number = sys.argv[1:5]
if kind == "folder":
    engine = ChunkEngine(root, scan_workers=0)
else:
    engine = ChunkEngine(root, scan_workers=0, as_bucket=True, list_seconds=0,
                         lease_settle=0, cache_dir=cache)
print("ready", flush=True)
sys.stdin.readline()
engine.create_index("t")
done = engine.ingest("t", [{"_time": "2026-12-20T10:00:00Z", "_type": "custom:json",
                            "_id": number, "n": int(number)}])
assert done == {"ingested": 1, "rejected": 0}, done
print(engine.index_uid("t"), flush=True)
"""

#: A process that deletes the index and stops between the two steps of that: the
#: settings are removed, the folder is not. It goes on when it is told to.
DELETER = """
import shutil, sys
from trailgrep.engine.chunk.engine import ChunkEngine
engine = ChunkEngine(sys.argv[1], scan_workers=0)
rmtree, stopped = shutil.rmtree, []
def then_removed(path, *args, **kwargs):
    if not stopped:
        stopped.append(True)
        print("settings removed", flush=True)
        sys.stdin.readline()
    return rmtree(path, *args, **kwargs)
shutil.rmtree = then_removed
engine.delete_index("t")
print("deleted" if stopped else "nothing to delete", flush=True)
"""

#: A process that creates the index and stops after its look, when it has made the
#: folder and has not locked it. It goes on when it is told to.
CREATOR = """
import sys
from trailgrep.engine.chunk.engine import ChunkEngine
engine = ChunkEngine(sys.argv[1], scan_workers=0)
folder = engine._folder("t", must_exist=False)
locked, stopped = folder.locked, []
def then_locked(*args, **kwargs):
    if not stopped:
        stopped.append(True)
        print("folder made", flush=True)
        sys.stdin.readline()
    return locked(*args, **kwargs)
folder.locked = then_locked
engine.create_index("t")
print(engine.index_uid("t"), flush=True)
"""


class Process(object):
    """A process of its own that runs `script` and is spoken to line by line."""

    def __init__(self, tmp_path, name, script, *args):
        self.errors = tmp_path / ("%s.err" % (name,))
        with open(str(self.errors), "w") as errors:
            self.child = subprocess.Popen(
                [sys.executable, "-c", script] + [str(arg) for arg in args],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors, text=True,
                env=dict(os.environ, PYTHONPATH=SRC))
        # A process that never answers is stopped, and the test fails on what it said.
        self.watch = threading.Timer(120, self.child.kill)
        self.watch.daemon = True
        self.watch.start()

    def said(self):
        """The next line it wrote, "" when it ended without one."""
        return self.child.stdout.readline().strip()

    def go(self):
        self.child.stdin.write("go\n")
        self.child.stdin.flush()

    def ended(self):
        """What it wrote until it ended, and nothing else when it ended well."""
        try:
            rest = self.child.stdout.read().strip()
            code = self.child.wait(120)
        finally:
            self.stop()
        assert code == 0, "the process failed: %s" % (self.errors.read_text()[-2000:],)
        return rest

    def stop(self):
        self.watch.cancel()
        if self.child.poll() is None:
            self.child.kill()
        self.child.wait()
        for pipe in (self.child.stdin, self.child.stdout):
            try:
                pipe.close()
            except OSError:
                pass


@pytest.mark.parametrize("kind", ["folder", "bucket"])
def test_several_processes_that_create_one_index_at_once_have_one_index(tmp_path, kind):
    """Six processes start together on an empty place, each makes sure that the index
    is there and stores an event. The lock of the folder, and in a bucket the lease,
    are the real ones and each process sees them. One index, six events."""
    spot = Spot(tmp_path, kind)
    numbers = [str(number) for number in range(1, 7)]
    racers = [Process(tmp_path, "racer-" + number, RACER, kind, tmp_path / "chunks",
                      tmp_path / ("cache-of-" + number), number) for number in numbers]
    try:
        for racer in racers:
            assert racer.said() == "ready", racer.errors.read_text()[-2000:]
        for racer in racers:
            racer.go()
        uids = [racer.ended() for racer in racers]
    finally:
        for racer in racers:
            racer.stop()
    reader = spot.open()
    uid = reader.index_uid("t")
    assert uids == [uid] * len(racers), "the processes do not have one index: %r" % (uids,)
    assert ids(reader) == numbers
    assert spot.records() and all(name.endswith(uid) for name in spot.records())
    assert spot.open().compact("t") >= 0 and ids(spot.open()) == numbers


def test_a_process_that_creates_while_another_ends_a_deletion_makes_the_index(tmp_path):
    """Two processes and the real lock. One deletes the index and has removed its
    settings. The other looks, finds no index, makes the folder, which is there, and
    is about to lock it. The deletion ends and takes the folder away. The creator
    found no folder to lock, and failed with "index not found" for the index it was
    asked to make."""
    spot = Spot(tmp_path, "folder")
    old = spot.open()
    old.create_index("t")
    assert old.ingest("t", [event(1)]) == {"ingested": 1, "rejected": 0}
    gone = old.index_uid("t")
    deleter = Process(tmp_path, "deleter", DELETER, tmp_path / "chunks")
    creator = None
    try:
        assert deleter.said() == "settings removed", deleter.errors.read_text()[-2000:]
        # The creator starts now: it is to look when the settings are gone.
        creator = Process(tmp_path, "creator", CREATOR, tmp_path / "chunks")
        assert creator.said() == "folder made", creator.errors.read_text()[-2000:]
        deleter.go()
        assert deleter.ended() == "deleted"
        assert not (tmp_path / "chunks" / "trailgrep-t").exists()
        creator.go()
        uid = creator.ended()
    finally:
        deleter.stop()
        if creator is not None:
            creator.stop()
    reader = spot.open()
    assert reader.index_exists("t") and reader.index_uid("t") == uid != gone
    assert ids(reader) == [], "the events of the deleted index are read"
    assert reader.ingest("t", [event(2)]) == {"ingested": 1, "rejected": 0}
    assert ids(spot.open()) == ["2"]
    assert len(spot.records()) == 1 and spot.records()[0].endswith(uid)


def test_settings_that_are_made_during_the_last_look_are_found(tmp_path, monkeypatch):
    """The settings are asked for a set number of times, and each time the folder is
    listed. Another creator links its settings into place between the last question
    and its listing: not there, and listed. That was "could not be found out", and
    the call failed. One of six processes that created an index together met it."""
    spot = Spot(tmp_path, "folder")
    writer = spot.open()
    writer.create_index("t")
    assert writer.ingest("t", [event(1)]) == {"ingested": 1, "rejected": 0}
    uid = writer.index_uid("t")
    settings = str(tmp_path / "chunks" / "trailgrep-t" / store.META_FILE)
    stat, listdir, looks = os.stat, os.listdir, []

    def not_yet(path, *args, **kwargs):
        if isinstance(path, (str, os.PathLike)) and os.fspath(path) == settings \
                and len(looks) < store.SETTINGS_LOOKS:
            looks.append(True)
            raise FileNotFoundError(errno.ENOENT, "No such file or directory", settings)
        return stat(path, *args, **kwargs)

    def listed_at_the_last(path="."):
        return [name for name in listdir(path)
                if name != store.META_FILE or len(looks) >= store.SETTINGS_LOOKS]

    other = spot.open()
    with monkeypatch.context() as patch:
        patch.setattr(os, "stat", not_yet)
        patch.setattr(os, "listdir", listed_at_the_last)
        with pytest.raises(EngineError) as told:
            other.create_index("t", exist_ok=False)
    assert told.value.status == 400 and "already exists" in str(told.value), told.value
    assert len(looks) == store.SETTINGS_LOOKS
    assert other.index_uid("t") == uid and ids(spot.open()) == ["1"]


def test_an_index_that_every_look_denies_is_not_created_over_itself(tmp_path, monkeypatch):
    """The looks of `create_index` are all answered "no such file", and the folder
    does not list the settings either: what is left to keep the index is that its
    settings cannot be replaced by first ones."""
    spot = Spot(tmp_path, "folder")
    writer = spot.open()
    writer.create_index("t")
    for number in (1, 2, 3):
        writer.ingest("t", [event(number)])
    uid = writer.index_uid("t")
    settings = str(tmp_path / "chunks" / "trailgrep-t" / store.META_FILE)
    stat, listdir = os.stat, os.listdir

    def no_stat(path, *args, **kwargs):
        if isinstance(path, (str, os.PathLike)) and os.fspath(path) == settings:
            raise FileNotFoundError(errno.ENOENT, "No such file or directory", settings)
        return stat(path, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(os, "stat", no_stat)
        patch.setattr(os, "listdir", lambda path=".": [
            name for name in listdir(path) if name != store.META_FILE])
        spot.open().create_index("t")    # "make sure it is there", as at every start
    reader = spot.open()
    assert (reader.index_uid("t"), ids(reader)) == (uid, ["1", "2", "3"]), \
        "create_index of an index that holds 3 events left another one"
    assert all(name.endswith(uid) for name in spot.records())
