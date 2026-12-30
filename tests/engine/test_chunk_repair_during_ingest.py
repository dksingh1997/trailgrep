"""`engine repair` beside a writer of new events.

`repair` holds the lock of the index, and a writer of new events takes none. A
writer reserves the receipt of its segment, puts the segment in its place and then
makes the receipt final. A look at the index lists the names first and reads what
the receipts say afterwards, and a listing is not taken at one moment either. A look
that lists between the reservation and the segment, and reads the receipt after it
was made final, has a receipt that stands and no segment for it.

A search has always looked a second time before it called such an index damaged.
`repair` took the first look for the truth: the segment was "lost", a commit record
was written without it and its receipt removed, while the writer was told that its
events are stored. An index that had lost nothing had lost a segment after the
command that is run to make it whole.

Now `repair` looks twice as well, and asks for the segment by its name before it
goes on without it. The tests place the steps of the writer around the listing of
the repair: the writer waits for the listing before it puts its segment in place,
and the listing is handed over when the writer has answered.

The same writer beside a repair of a copy that keeps what the index removed
(`test_chunk_repair_replaced.py`): two merges later the first segment is stored
again, with its receipt where it had one. The repair must neither take the old
segment in nor give the new one up, with the commit record and without it.
"""

import contextlib
import os
import threading
import time

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.chunk import store
from trailgrep.engine.chunk.commit import number_of
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.chunk.segment import SUFFIX

#: Longer than any step here takes: a step that waited this long has failed.
STEP = 30


def events(tag, number):
    return [{"_time": "2026-12-20T10:00:%02dZ" % (place % 60), "_type": "custom:json",
             "tag": tag, "n": place} for place in range(number)]


def count(engine):
    """`(events, whether that is exact)` of the index."""
    answer = engine.search(["main"], {"size": 0, "track_total_hits": True,
                                      "query": {"match_all": {}}})
    total = answer["hits"]["total"]
    return total["value"], total["relation"] == "eq" and not answer.get("partial")


class Beside(object):
    """One writer and one repair on the same index, as two processes. `run` starts
    a batch of five events on a thread of its own, holds it where its receipt is
    reserved and its segment is not in place, runs `repair` on the calling thread,
    and hands the repair the listing its look goes by only when the writer has
    answered."""

    def __init__(self, monkeypatch, opened):
        self.monkeypatch, self.opened = monkeypatch, opened
        self.writer, self.repairer = opened(1), opened(2)
        self.writer.create_index("main")
        self.writer.ingest("main", events("a", 7))
        self.batch = events("b", 5)           # what the writer sends beside the repair
        self.reserved = threading.Event()     # the writer is about to place its segment
        self.listed = threading.Event()       # the repair has listed the index
        self.answered = threading.Event()     # the writer has its answer
        self.said = {}
        self.thread = threading.Thread(target=self._ingest)
        self.stage = None                     # how far the repair is: "locked", "looking"
        folder = self.repairer._folder("main")
        real_locked, real_repair = folder.locked, folder.repair

        @contextlib.contextmanager
        def locked(*given, **named):
            with real_locked(*given, **named) as held:
                self.stage = "locked"
                yield held

        def repair(*given, **named):
            self.stage = "looking"
            return real_repair(*given, **named)

        monkeypatch.setattr(folder, "locked", locked)
        monkeypatch.setattr(folder, "repair", repair)

    def _ingest(self):
        try:
            self.said["answer"] = self.writer.ingest("main", self.batch)
        except BaseException as err:  # noqa: BLE001 - shown by the test
            self.said["error"] = err
        finally:
            self.answered.set()

    def placing(self):
        """Called by the writer where it puts its segment in place."""
        if threading.current_thread() is self.thread and not self.reserved.is_set():
            self.reserved.set()
            assert self.listed.wait(STEP), "the repair never listed the index"

    def listing(self, stages=("looking",)):
        """Called by the repair with a listing in hand. True for the first one it
        takes at one of `stages`, which is handed over when the writer has answered."""
        if threading.current_thread() is self.thread or self.listed.is_set() \
                or self.stage not in stages:
            return False
        self.listed.set()
        assert self.answered.wait(STEP), "the writer never answered"
        return True

    def run(self, **options):
        self.thread.start()
        assert self.reserved.wait(STEP), "the writer never reserved its receipt"
        try:
            return self.repairer.repair("main", **options)
        finally:
            self.listed.set()
            self.thread.join(STEP)
            self.monkeypatch.undo()

    def check(self, done):
        assert self.said.get("answer") == {"ingested": 5, "rejected": 0}, self.said
        assert done["lost_segments"] == [] and not done["record_rewritten"], done
        assert not done["unacknowledged"], done
        for engine in (self.writer, self.repairer, self.opened(3)):
            assert count(engine) == (12, True)
        verified = self.opened(4).verify_index("main", deep=True)
        assert (verified["events"], verified["unresolved"]) == (12, 0)
        # And the index goes on as before: the next batch, a merge, a repair.
        self.writer.ingest("main", events("c", 3))
        self.writer.compact("main")
        assert self.repairer.repair("main")["lost_segments"] == []
        assert count(self.opened(5)) == (15, True)


def in_a_folder(tmp_path, monkeypatch):
    beside = Beside(monkeypatch, lambda number: ChunkEngine(str(tmp_path / "chunks"),
                                                           scan_workers=0))
    folder = os.path.realpath(beside.repairer._folder("main").path)
    real_replace, real_listdir = os.replace, os.listdir

    def replace(source, target, *more, **named):
        if str(target).endswith(SUFFIX):
            beside.placing()
        return real_replace(source, target, *more, **named)

    def listdir(path="."):
        names = real_listdir(path)
        if os.path.realpath(str(path)) == folder:
            beside.listing()
        return names

    monkeypatch.setattr(os, "replace", replace)
    monkeypatch.setattr(os, "listdir", listdir)
    return beside


def in_a_bucket(tmp_path, monkeypatch, **options):
    def opened(number):
        return ChunkEngine(str(tmp_path / "chunks"), as_bucket=True, scan_workers=0,
                           lease_settle=0, list_seconds=0,
                           cache_dir=str(tmp_path / ("cache-%d" % number)), **options)

    beside = Beside(monkeypatch, opened)
    prefix = beside.repairer._folder("main").prefix
    real_put, real_list = beside.writer.bucket.put, beside.repairer.bucket.list

    def put(key, data):
        if key.endswith(SUFFIX):
            beside.placing()
        return real_put(key, data)

    def listed(given, *more):
        found = real_list(given, *more)
        # In a bucket the look of `repair` goes by the listing that was taken a
        # moment before it, when the lock was.
        if given != prefix or not beside.listing(("locked", "looking")):
            return found
        # A store lists its keys in order and in pages. The segments come first: the
        # page with them is from before the segment, the pages after it are from now.
        return [info for info in found if info.key.endswith(SUFFIX)] \
            + [info for info in real_list(given, *more) if not info.key.endswith(SUFFIX)]

    monkeypatch.setattr(beside.writer.bucket, "put", put)
    monkeypatch.setattr(beside.repairer.bucket, "list", listed)
    return beside


PLACES = {"folder": in_a_folder, "bucket": in_a_bucket}


@pytest.fixture(params=sorted(PLACES))
def beside(request, tmp_path, monkeypatch):
    return PLACES[request.param](tmp_path, monkeypatch)


@pytest.mark.parametrize("options", [
    {}, {"unacknowledged": "adopt"}, {"unacknowledged": "drop"}, {"without_record": True}],
    ids=["plain", "adopt", "drop", "without-record"])
def test_repair_keeps_the_segment_a_writer_is_publishing(beside, monkeypatch, options):
    # No wait for a writer to finish: what protects its segment is not its age.
    monkeypatch.setattr(store, "UNACKED_AFTER", 0.0)
    beside.check(beside.run(**options))


def test_a_segment_that_is_gone_is_still_given_up_and_only_that_one(tmp_path, monkeypatch):
    """The second look and the question by name do not make `repair` blind: beside
    the same writer, a segment that is not stored is given up, and the one being
    published stays."""
    beside = in_a_folder(tmp_path, monkeypatch)
    folder = beside.repairer._folder("main").path
    (first,) = [name for name in os.listdir(folder) if name.endswith(SUFFIX)]
    os.unlink(os.path.join(folder, first))
    done = beside.run()
    assert beside.said.get("answer") == {"ingested": 5, "rejected": 0}, beside.said
    assert done["lost_segments"] == [first[:-len(SUFFIX)]] and done["record_rewritten"]
    assert count(beside.opened(3)) == (5, True)


def test_repair_of_an_index_nobody_writes_to_changes_nothing(tmp_path):
    engine = ChunkEngine(str(tmp_path / "chunks"), scan_workers=0)
    engine.create_index("main")
    assert engine.repair("main")["lost_segments"] == []     # an index without events
    engine.ingest("main", events("a", 7))
    folder = engine._folder("main").path
    before = dict((name, os.stat(os.path.join(folder, name)).st_mtime_ns)
                  for name in os.listdir(folder) if name != "lock")
    done = ChunkEngine(str(tmp_path / "chunks"), scan_workers=0).repair("main")
    assert done["lost_segments"] == [] and not done["record_rewritten"]
    assert before == dict((name, os.stat(os.path.join(folder, name)).st_mtime_ns)
                          for name in os.listdir(folder) if name != "lock")



# ------------------------------------------- beside the repair of a copy that keeps old segments


def rows(engine):
    """Every event a search of the index returns, as `(tag, n)`: an event that is
    returned twice is in the list twice. The answer has to be a whole one."""
    answer = engine.search(["main"], {"size": 1000, "track_total_hits": True,
                                      "query": {"match_all": {}}})
    assert answer["hits"]["total"]["relation"] == "eq" and not answer.get("partial")
    return sorted((hit["_source"]["tag"], hit["_source"]["n"])
                  for hit in answer["hits"]["hits"])


TWENTY = sorted([(tag, place) for tag, number in (("a", 7), ("b", 5), ("c", 3), ("d", 5))
                 for place in range(number)])


def files_of(engine):
    """The folder the files of the index are in, whichever kind of store it is."""
    folder = engine._folder("main")
    if engine.bucket is None:
        return folder.path
    return os.path.join(engine.bucket.folder, folder.group)


@pytest.fixture(params=sorted(PLACES))
def beside_a_copy(request, tmp_path, monkeypatch):
    """`beside`, on an index that removes at once what a merge replaced, in a bucket
    too: the copy is of an index that has removed its old segments."""
    if request.param == "bucket":
        return in_a_bucket(tmp_path, monkeypatch, grace_seconds=0)
    return in_a_folder(tmp_path, monkeypatch)


def restored(beside, record=True):
    """Make the index of `beside` a copy that keeps what the index removed: 15
    events in one segment after two merges, and the first segment of 7 stored again
    with an old time, as a copy that keeps times leaves it, and with its receipt
    where it had one. Without `record` the copy came without the commit record.
    The writer then sends 5 more events beside the repair."""
    path = files_of(beside.writer)
    (first,) = [name for name in os.listdir(path) if name.endswith(SUFFIX)]
    kept = {}
    for name in os.listdir(path):
        if name == first or name.startswith("added." + first[:-len(SUFFIX)] + "."):
            with open(os.path.join(path, name), "rb") as handle:
                kept[name] = handle.read()
    for tag, number in (("b", 5), ("c", 3)):
        beside.writer.ingest("main", events(tag, number))
        assert beside.writer.compact("main") == 1
    assert not set(kept) & set(os.listdir(path)), "the index removed them"
    old = time.time() - 3600
    for name, data in kept.items():
        with open(os.path.join(path, name), "wb") as out:
            out.write(data)
        os.utime(os.path.join(path, name), (old, old))
    if not record:
        for name in os.listdir(path):
            if number_of(name) is not None:
                os.unlink(os.path.join(path, name))
    beside.batch = events("d", 5)
    return first[:-len(SUFFIX)]


def check_restored(beside, done, first):
    assert beside.said.get("answer") == {"ingested": 5, "rejected": 0}, beside.said
    assert done["lost_segments"] == [], "the segment that was being published is kept"
    assert first not in [item["segment"] for item in done["unacknowledged"]], \
        "the old segment is not offered, taken in or removed as one of new events"
    assert first not in [item["segment"] for item in done.get("assumed") or []]
    for engine in (beside.writer, beside.repairer, beside.opened(3)):
        assert rows(engine) == TWENTY, "each of the 20 once"
    verified = beside.opened(4).verify_index("main", deep=True)
    assert (verified["events"], verified["unresolved"]) == (20, 0)
    # And the index goes on as before: a merge, a repair, and each event once.
    beside.writer.compact("main")
    assert beside.repairer.repair("main")["lost_segments"] == []
    assert rows(beside.opened(5)) == TWENTY


@pytest.mark.parametrize("options", [{}, {"unacknowledged": "adopt"}, {"unacknowledged": "drop"}],
                         ids=["plain", "adopt", "drop"])
def test_repair_of_a_copy_with_old_segments_keeps_what_a_writer_is_publishing(
        beside_a_copy, monkeypatch, options):
    monkeypatch.setattr(store, "UNACKED_AFTER", 0.0)
    first = restored(beside_a_copy)
    done = beside_a_copy.run(**options)
    assert not done["record_rewritten"], done
    check_restored(beside_a_copy, done, first)


def test_repair_without_the_record_of_a_copy_with_old_segments_beside_a_writer(
        beside_a_copy, monkeypatch):
    monkeypatch.setattr(store, "UNACKED_AFTER", 0.0)
    # The record is gone: no long wait for a folder to list it.
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", 0.05, raising=False)
    first = restored(beside_a_copy, record=False)
    done = beside_a_copy.run(without_record=True)
    assert done["record_rewritten"], done
    check_restored(beside_a_copy, done, first)


def test_a_repair_that_is_refused_leaves_what_a_writer_is_publishing(beside_a_copy, monkeypatch):
    """The copy holds an older commit record and the merged segment of a newer one
    (`test_chunk_repair_undecided.py`): `repair` changes nothing and says so. The
    batch a writer sends meanwhile is stored, and is in the index whichever way
    the operator then goes on."""
    monkeypatch.setattr(store, "UNACKED_AFTER", 0.0)
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", 0.05)
    beside = beside_a_copy
    path = files_of(beside.writer)
    beside.writer.compact("main")           # a commit record names the first segment
    kept = {}
    for name in os.listdir(path):
        if name.endswith(SUFFIX) or number_of(name) is not None:
            with open(os.path.join(path, name), "rb") as handle:
                kept[name] = handle.read()
    assert len(kept) == 2
    for tag, number in (("b", 5), ("c", 3)):
        beside.writer.ingest("main", events(tag, number))
        beside.writer.compact("main")
    for name in os.listdir(path):
        if number_of(name) is not None:
            os.unlink(os.path.join(path, name))
    for name, data in kept.items():
        with open(os.path.join(path, name), "wb") as out:
            out.write(data)
    beside.batch = events("d", 5)
    with pytest.raises(EngineError, match="Nothing was changed") as refused:
        beside.run()
    assert refused.value.status == 409
    assert beside.said.get("answer") == {"ingested": 5, "rejected": 0}, beside.said
    # One of the choices: go on by what the segments say.
    for name in os.listdir(path):
        if number_of(name) is not None:
            os.unlink(os.path.join(path, name))
    done = beside.opened(3).repair("main", without_record=True)
    assert done["record_rewritten"] and done["lost_segments"] == []
    for engine in (beside.writer, beside.opened(4)):
        assert rows(engine) == TWENTY, "each of the 20 once"
