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
"""

import contextlib
import os
import threading

import pytest

from trailgrep.engine.chunk import store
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
            self.said["answer"] = self.writer.ingest("main", events("b", 5))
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


def in_a_bucket(tmp_path, monkeypatch):
    def opened(number):
        return ChunkEngine(str(tmp_path / "chunks"), as_bucket=True, scan_workers=0,
                           lease_settle=0, list_seconds=0,
                           cache_dir=str(tmp_path / ("cache-%d" % number)))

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
