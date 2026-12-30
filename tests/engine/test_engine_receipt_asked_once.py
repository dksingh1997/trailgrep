"""A published segment whose receipt the listing leaves out, and whose receipt is said
not to be there the one time the look asks for it by its name.

Two answers of a shared folder, or of a store, that the engine allows for one at a
time: a listing that leaves out a name that is there, and "no such file" for a file
that is there. Here they meet on one receipt. The look asked for the receipt once,
was told that there is none, asked a second time where it sorts the segments without
a receipt, found it, and took the segment for one that was being written while the
index was listed: it left the segment out and did not count it as one without a
receipt either. A search answered without events that had been acknowledged and
called that exact. A sweep by that look removed the segment, an hour old, as a
leftover, and its receipt with it: the events were gone for good.

What holds: a segment whose receipt is there, whichever question finds it, is not
left out of a look without a word and is not removed as abandoned. A receipt that one
question did not find and another did makes the look be taken again; when it stays
unsettled the look says that it is not sure.
"""

import errno
import os

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.chunk import store
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.chunk.segment import SUFFIX

PLACES = pytest.mark.parametrize("bucket", [False, True], ids=["folder", "bucket"])


def open_engine(root, bucket, cache):
    return ChunkEngine(str(root / "data"), scan_workers=0, as_bucket=bucket,
                       cache_dir=str(root / cache), lease_settle=0, grace_seconds=0)


def event(number):
    return {"_time": "2026-12-20T10:00:00Z", "_type": "custom:json",
            "_id": str(number), "n": number}


def search(reader):
    return reader.search(["t"], {"size": 100, "track_total_hits": True,
                                 "query": {"match_all": {}}})


def ids_of(found):
    return sorted(hit["_source"]["_id"] for hit in found["hits"]["hits"])


def stored(root, ending="", start=""):
    return dict((path.name, str(path)) for path in (root / "data").rglob("*")
                if path.is_file() and path.name.endswith(ending)
                and path.name.startswith(start) and not path.name.endswith(".tmp"))


def published_by_receipt(root, monkeypatch, bucket):
    """Two batches, both answered as stored. A commit record names the first. The
    second is part of the index by its receipt. Returns the name of that receipt and
    the path of its segment."""
    monkeypatch.setattr(store, "SEAL_SECONDS", 86400.0)
    writer = open_engine(root, bucket, "writer")
    writer.create_index("t")
    assert writer.ingest("t", [event(1)]) == {"ingested": 1, "rejected": 0}
    writer.compact("t")
    before = set(stored(root))
    assert writer.ingest("t", [event(2)]) == {"ingested": 1, "rejected": 0}
    receipts = stored(root, start="added.")
    receipt, = set(receipts) - before
    assert os.path.getsize(receipts[receipt]) == 0, "published: no reservation"
    segments = stored(root, SUFFIX)
    segment, = set(segments) - before
    found = search(open_engine(root, bucket, "check"))
    assert ids_of(found) == ["1", "2"] and not found.get("partial")
    return receipt, segments[segment]


def leave_out(monkeypatch, engine, hidden):
    """Every listing of this engine leaves the name `hidden` out. Returns one item
    for each listing that did."""
    asked = []
    if engine.bucket is not None:
        real = engine.bucket.list

        def objects(prefix, delimiter=None):
            found = real(prefix, delimiter)
            if any(info.key.rsplit("/", 1)[-1] == hidden for info in found):
                asked.append(prefix)
            return [info for info in found if info.key.rsplit("/", 1)[-1] != hidden]

        monkeypatch.setattr(engine.bucket, "list", objects)
        return asked
    folder = engine._folder("t")
    real_names = folder._names

    def names():
        found = real_names()
        if hidden in found:
            asked.append(1)
        return [name for name in found if name != hidden]

    monkeypatch.setattr(folder, "_names", names)
    return asked


def not_there(monkeypatch, engine, name, times=1):
    """The first `times` times the receipt `name` is read by its name, the answer is
    "no such file": `os.stat` in a folder, the request for the object in a bucket.
    After that it is answered as it is. Returns one item for each wrong answer."""
    wrong = []
    if engine.bucket is not None:
        real_get = engine.bucket.get

        def get(key, *more, **options):
            if len(wrong) < times and key.rsplit("/", 1)[-1] == name:
                wrong.append(name)
                raise FileNotFoundError(errno.ENOENT, "No such key", key)
            return real_get(key, *more, **options)

        monkeypatch.setattr(engine.bucket, "get", get)
        return wrong
    real = os.stat

    def stat(path, *more, **options):
        if len(wrong) < times and isinstance(path, (str, bytes, os.PathLike)) \
                and os.path.basename(os.fsdecode(os.fspath(path))) == name:
            wrong.append(name)
            raise FileNotFoundError(errno.ENOENT, "No such file or directory", str(path))
        return real(path, *more, **options)

    monkeypatch.setattr(os, "stat", stat)
    return wrong


def outcome_of_a_search(reader):
    try:
        found = search(reader)
    except EngineError as err:
        return "refused: %s" % (err,)
    if found.get("partial"):
        assert found["hits"]["total"].get("relation") != "eq"
        return "partial"
    assert ids_of(found) == ["1", "2"], (
        "two events were answered as stored; the search answers %r with the total %r "
        "and partial=%r" % (ids_of(found), found["hits"]["total"], found.get("partial")))
    return "whole"


def aged(root, seconds):
    for path in stored(root).values():
        then = os.stat(path).st_mtime - seconds
        os.utime(path, (then, then))


def sweep(engine):
    """A round of maintenance: a sweep with the lock held."""
    folder = engine._folder("t")
    with folder.locked():
        folder.sweep()


# -- a search --------------------------------------------------------------------------


@PLACES
@pytest.mark.parametrize("faults", ["listing", "question", "both"])
def test_a_search_is_whole_when_the_receipt_is_found_by_any_question(
        tmp_path, monkeypatch, bucket, faults):
    """The listing leaves the receipt out, or the first question for it by its name
    is answered "no such file", or both: the look is taken again and the search
    answers both events."""
    receipt, _segment = published_by_receipt(tmp_path, monkeypatch, bucket)
    reader = open_engine(tmp_path, bucket, "reader")
    asked = leave_out(monkeypatch, reader, receipt) if faults != "question" else [1]
    wrong = not_there(monkeypatch, reader, receipt) if faults != "listing" else [1]
    assert outcome_of_a_search(reader) == "whole"
    assert asked and (wrong or faults == "question"), "the faults were not reached"


@PLACES
def test_a_search_says_so_when_the_receipt_is_never_found_by_the_first_question(
        tmp_path, monkeypatch, bucket):
    """The question that reads the receipt is answered "no such file" every time, and
    the one that only asks whether it is there finds it: nothing settles which. The
    answer is not called exact, and verify does not pass."""
    receipt, _segment = published_by_receipt(tmp_path, monkeypatch, bucket)
    reader = open_engine(tmp_path, bucket, "reader")
    leave_out(monkeypatch, reader, receipt)
    if bucket:
        not_there(monkeypatch, reader, receipt, times=10 ** 6)
    else:
        folder = reader._folder("t")
        monkeypatch.setattr(folder, "_receipt_at", lambda name: None)
    assert outcome_of_a_search(reader) != "whole"
    try:
        found = reader.verify_index("t")
    except EngineError:
        return
    assert found["unresolved"], found


# -- a sweep ---------------------------------------------------------------------------


@PLACES
@pytest.mark.parametrize("faults", ["listing", "question", "both"])
def test_a_sweep_keeps_a_published_segment_and_its_receipt(
        tmp_path, monkeypatch, bucket, faults):
    """The segment is two hours old and part of the index by its receipt. A sweep by
    another engine gets a listing without the receipt, or one "no such file" for it,
    or both. Afterwards, with nothing wrong any more, a search answers both events."""
    receipt, segment = published_by_receipt(tmp_path, monkeypatch, bucket)
    aged(tmp_path, 2 * store.STALE_SECONDS)
    sweeper = open_engine(tmp_path, bucket, "sweeper")
    with monkeypatch.context() as patch:
        asked = leave_out(patch, sweeper, receipt) if faults != "question" else [1]
        if faults != "listing":
            not_there(patch, sweeper, receipt)
        sweep(sweeper)
    assert asked, "the listing fault was not reached"
    left = sorted(stored(tmp_path))
    assert os.path.exists(segment) and receipt in left, left
    assert outcome_of_a_search(open_engine(tmp_path, bucket, "reader")) == "whole"


@PLACES
def test_a_sweep_removes_nothing_on_the_word_of_a_look_that_was_told_no_receipt(
        tmp_path, monkeypatch, bucket):
    """The look of the sweep is told every time that there is no receipt, by its
    listing and by each of its questions; only the question the sweep asks before
    it removes a segment is answered as it is. The segment and its receipt stay."""
    receipt, segment = published_by_receipt(tmp_path, monkeypatch, bucket)
    aged(tmp_path, 2 * store.STALE_SECONDS)
    sweeper = open_engine(tmp_path, bucket, "sweeper")
    folder = sweeper._folder("t")
    real_survey, real_at, real_has = folder.survey, folder._receipt_at, folder._has
    with monkeypatch.context() as patch:
        leave_out(patch, sweeper, receipt)

        def survey(*args, **options):
            with patch.context() as inner:
                inner.setattr(folder, "_receipt_at", lambda name: None)
                inner.setattr(folder, "_has",
                              lambda name: name != receipt and real_has(name))
                return real_survey(*args, **options)

        patch.setattr(folder, "survey", survey)
        folder.refresh()                # no listing from before the fault
        looked = folder.survey()
        assert [os.path.basename(part.path) for part in looked.unacked] \
            == [os.path.basename(segment)], "the look holds it as one without a receipt"
        sweep(sweeper)
    assert real_at(receipt) == 0
    left = sorted(stored(tmp_path))
    assert os.path.exists(segment) and receipt in left, left
    assert outcome_of_a_search(open_engine(tmp_path, bucket, "reader")) == "whole"


@PLACES
def test_a_sweep_still_removes_a_segment_that_was_cancelled_or_never_published(
        tmp_path, monkeypatch, bucket):
    """What the sweep is for is still done: a segment of new events without a receipt
    goes once it is as old as such a segment is kept."""
    monkeypatch.setattr(store, "SEAL_SECONDS", 86400.0)
    writer = open_engine(tmp_path, bucket, "writer")
    writer.create_index("t")
    assert writer.ingest("t", [event(1)]) == {"ingested": 1, "rejected": 0}
    receipt, = stored(tmp_path, start="added.")
    segment, = stored(tmp_path, SUFFIX).values()
    os.unlink(stored(tmp_path, start="added.")[receipt])
    aged(tmp_path, 2 * store.UNACKED_SECONDS)
    sweep(open_engine(tmp_path, bucket, "sweeper"))
    assert not os.path.exists(segment)
