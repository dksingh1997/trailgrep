"""A published segment whose receipt the listing leaves out, and whose receipt is said
not to be there more than once when it is asked for by its name.

What a user loses: events that were stored and answered as stored. A search answered
without them, with the total `"relation": "eq"` and no `partial`; a count and an
aggregation were short in the same way, `trailgrep engine verify` passed an index
that it had counted short, and a deletion passed over the events it was to delete.

The look of a reader asks for the receipt of a segment the listing shows without one,
twice. A store that answers "not there" both times leaves the look with a segment
without a receipt, which a search leaves out and asks about once more when it is done
(tests/engine/test_engine_receipt_asked_once.py is the case of one such answer). A
receipt that was there at that last question was taken for one a writer had finished
while the search ran. It can as well have been there all along: the wrong answers had
only stopped. Two to four of them were enough.

What holds, in a folder and in a bucket, however often the store answers "not there"
for a receipt that is there (once, twenty times, for a while, always): a reader
answers with the events of the segment, or says that its answer is not whole, or
fails. A receipt that is found after the look makes the reader take its look again,
`store.RECEIPT_LOOKS` looks at most.

The faults are forced. In a folder `os.listdir` leaves the name out and `os.stat`
raises "no such file" for it; in a bucket the listing and the requests for the key
do the same.
"""

import errno
import os
import time

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.chunk import remote, search as chunk_search, store
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.chunk.receipt import PENDING
from trailgrep.engine.chunk.segment import SUFFIX

PLACES = pytest.mark.parametrize("bucket", [False, True], ids=["folder", "bucket"])
#: How the store answers for the receipt: "not there" the first so many times it is
#: asked for by its name, for so many seconds from the first question, or always.
FAULTS = [("times", 1), ("times", 2), ("times", 3), ("times", 4), ("times", 5),
          ("times", 6), ("times", 20), ("seconds", 0.2), ("seconds", 1.0), ("always", None)]
REPEATED = pytest.mark.parametrize("kind,value", FAULTS,
                                   ids=["%s-%s" % fault for fault in FAULTS])
#: The answers a reader may give of an index that holds two acknowledged events.
RIGHT = ("whole", "partial", "refused")
#: What a search, a count and an aggregation are asked.
ASKED = {
    "search": {"size": 100, "track_total_hits": True, "query": {"match_all": {}}},
    "count": {"size": 0, "track_total_hits": True, "query": {"match_all": {}}},
    "aggregation": {"size": 0, "track_total_hits": True, "query": {"match_all": {}},
                    "aggs": {"numbers": {"terms": {"field": "n"}}}},
}
READS = pytest.mark.parametrize("read", sorted(ASKED))


def open_engine(root, bucket, cache):
    """An engine over the one data folder, as another process opens it."""
    return ChunkEngine(str(root / "data"), scan_workers=0, as_bucket=bucket,
                       cache_dir=str(root / cache), lease_settle=0, grace_seconds=0)


def event(number, **more):
    return dict({"_time": "2026-12-20T10:00:00Z", "_type": "custom:json",
                 "_id": str(number), "n": number}, **more)


def ids_of(found):
    return sorted(hit["_source"]["_id"] for hit in found["hits"]["hits"])


def stored(root, ending="", start=""):
    """The files under the data folder by name: where each is. Read with `os.walk`,
    which asks neither `os.listdir` nor `os.stat`: `hide` answers those wrongly, and
    from Python 3.12 on a `Path` asks `os.stat` whether it is a file."""
    return dict((name, os.path.join(folder, name))
                for folder, _folders, names in os.walk(str(root / "data"))
                for name in names
                if name.endswith(ending) and name.startswith(start)
                and not name.endswith(".tmp"))


def published_by_receipt(root, monkeypatch, bucket, first=None, second=None):
    """Two batches, both answered as stored. A commit record names the first. The
    second is part of the index by its receipt. Returns the name of that receipt and
    the path of its segment."""
    monkeypatch.setattr(store, "SEAL_SECONDS", 86400.0)
    writer = open_engine(root, bucket, "writer")
    writer.create_index("t")
    assert writer.ingest("t", [first or event(1)]) == {"ingested": 1, "rejected": 0}
    writer.compact("t")
    before = set(stored(root))
    assert writer.ingest("t", [second or event(2, only="second")]) \
        == {"ingested": 1, "rejected": 0}
    receipts = stored(root, start="added.")
    receipt, = set(receipts) - before
    assert os.path.getsize(receipts[receipt]) == 0, "published: no reservation"
    segments = stored(root, SUFFIX)
    segment, = set(segments) - before
    found = open_engine(root, bucket, "check").search(["t"], ASKED["search"])
    assert ids_of(found) == ["1", "2"] and not found.get("partial")
    writer.close()
    return receipt, segments[segment]


class Hidden(object):
    """A receipt that is stored, that no listing shows, and that is said not to be
    there when it is asked for by its name: `kind` and `value` say how often
    (`FAULTS`). `listings` has one item for each listing that left it out, `wrong`
    one for each wrong answer, and `asked` counts every question for it by its name."""

    def __init__(self, name, kind, value):
        self.name, self.kind, self.value = name, kind, value
        self.listings, self.wrong, self.asked = [], [], 0
        self.began = None

    def lying(self):
        self.asked += 1
        if self.began is None:
            self.began = time.monotonic()
        if self.kind == "times":
            return len(self.wrong) < self.value
        if self.kind == "seconds":
            return time.monotonic() - self.began < self.value
        return True

    def of(self, key):
        return isinstance(key, (str, bytes, os.PathLike)) and os.path.basename(
            os.fsdecode(os.fspath(key))).rsplit("/", 1)[-1] == self.name

    def refuse(self, key):
        self.wrong.append(self.name)
        raise FileNotFoundError(errno.ENOENT, "No such file or directory", str(key))


def hide(monkeypatch, engine, name, kind, value=None):
    """Hide the receipt `name` from `engine` (`Hidden`). In a folder every engine of
    this process is told the same, as every process on a machine that shares the
    folder would be; in a bucket the one engine is."""
    hidden = Hidden(name, kind, value)
    if engine.bucket is not None:
        bucket = engine.bucket
        real_list, real_exists = bucket.list, bucket.exists

        def objects(prefix, delimiter=None):
            found = real_list(prefix, delimiter)
            if any(hidden.of(info.key) for info in found):
                hidden.listings.append(prefix)
            return [info for info in found if not hidden.of(info.key)]

        def exists(key):
            if hidden.of(key) and hidden.lying():
                hidden.wrong.append(name)
                return False
            return real_exists(key)

        def reading(real):
            def read(key, *more, **options):
                if hidden.of(key) and hidden.lying():
                    hidden.refuse(key)
                return real(key, *more, **options)
            return read

        monkeypatch.setattr(bucket, "list", objects)
        monkeypatch.setattr(bucket, "exists", exists)
        for call in ("get", "get_tagged", "read"):
            monkeypatch.setattr(bucket, call, reading(getattr(bucket, call)))
        return hidden
    real_listdir, real_stat = os.listdir, os.stat

    def listdir(path="."):
        found = real_listdir(path)
        if name in found:
            hidden.listings.append(path)
        return [item for item in found if item != name]

    def stat(path, *more, **options):
        if hidden.of(path) and hidden.lying():
            hidden.refuse(path)
        return real_stat(path, *more, **options)

    monkeypatch.setattr(os, "listdir", listdir)
    monkeypatch.setattr(os, "stat", stat)
    return hidden


def answer_of(reader, read):
    """What a search, a count or an aggregation of both events answers: `whole` with
    both, `partial` when it says that it is not whole, `refused` when it fails. An
    answer without an event that is called exact fails the test."""
    try:
        found = reader.search(["t"], ASKED[read])
    except EngineError:
        return "refused"
    total = found["hits"]["total"]
    if found.get("partial"):
        assert total.get("relation") != "eq", "an answer that is not whole is not exact"
        return "partial"
    said = "two events were answered as stored; the %s answers %r with the total %r " \
           "and partial=%r" % (read, ids_of(found), total, found.get("partial"))
    assert total == {"value": 2, "relation": "eq"}, said
    if read == "search":
        assert ids_of(found) == ["1", "2"], said
    if read == "aggregation":
        counted = dict((str(part["key"]), part["doc_count"])
                       for part in found["aggregations"]["numbers"]["buckets"])
        assert counted == {"1": 1, "2": 1}, "%s; it counted %r" % (said, counted)
    return "whole"


def aged(root, seconds):
    for path in stored(root).values():
        then = os.stat(path).st_mtime - seconds
        os.utime(path, (then, then))


# -- a search, a count, an aggregation ---------------------------------------------------


@PLACES
@READS
@REPEATED
def test_no_answer_is_exact_without_a_segment_whose_receipt_is_said_not_to_be_there(
        tmp_path, monkeypatch, bucket, read, kind, value):
    """The listing leaves the receipt out, and the questions for it by its name are
    answered "no such file" as often as the case says. Two, three or four such
    answers gave one event of two, `{"value": 1, "relation": "eq"}` and no
    `partial`."""
    receipt, _segment = published_by_receipt(tmp_path, monkeypatch, bucket)
    reader = open_engine(tmp_path, bucket, "reader")
    hidden = hide(monkeypatch, reader, receipt, kind, value)
    assert answer_of(reader, read) in RIGHT
    assert hidden.listings and hidden.wrong, "the faults were not reached"
    assert receipt in stored(tmp_path), "the receipt was stored all along"


@PLACES
@pytest.mark.parametrize("times", [1, 2, 3, 4])
def test_a_few_wrong_answers_do_not_cost_the_answer(tmp_path, monkeypatch, bucket, times):
    """The store that answers "not there" a few times and then as it is: the look is
    taken again and the search answers both events, exactly."""
    receipt, _segment = published_by_receipt(tmp_path, monkeypatch, bucket)
    reader = open_engine(tmp_path, bucket, "reader")
    hidden = hide(monkeypatch, reader, receipt, "times", times)
    assert answer_of(reader, "search") == "whole"
    assert len(hidden.wrong) == times


@PLACES
@READS
@REPEATED
def test_the_answer_after_the_fault_is_whole(tmp_path, monkeypatch, bucket, read, kind, value):
    """The same engine asks again when the store answers as it is: nothing is kept
    of the looks that were told there is no receipt."""
    receipt, _segment = published_by_receipt(tmp_path, monkeypatch, bucket)
    reader = open_engine(tmp_path, bucket, "reader")
    with monkeypatch.context() as patch:
        hidden = hide(patch, reader, receipt, kind, value)
        assert answer_of(reader, read) in RIGHT
        assert hidden.wrong
    assert answer_of(reader, read) == "whole"


@PLACES
def test_a_search_is_run_again_no_more_than_the_looks_allow(tmp_path, monkeypatch, bucket):
    """A store whose answers go on changing: every look is told that there is no
    receipt and every question after the search finds one. The search is run
    `store.RECEIPT_LOOKS` times and then says that its answer is not whole."""
    receipt, _segment = published_by_receipt(tmp_path, monkeypatch, bucket)
    reader = open_engine(tmp_path, bucket, "reader")
    folder = reader._folder("t")
    hide(monkeypatch, reader, receipt, "always")
    monkeypatch.setattr(folder, "left_out",
                        lambda segments, every=False: [store.LATE for _ in segments])
    runs = []
    real = chunk_search.run

    def run(*args, **options):
        runs.append(1)
        return real(*args, **options)

    monkeypatch.setattr(chunk_search, "run", run)
    assert answer_of(reader, "search") == "partial"
    assert len(runs) == store.RECEIPT_LOOKS


# -- controls: what was right before is as it was ------------------------------------------


def unpublished(root, monkeypatch, bucket):
    """The index of `published_by_receipt` with the receipt of the second batch taken
    away, as when its writer was stopped before it published: `(where the receipt
    was, the path of the segment)`."""
    receipt, segment = published_by_receipt(root, monkeypatch, bucket)
    path = stored(root)[receipt]
    os.unlink(path)
    return path, segment


def counting(monkeypatch, reader):
    """Count the looks, the questions after a search and the searches of `reader`."""
    counts = {"looks": 0, "questions": 0, "searches": 0}
    folder = reader._folder("t")
    real_survey, real_left, real_run = folder.survey, folder.left_out, chunk_search.run

    def survey(*args, **options):
        counts["looks"] += 1
        return real_survey(*args, **options)

    def left_out(*args, **options):
        counts["questions"] += 1
        return real_left(*args, **options)

    def run(*args, **options):
        counts["searches"] += 1
        return real_run(*args, **options)

    monkeypatch.setattr(folder, "survey", survey)
    monkeypatch.setattr(folder, "left_out", left_out)
    monkeypatch.setattr(chunk_search, "run", run)
    return counts


@PLACES
@READS
def test_control_an_index_whose_segments_all_have_receipts_is_asked_nothing_more(
        tmp_path, monkeypatch, bucket, read):
    """Nothing is hidden: one look, one search, no question after it, and in a bucket
    not one request more than the look itself makes."""
    published_by_receipt(tmp_path, monkeypatch, bucket)
    reader = open_engine(tmp_path, bucket, "reader")
    assert answer_of(reader, read) == "whole"            # opens the segments
    counts = counting(monkeypatch, reader)
    before = dict(reader.bucket.stats()) if bucket else None
    assert answer_of(reader, read) == "whole"
    assert counts == {"looks": 1, "questions": 0, "searches": 1}
    if bucket:
        after = reader.bucket.stats()
        # The listing, and the commit record of the look and the one after it,
        # asked for by their keys (`IndexBucket._crossed`).
        assert (after["lists"] - before["lists"], after["gets"] - before["gets"]) == (1, 2)


@PLACES
@READS
def test_control_a_segment_that_has_no_receipt_is_answered_as_before(
        tmp_path, monkeypatch, bucket, read):
    """A writer that was stopped before it published left a segment without a
    receipt. Nothing says whether its receipt was lost, so a search of its time
    range says that its answer is not whole, as it did, and is run once."""
    unpublished(tmp_path, monkeypatch, bucket)
    reader = open_engine(tmp_path, bucket, "reader")
    counts = counting(monkeypatch, reader)
    found = reader.search(["t"], ASKED[read])
    assert found["partial"] is True and found["unacknowledged"] is True
    assert found["hits"]["total"] == {"value": 1, "relation": "gte"}
    assert found["visible_total"] == 1
    assert counts["searches"] == 1


@PLACES
def test_control_a_segment_without_a_receipt_outside_the_time_range_is_not_asked_about(
        tmp_path, monkeypatch, bucket):
    """The search of another hour is exact, and asks nothing about the segment."""
    unpublished(tmp_path, monkeypatch, bucket)
    reader = open_engine(tmp_path, bucket, "reader")
    counts = counting(monkeypatch, reader)
    found = reader.search(["t"], ASKED["search"], start=0, end=1000)
    assert found["hits"]["total"] == {"value": 0, "relation": "eq"}
    assert not found.get("partial")
    assert counts["questions"] == 0 and counts["searches"] == 1


@PLACES
@READS
def test_control_a_writer_that_was_stopped_after_its_reservation_leaves_an_exact_answer(
        tmp_path, monkeypatch, bucket, read):
    """A writer that is killed between its segment and its receipt leaves the
    reservation: the events were never acknowledged, the search is exact without
    them and is not run twice. The fleet drills count answers that are not exact."""
    path, _segment = unpublished(tmp_path, monkeypatch, bucket)
    with open(path, "wb") as handle:
        handle.write(PENDING)
    reader = open_engine(tmp_path, bucket, "reader")
    counts = counting(monkeypatch, reader)
    found = reader.search(["t"], ASKED[read])
    assert found["hits"]["total"] == {"value": 1, "relation": "eq"}
    assert not found.get("partial") and not found.get("unacknowledged")
    assert counts["questions"] == 0 and counts["searches"] == 1


@PLACES
@READS
@pytest.mark.parametrize("reserved", [False, True], ids=["no-reservation", "reservation"])
def test_control_a_writer_that_publishes_during_the_search_leaves_an_exact_answer(
        tmp_path, monkeypatch, bucket, read, reserved):
    """The look finds the segment of a writer that has not published it: with its
    reservation, or without a receipt, as a writer leaves it on a store that cannot
    write on a condition. The receipt is made final while the search reads. The
    answer is exact: without the events, which were not acknowledged when the search
    began, or with them. It is not called partial."""
    path, _segment = unpublished(tmp_path, monkeypatch, bucket)
    if reserved:
        with open(path, "wb") as handle:
            handle.write(PENDING)
    reader = open_engine(tmp_path, bucket, "reader")
    real = chunk_search.run
    runs = []

    def run(*args, **options):
        if not runs:
            with open(path, "wb"):
                pass                               # published: the receipt is empty
        runs.append(1)
        return real(*args, **options)

    monkeypatch.setattr(chunk_search, "run", run)
    found = reader.search(["t"], ASKED[read])
    assert not found.get("partial") and not found.get("unacknowledged"), found
    total = found["hits"]["total"]
    assert total["relation"] == "eq" and total["value"] in (1, 2)
    assert total["value"] == len(runs), "the second search has the segment"
    if read == "search":
        assert ids_of(found) == ["1", "2"][:total["value"]]
    if reserved:
        assert len(runs) == 1, "a reservation is no reason to search again"
    assert answer_of(reader, read) == "whole"


@PLACES
def test_control_a_cancelled_publication_found_after_the_search_leaves_an_exact_answer(
        tmp_path, monkeypatch, bucket):
    """The receipt that turns up after the search is void: the events are not part of
    the index and never were. The answer is exact without them, and is given once."""
    from trailgrep.engine.chunk.receipt import VOID
    path, _segment = unpublished(tmp_path, monkeypatch, bucket)
    reader = open_engine(tmp_path, bucket, "reader")
    real = chunk_search.run
    runs = []

    def run(*args, **options):
        with open(path, "wb") as handle:
            handle.write(VOID)
        runs.append(1)
        return real(*args, **options)

    monkeypatch.setattr(chunk_search, "run", run)
    found = reader.search(["t"], ASKED["search"])
    assert ids_of(found) == ["1"] and not found.get("partial")
    assert found["hits"]["total"] == {"value": 1, "relation": "eq"}
    assert len(runs) == 1


# -- verify, and the figures of an index ---------------------------------------------------


@PLACES
@REPEATED
def test_verify_does_not_pass_an_index_it_counted_short(
        tmp_path, monkeypatch, bucket, kind, value):
    """`trailgrep engine verify` and the health check go by `verify_index`: it counts
    both events, or says that a segment is unresolved, or fails."""
    receipt, _segment = published_by_receipt(tmp_path, monkeypatch, bucket)
    reader = open_engine(tmp_path, bucket, "reader")
    hidden = hide(monkeypatch, reader, receipt, kind, value)
    try:
        found = reader.verify_index("t", deep=True)
    except EngineError:
        return
    assert hidden.listings and hidden.wrong
    assert found["unresolved"] or found["events"] == 2, found
    if kind == "times" and value < 5:
        assert (found["events"], found["unresolved"]) == (2, 0), "the look is taken again"


@PLACES
@REPEATED
def test_the_figures_of_an_index_are_whole_or_say_what_they_leave_out(
        tmp_path, monkeypatch, bucket, kind, value):
    """`describe` and `storage` count both events, or say how many segments without a
    receipt they left out, or fail. The kinds of the fields of a time range never
    miss a field of a segment that is stored."""
    receipt, _segment = published_by_receipt(tmp_path, monkeypatch, bucket)
    reader = open_engine(tmp_path, bucket, "reader")
    hidden = hide(monkeypatch, reader, receipt, kind, value)
    for figures, events, left in ((reader.describe, "num_published_docs",
                                   "num_unacknowledged_splits"),
                                  (reader.storage, "events", "unacknowledged_segments")):
        try:
            found = figures("t")
        except EngineError:
            continue
        assert found[events] == 2 or found.get(left) == 1, found
        assert found[events] + found.get(left, 0) == 2, found
    assert hidden.listings and hidden.wrong
    assert "only" in reader.field_types(["t"])
    assert len(reader.splits("t")) in (1, 2)


@PLACES
def test_the_figures_of_an_index_name_a_segment_that_has_no_receipt(
        tmp_path, monkeypatch, bucket):
    """A segment that really has no receipt is no part of the figures, and they say
    that one was left out."""
    unpublished(tmp_path, monkeypatch, bucket)
    reader = open_engine(tmp_path, bucket, "reader")
    found = reader.describe("t")
    assert (found["num_published_docs"], found["num_unacknowledged_splits"]) == (1, 1)
    found = reader.storage("t")
    assert (found["events"], found["unacknowledged_segments"]) == (1, 1)
    assert reader.verify_index("t")["unresolved"] == 1


@PLACES
def test_the_figures_of_a_whole_index_say_nothing_more(tmp_path, monkeypatch, bucket):
    published_by_receipt(tmp_path, monkeypatch, bucket)
    reader = open_engine(tmp_path, bucket, "reader")
    assert "num_unacknowledged_splits" not in reader.describe("t")
    assert "unacknowledged_segments" not in reader.storage("t")
    assert reader.verify_index("t")["unresolved"] == 0


def test_the_bound_is_named():
    """The looks a reader takes on account of late receipts are bounded by a named
    number, and a reader looks at least twice."""
    assert isinstance(store.RECEIPT_LOOKS, int) and 2 <= store.RECEIPT_LOOKS <= store.LOOKS
    assert (store.ABSENT, store.APART, store.LATE) == ("absent", "apart", "late")
    assert remote.IndexBucket.left_out is not store.IndexFolder.left_out
