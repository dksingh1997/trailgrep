"""A look at an index that another machine commits across, in a folder and in a bucket.

A segment of new events is part of an index by its receipt until a commit record
names it; the commit then removes the receipt. A look reads a listing, then the
commit record, then asks for what the listing did not show. When a commit is made
between those, the look can hold a segment, not the record that names it, and not
the receipt the commit removed: a published segment looks like one nobody published.

In a folder such a look is not used. The files are asked for by their names, a look
that a commit crossed is taken again, and the last of a bounded number of looks says
that it is not sure, so that a search by it calls its answer partial. In a bucket
that step was missing. When the listing of the searching machine left out the
receipt of a published segment and another machine named the segment in a commit
record while the search looked, the look came back without the segment, and the
question a search asks afterwards took the new record for proof that the segment
had been published after the look: the search answered without events that were
stored and acknowledged before it began, and called the answer exact. `trailgrep
engine verify` counted the index without them and reported nothing unresolved.

A bucket also kept a receipt that its listing showed as a reservation and that was
not there when it was asked for by its key, twice: the segment was left out as one
that is still being written, and nothing said that the answer was short.

The order of the steps is forced here: the listing of one engine is changed, and a
second engine, or a second process, commits at a named place of the first one's
look. Nothing depends on how fast either is.
"""

import dataclasses
import multiprocessing
import os
import pathlib
import queue

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.chunk import store
from trailgrep.engine.chunk.commit import number_of
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.chunk.segment import SUFFIX
from trailgrep.query import execute, parse

#: What the name of a receipt begins with.
RECEIPT = "added."
#: The receipts stand: no commit record names a segment of new events by itself.
NEVER_SEALED = 86400.0
#: How long one process waits for the other to answer, before the test fails.
ANSWER_WAIT = 120.0


@pytest.fixture(params=["folder", "bucket"])
def kind(request):
    return request.param


def open_at(root, kind, cache, **options):
    """An engine on the index store under `root`, as another process (a folder) or
    another machine (a bucket, with a cache of its own) would open it."""
    if kind == "folder":
        return ChunkEngine(str(root / "data"), scan_workers=0, **options)
    return ChunkEngine(str(root / "data"), scan_workers=0, as_bucket=True,
                       cache_dir=str(root / cache), lease_settle=0, **options)


def event(number):
    return {"_time": "2026-12-20T10:00:00Z", "_type": "custom:json",
            "_id": "e%d" % number, "n": number}


def search(reader):
    return reader.search(["t"], {"size": 100, "track_total_hits": True,
                                 "query": {"match_all": {}}})


def numbers(found):
    return sorted(int(hit["_source"]["_id"][1:]) for hit in found["hits"]["hits"])


def count(reader):
    """`(count, whether it is called exact)` for a count over the index."""
    result = execute(parse("_index=t | stats count() as n"), reader, None, None)
    return result.rows[0][0], bool(result.meta.get("exact")) and not result.meta.get("partial")


def files_of(chunk):
    """The folder the files of the index are in, whichever kind of store it is."""
    folder = chunk._folder("t")
    if chunk.bucket is None:
        return folder.path
    return os.path.join(chunk.bucket.folder, folder.group)


def names_of(chunk):
    return sorted(os.listdir(files_of(chunk)))


def published_by_receipt(root, monkeypatch, kind):
    """An index with two batches, both answered as stored. A commit record names the
    segment of the first. The second is part of the index by its receipt, which is
    published. Returns `(the writer, the name of that receipt)`."""
    monkeypatch.setattr(store, "SEAL_SECONDS", NEVER_SEALED)
    writer = open_at(root, kind, "writer")
    writer.create_index("t")
    assert writer.ingest("t", [event(1)]) == {"ingested": 1, "rejected": 0}
    writer.compact("t")
    before = set(names_of(writer))
    assert writer.ingest("t", [event(2)]) == {"ingested": 1, "rejected": 0}
    new = [name for name in names_of(writer) if name not in before]
    receipt, = [name for name in new if name.startswith(RECEIPT)]
    assert os.path.getsize(os.path.join(files_of(writer), receipt)) == 0    # published
    assert len([name for name in new if name.endswith(SUFFIX)]) == 1
    found = search(writer)
    assert numbers(found) == [1, 2] and not found.get("partial")
    return writer, receipt


def lists(monkeypatch, reader, change, sizes=None):
    """Pass every listing this one engine reads of its index through
    `change(names, number)`: the names as the store has them and the number of the
    listing, from 1. What it returns is what is listed. A name that is not stored
    any more is listed as it was when it was last seen; `sizes` gives, for a bucket,
    the size a name is listed with when that is not the size it has. Returns the
    list every listing is counted in."""
    asked = []
    folder = reader._folder("t")
    if reader.bucket is None:
        real_names = folder._names

        def names():
            found = real_names()
            asked.append(len(found))
            return list(change(list(found), len(asked)))

        monkeypatch.setattr(folder, "_names", names)
        return asked
    real, prefix = reader.bucket.list, folder.prefix
    known = dict((info.key[len(prefix):], info) for info in real(prefix))

    def objects(asked_for, delimiter=None):
        found = real(asked_for, delimiter)
        if asked_for != prefix:
            return found
        known.update((info.key[len(prefix):], info) for info in found)
        asked.append(len(found))
        shown = []
        for name in change([info.key[len(prefix):] for info in found], len(asked)):
            info = known[name]
            if sizes and name in sizes:
                info = dataclasses.replace(info, size=sizes[name])
            shown.append(info)
        return shown

    monkeypatch.setattr(reader.bucket, "list", objects)
    return asked


def without(hidden):
    """A listing that leaves the name `hidden` out, as a folder or a store does that
    lists a file late."""
    return lambda names, number: [name for name in names if name != hidden]


def behind(hidden, records):
    """A listing that leaves `hidden` out and shows the commit records `records` and
    no other: one that stays behind every commit made after it."""
    return lambda names, number: [name for name in names if name != hidden
                                  and number_of(name) is None] + list(records)


def records_of(chunk):
    return [name for name in names_of(chunk) if number_of(name) is not None]


def sealed_by(other, stopped=False):
    """The engine `other` names every segment of new events in a commit record, and
    removes their receipts: a commit that takes no segment away. With `stopped` it
    is stopped before the last step of a commit, which removes the record before
    the new one: both records are stored."""
    sealer = other._folder("t")
    if stopped:
        sealer._drop_records = lambda names: None
    with sealer.locked():
        assert sealer.seal(force=True), "a commit record was written"


def merged_by(other):
    """The engine `other` merges the segments of the index: a commit that takes
    both of them away and names one in their place."""
    assert other.compact("t") >= 1


COMMITS = {"a seal": sealed_by, "a merge": merged_by}


def when_the_receipt_is_asked(monkeypatch, reader, commit):
    """Right after `reader` has asked for a receipt by its name for the first time,
    `commit()` is called. Returns the list the commit is noted in."""
    folder = reader._folder("t")
    real = folder._receipt_at
    done = []

    def asked_for(name):
        length = real(name)
        if not done:
            done.append(name)
            commit()
        return length

    monkeypatch.setattr(folder, "_receipt_at", asked_for)
    return done


def whole(found):
    """Both events, once each, and the answer says that it is whole."""
    assert numbers(found) == [1, 2] and not found.get("partial")
    assert found["hits"]["total"] == {"value": 2, "relation": "eq"}


def says_partial(found):
    """An answer without the second event that says so."""
    assert numbers(found) == [1]
    assert found.get("partial") and found.get("unacknowledged")
    assert found["hits"]["total"]["relation"] != "eq", "a short answer is not exact"


# -- each of the two alone ---------------------------------------------------------------


def test_a_receipt_the_listing_leaves_out_alone_loses_nothing(tmp_path, monkeypatch, kind):
    _writer, receipt = published_by_receipt(tmp_path, monkeypatch, kind)
    reader = open_at(tmp_path, kind, "reader")
    asked = lists(monkeypatch, reader, without(receipt))
    whole(search(reader))
    assert asked


@pytest.mark.parametrize("what", sorted(COMMITS))
def test_a_commit_before_the_look_alone_loses_nothing(tmp_path, monkeypatch, kind, what):
    """The same commit, with a listing that shows every name."""
    published_by_receipt(tmp_path, monkeypatch, kind)
    reader = open_at(tmp_path, kind, "reader")
    COMMITS[what](open_at(tmp_path, kind, "other"))
    whole(search(reader))
    assert count(reader) == (2, True)


# -- both: the listing leaves the receipt out, and a commit is made during the look ------


@pytest.mark.parametrize("what", sorted(COMMITS))
def test_a_search_finds_a_segment_that_is_committed_while_its_receipt_is_asked_for(
        tmp_path, monkeypatch, kind, what):
    """Both events are stored and acknowledged before the search begins. The listing
    of the searching engine leaves the receipt of the second out; right after the
    look has asked for it by its name, another engine commits: a seal, which names
    the segment, or a merge, which takes it in. The look is taken again."""
    _writer, receipt = published_by_receipt(tmp_path, monkeypatch, kind)
    reader = open_at(tmp_path, kind, "reader")
    other = open_at(tmp_path, kind, "other")
    asked = lists(monkeypatch, reader, without(receipt))
    done = when_the_receipt_is_asked(monkeypatch, reader, lambda: COMMITS[what](other))
    whole(search(reader))
    assert asked and done, "the listing left the receipt out and the commit was made"
    assert count(reader) == (2, True)


@pytest.mark.parametrize("what", sorted(COMMITS))
def test_a_verification_counts_a_segment_that_is_committed_while_it_looks(
        tmp_path, monkeypatch, kind, what):
    """`trailgrep engine verify` goes by the same look."""
    _writer, receipt = published_by_receipt(tmp_path, monkeypatch, kind)
    checker = open_at(tmp_path, kind, "checker")
    other = open_at(tmp_path, kind, "other")
    asked = lists(monkeypatch, checker, without(receipt))
    done = when_the_receipt_is_asked(monkeypatch, checker, lambda: COMMITS[what](other))
    verified = checker.verify_index("t")
    assert asked and done
    assert (verified["events"], verified["unresolved"]) == (2, 0)


@pytest.mark.parametrize("what", sorted(COMMITS))
def test_a_search_finds_a_segment_that_is_committed_before_its_receipt_is_asked_for(
        tmp_path, monkeypatch, kind, what):
    """One step earlier: the commit is made right after the listing was read, so the
    receipt is gone when it is asked for by its name."""
    _writer, receipt = published_by_receipt(tmp_path, monkeypatch, kind)
    reader = open_at(tmp_path, kind, "reader")
    other = open_at(tmp_path, kind, "other")
    done = []

    def then_commit(names, number):
        if receipt in names and not done:
            done.append(number)
            COMMITS[what](other)
        return [name for name in names if name != receipt]

    lists(monkeypatch, reader, then_commit)
    whole(search(reader))
    assert done
    assert count(reader) == (2, True)


@pytest.mark.parametrize("what", sorted(COMMITS))
def test_a_commit_after_the_look_was_judged_loses_nothing(tmp_path, monkeypatch, kind, what):
    """One step later: the commit is made when the look has asked whether one was
    made, and was told that none was. The look holds both segments as they were."""
    _writer, receipt = published_by_receipt(tmp_path, monkeypatch, kind)
    reader = open_at(tmp_path, kind, "reader")
    other = open_at(tmp_path, kind, "other")
    asked = lists(monkeypatch, reader, without(receipt))
    folder = reader._folder("t")
    real, done = folder._crossed, []

    def crossed(found):
        answer = real(found)
        if not done:
            done.append(answer)
            COMMITS[what](other)
        return answer

    monkeypatch.setattr(folder, "_crossed", crossed)
    whole(search(reader))
    assert asked and done == [False]


# -- a listing that stays behind the commit ----------------------------------------------


def test_a_search_by_a_listing_that_stays_behind_a_commit_is_refused(
        tmp_path, monkeypatch, kind):
    """The limit. Every listing of the searching engine leaves the receipt out and
    shows the commit records as they were before the commit, whose writer has not
    removed the record before its own yet. The record after the one the look is
    shown is stored: the look is taken again for the time of a reservation, and
    then the search, a count and a verification fail and name that record. (They
    said "partial" and "unresolved" before every look asked for the next record;
    a search for a time range without the segment was exact by the older record.)"""
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", 0.05, raising=False)
    writer, receipt = published_by_receipt(tmp_path, monkeypatch, kind)
    reader = open_at(tmp_path, kind, "reader")
    asked = lists(monkeypatch, reader, behind(receipt, records_of(writer)))
    sealed_by(open_at(tmp_path, kind, "other"), stopped=True)
    for call in (lambda: search(reader), lambda: count(reader),
                 lambda: reader.verify_index("t")):
        with pytest.raises(EngineError, match="does not (list|name) 1 of the"):
            call()
    assert 2 <= len(asked) < 400                        # and not for ever
    monkeypatch.undo()
    whole(search(open_at(tmp_path, kind, "after")))


def test_a_search_by_a_listing_that_shows_a_record_that_is_gone_is_not_exact(
        tmp_path, monkeypatch, kind):
    """The same listing after a commit that was not stopped: the record it shows is
    not stored any more. The search fails, or says that its answer is not whole."""
    writer, receipt = published_by_receipt(tmp_path, monkeypatch, kind)
    reader = open_at(tmp_path, kind, "reader")
    whole(search(reader))                           # it has read the record that goes
    asked = lists(monkeypatch, reader, behind(receipt, records_of(writer)))
    sealed_by(open_at(tmp_path, kind, "other"))
    try:
        found = search(reader)
    except EngineError as err:
        assert "keep changing" in str(err)
    else:
        says_partial(found)
    assert 0 < len(asked) <= 2 * store.LOOKS
    monkeypatch.undo()
    whole(search(open_at(tmp_path, kind, "after")))


def test_a_receipt_that_is_listed_and_gone_does_not_keep_its_segment_out_in_silence(
        tmp_path, monkeypatch, kind):
    """The listing shows the receipt as it was before the commit took it: in a
    bucket as a reservation, which is the one state a listing may show late. The
    receipt is not there when it is asked for, and the commit record that names the
    segment is not listed. The segment is not left out as one that is still being
    written: the search fails and names the record that is not listed."""
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", 0.05, raising=False)
    writer, receipt = published_by_receipt(tmp_path, monkeypatch, kind)
    reader = open_at(tmp_path, kind, "reader")
    records = records_of(writer)

    def as_it_was(names, number):
        return [name for name in names if number_of(name) is None and name != receipt] \
            + records + [receipt]

    asked = lists(monkeypatch, reader, as_it_was, {receipt: len(store.PENDING)})
    whole(search(reader))                           # the receipt is there, and is read
    sealed_by(open_at(tmp_path, kind, "other"), stopped=True)
    assert receipt not in names_of(writer)
    for call in (lambda: search(reader), lambda: count(reader),
                 lambda: reader.verify_index("t")):
        with pytest.raises(EngineError, match="does not (list|name) 1 of the"):
            call()
    assert asked
    monkeypatch.undo()
    whole(search(open_at(tmp_path, kind, "after")))


def test_a_sweep_by_a_listing_that_stays_behind_a_commit_removes_nothing(
        tmp_path, monkeypatch, kind):
    """The look of a sweep that is behind the commit has the published segment as
    one without a receipt, and old enough to go: it stays."""
    writer, receipt = published_by_receipt(tmp_path, monkeypatch, kind)
    reader = open_at(tmp_path, kind, "reader")
    before = records_of(writer)
    sealed_by(open_at(tmp_path, kind, "other"), stopped=True)
    stored = names_of(writer)
    lists(monkeypatch, reader, behind(receipt, before))
    monkeypatch.setattr(store, "UNACKED_SECONDS", 0.0)
    monkeypatch.setattr(store, "STALE_SECONDS", 0.0)
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", 0.05, raising=False)
    folder = reader._folder("t")
    with pytest.raises(EngineError, match="does not (list|name) 1 of the"):
        with folder.locked():
            folder.sweep()
    monkeypatch.undo()
    assert [name for name in names_of(writer) if name.endswith(SUFFIX)] \
        == [name for name in stored if name.endswith(SUFFIX)]
    whole(search(open_at(tmp_path, kind, "after")))


def test_a_repair_by_a_listing_that_stays_behind_a_commit_changes_nothing(
        tmp_path, monkeypatch, kind):
    """`trailgrep engine repair` is told to remove the segments without a receipt.
    Its listing is behind the commit that names one: it says so, and removes none."""
    writer, receipt = published_by_receipt(tmp_path, monkeypatch, kind)
    reader = open_at(tmp_path, kind, "reader")
    before = records_of(writer)
    sealed_by(open_at(tmp_path, kind, "other"), stopped=True)
    stored = names_of(writer)
    lists(monkeypatch, reader, behind(receipt, before))
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", 0.05)
    monkeypatch.setattr(store, "UNACKED_AFTER", 0.0)
    with pytest.raises(EngineError) as refused:
        reader.repair("t", unacknowledged="drop")
    new, = [name for name in records_of(writer) if name not in before]
    assert new in str(refused.value)
    monkeypatch.undo()
    assert [name for name in names_of(writer) if "lease" not in name and "lock" not in name] \
        == [name for name in stored if "lease" not in name and "lock" not in name]
    whole(search(open_at(tmp_path, kind, "after")))


def test_a_record_written_by_a_listing_that_is_behind_does_not_replace_the_newest(
        tmp_path, monkeypatch):
    """A store that cannot write an object only when none is there: the writer of a
    commit record looks whether a record has its number, then writes. Its listing
    does not show the record another machine wrote under that number: the record was
    written over, and the segment only that record named was part of nothing."""
    writer, receipt = published_by_receipt(tmp_path, monkeypatch, "bucket")
    reader = open_at(tmp_path, "bucket", "reader")
    before = records_of(writer)
    sealed_by(open_at(tmp_path, "bucket", "other"), stopped=True)
    newest, = [name for name in records_of(writer) if name not in before]
    with open(os.path.join(files_of(writer), newest), "rb") as handle:
        written = handle.read()
    lists(monkeypatch, reader, behind(receipt, before))
    real = reader.bucket.put_if_absent
    monkeypatch.setattr(reader.bucket, "put_if_absent",
                        lambda key, data: None if key.endswith(newest) else real(key, data))
    assert reader.ingest("t", [event(3)]) == {"ingested": 1, "rejected": 0}
    folder = reader._folder("t")
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", 0.05, raising=False)
    # The look of the seal asks for that record by its name now, before the write
    # does: whichever of the two questions stops it, the record is not written over.
    with pytest.raises(EngineError,
                       match="rewritten by another writer|does not name 1 of the"):
        with folder.locked():
            folder.seal(force=True)
    monkeypatch.undo()
    with open(os.path.join(files_of(writer), newest), "rb") as handle:
        assert handle.read() == written
    found = search(open_at(tmp_path, "bucket", "after"))
    assert numbers(found) == [1, 2, 3] and not found.get("partial")
    assert found["hits"]["total"] == {"value": 3, "relation": "eq"}


# -- what is not asked -------------------------------------------------------------------


def test_a_look_at_an_index_whose_receipts_are_listed_asks_for_its_records_alone(
        tmp_path, monkeypatch):
    """An index in a bucket where every segment has its receipt or is named by the
    commit record: the look asks for the commit record it went by and for the one
    after it, and whether no other object is there."""
    published_by_receipt(tmp_path, monkeypatch, "bucket")
    reader = open_at(tmp_path, "bucket", "reader")
    real, asked = reader.bucket.exists, []

    def exists(key):
        asked.append(key)
        return real(key)

    monkeypatch.setattr(reader.bucket, "exists", exists)
    whole(search(reader))
    assert reader.verify_index("t")["events"] == 2
    assert asked and all(number_of(key.rsplit("/", 1)[-1]) is not None for key in asked)


# -- the commit is made by another process -----------------------------------------------


def second_process(root, kind, steps, done):
    """A second process on the index store under `root`: it opens an engine of its
    own, does what it is told, one step at a time, and answers each step."""
    store.SEAL_SECONDS = NEVER_SEALED
    engine = open_at(pathlib.Path(root), kind, "second")
    while True:
        step = steps.get(timeout=ANSWER_WAIT)
        if step == "stop":
            return
        try:
            COMMITS[step](engine)
            answer = "done"
        except Exception as err:  # noqa: BLE001 - the test says what it expected
            answer = "failed: %s: %s" % (type(err).__name__, err)
        done.put(answer)


class Second(object):
    """A second process on the index store of a test (`second_process`)."""

    def __init__(self, root, kind):
        context = multiprocessing.get_context("spawn")
        self.steps, self.done = context.Queue(), context.Queue()
        self.process = context.Process(target=second_process,
                                       args=(str(root), kind, self.steps, self.done))
        self.process.start()

    def ask(self, step):
        """Give the process a step and wait for its answer: not for ever, and not
        for a process that has ended."""
        self.steps.put(step)
        waited = 0
        while True:
            try:
                return self.done.get(timeout=1.0)
            except queue.Empty:
                waited += 1
                assert self.process.is_alive(), "the second process ended without an answer"
                assert waited < ANSWER_WAIT, "the second process did not answer"

    def stop(self):
        self.steps.put("stop")
        self.process.join(ANSWER_WAIT)
        if self.process.is_alive():
            self.process.terminate()
            self.process.join(ANSWER_WAIT)
        return self.process.exitcode


@pytest.mark.parametrize("what", sorted(COMMITS))
def test_a_search_finds_a_segment_another_process_commits_while_it_looks(
        tmp_path, monkeypatch, kind, what):
    """The commit is made by a process of its own, which is told to make it when the
    look of this one has asked for the receipt by its name."""
    _writer, receipt = published_by_receipt(tmp_path, monkeypatch, kind)
    reader = open_at(tmp_path, kind, "reader")
    process = Second(tmp_path, kind)
    try:
        answers = []
        asked = lists(monkeypatch, reader, without(receipt))
        done = when_the_receipt_is_asked(monkeypatch, reader,
                                         lambda: answers.append(process.ask(what)))
        whole(search(reader))
        assert asked and done and answers == ["done"]
        assert count(reader) == (2, True)
        verified = reader.verify_index("t")
        assert (verified["events"], verified["unresolved"]) == (2, 0)
    finally:
        assert process.stop() == 0
