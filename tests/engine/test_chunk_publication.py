"""Publication and recovery while independent chunk writers share one bucket."""

import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.chunk import store
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.query import execute, parse


def engine(root, cache):
    return ChunkEngine(str(root / "data"), scan_workers=0, as_bucket=True,
                       cache_dir=str(root / cache), lease_settle=0)


def event(number):
    return {"_time": "2026-12-20T10:00:00Z", "_type": "custom:json",
            "_id": str(number), "n": number}


def search(reader):
    return reader.search(["t"], {"size": 10, "track_total_hits": True,
                                 "query": {"match_all": {}}})


def ids(reader):
    return sorted(hit["_source"]["_id"] for hit in search(reader)["hits"]["hits"])


@pytest.mark.parametrize("recreate", [False, True])
def test_two_creators_keep_the_first_record(tmp_path, monkeypatch, recreate):
    one, two = engine(tmp_path, "one"), engine(tmp_path, "two")
    if recreate:
        two.create_index("t")
        two.delete_index("t")
    a = one._folder("t", must_exist=False)
    b = two._folder("t", must_exist=False)
    write, lock = a.write_meta, b.locked
    started, waiting = threading.Event(), threading.Event()

    def pause(*args, **kwargs):
        # The first record is stored but its settings are not yet visible.
        started.set()
        assert waiting.wait(10)
        return write(*args, **kwargs)

    def other_lock(*args, **kwargs):
        waiting.set()
        return lock(*args, **kwargs)

    monkeypatch.setattr(a, "write_meta", pause)
    monkeypatch.setattr(b, "locked", other_lock)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(one.create_index, "t")
        assert started.wait(10)
        second = pool.submit(two.create_index, "t")
        first.result(timeout=15)
        second.result(timeout=15)
    reader = engine(tmp_path, "reader")
    assert ids(reader) == []
    one.ingest("t", [event(1)])
    two.ingest("t", [event(2)])
    assert ids(reader) == ["1", "2"]


@pytest.mark.parametrize("recreate", [False, True])
def test_abandoned_creation_cannot_publish_during_cleanup(tmp_path, monkeypatch, recreate):
    one, two = engine(tmp_path, "one"), engine(tmp_path, "two")
    if recreate:
        one.create_index("t")
        one.delete_index("t")
    held = one.bucket.store
    method = "put_if_match" if recreate else "put_if_absent"
    write = getattr(held, method)
    late = []

    def timeout(key, *args):
        if key.endswith(store.META_FILE):
            late.append((key,) + args)
            raise OSError("the request timed out")
        return write(key, *args)

    monkeypatch.setattr(held, method, timeout)
    with pytest.raises(EngineError):
        one.create_index("t")
    assert len(late) == 1
    other = two.bucket.store
    delete = other.delete
    delivered = []

    def deliver(key):
        if "/commit." in key:
            delivered.append(write(*late[0]))
        return delete(key)

    monkeypatch.setattr(other, "delete", deliver)
    two.create_index("t")
    assert delivered == [False]
    assert ids(engine(tmp_path, "reader")) == []


@pytest.mark.parametrize("arrived", [False, True])
def test_missing_segment_does_not_confirm_a_receipt(tmp_path, monkeypatch, arrived):
    writer = engine(tmp_path, "one")
    writer.create_index("t")
    backend = writer.bucket.store
    put = backend.put_if_match

    def lose_segment(key, body, *args):
        if "/added." in key and not body:
            if arrived:
                assert put(key, body, *args)
            next((tmp_path / "data").rglob("*.tgs")).rename(tmp_path / "offline")
            raise OSError("the receipt request timed out")
        return put(key, body, *args)

    monkeypatch.setattr(backend, "put_if_match", lose_segment)
    with pytest.raises(EngineError) as failed:
        writer.ingest("t", [event(1)])
    assert failed.value.unknown and failed.value.accepted == 0
    # A receipt that arrived stands for a segment that is lost: that cannot be told
    # from here. A reservation that was cancelled instead is no publication, with its
    # segment or without: the void receipt says so, and the events are sent again.
    assert writer.resolve("t", failed.value.pending) is (None if arrived else False)


def lose_receipt(tmp_path, writer, batch):
    writer.ingest("t", batch)
    receipt, = (tmp_path / "data").rglob("added.*")
    receipt.rename(tmp_path / "missing-receipt")
    then = time.time() - 3600
    for segment in (tmp_path / "data").rglob("*.tgs"):
        os.utime(segment, (then, then))


def count(reader, start=None, end=None):
    return execute(parse("_index=t | stats count() as n"), reader, start, end)


def test_a_missing_receipt_is_not_an_exact_zero(tmp_path):
    writer = engine(tmp_path, "one")
    writer.create_index("t")
    lose_receipt(tmp_path, writer, [event(1)])
    reader = engine(tmp_path, "two")
    raw = search(reader)
    assert raw["partial"] and raw["hits"]["total"] == {"value": 0, "relation": "gte"}
    with pytest.raises(EngineError, match="exactly"):
        reader.count_delete_query("t", "*")
    for result in (count(reader), execute(parse("_index=t"), reader, None, None)):
        assert result.meta["partial"] and not result.meta["exact"]
        assert "receipt" in " ".join(result.meta["notes"])
    outside = count(reader, 1000, 2000)
    assert outside.meta["exact"] and not outside.meta["partial"]
    done = reader.repair("t", unacknowledged="adopt")
    assert done["record_rewritten"] and ids(reader) == ["1"]
    assert count(reader).meta["exact"]


@pytest.mark.parametrize("ttl", [0, 60])
def test_readers_stay_available_during_receipt_publication(tmp_path, monkeypatch, ttl):
    writer, reader = engine(tmp_path, "one"), engine(tmp_path, "two")
    reader.bucket.list_seconds = ttl
    writer.create_index("t")
    writer.ingest("t", [event(1)])
    backend = writer.bucket.store
    put = backend.put_if_match
    readings = []

    def overlap(key, body, *args):
        if "/added." in key and not body:
            readings.append(count(reader))
        return put(key, body, *args)

    monkeypatch.setattr(backend, "put_if_match", overlap)
    writer.ingest("t", [event(2)])
    previous, = readings
    assert previous.records() == [{"n": 1}] and previous.meta["exact"]
    assert not previous.meta["partial"]
    complete = count(reader)
    assert complete.records() == [{"n": 2}] and complete.meta["exact"]
    assert not complete.meta["partial"]


def test_adoption_omits_deleted_and_expired_rows(tmp_path):
    writer = engine(tmp_path, "one")
    writer.create_index("t", retention_days=365)
    now = int(time.time())
    batch = [dict(event(i), _time=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - age)))
             for i, age in enumerate((0, 3600, 7200, 730 * 86400))]
    lose_receipt(tmp_path, writer, batch)
    cleaner = engine(tmp_path, "two")
    cleaner.delete_matching("t", '_id:"0"')
    cleaner.delete_matching("t", "*", now - 3700, now - 3500)
    assert ids(cleaner) == []
    result = cleaner.repair("t", unacknowledged="adopt")
    assert result["excluded_events"] == 3
    fresh = engine(tmp_path, "three")
    assert ids(fresh) == ["2"]
    assert count(fresh).meta["exact"]
    assert fresh.repair("t", unacknowledged="adopt")["unacknowledged"] == []


def test_adoption_cannot_undo_a_whole_index_deletion_of_events(tmp_path):
    a = engine(tmp_path, "one")
    a.create_index("t")
    lose_receipt(tmp_path, a, [event(1)])
    b = engine(tmp_path, "two")
    b.delete_matching("t", "*")
    assert b.repair("t", unacknowledged="adopt")["excluded_events"] == 1
    fresh = engine(tmp_path, "three")
    assert ids(fresh) == [] and count(fresh).meta["exact"]
    assert not list((tmp_path / "data").rglob("*.tgs"))


def test_repair_cannot_publish_an_unfiltered_input_when_publication_fails(
        tmp_path, monkeypatch):
    writer = engine(tmp_path, "one")
    writer.create_index("t")
    lose_receipt(tmp_path, writer, [event(1), event(2)])
    writer.delete_matching("t", '_id:"1"')
    monkeypatch.setattr(writer._folder("t"), "_publish", lambda record: False)
    with pytest.raises(EngineError):
        writer.repair("t", unacknowledged="adopt")
    fresh = engine(tmp_path, "two")
    assert ids(fresh) == [] and count(fresh).meta["partial"]
    fresh.repair("t", unacknowledged="adopt")
    assert ids(fresh) == ["2"]


def checkpoint_pair(root, bucket):
    def open_one(cache):
        return ChunkEngine(str(root / "data"), scan_workers=0, as_bucket=bucket,
                           cache_dir=str(root / cache), lease_settle=0, grace_seconds=0)

    writer, recovery = open_one("writer"), open_one("recovery")
    writer.create_index("t")
    return writer, recovery


@pytest.mark.parametrize("bucket", [False, True])
def test_a_worker_that_wakes_after_cancellation_cannot_acknowledge(tmp_path, bucket):
    writer, other = checkpoint_pair(tmp_path, bucket)
    saved = []

    def recover(token, before, rejected):
        saved.append(token)
        assert other.resolve("t", token) is False
        assert ids(other) == [] and count(other).meta["exact"]

    with writer.checkpoint_publication(recover), pytest.raises(EngineError) as refused:
        writer.ingest("t", [event(1)])
    assert refused.value.status == 409 and refused.value.accepted == 0
    assert len(saved) == 1 and other.resolve("t", saved[0]) is False
    other.ingest("t", [event(1)])
    assert ids(writer) == ["1"]


@pytest.mark.parametrize("bucket", [False, True])
@pytest.mark.parametrize("crash", [False, True])
def test_saved_checkpoint_before_receipt_does_not_leave_a_permanent_gap(
        tmp_path, monkeypatch, bucket, crash):
    writer, other = checkpoint_pair(tmp_path, bucket)
    saved = []

    class Killed(BaseException):
        pass

    failure = Killed if crash else OSError

    def fail(token, before, rejected):
        saved.append(token)
        raise failure("checkpoint sent, no answer")

    with writer.checkpoint_publication(fail), pytest.raises(failure):
        writer.ingest("t", [event(1)])
    token, = saved
    assert other.resolve("t", token) is False
    assert ids(other) == [] and count(other).meta["exact"]
    monkeypatch.setattr(store, "UNACKED_AFTER", 0.0)
    assert other.repair("t", unacknowledged="adopt")["unacknowledged"] == []
    other.ingest("t", [event(1)])
    assert ids(other) == ["1"]
    then = time.time() - 2 * store.STALE_SECONDS
    for path in (tmp_path / "data").rglob("*" + token["segment"] + "*"):
        os.utime(path, (then, then))
    other.compact("t")
    assert ids(writer) == ["1"]
    # The segment that is part of nothing is removed. Its void receipt stays: it is
    # what answers a writer that asks only now.
    left = [path.name for path in (tmp_path / "data").rglob("*" + token["segment"] + "*")]
    assert len(left) == 1 and left[0].startswith("added.")
    assert other.resolve("t", token) is False
    then = time.time() - store.VOID_SECONDS - store.STALE_SECONDS
    for path in (tmp_path / "data").rglob("*" + token["segment"] + "*"):
        os.utime(path, (then, then))
    other.ingest("t", [event(2)])
    other.compact("t")
    assert ids(writer) == ["1", "2"]
    assert not list((tmp_path / "data").rglob("*" + token["segment"] + "*"))


@pytest.mark.parametrize("bucket", [False, True])
def test_recovery_after_merge_proves_an_acknowledged_input(tmp_path, bucket):
    writer, other = checkpoint_pair(tmp_path, bucket)
    saved = []
    with writer.checkpoint_publication(lambda token, *_: saved.append(token)):
        writer.ingest("t", [event(1)])
    token, = saved
    writer.ingest("t", [event(2)])
    assert writer.compact("t") == 1
    assert not list((tmp_path / "data").rglob(token["segment"] + ".tgs"))
    writer.ingest("t", [event(3)])
    folder = writer._folder("t")
    with folder.locked():
        folder.seal(force=True)
    assert other.resolve("t", token) is True
    assert ids(other) == ["1", "2", "3"]


@pytest.mark.parametrize("bucket", [False, True])
def test_recovery_cannot_confirm_missing_segments_by_index_identity(tmp_path, bucket):
    writer, other = checkpoint_pair(tmp_path, bucket)
    saved = []
    with writer.checkpoint_publication(lambda token, *_: saved.append(token)):
        writer.ingest("t", [event(1)])
    token, = saved
    index = {"kind": "index", "segments": [token["segment"]], "uid": token["uid"],
             "index": "t"}
    assert other.resolve("t", index) is True
    segment, = (tmp_path / "data").rglob("*.tgs")
    segment.rename(tmp_path / "offline")
    assert other.resolve("t", token) is None
    assert other.resolve("t", index) is None


@pytest.mark.parametrize("misses", [1, 2])
def test_incomplete_listing_cannot_retract_a_published_batch(tmp_path, monkeypatch, misses):
    """A listing can miss the settings during concurrent bucket mutations. A new
    writer must not remove a receipt until it knows the generation is gone."""
    writer = engine(tmp_path, "one")
    writer.create_index("t")
    folder = writer._folder("t")
    listing, acknowledge = writer.bucket.list, folder._acknowledge
    omitted = []

    def incomplete(prefix):
        entries = list(listing(prefix))
        if prefix == folder.prefix and len(omitted) < misses:
            omitted.append(prefix)
            return [info for info in entries if info.key != prefix + store.META_FILE]
        return entries

    def publish(*args):
        acknowledge(*args)
        monkeypatch.setattr(writer.bucket, "list", incomplete)

    monkeypatch.setattr(folder, "_acknowledge", publish)
    assert writer.ingest("t", [event(1)])["ingested"] == 1
    assert len(omitted) == misses
    assert ids(engine(tmp_path, "reader")) == ["1"]


def test_unsettled_receipt_keeps_visible_counts_and_group_pushdown(tmp_path):
    writer = engine(tmp_path, "writer")
    writer.create_index("t")
    lose_receipt(tmp_path, writer, [dict(event(1), kind="pending")])
    writer.ingest("t", [dict(event(i), kind="visible") for i in range(2, 8)])
    reader = engine(tmp_path, "reader")
    raw = search(reader)
    assert raw["partial"] and raw["hits"]["total"] == {"value": 6, "relation": "gte"}
    result = execute(parse("_index=t | stats count() as n by kind"), reader,
                     None, None, max_scan=2)
    assert result.meta["partial"] and not result.meta["exact"]
    assert result.meta["pushdown"] and result.meta["matched"] == 6
    assert result.records() == [{"kind": "visible", "n": 6}]
    totals = count(reader)
    assert totals.meta["matched"] == 6 and totals.meta["partial"]
    assert not totals.meta["exact"] and totals.records() == [{"n": 6}]


def test_receipt_sealed_during_search_does_not_change_the_pinned_view(tmp_path, monkeypatch):
    """A writer can finish and seal a segment while the reader processes a view
    opened before publication. No receipt remains, but the commit proves its fate."""
    from trailgrep.engine.chunk import search as chunk_search

    writer, reader = engine(tmp_path, "writer"), engine(tmp_path, "reader")
    writer.create_index("t")
    writer.ingest("t", [event(1)])
    backend = writer.bucket.store
    put, run = backend.put_if_match, chunk_search.run
    previous = []

    def pause(key, data, *args):
        if "/added." not in key or data:
            return put(key, data, *args)
        published = []

        def finish(*values, **options):
            if not published:
                published.append(put(key, data, *args))
                writer.compact("t")
                assert not backend.exists(key)
            return run(*values, **options)

        with monkeypatch.context() as patch:
            patch.setattr(chunk_search, "run", finish)
            with reader.snapshot():
                previous.extend([count(reader), count(reader)])
        return published[0]

    monkeypatch.setattr(backend, "put_if_match", pause)
    writer.ingest("t", [event(2)])
    assert [result.records() for result in previous] == [[{"n": 1}], [{"n": 1}]]
    assert all(result.meta["exact"] and not result.meta["partial"] for result in previous)
    assert count(reader).records() == [{"n": 2}]


def sealed_folder(tmp_path, monkeypatch):
    """An engine on a folder with one event whose segment still has its receipt."""
    monkeypatch.setattr(store, "SEAL_SECONDS", 60)       # as in a bucket: the receipt stays
    chunk = ChunkEngine(str(tmp_path / "data"), scan_workers=0)
    chunk.create_index("t")
    chunk.ingest("t", [event(1)])
    folder = chunk._folder("t")
    receipt, = folder.survey().receipts.values()
    return chunk, folder, receipt


def test_a_receipt_a_commit_took_over_during_the_listing_is_not_a_lost_one(
        tmp_path, monkeypatch):
    """A commit writes its record, removes the receipts the record speaks for and
    then the record before it. A reader that read the names of the folder before
    that record, and asks for the receipt after it is gone, has names that lack the
    record: by them the segment lost its receipt, and the search would leave its
    event out and call the answer partial. It lists the folder again instead."""
    chunk, folder, receipt = sealed_folder(tmp_path, monkeypatch)
    size, sealed = os.path.getsize, []

    def seal_first(path):
        if os.path.basename(path) == receipt and not sealed:
            sealed.append(path)
            with monkeypatch.context() as patch:
                # The commit has got as far as the receipts, not yet to the old record.
                patch.setattr(folder, "_drop_records", lambda names: None)
                with folder.locked():
                    assert folder.seal(force=True)
            assert not os.path.exists(path)
        return size(path)

    monkeypatch.setattr(store.os.path, "getsize", seal_first)
    found = search(chunk)
    assert sealed
    assert found["hits"]["total"] == {"value": 1, "relation": "eq"}
    assert not found.get("partial") and not found.get("unacknowledged")
    assert [hit["_source"]["_id"] for hit in found["hits"]["hits"]] == ["1"]
    result = count(chunk)
    assert result.records() == [{"n": 1}]
    assert result.meta["exact"] and not result.meta["partial"]


def test_the_folder_is_listed_again_a_limited_number_of_times(tmp_path, monkeypatch):
    """A receipt that is gone every time it is asked for does not keep a reader
    listing for ever: after `LISTING_TRIES` listings it is left out."""
    chunk, folder, receipt = sealed_folder(tmp_path, monkeypatch)
    size, asked = os.path.getsize, []

    def gone(path):
        if os.path.basename(path) == receipt:
            asked.append(path)
            raise FileNotFoundError(path)
        return size(path)

    monkeypatch.setattr(store.os.path, "getsize", gone)
    names, records, receipts = folder._entries()
    assert len(asked) == store.LISTING_TRIES and receipt not in receipts
    assert len(names) == 1 and len(records) == 1


def test_a_look_across_a_commit_is_taken_again(tmp_path, monkeypatch):
    """The names of a large folder are not read at one moment. A reader can get the
    segment, then miss the record a commit writes behind it and the receipt the commit
    removes ahead of it, with no receipt that goes while it is asked for: the segment
    is published and looks like one that lost its receipt. The files say otherwise,
    and the reader looks again."""
    chunk, folder, receipt = sealed_folder(tmp_path, monkeypatch)
    listing, torn = os.listdir, []

    def across(path):
        names = listing(path)
        if path == folder.path and not torn:
            torn.append(names)
            with monkeypatch.context() as patch:
                # The commit has got as far as the receipts, not yet to the old record.
                patch.setattr(folder, "_drop_records", lambda names: None)
                with folder.locked():
                    assert folder.seal(force=True)
            return [name for name in names if name != receipt]
        return names

    monkeypatch.setattr(store.os, "listdir", across)
    found = search(chunk)
    assert torn and receipt in torn[0]
    assert found["hits"]["total"] == {"value": 1, "relation": "eq"}
    assert not found.get("partial") and not found.get("unacknowledged")
    assert [hit["_source"]["_id"] for hit in found["hits"]["hits"]] == ["1"]
    result = count(chunk)
    assert result.records() == [{"n": 1}]
    assert result.meta["exact"] and not result.meta["partial"]


def test_a_segment_written_during_the_listing_is_not_looked_at_again(tmp_path, monkeypatch):
    """A writer reserves the receipt and then writes the segment. A reader whose
    listing is past the receipt's place by then sees the segment alone. It has a
    receipt, which is asked for by its name: no gap, and no reason to list the
    folder again, which under many writers would never end. The receipt is
    published by then and no commit came in between, so its event is in the answer:
    a listing that leaves out the receipt of a segment published long before looks
    the same, and its events must not be missing from an answer that is exact."""
    chunk, folder, receipt = sealed_folder(tmp_path, monkeypatch)
    listing, torn, later = os.listdir, [], []

    def during(path):
        names = listing(path)
        if path != folder.path:
            return names
        if torn:
            later.append(path)
            return names
        torn.append(names)
        chunk.ingest("t", [event(2)])
        del later[:]
        written, = [name for name in listing(path)
                    if name.endswith(store.SUFFIX) and name not in names]
        return names + [written]

    monkeypatch.setattr(store.os, "listdir", during)
    found = search(chunk)
    assert torn and not later                    # one listing, and no second look
    assert found["hits"]["total"] == {"value": 2, "relation": "eq"}
    assert not found.get("partial") and not found.get("unacknowledged")
    assert ids(chunk) == ["1", "2"]


def test_a_segment_without_a_receipt_is_asked_of_the_files(tmp_path, monkeypatch):
    """What `_gaps` asks, one question at a time: the receipt, the record after the
    one the look went by, that record, the segment."""
    from trailgrep.engine.chunk.commit import name_of

    chunk, folder, receipt = sealed_folder(tmp_path, monkeypatch)
    aside = str(tmp_path / "aside")
    os.mkdir(aside)

    def away(name):
        os.rename(os.path.join(folder.path, name), os.path.join(aside, name))

    def back(name):
        os.rename(os.path.join(aside, name), os.path.join(folder.path, name))

    away(receipt)
    found = folder.survey()
    segment, = found.unacked
    record, = [name for number, name in found.records if number == found.record.number]
    following = os.path.join(folder.path, name_of(found.record.number + 1, found.uid))
    assert folder._gaps(found) == [segment] and not found.doubted

    # It has a receipt after all, which neither the listing nor the first question
    # found: the look is taken again, and the next one reads the receipt. It was once
    # taken for a segment that was being written, and left out without a word.
    back(receipt)
    assert folder._gaps(found) is None
    away(receipt)
    with open(following, "wb"):                  # a commit wrote the next record
        pass
    assert folder._gaps(found) is None
    os.unlink(following)
    away(record)                                 # and another commit the one after that
    assert folder._gaps(found) is None
    back(record)
    away(os.path.basename(segment.path))         # the segment was removed: no gap
    assert folder._gaps(found) == []
    back(os.path.basename(segment.path))
    assert folder._gaps(found) == [segment]

    # A segment that did lose its receipt is what it was: left out, and said to be.
    answer = search(chunk)
    assert answer["partial"] and answer["unacknowledged"]
    assert answer["hits"]["total"] == {"value": 0, "relation": "gte"}


def test_a_look_that_never_settles_makes_the_answer_partial(tmp_path, monkeypatch):
    """A look across a commit is taken again `LOOKS` times, not for ever. The last one
    is handed out and says that it is unproven: its search does not fail, and does not
    call its answer exact, whatever a later look finds."""
    chunk, folder, receipt = sealed_folder(tmp_path, monkeypatch)
    listing, size, asked = os.listdir, os.path.getsize, []

    def without(path):
        names = listing(path)
        if path == folder.path:
            return [name for name in names if name != receipt]
        return names

    def unnamed(path):
        # Not there when it is asked for by its name either (`IndexFolder._asked`).
        if os.path.basename(path) == receipt:
            raise FileNotFoundError(path)
        return size(path)

    def never(found):
        asked.append(found)
        return None

    monkeypatch.setattr(store.os, "listdir", without)
    monkeypatch.setattr(store.os.path, "getsize", unnamed)
    monkeypatch.setattr(folder, "_gaps", never)
    found = folder.survey()
    assert len(asked) == store.LOOKS and found.doubted and len(found.unacked) == 1
    answer = search(chunk)
    assert answer["partial"] and answer["unacknowledged"]
    assert answer["hits"]["total"] == {"value": 0, "relation": "gte"}
    monkeypatch.undo()
    assert search(chunk)["hits"]["total"] == {"value": 1, "relation": "eq"}


def test_a_segment_sealed_during_a_search_of_a_folder_is_not_a_lost_receipt(
        tmp_path, monkeypatch):
    """Where a receipt cannot be reserved (no `fcntl`), it follows its segment, and a
    reader may look between the two. The search can then outlive the receipt and the
    commit that names the segment and removes it: no receipt is stored, and the record
    says what became of the segment. The answer is exact and not called partial. It
    was once the index as it was before the segment. Nothing that is stored tells
    that from a receipt the look was wrongly told is not there, so the search is run
    again by a new look and answers with the segment
    (tests/engine/test_engine_receipt_asked_repeatedly.py)."""
    from trailgrep.engine.chunk import search as chunk_search

    monkeypatch.setattr(store, "fcntl", None)
    chunk = ChunkEngine(str(tmp_path / "data"), scan_workers=0)
    chunk.create_index("t")
    chunk.ingest("t", [event(1)])
    folder = chunk._folder("t")
    acknowledge, run = folder._acknowledge, chunk_search.run
    previous = []

    def pause(*args):
        done = []

        def finish(*values, **options):
            if not done:
                done.append(acknowledge(*args))
                with folder.locked():
                    assert folder.seal(force=True)
                assert not [name for name in os.listdir(folder.path)
                            if name.startswith("added.")]
            return run(*values, **options)

        with monkeypatch.context() as patch:
            patch.setattr(chunk_search, "run", finish)
            previous.append(search(chunk))
        assert done

    monkeypatch.setattr(folder, "_acknowledge", pause)
    chunk.ingest("t", [event(2)])
    found, = previous
    assert found["hits"]["total"] == {"value": 2, "relation": "eq"}
    assert not found.get("partial") and not found.get("unacknowledged")
    assert ids(chunk) == ["1", "2"]


@pytest.mark.parametrize("bucket", [False, True])
def test_a_crash_before_the_checkpoint_keeps_the_committed_snapshot_exact(
        tmp_path, monkeypatch, bucket):
    from trailgrep.engine.chunk.receipt import PENDING, VOID

    writer, reader = checkpoint_pair(tmp_path, bucket)
    writer.ingest("t", [event(1)])
    pending = []

    class Crash(BaseException):
        pass

    def stop(segment_id, *_):
        pending.append(segment_id)
        assert ids(reader) == ["1"]
        result = count(reader)
        assert result.records() == [{"n": 1}]
        assert result.meta["exact"] and not result.meta["partial"]
        raise Crash()

    with monkeypatch.context() as patch:
        patch.setattr(writer._folder("t"), "_acknowledge", stop)
        with pytest.raises(Crash):
            writer.ingest("t", [event(2)])
    segment_id, = pending
    marker, = (tmp_path / "data").rglob("added." + segment_id + ".*")
    segment, = (tmp_path / "data").rglob(segment_id + ".tgs")
    assert marker.read_bytes() == PENDING
    assert count(reader).meta["exact"]
    then = time.time() - 2 * store.STALE_SECONDS
    for path in (marker, segment):
        os.utime(path, (then, then))
    # A sweep first cancels the reservation. Only a subsequent listing can
    # safely remove the abandoned segment. It is never a candidate for adoption.
    assert reader.repair("t", unacknowledged="adopt")["unacknowledged"] == []
    reader.compact("t")
    assert marker.read_bytes() == VOID
    assert count(reader).meta["exact"] and ids(reader) == ["1"]
    reader.compact("t")
    assert not segment.exists() and count(reader).meta["exact"]
    reader.ingest("t", [event(2)])
    assert ids(writer) == ["1", "2"]


@pytest.mark.parametrize("bucket", [False, True])
def test_recovery_does_not_turn_a_lost_receipt_into_a_void(tmp_path, monkeypatch, bucket):
    monkeypatch.setattr(store, "SEAL_SECONDS", 3600)
    writer, reader = checkpoint_pair(tmp_path, bucket)
    saved = []
    with writer.checkpoint_publication(lambda token, *_: saved.append(token)):
        writer.ingest("t", [event(1)])
    token, = saved
    receipt, = (tmp_path / "data").rglob("added.*")
    assert receipt.read_bytes() == b""
    receipt.rename(tmp_path / "lost")
    assert reader.resolve("t", token) is None
    assert not receipt.exists()
    result = count(reader)
    assert result.meta["partial"] and not result.meta["exact"]


@pytest.mark.parametrize("misses", [1, 3])
def test_reservation_visibility_retries_only_the_read(tmp_path, monkeypatch, misses):
    writer = engine(tmp_path, "a")
    writer.create_index("t")
    folder = writer._folder("t")
    read = writer.bucket.get_tagged
    attempts = []

    def lag(key):
        if "added." in key:
            attempts.append(key)
            if len(attempts) <= misses:
                raise FileNotFoundError(key)
        return read(key)

    monkeypatch.setattr(writer.bucket, "get_tagged", lag)
    if misses == 3:
        with pytest.raises(EngineError, match="reservation vanished"):
            writer.ingest("t", [event(1)])
        assert not ids(writer)
    else:
        writer.ingest("t", [event(1)])
        assert ids(writer) == ["1"]
    assert len(attempts) == min(misses + 1, 3)
    assert len(set(attempts)) == 1
