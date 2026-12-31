"""Maintenance of an index while a published receipt is not listed and is said, more
than once, not to be there.

What a user would lose: events that were stored and answered as stored, for good. The
segment of such a receipt looks like one a writer left behind, and whoever takes
segments away works by a look as well: a sweep, a merge, the round of maintenance
after an ingest, retention, a deletion, and `trailgrep engine repair --unacknowledged
drop`, which removes the segments that have no receipt.

What holds, in a folder and in a bucket, however often the store answers "not there"
for the receipt (tests/engine/test_engine_receipt_asked_repeatedly.py has the
readers): the segment and its receipt stay, and once the store answers as it is, a
process that has just started finds every event exactly once. A deletion that would
pass over the events of such a segment deletes them, or says that it could not, or
the index says afterwards that it holds deleted events.
"""

import calendar
import os
import time

import pytest

from test_engine_receipt_asked_repeatedly import (ASKED, PLACES, REPEATED, aged, event, hide,
                                                  ids_of, open_engine, published_by_receipt,
                                                  stored)
from trailgrep.engine import EngineError
from trailgrep.engine.chunk import store

#: How long ago the files were written: longer than a rewrite nobody committed is
#: kept, and longer than a segment without a receipt is kept.
AGES = pytest.mark.parametrize("seconds", [2 * store.STALE_SECONDS, 2 * store.UNACKED_SECONDS],
                               ids=["an-hour-old", "a-week-old"])


def whole(root, bucket, wanted, cache="fresh"):
    """Every identity is in the index exactly once, for a process that has just
    started, and nothing is said to be left out."""
    found = open_engine(root, bucket, cache).search(["t"], ASKED["search"])
    assert ids_of(found) == wanted and not found.get("partial"), (
        "the index holds %r of %r, partial %r; stored: %r"
        % (ids_of(found), wanted, found.get("partial"), sorted(stored(root))))
    assert found["hits"]["total"] == {"value": len(wanted), "relation": "eq"}


def kept(root, receipt, segment):
    left = sorted(stored(root))
    assert os.path.exists(segment) and receipt in left, (
        "a segment whose events were answered as stored was removed, or its receipt; "
        "what is left: %r" % (left,))


def sweep(engine):
    """A round of maintenance by another engine: a sweep with the lock held."""
    folder = engine._folder("t")
    with folder.locked():
        folder.sweep()


# -- a sweep ---------------------------------------------------------------------------


@PLACES
@AGES
@REPEATED
def test_a_sweep_keeps_the_segment_and_its_receipt(
        tmp_path, monkeypatch, bucket, seconds, kind, value):
    receipt, segment = published_by_receipt(tmp_path, monkeypatch, bucket)
    aged(tmp_path, seconds)
    sweeper = open_engine(tmp_path, bucket, "sweeper")
    with monkeypatch.context() as patch:
        hidden = hide(patch, sweeper, receipt, kind, value)
        try:
            sweep(sweeper)
        except EngineError:
            pass                    # a sweep that says it cannot go on removed nothing
        assert hidden.listings and hidden.wrong, "the faults were not reached"
    kept(tmp_path, receipt, segment)
    whole(tmp_path, bucket, ["1", "2"])


# -- a merge, and the round after an ingest ----------------------------------------------


@PLACES
@AGES
@pytest.mark.parametrize("through", ["compact", "ingest"])
@REPEATED
def test_a_merge_round_keeps_the_events_of_the_segment(
        tmp_path, monkeypatch, bucket, seconds, through, kind, value):
    """A merge that was asked for, and the round the engine runs by itself after the
    next events are stored. Afterwards, and after one more round with nothing wrong,
    every event is there once."""
    receipt, _segment = published_by_receipt(tmp_path, monkeypatch, bucket)
    aged(tmp_path, seconds)
    worker = open_engine(tmp_path, bucket, "worker")
    wanted = ["1", "2"]
    with monkeypatch.context() as patch:
        hidden = hide(patch, worker, receipt, kind, value)
        try:
            if through == "compact":
                worker.compact("t")
            else:
                assert worker.ingest("t", [event(3)]) == {"ingested": 1, "rejected": 0}
                wanted = ["1", "2", "3"]
        except EngineError:
            pass                    # a round that says it cannot go on removed nothing
        assert hidden.listings, "the index was listed in this round"
    whole(tmp_path, bucket, wanted, "fresh-1")
    worker.compact("t")
    whole(tmp_path, bucket, wanted, "fresh-2")


# -- retention -----------------------------------------------------------------------------


@PLACES
@REPEATED
def test_retention_keeps_the_segment(tmp_path, monkeypatch, bucket, kind, value):
    """The first batch is too old and goes. The second is not, and is in the segment
    whose receipt is hidden: it stays."""
    old = event(1, _time="2026-12-01T10:00:00Z")
    receipt, _segment = published_by_receipt(tmp_path, monkeypatch, bucket, first=old)
    now = calendar.timegm(time.strptime("2026-12-20T12:00:00Z", "%Y-%m-%dT%H:%M:%SZ"))
    worker = open_engine(tmp_path, bucket, "worker")
    worker.set_retention("t", 1)
    with monkeypatch.context() as patch:
        hidden = hide(patch, worker, receipt, kind, value)
        try:
            worker.apply_retention("t", now=now)
        except EngineError:
            pass
        assert hidden.listings and hidden.wrong
    found = open_engine(tmp_path, bucket, "fresh").search(["t"], ASKED["search"])
    assert "2" in ids_of(found) and not found.get("partial"), found
    worker.apply_retention("t", now=now)
    whole(tmp_path, bucket, ["2"], "fresh-2")


# -- a deletion ----------------------------------------------------------------------------


@PLACES
@REPEATED
def test_a_deletion_of_other_events_keeps_the_segment(
        tmp_path, monkeypatch, bucket, kind, value):
    receipt, _segment = published_by_receipt(tmp_path, monkeypatch, bucket)
    worker = open_engine(tmp_path, bucket, "worker")
    wanted = ["2"]
    with monkeypatch.context() as patch:
        hidden = hide(patch, worker, receipt, kind, value)
        try:
            worker.delete_matching("t", '_id:"1"')
        except EngineError:
            wanted = ["1", "2"]     # it said that it deleted nothing
        assert hidden.listings and hidden.wrong
    whole(tmp_path, bucket, wanted)


@PLACES
@REPEATED
def test_a_deletion_does_not_pass_over_the_events_of_the_segment_without_a_word(
        tmp_path, monkeypatch, bucket, kind, value):
    """The deletion is for the event of the segment whose receipt is hidden. It
    deletes the event, or fails and deletes nothing, or it is told that the segment
    has no receipt as often as it asks: then it writes down that it passed the
    segment over, the event is still there afterwards, and a verification of the
    index says that it holds a deleted event."""
    receipt, _segment = published_by_receipt(tmp_path, monkeypatch, bucket)
    worker = open_engine(tmp_path, bucket, "worker")
    refused = False
    with monkeypatch.context() as patch:
        hidden = hide(patch, worker, receipt, kind, value)
        try:
            worker.delete_matching("t", '_id:"2"')
        except EngineError as err:
            refused = True
            assert err.status == 503 and "no event was deleted" in str(err)
        assert hidden.listings and hidden.wrong
    fresh = open_engine(tmp_path, bucket, "fresh")
    found = fresh.search(["t"], ASKED["search"])
    assert not found.get("partial")
    if refused:
        assert ids_of(found) == ["1", "2"]
        return
    if ids_of(found) == ["1"]:
        assert fresh.verify_index("t")["unresolved"] == 0
        return
    assert ids_of(found) == ["1", "2"]
    if kind == "times":
        assert value >= 5, "a few wrong answers do not make a deletion pass events over"
    # A verification says so of a segment that was written longer before the
    # deletion than a writer takes from its segment to its receipt
    # (`store.UNACKED_AFTER`): a younger one may be of a writer that published
    # after the deletion had looked, and nothing that is stored tells the two apart.
    monkeypatch.setattr(store, "UNACKED_AFTER", 0.0)
    said = fresh.verify_index("t")
    assert said["unresolved"] and said["deleted_events"], said


@PLACES
def test_a_deletion_fails_when_every_look_leaves_out_a_segment_that_is_published(
        tmp_path, monkeypatch, bucket):
    """Every look is told that there is no receipt and every question after it finds
    one that says "published": the deletion would pass its events over, so it fails
    before it has deleted anything, and says so."""
    receipt, _segment = published_by_receipt(tmp_path, monkeypatch, bucket)
    worker = open_engine(tmp_path, bucket, "worker")
    folder = worker._folder("t")
    with monkeypatch.context() as patch:
        hide(patch, worker, receipt, "always")
        patch.setattr(folder, "left_out",
                      lambda segments, every=False: [store.LATE for _ in segments])
        with pytest.raises(EngineError) as caught:
            worker.delete_matching("t", '_id:"2"')
    assert caught.value.status == 503 and "no event was deleted" in str(caught.value)
    whole(tmp_path, bucket, ["1", "2"])
    worker.delete_matching("t", '_id:"2"')
    whole(tmp_path, bucket, ["1"], "fresh-2")


# -- repair ----------------------------------------------------------------------------------


@PLACES
@pytest.mark.parametrize("action", [None, store.DROP, store.ADOPT])
@REPEATED
def test_repair_does_not_remove_the_segment_as_one_without_a_receipt(
        tmp_path, monkeypatch, bucket, action, kind, value):
    """`trailgrep engine repair --unacknowledged drop` removes the segments that have
    no receipt, and `adopt` takes them in. A segment whose receipt is there when it
    is asked for by its name is neither: it stays, with its receipt, and its events
    are there once."""
    receipt, segment = published_by_receipt(tmp_path, monkeypatch, bucket)
    aged(tmp_path, 2 * store.UNACKED_AFTER)
    worker = open_engine(tmp_path, bucket, "worker")
    with monkeypatch.context() as patch:
        hidden = hide(patch, worker, receipt, kind, value)
        try:
            worker.repair("t", unacknowledged=action)
        except EngineError:
            pass                    # a repair that refuses changed nothing
        assert hidden.listings and hidden.wrong
    if action != store.ADOPT:
        kept(tmp_path, receipt, segment)
    whole(tmp_path, bucket, ["1", "2"])


@PLACES
def test_control_repair_still_drops_a_segment_that_has_no_receipt(
        tmp_path, monkeypatch, bucket):
    receipt, segment = published_by_receipt(tmp_path, monkeypatch, bucket)
    os.unlink(stored(tmp_path)[receipt])
    aged(tmp_path, 2 * store.UNACKED_AFTER)
    worker = open_engine(tmp_path, bucket, "worker")
    done = worker.repair("t", unacknowledged=store.DROP)
    assert [item["events"] for item in done["unacknowledged"]] == [1]
    assert not os.path.exists(segment)
    whole(tmp_path, bucket, ["1"])


@PLACES
def test_control_a_sweep_still_removes_an_old_segment_that_has_no_receipt(
        tmp_path, monkeypatch, bucket):
    receipt, segment = published_by_receipt(tmp_path, monkeypatch, bucket)
    os.unlink(stored(tmp_path)[receipt])
    aged(tmp_path, 2 * store.UNACKED_SECONDS)
    sweep(open_engine(tmp_path, bucket, "sweeper"))
    assert not os.path.exists(segment)
    whole(tmp_path, bucket, ["1"])
