"""A move from an index whose source says that its answers are not whole
(`trailgrep.engine.move`).

What a user would lose: a move reads the source with searches, and counted and copied
what they answered. A source that leaves out a published segment, because its receipt
is not listed and is said not to be there (tests/engine/
test_engine_receipt_asked_repeatedly.py), answered without the events of that
segment: the copy was made without them, compared with a count that was as short,
and called verified. The server was then pointed at the copy.

What holds: the copy has every event, or the index is reported as `failed` with what
the engine said, and the move is not `ok`.
"""

import pytest

from test_engine_receipt_asked_repeatedly import (PLACES, REPEATED, hide, open_engine,
                                                  published_by_receipt, unpublished)
from trailgrep.engine.fake import FakeEngine
from trailgrep.engine.move import move_all


def no_wait(seconds):
    pass


def moved(source):
    """`(the report of the one index, whether the move is ok, the ids the copy holds)`."""
    target = FakeEngine()
    report = move_all(source, target, settle_seconds=0, sleep=no_wait)
    row, = report["indexes"]
    copied = sorted(str(found["_id"]) for found in target.events("t")) \
        if target.index_exists("t") else []
    assert report["ok"] == row["ok"]
    return row, report["ok"], copied


@PLACES
@REPEATED
def test_a_move_does_not_call_a_copy_verified_that_lacks_a_published_segment(
        tmp_path, monkeypatch, bucket, kind, value):
    receipt, _segment = published_by_receipt(tmp_path, monkeypatch, bucket)
    source = open_engine(tmp_path, bucket, "source")
    hidden = hide(monkeypatch, source, receipt, kind, value)
    row, ok, copied = moved(source)
    assert hidden.listings and hidden.wrong
    if ok:
        assert copied == ["1", "2"] and row["source_documents"] == 2, row
    else:
        assert row["status"] == "failed", row
        assert "leaves out events that are stored in the index t" in row["differences"][0]
        assert "engine verify" in row["differences"][0]
    if kind == "times" and value < 5:
        assert ok, "a few wrong answers do not cost the move: %r" % (row,)
    if kind == "always":
        assert not ok


@PLACES
def test_a_move_after_the_fault_is_whole(tmp_path, monkeypatch, bucket):
    receipt, _segment = published_by_receipt(tmp_path, monkeypatch, bucket)
    source = open_engine(tmp_path, bucket, "source")
    with monkeypatch.context() as fault:
        hide(fault, source, receipt, "always")
        assert not moved(source)[1]
    row, ok, copied = moved(source)
    assert ok and copied == ["1", "2"], row


@PLACES
def test_control_a_move_of_an_index_whose_segments_all_have_receipts_verifies(
        tmp_path, monkeypatch, bucket):
    published_by_receipt(tmp_path, monkeypatch, bucket)
    row, ok, copied = moved(open_engine(tmp_path, bucket, "source"))
    assert ok and copied == ["1", "2"] and row["status"] != "failed", row


@PLACES
def test_a_move_says_that_the_source_holds_a_segment_without_a_receipt(
        tmp_path, monkeypatch, bucket):
    """A segment that really has no receipt: `trailgrep engine verify` calls the index
    unresolved, and a move does not call a copy of it verified."""
    unpublished(tmp_path, monkeypatch, bucket)
    source = open_engine(tmp_path, bucket, "source")
    assert source.verify_index("t")["unresolved"] == 1
    row, ok, _copied = moved(source)
    assert not ok and row["status"] == "failed", row
    assert "have no receipt" in row["differences"][0]
