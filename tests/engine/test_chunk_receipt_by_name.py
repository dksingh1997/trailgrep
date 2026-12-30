"""The one question a look and a sweep go by: what the receipt of a segment says when
it is asked for by its name (`IndexFolder._receipt_said`), whatever a listing shows.

The states are made as in test_chunk_receipt_unlisted.py, in a folder and in a
bucket.
"""

import os

import pytest

from test_chunk_receipt_unlisted import (ALWAYS, PLACES, leave_out, published_by_receipt,
                                         stored, whole, written)
from trailgrep.engine import EngineError
from trailgrep.engine.chunk import store
from trailgrep.engine.chunk.receipt import PENDING, VOID


@pytest.mark.parametrize("bucket", PLACES)
def test_the_receipt_of_a_segment_is_asked_for_by_its_name(tmp_path, monkeypatch, bucket):
    """What the receipt says, whatever is listed: published, a reservation, a
    cancellation, or that there is none."""
    writer, receipt, _segment = published_by_receipt(tmp_path, monkeypatch, bucket)
    folder = writer._folder("t")
    leave_out(monkeypatch, bucket, receipt, ALWAYS)
    folder.refresh()
    loose, = folder.survey().loose
    path = stored(tmp_path)[receipt]
    assert folder._receipt_said(loose) == 0 and folder._stands(loose)
    assert folder._left_out([loose])
    for content, stands in ((PENDING, True), (VOID, False)):
        with open(path, "wb") as handle:
            handle.write(content)
        assert folder._receipt_said(loose) == len(content)
        assert folder._stands(loose) is stands and not folder._left_out([loose])
    os.unlink(path)
    assert folder._receipt_said(loose) is None
    assert not folder._stands(loose) and not folder._left_out([loose])


@pytest.mark.parametrize("bucket", PLACES)
def test_a_receipt_that_cannot_be_asked_for_keeps_its_segment(tmp_path, monkeypatch, bucket):
    """When the question fails, nothing says that the segment was not published: it
    stays, and the look does not say that nothing is left out."""
    writer, receipt, segment = published_by_receipt(tmp_path, monkeypatch, bucket)
    written(tmp_path, segment, 2 * store.UNACKED_SECONDS)
    folder = writer._folder("t")

    def failing(item):
        raise EngineError("chunk engine: cannot read the receipt") if bucket \
            else OSError(5, "Input/output error")

    with monkeypatch.context() as patch:
        leave_out(patch, bucket, receipt, ALWAYS)
        patch.setattr(type(folder), "_receipt_said", lambda self, item: failing(item))
        folder.refresh()
        loose, = folder.survey().loose
        assert folder._stands(loose) and folder._left_out([loose])
        writer.compact("t")
    assert segment in stored(tmp_path)
    whole(tmp_path, bucket, ["1", "2"], "fresh")
