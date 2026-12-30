"""Evidence for an interrupted publication after the original segment is gone."""

import os
import sys

import pytest

from trailgrep.engine.chunk import maintain

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_chunk_publication import checkpoint_pair, event, ids  # noqa: E402


def publish_then_merge(writer):
    saved = []
    with writer.checkpoint_publication(lambda token, *_: saved.append(token)):
        writer.ingest("t", [event(1)])
    token, = saved
    for number in (2, 3, 4):
        writer.ingest("t", [event(number)])
        assert writer.compact("t") == 1
    view = writer._folder("t").survey()
    current, = view.live()
    assert token["segment"] not in view.removed
    assert token["segment"] not in current.replaces
    assert token["segment"] not in view.record.segments
    assert token["segment"] not in view.acks
    return token, current


@pytest.mark.parametrize("bucket", [False, True])
@pytest.mark.parametrize("intact", [False, True])
def test_recovery_can_prove_an_input_after_several_merges(tmp_path, monkeypatch, bucket, intact):
    writer, other = checkpoint_pair(tmp_path, bucket)
    if intact:
        monkeypatch.setattr(maintain, "SMALL_CHUNK", 1)
    token, current = publish_then_merge(writer)
    assert all((chunk.origins is None) == intact for chunk in current.chunks)
    pending = {"kind": "index", "segments": [token["segment"]], "uid": token["uid"],
               "index": "t"}
    assert other.resolve("t", token) is True
    assert other.resolve("t", pending) is True
    assert ids(other) == ["1", "2", "3", "4"]
    absent = "0000000000000-000000000001"
    assert other.resolve("t", dict(token, segment=absent)) is None
    assert other.resolve("t", dict(pending, segments=[token["segment"], absent])) is None
    writer.delete_index("t")
    writer.create_index("t")
    writer.ingest("t", [event(1)])
    assert other.resolve("t", token) is False
    assert other.resolve("t", pending) is False
    assert ids(other) == ["1"]


@pytest.mark.parametrize("bucket", [False, True])
def test_a_legacy_uid_that_happens_to_match_an_id_is_not_proof(tmp_path, monkeypatch, bucket):
    writer, other = checkpoint_pair(tmp_path, bucket)
    with monkeypatch.context() as patch:
        patch.setattr(maintain, "new_chunk_uid", lambda: 12345)
        patch.setattr(maintain, "identify_chunks", lambda segment_id, chunks: None)
        token, current = publish_then_merge(writer)
    assert current.chunks[0].origins and 12345 in current.chunks[0].origins
    coincidental = "0000000000000-000000003039"
    assert other.resolve("t", token) is None
    assert other.resolve("t", dict(token, segment=coincidental)) is None
    assert other.resolve("t", {"kind": "index", "segments": [coincidental],
                               "uid": token["uid"], "index": "t"}) is None


@pytest.mark.parametrize("late_copy", [False, True])
def test_an_old_copy_in_the_bucket_does_not_cancel_a_committed_input(tmp_path, late_copy):
    writer, other = checkpoint_pair(tmp_path, True)
    writer.bucket.grace = 0 if late_copy else 3600
    saved = []
    with writer.checkpoint_publication(lambda token, *_: saved.append(token)):
        writer.ingest("t", [event(1)])
    token, = saved
    original, = (tmp_path / "data").rglob(token["segment"] + ".tgs")
    data = original.read_bytes()
    for number in (2, 3, 4):
        writer.ingest("t", [event(number)])
        assert writer.compact("t") == 1
    if late_copy:
        # A delayed upload of the same immutable bytes arrived after the removal
        # record expired. This input looks just like a cancelled upload.
        assert not original.exists()
        original.write_bytes(data)
        assert token["segment"] not in writer._folder("t").survey().record.removed
    assert original.exists()
    assert other.resolve("t", token) is True
    assert ids(other) == ["1", "2", "3", "4"]


def test_an_empty_origin_list_or_a_zero_row_chunk_proves_nothing(tmp_path, monkeypatch):
    writer, _ = checkpoint_pair(tmp_path, False)
    monkeypatch.setattr(maintain, "SMALL_CHUNK", 1)
    token, _ = publish_then_merge(writer)
    view = writer._folder("t").survey()
    expected = [token["segment"]]
    assert view.confirms_replacements(expected)
    for chunk in view.live()[0].chunks:
        monkeypatch.setattr(chunk, "origins", [])
    assert not view.confirms_replacements(expected)
    for chunk in view.live()[0].chunks:
        monkeypatch.setattr(chunk, "origins", None)
        monkeypatch.setattr(chunk, "rows", 0)
    assert not view.confirms_replacements(expected)
