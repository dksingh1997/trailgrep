"""A node that was told to stop starts no merge of its own.

A merge reads and writes whole segments. Over a slow store one of them takes longer
than a node is given to stop: in an ingest of 24 GB through a store held to 8 MB a
second, a writer that was told to stop finished the upload of a merged segment of
231 MiB, started the next merge, and was killed in the middle of it when its time ran
out. No event was lost, because a merge replaces its segments in one step, but the
node did not stop when asked and the work of the merge was thrown away.

The engine asks `ChunkEngine.leaving` before each merge nobody asked for.
"""

import os
import pickle
import sys
import time

import pytest

from trailgrep.cluster import writerlimits
from trailgrep.engine.chunk import maintain
from trailgrep.engine.chunk.engine import ChunkEngine

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_chunk_parts import (check_token_index, formats, ids_of, new_folder,  # noqa: E402,F401
                              plain_events, write)


def gathered(tmp_path, formats, count=24, rows=3):
    """`(folder, events)`: an index of `count` small segments of one tier."""
    folder = new_folder(tmp_path, formats)
    events = plain_events(count * rows)
    for at in range(0, len(events), rows):
        write(folder, events[at:at + rows])
        time.sleep(0.002)   # the names of segments sort by the millisecond they were made
    assert len(folder.live()) == count and maintain.wants_merge(folder.live())
    return folder, events


@pytest.fixture
def roomy(monkeypatch):
    """Nothing but the stop of the node holds a merge back."""
    monkeypatch.setattr(writerlimits.telemetry, "pressure", lambda: False)
    monkeypatch.setattr(writerlimits, "merge_room", lambda: None)


def test_a_node_that_is_leaving_starts_no_merge(tmp_path, formats, roomy):
    folder, events = gathered(tmp_path, formats)
    before = sorted(segment.id for segment in folder.live())
    assert maintain.compact(folder, leaving=lambda: True) == 0
    assert sorted(segment.id for segment in folder.live()) == before
    # The segments are as they were, and the next writer merges them.
    assert maintain.compact(folder) >= 1
    assert len(folder.live()) < len(before)
    assert sorted(ids_of(folder)) == sorted(event["_id"] for event in events)


def test_the_merge_under_way_is_finished_and_the_next_one_is_not_started(
        tmp_path, formats, monkeypatch):
    folder, events = gathered(tmp_path, formats)
    sizes = [segment.size for segment in folder.live()]
    # Room for about a quarter of what gathered: several merges, one after the other.
    monkeypatch.setattr(writerlimits, "merge_room", lambda: sum(sizes) // 4 + max(sizes))
    monkeypatch.setattr(writerlimits.telemetry, "pressure", lambda: False)
    asked = []

    def leaving():
        asked.append(len(asked))
        return len(asked) > 1       # told to stop while the first merge is made

    assert maintain.compact(folder, leaving=leaving) == 1
    assert len(asked) == 2, "asked before each merge, and not again after the answer"
    assert 1 < len(folder.live()) < len(sizes)
    # Nothing is lost by stopping between two merges.
    assert sorted(ids_of(folder)) == sorted(event["_id"] for event in events)
    assert check_token_index(folder, events) == len(events)


def test_a_merge_that_was_asked_for_is_made_while_the_node_is_leaving(
        tmp_path, formats, roomy):
    folder, events = gathered(tmp_path, formats)
    assert maintain.compact(folder, force=True, leaving=lambda: True) >= 1
    assert len(folder.live()) == 1
    assert sorted(ids_of(folder)) == sorted(event["_id"] for event in events)


def _small_batches(engine, name, batches, first=0):
    """Ingest `batches` batches of three events, each its own segment."""
    for number in range(batches):
        engine.ingest(name, plain_events(3, first + number * 3))
        time.sleep(0.002)


def test_an_engine_whose_node_is_leaving_stores_events_and_merges_nothing(
        tmp_path, roomy):
    engine = ChunkEngine(str(tmp_path), scan_workers=0, background_maintenance=False)
    engine.create_index("t")
    assert engine.leaving() is False, "an engine that no node holds is never leaving"
    engine.leaving = lambda: True
    _small_batches(engine, "t", 24)
    folder = engine._folder("t")
    assert len(folder.live()) == 24, "every batch is a segment, and none was merged"
    assert maintain.wants_merge(folder.live())
    assert len(ids_of(folder)) == 72
    # The same engine merges again once nothing tells it to stop.
    engine.leaving = lambda: False
    _small_batches(engine, "t", 1, first=72)
    assert len(engine._folder("t").live()) < 24
    assert len(ids_of(engine._folder("t"))) == 75


def test_a_copy_of_the_engine_in_another_process_is_asked_and_is_not_leaving(
        tmp_path, roomy):
    # An ingest with worker processes sends each of them a copy of the engine. The
    # copy is made without `__init__`, and the stop signal of a node is not something
    # that can be sent: the copy answers for itself, and it merges as before.
    engine = ChunkEngine(str(tmp_path), scan_workers=0, background_maintenance=False)
    engine.create_index("t")
    engine.leaving = lambda: True       # what a node sets, and what cannot be pickled
    copy = pickle.loads(pickle.dumps(engine))
    assert copy.leaving() is False
    _small_batches(copy, "t", 25)
    assert len(copy._folder("t").live()) < 25, "the copy merged what gathered"
    assert len(ids_of(copy._folder("t"))) == 75
    assert engine.leaving() is True, "the engine the copy was made of is as it was"
