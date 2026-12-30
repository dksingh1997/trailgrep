"""An ingest node whose tidy fails after a request was stored goes on.

A worker of a node tidies an index on a thread of its own, unless the node is told
to tidy before each request answers (`TRAILGREP_CHUNK_BACKGROUND_MAINTENANCE=0`), or
that thread cannot take the round. A tidy that failed then came out of the request
that had stored the events: the pass failed, a one-shot node gave up after five of
them, and on an index without receipts each such request was sent a second time.
The engine side is tests/engine/test_chunk_ingest_after_publish.py.
"""

import errno

import pytest

from trailgrep import measurements
from trailgrep.cluster import ingestnode
from trailgrep.engine.chunk import store as chunk_store
from trailgrep.engine.chunk.engine import ChunkEngine

from test_cluster_faults import run
from test_cluster_ingest import BATCH, fill, sequences, settings_of

COUNTER = "writer_maintenance_failures_total"
#: More requests than a one-shot node has passes to fail in.
OBJECTS = ingestnode.MAX_FAILURES + 3


def failures():
    for name, _, values in measurements.snapshot("writer"):
        if name == COUNTER:
            return values.get((), 0)
    return 0


def no_room(*args, **kwargs):
    raise OSError(errno.ENOSPC, "No space left on device")


@pytest.mark.parametrize("receipts", [True, False], ids=["receipts", "no-receipts"])
def test_a_node_whose_tidy_fails_goes_on_and_stores_no_event_twice(tmp_path, monkeypatch,
                                                                   receipts):
    """Never: a request that is stored and comes back as failed. With receipts the
    node found out on its next pass that the events were there, and gave up after
    five such passes. Without them it sent each request again."""
    monkeypatch.setenv("TRAILGREP_CHUNK_BACKGROUND_MAINTENANCE", "0")
    monkeypatch.setattr(ingestnode, "RETRY_SECONDS", 0.0)
    monkeypatch.setattr(chunk_store, "RECEIPTS", receipts)
    wanted = fill(tmp_path, objects=OBJECTS, per_object=BATCH)
    before = failures()
    with monkeypatch.context() as patch:
        patch.setattr(ChunkEngine, "_tidy", no_room)
        report = run(settings_of(tmp_path, partitions=1))
    assert report["ok"] is True and report["errors"] == [], report
    assert (report["objects"], report["events"]) == (OBJECTS, len(wanted))
    assert failures() == before + OBJECTS, "one round for each request, each counted"
    assert sequences(tmp_path) == wanted, "no event twice"
    # Nothing is left for another start, and it stores nothing more.
    again = run(settings_of(tmp_path, partitions=1))
    assert again["ok"] is True and again["events"] == 0
    assert sequences(tmp_path) == wanted


def test_a_node_that_tidies_on_its_own_thread_counts_the_round_that_failed(tmp_path,
                                                                           monkeypatch):
    """The default. The request never waited for the tidy; the failure was only in
    the log of the worker."""
    wanted = fill(tmp_path, objects=2, per_object=BATCH)
    before = failures()
    with monkeypatch.context() as patch:
        patch.setattr(ChunkEngine, "_tidy", no_room)
        report = run(settings_of(tmp_path, partitions=1))
    assert report["ok"] is True and report["events"] == len(wanted)
    assert failures() > before
    assert sequences(tmp_path) == wanted
