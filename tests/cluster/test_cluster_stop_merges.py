"""An ingest node that is told to stop tells its engine.

The chunk engine merges small segments after it has written some. A node that was told
to stop must not start such a merge: over a slow store it takes longer than the node
is given, and the node is killed in the middle of it (`ChunkEngine.leaving`).
"""

import os
import sys
import threading

from trailgrep.cluster.ingestnode import Claimer
from trailgrep.engine.fake import FakeEngine

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_cluster_ingest import fill, settings_of  # noqa: E402


def test_the_engine_of_a_node_is_leaving_once_the_node_is_told_to_stop(tmp_path):
    fill(tmp_path, objects=1)
    stop = threading.Event()
    claimer = Claimer(settings_of(tmp_path), stop)
    claimer.open()
    assert claimer.engine.leaving() is False
    stop.set()
    assert claimer.engine.leaving() is True


def test_a_node_that_ran_to_its_end_left_every_file_ingested(tmp_path):
    """Asking the engine changes nothing for a node that is not told to stop."""
    wanted = fill(tmp_path, objects=3)
    report = Claimer(settings_of(tmp_path), threading.Event()).run()
    assert report["ok"] is True and report["events"] == len(wanted)


def test_an_engine_that_merges_nothing_is_left_as_it_is(tmp_path):
    fill(tmp_path, objects=1)
    engine = FakeEngine()
    settings = settings_of(tmp_path, engine="fake", state="file://" + str(tmp_path / "state"))
    claimer = Claimer(settings, threading.Event(), engine=engine)
    claimer.open()
    assert not hasattr(engine, "leaving")
