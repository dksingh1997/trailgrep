"""The local recovery rehearsal must be repeatable and isolated from a running deployment."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from bench.harness import restore_drill as drill


def test_restore_drill_verifies_replay_and_leaves_deployment_alone(tmp_path):
    repo = Path(__file__).resolve().parents[2]
    live = tmp_path / "deployment"
    live.mkdir()
    (live / "trailgrep.db").write_bytes(b"never open or replace this file")
    original = drill.inventory(live)
    scratch = tmp_path / "temporary"
    scratch.mkdir()
    env = dict(os.environ, PYTHONPATH=str(repo / "src"), TMPDIR=str(scratch),
               TRAILGREP_DATA_DIR=str(live), TRAILGREP_ENGINE_URL=str(live),
               TRAILGREP_CHUNK_NATIVE="required", TRAILGREP_INDEX_PREFIX="other-")
    run = subprocess.run([sys.executable, "-m", "bench.harness.restore_drill"],
                         cwd=repo, env=env, capture_output=True, text=True, timeout=60)
    assert run.returncode == 0, run.stderr
    result = json.loads(run.stdout)
    assert result["ok"] is True
    assert result["databases"] == 1 and result["index_files"] > 0
    assert result["snapshot_events"] == 96
    assert result["resumed_events"] == 47 + 11
    assert result["verified_events"] == 154
    assert result["replayed_on_restart"] == 0
    assert result["damaged_copies_rejected"] == ["metadata", "segment", "checkpoint"]
    assert result["progress_copies_rejected"] == [
        "checkpoint_and_witness", "job_store", "job", "parts", "lease_only",
        "older_progress", "newer_progress",
    ]
    assert drill.inventory(live) == original
    assert not list(scratch.iterdir())


def test_snapshot_comparison_rejects_unexpected_and_hidden_files(tmp_path):
    (tmp_path / "event.tgs").write_bytes(b"segment")
    manifest = drill.inventory(tmp_path)
    (tmp_path / ".unexpected").write_bytes(b"stale receipt")
    with pytest.raises(drill.DrillError, match="inventory mismatch"):
        drill.check(tmp_path, manifest)


def test_snapshot_comparison_rejects_symbolic_links(tmp_path):
    (tmp_path / "link").symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(drill.DrillError, match="unexpected symbolic link"):
        drill.inventory(tmp_path)
