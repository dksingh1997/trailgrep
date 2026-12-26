"""The demo against a live Quickwit node. Not part of the default run:

    /usr/bin/python3 -m pytest tests/demo/test_demo_live.py -m integration -q

The load runs in a process of its own (`tests/demo/demo_live_run.py`) with a random
`TRAILGREP_ENGINE_INDEX_PREFIX` in its environment. The prefix is read when `trailgrep.engine`
is imported, so it cannot be set in the test process, which has imported it long before.
Every index of the run, the built-in ones included, is `<random prefix><name>` in the
engine: the test never touches an index of another deployment on the same node, and it
deletes its own indexes when it is done. It is skipped when no node answers.

The second test here is part of the default run. It sends the same run to the fake
engine, which shows that the prefix reaches the engine module before it is imported and
that the run cleans up after itself.
"""

import json
import os
import re
import subprocess
import sys

import pytest

from trailgrep.demo import workspace

HELPER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "demo_live_run.py")
NAMES = [name for name, _, _, _ in workspace.INDEXES]
BUILT_IN = ["audit", "detections", "usage"]


def _run(tmp_path, engine):
    """Run the helper with a prefix nobody else has. Returns `(prefix, what it printed)`."""
    prefix = "demo-test-%s-" % os.urandom(4).hex()
    assert re.match(r"^[a-z][a-z0-9-]{0,30}-$", prefix)
    env = dict(os.environ, TRAILGREP_ENGINE_INDEX_PREFIX=prefix)
    done = subprocess.run(
        [sys.executable, HELPER, "--engine", engine, "--prefix", prefix,
         "--data-dir", str(tmp_path / "data")],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=900,
        universal_newlines=True)
    lines = [line for line in done.stdout.splitlines() if line.startswith("{")]
    assert done.returncode == 0 and lines, (done.returncode, done.stdout[-2000:],
                                            done.stderr[-4000:])
    return prefix, json.loads(lines[-1])


def _skipped(summary):
    return summary["skipped_records"]["osquery:results"]


def _check(prefix, out):
    assert out["prefix"] == prefix and out["variable"] == "TRAILGREP_ENGINE_INDEX_PREFIX"
    assert out["before"] == []                    # nobody else uses this prefix
    summary = out["summary"]
    assert summary["days"] == 14 and summary["rule_errors"] == {}
    assert summary["alerts"]["by_severity"]["critical"] >= 4
    assert summary["line"].startswith("Demo data loaded: %d events" % summary["events"])
    assert summary["requests"] == {"refused": 3, "queries": 3, "keys_refused": 1,
                                   "sign_ins": 1}
    assert list(summary["skipped_records"]) == ["osquery:results"]
    assert 5 <= _skipped(summary) <= 12
    assert len(summary["watchlist"]) == 3 and out["cases"] == ["resolved", "in_progress"]
    assert sorted(out["loaded"]) == sorted(NAMES + BUILT_IN)
    for index in out["indexes"]:
        assert index["engine_profile"] == index["profile"], index["name"]
        assert index["stored"] == index["events"], index["name"]
    assert out["osquery_events"] == summary["sources"]["osquery:results"]
    # Every day of the two weeks has events, and they arrived soon after they happened.
    assert out["days_with_events"] >= 14 and out["late"] == 0
    # Removing the demo deletes its four indexes and says that the built-in ones stay;
    # the run then deletes those too, because under this prefix they are its own.
    assert out["removed"]["removed"]["indexes"] == len(NAMES)
    assert [entry["what"] for entry in out["removed"]["left"]] == [
        "_detections", "_usage", "_audit"]
    assert out["left_in_engine"] == BUILT_IN and out["after"] == []


@pytest.mark.integration
def test_seed_and_unseed_against_live_quickwit(tmp_path):
    prefix, out = _run(tmp_path, "quickwit")
    if out.get("skipped"):
        assert out["prefix"] == prefix            # even then the prefix was in force
        pytest.skip("%s (%s)" % (out["skipped"], out.get("why")))
    _check(prefix, out)


def test_the_run_has_its_own_prefix_and_cleans_up_on_the_fake_engine(tmp_path):
    prefix, out = _run(tmp_path, "fake")
    assert not out.get("skipped") and not out.get("error")
    _check(prefix, out)
