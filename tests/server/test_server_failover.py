"""A waiting CLI peer opens the store only when the active process is gone."""

import os
from pathlib import Path
import subprocess
import sys

import pytest


@pytest.mark.skipif(os.name != "posix", reason="POSIX local advisory locks")
def test_handover_on_kill(tmp_path):
    import trailgrep

    # Separate PIDs are required for POSIX record locks. No listening socket.
    code = """
import sys
from trailgrep.server.main import main
def enter(config, env):
    print('active', flush=True)
    input()
    raise RuntimeError('test stop')
main(['serve', '--failover', '--data-dir', sys.argv[1]], env={}, app_factory=enter)
"""
    env = dict(os.environ, PYTHONPATH=str(Path(trailgrep.__file__).resolve().parents[1]))

    def start():
        return subprocess.Popen([sys.executable, "-u", "-c", code, str(tmp_path)],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                text=True, env=env)

    def line(peer):
        # Not select(): it refuses a descriptor numbered 1024 or more, and late in a
        # long run of the suite the pipe of a new process gets such a number.
        import selectors
        with selectors.DefaultSelector() as ready:
            ready.register(peer.stdout, selectors.EVENT_READ)
            assert ready.select(10)
        return peer.stdout.readline().strip()

    with start() as first:
        try:
            assert line(first) == "active"
            with start() as second:
                try:
                    assert "Waiting for the active" in line(second)
                    assert first.poll() is None and second.poll() is None
                    first.kill()
                    first.wait(timeout=5)
                    assert line(second) == "active"
                finally:
                    second.kill()
        finally:
            first.kill()
