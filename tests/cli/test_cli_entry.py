"""`trailgrep.cli.entry.program`: what the system starts. SIGTERM is what Ctrl-C is from
the first moment of the process, also when the command is the first process of a
container, which gets no signal it has not asked for."""

import os
import signal
import subprocess
import sys
import threading
import time

import pytest
from cli_testlib import REPO

from trailgrep.cli import entry

pytestmark = pytest.mark.skipif(
    not hasattr(signal, "SIGTERM") or sys.platform.startswith("win"), reason="no SIGTERM here")


def told_to_stop():
    """SIGTERM to this process, then wait for what it does, as a command that runs."""
    os.kill(os.getpid(), signal.SIGTERM)
    until = time.monotonic() + 10
    while time.monotonic() < until:
        time.sleep(0.01)
    raise AssertionError("SIGTERM did nothing")


def test_sigterm_is_what_ctrl_c_is_and_the_status_says_which_it_was():
    before = signal.getsignal(signal.SIGTERM)
    seen = []

    def interrupted(argv):
        seen.append(signal.getsignal(signal.SIGTERM) is not before)
        try:
            told_to_stop()
        except KeyboardInterrupt:
            return entry.INTERRUPTED            # what `main` returns for Ctrl-C

    assert entry.program([], main=interrupted) == entry.TERMINATED == 143
    assert seen == [True], "the command ran with the handler set"
    assert signal.getsignal(signal.SIGTERM) is before, "and it is ours only while it runs"

    def ctrl_c(argv):
        raise KeyboardInterrupt()

    assert entry.program([], main=ctrl_c) == entry.INTERRUPTED == 130


def test_a_command_that_stops_cleanly_returns_what_it_returns_on_ctrl_c():
    def clean(argv):
        try:
            told_to_stop()
        except KeyboardInterrupt:
            return None                         # it finished what it was doing

    def failed(argv):
        try:
            told_to_stop()
        except KeyboardInterrupt:
            return 1

    assert entry.program([], main=clean) == 0
    assert entry.program([], main=failed) == 1
    assert entry.program(["x"], main=lambda argv: 3 if argv == ["x"] else 0) == 3


def test_a_second_sigterm_does_not_cut_the_stop_short():
    done = []

    def stops_slowly(argv):
        try:
            told_to_stop()
        except KeyboardInterrupt:
            os.kill(os.getpid(), signal.SIGTERM)    # the system asks again
            time.sleep(0.05)
            done.append("stopped")
            return entry.INTERRUPTED

    assert entry.program([], main=stops_slowly) == entry.TERMINATED
    assert done == ["stopped"]


def test_off_the_main_thread_nothing_is_set_and_the_command_runs():
    before = signal.getsignal(signal.SIGTERM)
    seen = []

    def run():
        seen.append(entry.program([], main=lambda argv: (
            signal.getsignal(signal.SIGTERM) is before) and 0))

    thread = threading.Thread(target=run)
    thread.start()
    thread.join(10)
    assert seen == [0]


def test_what_the_system_starts_is_the_entry():
    with open(os.path.join(REPO, "pyproject.toml")) as stream:
        assert 'trailgrep = "trailgrep.cli.entry:program"' in stream.read()
    with open(os.path.join(REPO, "src", "trailgrep", "__main__.py")) as stream:
        text = stream.read()
    assert "from trailgrep.cli.entry import program" in text and "program()" in text
    # Nothing of the command line is imported before the handler is set: the imports
    # are the time during which a signal would be lost.
    with open(entry.__file__) as stream:
        head = stream.read().split("def program", 1)[0]
    assert "from .main" not in head and "import trailgrep" not in head


def _process(code, tmp_path):
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": os.path.join(REPO, "src"),
           "PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.Popen([sys.executable, "-c", code], env=env, cwd=str(tmp_path),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def test_a_real_process_leaves_by_itself_with_143(tmp_path):
    """A process that the signal kills has status -15. One that leaves by itself has
    143: that is what still works for the first process of a container."""
    code = ("import sys, time\n"
            "from trailgrep.cli.entry import program\n"
            "def main(argv):\n"
            "    print('ready', flush=True)\n"
            "    time.sleep(60)\n"
            "sys.exit(program([], main=main))\n")
    process = _process(code, tmp_path)
    try:
        assert process.stdout.readline().strip() == b"ready"
        began = time.monotonic()
        process.send_signal(signal.SIGTERM)
        assert process.wait(20) == 143
        assert time.monotonic() - began < 10
    finally:
        process.kill()
        process.communicate()


def test_a_real_command_told_to_stop_while_it_starts_leaves_with_143(tmp_path):
    """The plugins of a deployment are loaded before a command runs: one that takes
    its time stands for a start that is slow. The signal arrives during it."""
    (tmp_path / "slow_plugin.py").write_text(
        "import sys, time\nsys.stderr.write('loading\\n')\nsys.stderr.flush()\n"
        "time.sleep(60)\n")
    env = {"PATH": os.environ.get("PATH", ""),
           "PYTHONPATH": os.pathsep.join([os.path.join(REPO, "src"), str(tmp_path)]),
           "PYTHONDONTWRITEBYTECODE": "1", "TRAILGREP_PLUGINS": "slow_plugin",
           "TRAILGREP_SECRET_KEY": "test-only-secret-key-0123456789abcdef"}
    process = subprocess.Popen([sys.executable, "-m", "trailgrep", "index", "list",
                                "--data-dir", str(tmp_path / "data")], env=env,
                               cwd=str(tmp_path), stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE)
    try:
        assert process.stderr.readline().strip() == b"loading"
        process.send_signal(signal.SIGTERM)
        assert process.wait(20) == 143
        assert b"interrupted" in process.stderr.read()
    finally:
        process.kill()
        process.communicate()
