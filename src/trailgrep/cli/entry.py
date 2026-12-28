"""What the system starts: `trailgrep ...` and `python3 -m trailgrep ...`.

`program` runs `trailgrep.cli.main:main`. Before anything else is imported it makes
SIGTERM what Ctrl-C is, which is what `docker stop`, a pod that is deleted and
`systemctl stop` send.

A command that serves sets its own way of stopping once it runs
(`trailgrep.server.httpd.stop_on_terminate`). Until then, and in every command that
does not, the signal had its default. That ends a process on the spot; and in a
container, where the command is the first process and gets no signal it has not asked
for, it did nothing at all: a node that was told to stop while it started ran on, took
work, and was killed when its time to stop was over.

    0 to 3   what the command returned (`trailgrep.cli.main`)
    130      Ctrl-C
    143      SIGTERM, before the command had a way of its own to stop
"""

import signal
import sys
import threading
from typing import Any, Callable, List, Optional

__all__ = ["program", "INTERRUPTED", "TERMINATED"]

#: The exit status after Ctrl-C: what `trailgrep.cli.main.main` returns for it.
INTERRUPTED = 130
#: The exit status after SIGTERM: 128 and the number of the signal.
TERMINATED = 128 + int(getattr(signal, "SIGTERM", 15))


class _Told(object):
    """SIGTERM as Ctrl-C, once: a second one while the command stops changes nothing."""

    def __init__(self) -> None:
        self.told = False

    def __call__(self, signum: Any = None, frame: Any = None) -> None:
        if not self.told:
            self.told = True
            raise KeyboardInterrupt()


def program(argv: Optional[List[str]] = None,
            main: Optional[Callable[[Optional[List[str]]], Any]] = None) -> int:
    """Run the command line and return its exit status. `main` is for tests: what is
    run in place of `trailgrep.cli.main.main`."""
    told = _Told()
    previous: Any = None
    installed = False
    if threading.current_thread() is threading.main_thread() and hasattr(signal, "SIGTERM"):
        try:
            previous = signal.signal(signal.SIGTERM, told)
            installed = True
        except (ValueError, OSError):       # not allowed here: SIGTERM stays as it was
            pass
    try:
        try:
            if main is None:
                from .main import main      # the first import of the command line
            code = main(argv)
        except KeyboardInterrupt:           # while the command line was being imported
            code = INTERRUPTED
        code = 0 if code is None else int(code)
        return TERMINATED if told.told and code == INTERRUPTED else code
    finally:
        if installed:
            try:
                signal.signal(signal.SIGTERM,
                              previous if previous is not None else signal.SIG_DFL)
            except (ValueError, OSError):
                pass


if __name__ == "__main__":
    sys.exit(program())
