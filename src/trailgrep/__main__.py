"""`python3 -m trailgrep ...` is the `trailgrep` command."""

import sys

from trailgrep.cli.entry import program

if __name__ == "__main__":
    sys.exit(program())
