"""`python3 -m trailgrep ...` is the `trailgrep` command."""

import sys

from trailgrep.cli.main import main

if __name__ == "__main__":
    sys.exit(main())
