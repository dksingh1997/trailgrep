"""`python3 -m trailgrep.server serve` starts the API server."""

import sys

from .main import main

if __name__ == "__main__":
    sys.exit(main())
