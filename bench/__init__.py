"""Benchmark data, query suite and harness for Trailgrep.

Run the modules from the repository root, for example:

    /usr/bin/python3 -m bench.gen --out /tmp/trailgrep-data --gb 1 --days 7 --seed 1
    /usr/bin/python3 -m bench.harness.b1_ingest --data /tmp/trailgrep-data --index bench
    /usr/bin/python3 -m bench.report

Importing this package puts `src/` on the import path, so the harness can use `trailgrep`
without installing it.
"""

from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")
if os.path.isdir(SRC) and SRC not in sys.path:
    sys.path.insert(0, SRC)
