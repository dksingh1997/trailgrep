"""`python3 -m trailgrep.demo --out <dir>`: write the demo's raw log files and nothing else.

The folder gets one subfolder per source, laid out the way each source delivers its
files, so it can be copied into a bucket and connected like the real thing.
"""

from __future__ import annotations

import argparse
import sys
import time
from typing import List, Optional

from . import generate


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m trailgrep.demo",
        description="Write two weeks of sample security logs for a fictional company.")
    parser.add_argument("--out", required=True, help="folder to write the log files to")
    parser.add_argument("--days", type=float, default=14, help="days to cover (default 14)")
    parser.add_argument("--events", type=int, default=200000,
                        help="about how many events to write (default 200000)")
    parser.add_argument("--seed", type=int, default=1,
                        help="the same seed and --now give the same files (default 1)")
    parser.add_argument("--now", type=float, default=None,
                        help="end of the period as epoch seconds (default: the current time)")
    args = parser.parse_args(argv)
    if args.days < 1:
        parser.error("--days must be at least 1")
    started = time.monotonic()
    made = generate(args.out, days=args.days, events=args.events, now=args.now, seed=args.seed)
    size = sum(entry["bytes"] for entry in made["files"])
    print("Wrote %d events in %d files (%.1f MB compressed) to %s in %.1f seconds."
          % (made["events"], len(made["files"]), size / 1e6, args.out,
             time.monotonic() - started))
    print("Period: %s to %s." % (made["start"], made["end"]))
    for source in sorted(made["sources"]):
        print("  %-18s %8d events  under %s" % (source, made["sources"][source],
                                                made["prefixes"][source]))
    for source in sorted(made.get("malformed") or {}):
        print("On purpose, %d lines of %s are not valid records. A reader skips them."
              % (made["malformed"][source], source))
    print("Attack stories in the data:")
    for story in made["stories"]:
        print("  %s  %s" % (story["start"], story["title"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
