"""Command line for the generator: `python3 -m bench.gen --out DIR --gb 1 --days 7 --seed 1`."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional

from .run import DEFAULT_END, Options, generate


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m bench.gen",
        description="Generate synthetic CloudTrail, Okta and GitHub logs with labelled attacks.",
    )
    parser.add_argument(
        "--out", required=True, help="output folder (must be empty unless --overwrite)"
    )
    parser.add_argument(
        "--gb", type=float, default=1.0, help="uncompressed size target in GB (10^9 bytes)"
    )
    parser.add_argument("--days", type=float, default=7.0, help="length of the time range in days")
    parser.add_argument(
        "--end", default=DEFAULT_END, help="end of the time range, UTC (default %(default)s)"
    )
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument(
        "--workers",
        type=int,
        default=os.cpu_count() or 1,
        help="processes; does not change the output",
    )
    parser.add_argument(
        "--cloudtrail-share", type=float, default=0.7, help="share of bytes that is CloudTrail"
    )
    parser.add_argument("--okta-share", type=float, default=0.2, help="share of bytes that is Okta")
    parser.add_argument(
        "--github-share", type=float, default=0.1, help="share of bytes that is GitHub"
    )
    parser.add_argument("--employees", type=int, default=400, help="size of the fictional company")
    parser.add_argument(
        "--min-file-kb",
        type=int,
        default=256,
        help="deliveries are spaced out until files average this uncompressed size",
    )
    parser.add_argument("--gzip-level", type=int, default=6)
    parser.add_argument(
        "--scenario-instances", type=int, default=1, help="how often each attack scenario occurs"
    )
    parser.add_argument("--no-scenarios", action="store_true", help="write only ordinary traffic")
    parser.add_argument(
        "--overwrite", action="store_true", help="replace an earlier generated dataset in --out"
    )
    parser.add_argument("--quiet", action="store_true", help="no progress on stderr")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    options = Options(
        out=os.path.abspath(args.out),
        gb=args.gb,
        days=args.days,
        end=args.end,
        seed=args.seed,
        workers=args.workers,
        cloudtrail_share=args.cloudtrail_share,
        okta_share=args.okta_share,
        github_share=args.github_share,
        employees=args.employees,
        min_file_kb=args.min_file_kb,
        gzip_level=args.gzip_level,
        scenario_instances=0 if args.no_scenarios else args.scenario_instances,
    )

    def progress(done: int, total: int) -> None:
        if done == total or done % max(1, total // 50) == 0:
            sys.stderr.write("\r%d/%d files" % (done, total))
            sys.stderr.flush()

    try:
        summary = generate(
            options, overwrite=args.overwrite, progress=None if args.quiet else progress
        )
    except ValueError as err:
        sys.stderr.write("error: %s\n" % err)
        return 2
    if not args.quiet:
        sys.stderr.write("\n")
    print(json.dumps(summary, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
