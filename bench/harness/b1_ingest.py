"""B1, ingest speed: time the ingestion of a generated folder through `trailgrep.ingest`.

    python3 -m bench.harness.b1_ingest --data /data/bench --workers 8 --recreate

Each source type is ingested with `IngestRunner.backfill` into its own index. Reported
per source and overall: GB per hour and CPU-seconds per GB, both over the uncompressed
bytes ingest read. CPU time covers this process and its worker processes; pass
`--engine-pid` to also record the CPU time the engine process used.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

from . import common, trailgrep_api


def speed(raw_bytes: float, seconds: float, cpu: float, events: float) -> Dict[str, Any]:
    """Throughput figures for `raw_bytes` uncompressed bytes ingested in `seconds`."""
    gigabytes = raw_bytes / float(common.GB)
    return {
        "gb_per_hour": common.rounded(common.rate(gigabytes * 3600.0, seconds), 3),
        "mb_per_second": common.rounded(common.rate(raw_bytes / 1e6, seconds), 2),
        "events_per_second": common.rounded(common.rate(events, seconds), 1),
        "cpu_seconds": round(cpu, 2),
        "cpu_seconds_per_gb": common.rounded(common.rate(cpu, gigabytes), 2),
    }


def prepare_indexes(
    engine: Any, names: List[str], recreate: bool, append: bool, commit_timeout: int,
    profile: Optional[str] = None,
) -> None:
    """Create the benchmark indexes; refuse to add to ones that already hold events."""
    for name in names:
        if recreate:
            engine.delete_index(name)
        elif engine.index_exists(name) and not append:
            held = trailgrep_api.describe_index(engine, name)["events"]
            if held:
                raise SystemExit(
                    "index %s already holds %d events; pass --recreate to start again "
                    "or --append to add to it" % (name, held)
                )
        options: Dict[str, Any] = {"commit_timeout_secs": commit_timeout, "exist_ok": True}
        if profile:
            options["profile"] = profile
        engine.create_index(name, **options)


def run(
    data: str,
    engine_url: str,
    index_prefix: str = "bench",
    workers: int = 1,
    recreate: bool = False,
    append: bool = False,
    commit_timeout: int = 10,
    engine_pid: Optional[int] = None,
    searchable_timeout: float = 600.0,
    profile: Optional[str] = None,
) -> Dict[str, Any]:
    """Ingest the dataset and return the measurements."""
    engine = trailgrep_api.make_engine(engine_url)
    common.require_engine(engine, engine_url)
    store = trailgrep_api.local_store(data)
    rules = trailgrep_api.index_rules(index_prefix)
    prepare_indexes(engine, [rule.index for rule in rules], recreate, append, commit_timeout,
                    profile)
    runner = trailgrep_api.ingest_runner(store, engine, rules)

    before_docs = dict(
        (rule.index, trailgrep_api.describe_index(engine, rule.index)["events"]) for rule in rules
    )
    engine_cpu_before = common.process_cpu_seconds(engine_pid)
    wall_before, cpu_before = time.monotonic(), common.cpu_seconds()
    sources = []
    for rule in rules:
        wall, cpu = time.monotonic(), common.cpu_seconds()
        totals = trailgrep_api.backfill(runner, rule, workers)
        seconds = time.monotonic() - wall
        entry = {"source_type": rule.source_type, "index": rule.index, "seconds": round(seconds, 3)}
        entry.update(dict((key, value) for key, value in totals.items() if key != "seconds"))
        entry.update(
            speed(totals["raw_bytes"], seconds, common.cpu_seconds() - cpu, totals["events"])
        )
        sources.append(entry)
    seconds = time.monotonic() - wall_before
    cpu = common.cpu_seconds() - cpu_before

    def searchable() -> bool:
        return all(
            trailgrep_api.describe_index(engine, item["index"])["events"] - before_docs[item["index"]]
            >= item["events"] - item["rejected"]
            for item in sources
        )

    waited = common.wait_until(searchable, searchable_timeout, poll=0.5)
    engine_cpu_after = common.process_cpu_seconds(engine_pid)
    raw_bytes = sum(item["raw_bytes"] for item in sources)
    events = sum(item["events"] for item in sources)
    total = {
        "seconds": round(seconds, 3),
        "raw_bytes": raw_bytes,
        "events": events,
        "objects": sum(item["objects"] for item in sources),
        "failed": sum(item["failed"] for item in sources),
        "bad_records": sum(item["bad_records"] for item in sources),
        "rejected": sum(item["rejected"] for item in sources),
        "errors": [item["error"] for item in sources if item["error"]],
        "seconds_until_searchable": common.rounded(waited, 2),
        "searchable_timed_out": waited is None,
    }
    total.update(speed(raw_bytes, seconds, cpu, events))
    if engine_cpu_before is not None and engine_cpu_after is not None:
        used = engine_cpu_after - engine_cpu_before
        total["engine_cpu_seconds"] = round(used, 2)
        total["engine_cpu_seconds_per_gb"] = common.rounded(
            common.rate(used, raw_bytes / float(common.GB)), 2
        )
    return {"total": total, "sources": sources}


def main(argv: Optional[List[str]] = None) -> int:
    parser = common.base_parser(__doc__.split("\n")[0])
    parser.add_argument("--workers", type=int, default=1, help="ingest worker processes")
    parser.add_argument(
        "--recreate", action="store_true", help="delete the benchmark indexes first"
    )
    parser.add_argument(
        "--append", action="store_true", help="ingest even if the indexes hold events"
    )
    parser.add_argument(
        "--commit-timeout", type=int, default=10, help="index commit timeout in seconds"
    )
    parser.add_argument(
        "--engine-pid", type=int, default=None, help="engine process id, to record its CPU time"
    )
    parser.add_argument(
        "--searchable-timeout",
        type=float,
        default=600.0,
        help="seconds to wait for every event to become searchable",
    )
    parser.add_argument(
        "--profile",
        choices=("full", "lean", "compact", "slim"),
        default=None,
        help="index profile of the benchmark indexes (default: the engine's default, full)",
    )
    args = parser.parse_args(argv)
    started = common.now_iso()
    results = run(
        args.data,
        args.engine_url,
        args.index_prefix,
        args.workers,
        args.recreate,
        args.append,
        args.commit_timeout,
        args.engine_pid,
        args.searchable_timeout,
        args.profile,
    )
    params = {
        "profile": args.profile or "full",
        "workers": args.workers,
        "commit_timeout": args.commit_timeout,
        "index_prefix": args.index_prefix,
        "recreate": args.recreate,
        "engine_cpu_measured": args.engine_pid is not None,
    }
    path = common.write_result(
        "b1_ingest", params, results, started, common.dataset_info(args.data), args.out, args.label
    )
    common.finish(path, results["total"])
    return 1 if results["total"]["errors"] or results["total"]["failed"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
