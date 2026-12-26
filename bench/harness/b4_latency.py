"""B4, query latency: p50, p95 and p99 per query at 1, 10, 50 and 100 in parallel.

    python3 -m bench.harness.b4_latency --data /data/bench

For every query of the suite:

- cold: the first execution in this run, before anything else touched the query. For a
  truly cold start, restart the engine first or pass `--before-cold "<command>"`, which is
  run once before the cold pass (for example a script that restarts the engine and drops
  the operating system's file cache).
- warm: after `--warmup` executions, the query runs `--iterations` times on each of N
  client threads, for every N in `--levels`. Client threads are spread over `--procs`
  processes so that the client's own Python work does not queue behind one interpreter
  lock.

Latency is measured around `trailgrep.query.execute`, so it includes the client's parsing of
the engine response, as a user of the product would see it.
"""

from __future__ import annotations

import multiprocessing
import os
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from bench.suite import scope_query

from . import common, trailgrep_api

Job = Tuple[str, str, int, int, int, int, int, float, float]
META_KEYS = ("exact", "pushdown", "approximate", "partial", "matched", "scanned")


def cell_worker(job: Job) -> Dict[str, Any]:
    """Run one query on several threads of this process and return every latency in milliseconds."""
    engine_url, text, start, end, limit, threads, iterations, start_at, max_seconds = job
    engine = trailgrep_api.make_engine(engine_url)
    query = trailgrep_api.parse_query(text)
    latencies = []  # type: List[float]
    errors = []  # type: List[str]
    stop_at = start_at + max_seconds

    def loop() -> None:
        for _ in range(iterations):
            if time.time() >= stop_at:
                break
            began = time.perf_counter()
            try:
                trailgrep_api.execute(query, engine, start, end, limit=limit)
            except Exception as err:  # a failed request is a result, not a reason to stop
                errors.append("%s: %s" % (type(err).__name__, err))
                continue
            latencies.append((time.perf_counter() - began) * 1000.0)

    delay = start_at - time.time()
    if delay > 0:
        time.sleep(delay)  # every process starts its threads at the same moment
    began = time.time()
    workers = [threading.Thread(target=loop) for _ in range(threads)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()
    return {
        "latencies": latencies,
        "errors": len(errors),
        "first_error": errors[0] if errors else None,
        "began": began,
        "ended": time.time(),
    }


def split_threads(concurrency: int, procs: int) -> List[int]:
    """How many client threads each process runs: `split_threads(10, 4)` is `[3, 3, 2, 2]`."""
    parts = max(1, min(procs, concurrency))
    return [
        concurrency // parts + (1 if number < concurrency % parts else 0) for number in range(parts)
    ]


def run_cell(
    pool: Any,
    procs: int,
    engine_url: str,
    query: Dict[str, Any],
    concurrency: int,
    iterations: int,
    limit: int,
    max_seconds: float,
) -> Dict[str, Any]:
    """Measure one query at one level of parallelism."""
    shares = split_threads(concurrency, procs if pool is not None else 1)
    start_at = time.time() + (0.3 if pool is not None else 0.0)
    jobs = [
        (
            engine_url,
            query["scoped"],
            query["start"],
            query["end"],
            limit,
            threads,
            iterations,
            start_at,
            max_seconds,
        )
        for threads in shares
    ]
    outputs = (
        pool.map(cell_worker, jobs, chunksize=1) if pool is not None else [cell_worker(jobs[0])]
    )
    latencies = [value for output in outputs for value in output["latencies"]]
    elapsed = max(output["ended"] for output in outputs) - min(
        output["began"] for output in outputs
    )
    cell = common.summarize(latencies)
    cell["errors"] = sum(output["errors"] for output in outputs)
    cell["first_error"] = next(
        (output["first_error"] for output in outputs if output["first_error"]), None
    )
    cell["queries_per_second"] = common.rounded(common.rate(len(latencies), elapsed), 2)
    return cell


def first_run(engine: Any, query: Dict[str, Any], limit: int) -> Dict[str, Any]:
    """Execute a query once and return its latency, result size and execution notes."""
    began = time.perf_counter()
    try:
        result = trailgrep_api.execute(
            query["scoped"], engine, query["start"], query["end"], limit=limit
        )
    except Exception as err:
        return {"ms": None, "error": "%s: %s" % (type(err).__name__, err)}
    meta = result["meta"]
    return {
        "ms": round((time.perf_counter() - began) * 1000.0, 3),
        "error": None,
        "result_size": trailgrep_api.result_size(result),
        "returned": "table" if result.get("rows") is not None else "events",
        "meta": dict((key, meta.get(key)) for key in META_KEYS),
    }


def class_summary(queries: List[Dict[str, Any]], levels: List[int]) -> List[Dict[str, Any]]:
    """Per query class and level: the median p50 and p95 and the worst p99 over its queries."""
    rows = []
    for name in sorted(set(query["class"] for query in queries)):
        members = [query for query in queries if query["class"] == name and not query["error"]]
        cold = [query["cold_ms"] for query in members if query["cold_ms"] is not None]
        for level in levels:
            cells = [
                query["levels"][str(level)] for query in members if str(level) in query["levels"]
            ]
            cells = [cell for cell in cells if cell["count"]]
            rows.append(
                {
                    "class": name,
                    "level": level,
                    "queries": len(cells),
                    "cold_ms_median": common.rounded(common.percentile(cold, 0.5), 3),
                    "p50_median": common.rounded(
                        common.percentile([cell["p50"] for cell in cells], 0.5), 3
                    ),
                    "p95_median": common.rounded(
                        common.percentile([cell["p95"] for cell in cells], 0.5), 3
                    ),
                    "p99_worst": max([cell["p99"] for cell in cells]) if cells else None,
                    "errors": sum(cell["errors"] for cell in cells),
                }
            )
    return rows


def run(
    data: str,
    engine_url: str,
    index_prefix: str = "bench",
    levels: Optional[List[int]] = None,
    iterations: int = 5,
    warmup: int = 2,
    procs: int = 4,
    limit: int = 100,
    max_seconds: float = 60.0,
    only: Optional[List[str]] = None,
    before_cold: str = "",
) -> Dict[str, Any]:
    """Measure every suite query and return per-query and per-class latencies."""
    levels = levels or [1, 10, 50, 100]
    engine = trailgrep_api.make_engine(engine_url)
    if before_cold:
        subprocess.run(before_cold, shell=True, check=True)
        if common.wait_until(engine.health, 180.0, 0.5) is None:
            raise SystemExit("the engine did not come back after --before-cold")
    common.require_engine(engine, engine_url)
    queries = common.suite_queries(data, only)
    for query in queries:
        query["scoped"] = scope_query(query["query"], index_prefix + "-*")

    measured = []
    for query in queries:  # the cold pass comes first, for every query, before any warm run
        cold = first_run(engine, query, limit)
        measured.append(
            {
                "id": query["id"],
                "class": query["class"],
                "shape": query["shape"],
                "query": query["query"],
                "cold_ms": cold["ms"],
                "error": cold["error"],
                "result_size": cold.get("result_size"),
                "returned": cold.get("returned"),
                "meta": cold.get("meta"),
                "levels": {},
            }
        )

    pool = multiprocessing.get_context("spawn").Pool(procs) if procs > 1 else None
    try:
        for query, entry in zip(queries, measured):
            if entry["error"]:
                continue
            for _ in range(warmup):
                first_run(engine, query, limit)
            for level in levels:
                entry["levels"][str(level)] = run_cell(
                    pool, procs, engine_url, query, level, iterations, limit, max_seconds
                )
    finally:
        if pool is not None:
            pool.close()
            pool.join()
    return {
        "queries": measured,
        "by_class": class_summary(measured, levels),
        "failed_queries": [entry["id"] for entry in measured if entry["error"]],
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = common.base_parser(__doc__.split("\n")[0])
    parser.add_argument(
        "--levels", default="1,10,50,100", help="parallel clients to test, comma separated"
    )
    parser.add_argument(
        "--iterations", type=int, default=5, help="executions per client thread at each level"
    )
    parser.add_argument(
        "--warmup", type=int, default=2, help="unmeasured executions before the warm runs"
    )
    parser.add_argument(
        "--procs",
        type=int,
        default=min(4, os.cpu_count() or 1),
        help="client processes the threads are spread over",
    )
    parser.add_argument("--limit", type=int, default=100, help="events an event query returns")
    parser.add_argument(
        "--max-seconds", type=float, default=60.0, help="time cap for one query at one level"
    )
    parser.add_argument("--query", action="append", help="run only this query id (repeatable)")
    parser.add_argument(
        "--before-cold", default="", help="shell command to run once before the cold pass"
    )
    args = parser.parse_args(argv)
    levels = [int(part) for part in args.levels.split(",") if part.strip()]
    started = common.now_iso()
    results = run(
        args.data,
        args.engine_url,
        args.index_prefix,
        levels,
        args.iterations,
        args.warmup,
        args.procs,
        args.limit,
        args.max_seconds,
        args.query,
        args.before_cold,
    )
    params = {
        "levels": levels,
        "iterations": args.iterations,
        "warmup": args.warmup,
        "procs": args.procs,
        "limit": args.limit,
        "max_seconds": args.max_seconds,
        "index_prefix": args.index_prefix,
        "cold_prepared": bool(args.before_cold),
    }
    path = common.write_result(
        "b4_latency", params, results, started, common.dataset_info(args.data), args.out, args.label
    )
    common.finish(
        path, {"by_class": results["by_class"], "failed_queries": results["failed_queries"]}
    )
    return 1 if results["failed_queries"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
