"""B0, correctness: the engine's count for every query against a brute-force count.

    python3 -m bench.harness.b0_correctness --data /data/bench --workers 8

The brute-force side reads every raw file through `trailgrep.ingest.process_object`, which
gives the events exactly as they were indexed, and counts those inside the query's time
range that the query package's row matcher (`compile_predicate`) accepts. The engine side
runs `<filter> | count` through `trailgrep.query.execute`. The two numbers must be equal.

For event queries the first page is checked as well: it must hold `min(limit, count)`
events, and each of them must satisfy the row matcher and lie inside the time range.

Run it after B1 has ingested the same folder. `--brute-only` skips the engine and only
prints the brute-force counts, which shows whether every query hits data.
"""

from __future__ import annotations

import multiprocessing
import time
from typing import Any, Dict, List, Optional, Tuple

from bench.suite import count_query, scope_query, split_query

from . import common, trailgrep_api

Spec = Tuple[str, str, int, int]  # query id, filter text, start, end
MAX_SCAN = 1000000000

_STATE = {}  # type: Dict[str, Any]


def start_worker(data: str, index_prefix: str, specs: List[Spec]) -> None:
    """Prepare a process for `scan_object`: open the store, compile the rules and the matchers."""
    checks = []
    for _query_id, filter_text, start, end in specs:
        low, high = trailgrep_api.time_bounds(start, end)
        checks.append((low, high, trailgrep_api.row_matcher(filter_text)))
    _STATE["store"] = trailgrep_api.local_store(data)
    _STATE["plans"] = [
        trailgrep_api.compile_rule(rule) for rule in trailgrep_api.index_rules(index_prefix)
    ]
    _STATE["checks"] = checks


def scan_object(task: Tuple[int, Any]) -> Tuple[int, List[int]]:
    """Count, for every query, the matching events of one raw file. Returns `(events read, counts)`."""
    rule_number, info = task
    checks = _STATE["checks"]
    counts = [0] * len(checks)
    events = 0
    for event in trailgrep_api.finished_events(_STATE["store"], _STATE["plans"][rule_number], info):
        events += 1
        when = event["_time"]
        for position, (low, high, matches) in enumerate(checks):
            if low <= when < high and matches(event):
                counts[position] += 1
    return events, counts


def usable_specs(queries: List[Dict[str, Any]]) -> Tuple[List[Spec], Dict[str, str]]:
    """The matcher inputs for every query whose filter compiles, and the error of each that does not."""
    specs, errors = [], {}
    for query in queries:
        filter_text = split_query(query["query"])[0]
        try:
            trailgrep_api.row_matcher(filter_text)
        except Exception as err:
            errors[query["id"]] = "row matcher: %s: %s" % (type(err).__name__, err)
            continue
        specs.append((query["id"], filter_text, query["start"], query["end"]))
    return specs, errors


def brute_force(
    data: str, index_prefix: str, specs: List[Spec], workers: int = 1
) -> Dict[str, Any]:
    """Count the matches of every query by reading all raw files. Returns counts by query id."""
    store = trailgrep_api.local_store(data)
    tasks = [
        (number, info)
        for number, rule in enumerate(trailgrep_api.index_rules(index_prefix))
        for info in trailgrep_api.rule_objects(store, rule)
    ]
    began = time.monotonic()
    totals = [0] * len(specs)
    events = 0
    setup = (data, index_prefix, specs)
    if workers <= 1 or len(tasks) < 2:
        start_worker(*setup)
        outputs = map(scan_object, tasks)
        for read, counts in outputs:
            events += read
            totals = [a + b for a, b in zip(totals, counts)]
    else:
        with multiprocessing.get_context("spawn").Pool(
            min(workers, len(tasks)), start_worker, setup
        ) as pool:
            for read, counts in pool.imap_unordered(scan_object, tasks, chunksize=4):
                events += read
                totals = [a + b for a, b in zip(totals, counts)]
    return {
        "counts": dict((spec[0], total) for spec, total in zip(specs, totals)),
        "events": events,
        "files": len(tasks),
        "seconds": round(time.monotonic() - began, 2),
    }


def engine_count(engine: Any, query: Dict[str, Any], index_prefix: str) -> Dict[str, Any]:
    """The number of events the engine path counts for a query's filter."""
    text = scope_query(count_query(query["query"]), index_prefix + "-*")
    result = trailgrep_api.execute(
        text, engine, query["start"], query["end"], limit=1, max_scan=MAX_SCAN
    )
    rows = result.get("rows") or []
    count = int(rows[0][0]) if rows and rows[0] else 0
    meta = result["meta"]
    return {
        "count": count,
        "meta": dict(
            (key, meta.get(key)) for key in ("exact", "pushdown", "approximate", "partial")
        ),
    }


def check_page(
    engine: Any, query: Dict[str, Any], index_prefix: str, expected: int, limit: int
) -> Dict[str, Any]:
    """Check the first page of an event query: its size, and that every event really matches."""
    result = trailgrep_api.execute(
        scope_query(query["query"], index_prefix + "-*"),
        engine,
        query["start"],
        query["end"],
        limit=limit,
    )
    events = result.get("events")
    if events is None:
        return {"checked": False, "ok": None, "note": "the query returned a table"}
    matches = trailgrep_api.row_matcher(split_query(query["query"])[0])
    low, high = trailgrep_api.time_bounds(query["start"], query["end"])
    wrong = sum(
        1 for event in events if not (low <= str(event.get("_time", "")) < high and matches(event))
    )
    size_ok = len(events) == min(limit, expected)
    return {"checked": True, "ok": size_ok and not wrong, "returned": len(events), "wrong": wrong}


def run(
    data: str,
    engine_url: str = common.DEFAULT_ENGINE_URL,
    index_prefix: str = "bench",
    workers: int = 1,
    only: Optional[List[str]] = None,
    brute_only: bool = False,
    limit: int = 100,
) -> Dict[str, Any]:
    """Compare engine and brute-force counts for every suite query."""
    queries = common.suite_queries(data, only)
    specs, errors = usable_specs(queries)
    brute = brute_force(data, index_prefix, specs, workers)
    engine = None
    if not brute_only:
        engine = trailgrep_api.make_engine(engine_url)
        common.require_engine(engine, engine_url)
    rows = []
    for query in queries:
        row = {
            "id": query["id"],
            "class": query["class"],
            "shape": query["shape"],
            "query": query["query"],
            "expected": brute["counts"].get(query["id"]),
            "engine": None,
            "match": None,
            "meta": None,
            "page": None,
            "error": errors.get(query["id"]),
        }
        if engine is not None and row["error"] is None:
            try:
                counted = engine_count(engine, query, index_prefix)
                row["engine"], row["meta"] = counted["count"], counted["meta"]
                row["match"] = counted["count"] == row["expected"]
                if query["shape"] == "events":
                    row["page"] = check_page(engine, query, index_prefix, row["expected"], limit)
            except Exception as err:
                row["error"] = "engine: %s: %s" % (type(err).__name__, err)
        rows.append(row)
    compared = [row for row in rows if row["match"] is not None]
    summary = {
        "queries": len(rows),
        "compared": len(compared),
        "matching": sum(1 for row in compared if row["match"]),
        "mismatching": [row["id"] for row in compared if not row["match"]],
        "bad_pages": [row["id"] for row in rows if row["page"] and row["page"]["ok"] is False],
        "errors": [row["id"] for row in rows if row["error"]],
        "without_matches": [row["id"] for row in rows if row["expected"] == 0],
        "events_scanned": brute["events"],
        "files_scanned": brute["files"],
        "brute_force_seconds": brute["seconds"],
    }
    return {"summary": summary, "queries": rows}


def main(argv: Optional[List[str]] = None) -> int:
    parser = common.base_parser(__doc__.split("\n")[0])
    parser.add_argument("--workers", type=int, default=1, help="processes for the brute-force pass")
    parser.add_argument("--query", action="append", help="check only this query id (repeatable)")
    parser.add_argument(
        "--limit", type=int, default=100, help="page size checked for event queries"
    )
    parser.add_argument("--brute-only", action="store_true", help="do not contact the engine")
    args = parser.parse_args(argv)
    started = common.now_iso()
    results = run(
        args.data,
        args.engine_url,
        args.index_prefix,
        args.workers,
        args.query,
        args.brute_only,
        args.limit,
    )
    params = {
        "workers": args.workers,
        "index_prefix": args.index_prefix,
        "brute_only": args.brute_only,
        "limit": args.limit,
    }
    path = common.write_result(
        "b0_correctness",
        params,
        results,
        started,
        common.dataset_info(args.data),
        args.out,
        args.label,
    )
    common.finish(path, results["summary"])
    summary = results["summary"]
    return 1 if summary["mismatching"] or summary["bad_pages"] or summary["errors"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
