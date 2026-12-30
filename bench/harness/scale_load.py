"""Time exact query plans against a scale_data index, locally or via signed readers.

One fresh planner per phase, shared by the requested number of concurrent clients.
Only aggregate counters and a bounded histogram survive a request. No source rows,
exception bodies, endpoints or credentials are included in evidence.
"""

from __future__ import annotations

import collections
import math
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait
from typing import Any, Callable, Optional

from trailgrep import searchguard
from trailgrep.engine import open_engine
from trailgrep.query import execute, parse


# The grouped request forces a scan even when bare totals can use metadata alone.
_QUERIES = (
    ("groups", "| stats count() as n by lab_group"),
    ("count", "| stats count() as n"),
    ("filtered", "lab_group=g00 | stats count() as n"),
)


def _check(answer: Any, kind: str, expected: int, mixed: bool, seen: dict) -> tuple:
    """Check an exact result. During ingest files may commit in any order."""
    meta = answer.meta
    if (meta.get("partial") is not False or meta.get("exact") is not True
            or meta.get("approximate") is not False or meta.get("more") is not False
            or meta.get("unacknowledged")):
        return "partial", None
    rows = answer.records()
    if (type(meta.get("matched")) is not int
            or any(type(row.get("n")) is not int or row["n"] < 0 for row in rows)):
        return "wrong", None

    count = sum(row["n"] for row in rows)
    if meta["matched"] != count:
        return "wrong", None
    group_max = {f"g{i:02d}": (expected + 15 - i) // 16 for i in range(16)}
    bounds = dict(group_max, total=expected)
    if kind == "groups":
        by_group = {row.get("lab_group"): row["n"] for row in rows}
        if (len(by_group) != len(rows) or not by_group.keys() <= group_max.keys()
                or not all(by_group.values())):
            return "wrong", None
        observed = {k: by_group.get(k, 0) for k in group_max}
        observed["total"] = count
    else:
        if len(rows) != 1:
            return "wrong", None
        observed = {"g00" if kind == "filtered" else "total": count}
    # A single client issues queries serially, so two reads cannot overtake one
    # another. Sharing the high-water marks across clients would be incorrect.
    for key, actual in observed.items():
        lower = seen.get(key, 0) if mixed else bounds[key]
        if not lower <= actual <= bounds[key]:
            return "wrong", None
    seen.update(observed)
    return "successes", observed.get("total")


class _Stats:
    def __init__(self, clients: int):
        self.lock = threading.Lock()
        self.clients = clients
        self.active = set()
        self.outcomes = dict(successes=0, errors=0, partial=0, wrong=0)
        self.queries = collections.Counter()
        self.latencies = collections.Counter()
        self.latest_success = None
        # A 5-second scrape can miss a short restart. Keep a bounded history
        # of actual successful completion times, at most one per 250 ms.
        self.completions = collections.deque(maxlen=32)
        self.max_seen = 0
        self.remote_chunks = 0

    def observe(self, client, kind, outcome, count, elapsed_ms):
        with self.lock:
            self.outcomes[outcome] += 1
            self.queries[kind] += 1
            if outcome == "successes":
                self.active.add(client)
                self.latest_success = time.time()
                if not self.completions or self.latest_success - self.completions[-1] >= .25:
                    self.completions.append(self.latest_success)
                self.max_seen = max(self.max_seen, count or 0)
                # Nearest-rank percentiles on logarithmic buckets. Upper edges
                # overestimate by at most 1% (1 microsecond minimum resolution).
                self.latencies[math.ceil(math.log(max(.001, elapsed_ms), 1.01))] += 1

    def snapshot(self, phase, elapsed, fan):
        with self.lock:
            counts = dict(self.outcomes)
            successful = counts["successes"]
            ordered = sorted(self.latencies.items())

            def percentile(p):
                rank = (successful * p + 99) // 100
                for exponent, n in ordered:
                    rank -= n
                    if rank <= 0:
                        return round(1.01 ** exponent, 6)
                return None

            remote = dict(fan.counts) if fan is not None else {}
            requests = sum(counts.values())
            passed = (successful == requests and self.max_seen > 0 and len(self.active) == self.clients
                      and (fan is None or self.remote_chunks > 0))
            return dict(phase=phase, clients=self.clients, seconds=elapsed,
                        active_clients=len(self.active), requests=requests, **counts,
                        latest_success=self.latest_success, max_seen=self.max_seen,
                        completions=list(self.completions),
                        qps=successful / elapsed if elapsed else 0.0,
                        p50_ms=percentile(50), p95_ms=percentile(95), p99_ms=percentile(99),
                        queries=dict(self.queries), passed=passed,
                        remote_requests=remote.get("requests", 0),
                        remote_failures=remote.get("failed", 0),
                        local_chunks=remote.get("local_chunks", 0),
                        remote_chunks=self.remote_chunks)


def run_phase(engine_url: str, index: str, *, nodes: str = "", phase: str = "warm",
              clients: int = 1, seconds: Optional[float] = 30, expected: int,
              stop: Optional[threading.Event] = None,
              on_sample: Optional[Callable[[dict], None]] = None,
              sample_seconds: float = 5, query_timeout: float = 120) -> dict:
    """Return cumulative metrics. The callback also receives the final sample.

    Cold is one group-by on a new planner. Callers needing a cold reader cache
    must start fresh readers. Warm runs a closed loop. Mixed permits a growing
    index up to expected rows. Setting seconds=None runs until stop is set.
    In-flight requests drain under their normal query budget on stop.
    """
    if phase not in ("cold", "warm", "mixed"):
        raise ValueError("Unknown load phase")
    if type(expected) is not int or expected < 1:
        raise ValueError("Positive reference count required")
    if type(clients) is not int or not 1 <= clients <= 100 or (phase == "cold" and clients != 1):
        raise ValueError("Use 1 to 100 clients (one for a cold query)")
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", index):
        raise ValueError("Expected one concrete index name")
    if seconds is None and stop is None and phase != "cold":
        raise ValueError("Unbounded phase requires a stop event")
    for n in (sample_seconds, query_timeout) + (() if seconds is None else (seconds,)):
        if type(n) not in (float, int) or not math.isfinite(n) or n <= 0:
            raise ValueError("Durations must be finite and positive")

    engine = open_engine("chunk", engine_url, search_nodes=nodes, scan_workers=0, scan_min_rows=0)
    stats = _Stats(clients)
    fan = None
    original = None
    abort = threading.Event()
    begin = threading.Event()

    def run(client: int):
        seen = {}
        turn = client
        begin.wait()
        while not abort.is_set() and not (stop and stop.is_set()):
            if turn != client and time.monotonic() >= deadline:
                break
            kind, text = _QUERIES[turn % len(_QUERIES)]
            started = time.monotonic()
            try:
                with searchguard.budget(query_timeout):
                    # All three queries aggregate in the engine, even on billions
                    # of rows. Bound the planner's in-memory fallback separately.
                    # A truncated fallback is a failed response in _check.
                    answer = execute(parse(f"_index={index} {text}"), engine, None, None,
                                     limit=100, max_scan=200_000)
                    searchguard.check()
                outcome, count = _check(answer, kind, expected, phase == "mixed", seen)
            except Exception:
                # Preserve user-visible failures even if a later retry succeeds.
                outcome, count = "errors", None
            stats.observe(client, kind, outcome, count, (time.monotonic() - started) * 1000)
            if phase == "cold":
                break
            turn += 1
            if outcome == "errors":
                abort.wait(.05)

    try:
        if nodes:
            fan = engine._fanned()
            if fan is None or fan.local is not None:
                raise ValueError("Distributed load needs a remote planner without a local pool")
            # Health probes and failed requests are not evidence of remote
            # execution. Only count completed shares accepted by RemoteFan.
            # This instance has no local worker pool, so fallback returns None.
            original = fan.scan

            def counted_scan(*args, **kwargs):
                results = original(*args, **kwargs)
                if results is not None:
                    with stats.lock:
                        stats.remote_chunks += len(results)
                return results

            fan.scan = counted_scan

        with ThreadPoolExecutor(max_workers=clients, thread_name_prefix="scale-load") as pool:
            try:
                futures = [pool.submit(run, client) for client in range(clients)]
                started = time.monotonic()
                deadline = math.inf if seconds is None else started + seconds
                begin.set()
                while True:
                    done, pending = wait(futures, timeout=sample_seconds)
                    for future in done:
                        future.result()
                    if not pending:
                        break
                    if on_sample is not None:
                        on_sample(stats.snapshot(phase, time.monotonic() - started, fan))
            finally:
                abort.set()
                begin.set()
        report = stats.snapshot(phase, time.monotonic() - started, fan)
        if on_sample is not None:
            on_sample(report)
        return report
    finally:
        if original is not None:
            fan.scan = original
        engine.close()
