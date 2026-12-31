"""Run an isolated, mixed local read/write soak on Linux or macOS.

    python3 -m bench.harness.soak --out bench/out/soak-8h --duration-seconds 28800

Use a new output directory. Only a temporary local index created inside it is
written and deleted. One engine and the client threads stay alive for the run.
Every cycle overlaps reads with writes, checks exact filtered counts before and
after compaction, drops the disposable index, then samples the idle process.
The engine runs scans in process so the OS measurements cover all work here,
including native allocations and threads. Use fleet drills for separate VMs,
container child processes, HTTP connection pools, and object storage.

samples.jsonl is append-only. report.json is atomically replaced at startup
and after each cycle. Exit 0 requires a complete run and sufficient samples,
1 means a failed check, and 2 means insufficient data or less than eight hours.
Set TRAILGREP_CHUNK_NATIVE=require when testing the Rust library.
"""

from __future__ import annotations

import argparse
import gc
import json
import math
import os
import statistics
import sys
import tempfile
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from trailgrep import searchguard
from trailgrep.engine import open_engine

from . import evidence

MIN_SOAK_SECONDS = 8 * 3600
MAX_GAP_SECONDS = 120
MAX_LIMITS = {"rss_bytes": 64 << 20, "fds": 4, "threads": 2, "disk_bytes": 4 << 20, "files": 4}


def _process() -> tuple[int, int, int]:
    """Current RSS in bytes, OS thread count, open descriptors (not peak RSS)."""
    if sys.platform.startswith("linux"):
        lines = Path("/proc/self/status").read_text().splitlines()
        values = {line.split(":")[0]: line.split()[1] for line in lines
                  if line.startswith(("VmRSS:", "Threads:"))}
        return (int(values["VmRSS"]) * 1024, int(values["Threads"]),
                len(os.listdir("/proc/self/fd")) - 1)
    if sys.platform == "darwin":
        import ctypes
        import struct
        # sys/proc_info.h, PROC_PIDTASKINFO. Inspect only this process.
        info = struct.Struct("=6Q12i")
        raw = ctypes.create_string_buffer(info.size)
        probe = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True).proc_pidinfo
        if probe(os.getpid(), 4, 0, raw, info.size) != info.size:
            raise OSError(ctypes.get_errno(), "cannot read own proc_taskinfo")
        data = info.unpack(raw.raw)
        return data[1], data[15], len(os.listdir("/dev/fd")) - 1
    raise RuntimeError("the soak requires Linux /proc or macOS proc_pidinfo")


def snapshot(directory: Path) -> dict:
    rss, threads, descriptors = _process()
    files = [p.stat().st_size for p in directory.rglob("*") if p.is_file()]
    return {"rss_bytes": rss, "threads": threads, "fds": descriptors,
            "disk_bytes": sum(files), "files": len(files)}


class Trend:
    """Compare equal-sized windows after warm-up without retaining the soak in RAM."""

    def __init__(self, warmup: int, window: int, limits: dict):
        self.warmup, self.window, self.limits = warmup, window, limits
        self.first: list[dict] = []
        self.latest: deque = deque(maxlen=window)
        self.worst: dict = {}
        self.count = 0
        self.low: dict = {}
        self.sustained: dict = {}
        self.rises: dict = {}
        self.initial: dict = {}

    def observe(self, item: dict) -> dict:
        self.count += 1
        if self.count == 1:
            self.initial = dict(item)
        if self.count > self.warmup:
            if len(self.first) < self.window:
                self.first.append(item)
            else:
                self.latest.append(item)
        if len(self.latest) < self.window:
            return {}
        changes = {}
        for key in self.limits:
            before = statistics.median(x[key] for x in self.first)
            now = statistics.median(x[key] for x in self.latest)
            # A high first window must not mask subsequent growth. Keep the
            # lowest window median, and remember even growth during warm-up
            # if the entire allowance was already consumed at the first idle.
            floor = min(self.low.get(key, before), before, now)
            self.low[key] = floor
            changes[key] = now - floor
            self.worst[key] = max(self.worst.get(key, 0), changes[key])
            if key in ("rss_bytes", "rss"):
                self.worst[key] = max(self.worst[key], now - self.initial[key])
                # For RSS also catch sustained growth close to the budget.
                # Require at least 3 full windows of consecutive observations.
                elevated = changes[key] > 0.75 * self.limits[key]
                self.rises[key] = self.rises.get(key, 0) + 1 if elevated else 0
                if self.rises[key] >= 3 * self.window:
                    self.sustained[key] = True
        return changes

    def violations(self) -> list[str]:
        return [name for name, limit in self.limits.items() if self.worst.get(name, 0) > limit or self.sustained.get(name)]


def _status(trend: Trend, elapsed: float, requested: float) -> str:
    if trend.violations():
        return "failed"
    if not trend.worst:
        return "insufficient_samples"
    if requested < MIN_SOAK_SECONDS or elapsed < requested:
        return "insufficient_duration"
    if trend.count < math.ceil(requested / MAX_GAP_SECONDS):
        return "insufficient_samples"
    return "passed"


def _read(engine: Any, filtered: bool) -> int:
    query = {"term": {"eventName": "read"}} if filtered else {"match_all": {}}
    with searchguard.budget(60):
        answer = engine.search(["soak"], {"query": query, "track_total_hits": True, "size": 0})
    total = answer["hits"]["total"]
    if answer.get("partial") or total["relation"] != "eq":
        raise RuntimeError("incomplete search during soak")
    return total["value"]


def _cycle(engine: Any, pool: ThreadPoolExecutor, args: argparse.Namespace,
           seconds: float) -> dict:
    engine.create_index("soak", exist_ok=False)
    clients = args.readers + args.writers
    start = threading.Barrier(clients, timeout=30)
    stop = threading.Event()

    def client(number: int) -> int:
        writer = number < args.writers
        start.wait()
        until = time.monotonic() + seconds
        count = 0
        try:
            while True:
                if writer:
                    rows = [{"_id": "%d-%d-%d" % (number, count, i),
                             "_time": "2026-01-01T00:00:00Z",
                             "eventName": "read" if i % 2 == 0 else "write",
                             "writer": number, "number": count * args.batch_events + i}
                            for i in range(args.batch_events)]
                    result = engine.ingest("soak", rows)
                    if result["ingested"] != len(rows) or result["rejected"]:
                        raise RuntimeError("ingest did not confirm every row")
                else:
                    _read(engine, bool(count % 2))
                count += 1
                left = until - time.monotonic()
                if left <= 0 or stop.wait(min(left, args.pause_seconds)):
                    return count
        except BaseException:
            stop.set()
            raise

    futures = [pool.submit(client, number) for number in range(clients)]
    counts = [future.result() for future in futures]
    batches = sum(counts[:args.writers])
    expected = (batches * args.batch_events, batches * ((args.batch_events + 1) // 2))
    for compact in (False, True):
        if compact:
            engine.compact("soak")
        got = _read(engine, False), _read(engine, True)
        if got != expected:
            raise RuntimeError("soak counts %r, expected %r (compacted=%s)" %
                               (got, expected, compact))
    storage = engine.storage("soak")
    engine.delete_index("soak", missing_ok=False)
    return {"events": expected[0], "searches": sum(counts[args.writers:]),
            "batches": batches, "live_bytes": storage["total"]}


def _report(out: Path, report: dict) -> None:
    temporary = out / "report.tmp"
    temporary.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    temporary.replace(out / "report.json")


def _limits(args):
    return {"rss_bytes": args.max_rss_growth_mib << 20, "fds": args.max_fd_growth,
            "threads": args.max_thread_growth, "disk_bytes": args.max_disk_growth_mib << 20,
            "files": args.max_file_growth}


def verify(out: Path) -> bool:
    """Replay a completed capture without changing the report or samples."""
    try:
        report = json.loads((out / "report.json").read_text())
        args = argparse.Namespace(**report["config"])
        limits = _limits(args)
        if (report["status"] != "passed" or "error_type" in report or limits != report["limits"]
                or args.window_samples < 3 or args.warmup_samples < 0 or args.batch_events < 1
                or not math.isfinite(args.duration_seconds) or not math.isfinite(report["elapsed_seconds"])
                or any(type(n) is not int or not 0 <= n <= MAX_LIMITS[k] for k, n in limits.items())
                or report["samples_sha256"] != evidence.checksum(out / "samples.jsonl")
                or not math.isclose(report["finished_unix"] - report["started_unix"],
                                    report["elapsed_seconds"], abs_tol=2)):
            return False
        trend = Trend(args.warmup_samples, args.window_samples, limits)
        totals = dict(events=0, searches=0, batches=0)
        elapsed, row = 0, None
        with (out / "samples.jsonl").open() as stream:
            for line in stream:
                row = json.loads(line)
                traffic, idle = row["traffic"], row["idle"]
                if (row["sample"] != trend.count + 1
                        or not elapsed < row["elapsed_seconds"] <= report["elapsed_seconds"]
                        or row["elapsed_seconds"] - elapsed > MAX_GAP_SECONDS
                        or row["cycle_seconds"] <= 0
                        or not math.isclose(row["cycle_seconds"], row["elapsed_seconds"] - elapsed,
                                            abs_tol=2)
                        or any(type(traffic[k]) is not int or traffic[k] <= 0 for k in totals)
                        or traffic["events"] != traffic["batches"] * args.batch_events
                        or any(type(idle[k]) is not int or idle[k] < 0 for k in limits)
                        or trend.observe(idle) != row["growth"]):
                    return False
                elapsed = row["elapsed_seconds"]
                for key in totals:
                    totals[key] += traffic[key]
        return (_status(trend, elapsed, args.duration_seconds) == "passed"
                and report["elapsed_seconds"] - elapsed <= MAX_GAP_SECONDS
                and report["samples"] == trend.count and report["totals"] == totals
                and report["worst_growth"] == trend.worst and report["violations"] == []
                and report["last_sample"] == row)
    except (OSError, ValueError, KeyError, AttributeError, TypeError, OverflowError):
        return False


def run(args: argparse.Namespace) -> int:
    out = args.out
    out.mkdir(parents=True, exist_ok=False)
    limits = _limits(args)
    trend = Trend(args.warmup_samples, args.window_samples, limits)
    totals = {"events": 0, "searches": 0, "batches": 0}
    report = {"status": "running", "started_unix": time.time(), "limits": limits,
              "config": {k: v for k, v in vars(args).items() if k != "out"},
              "totals": totals, "samples": 0, "worst_growth": trend.worst,
              "platform": sys.platform, "pid": os.getpid()}
    _report(out, report)
    started = time.monotonic()
    try:
        with tempfile.TemporaryDirectory(dir=out, prefix="local-") as folder, \
                (out / "samples.jsonl").open("x", encoding="utf-8") as samples, \
                ThreadPoolExecutor(args.writers + args.readers) as pool:
            engine = open_engine("chunk", folder, scan_workers=0, search_nodes=())
            try:
                report.update(reader=engine.reader, writer=engine.writer)
                started = time.monotonic()
                report["started_unix"] = time.time()
                while not trend.count or time.monotonic() - started < args.duration_seconds:
                    begin = time.monotonic()
                    left = args.duration_seconds - (begin - started)
                    traffic = _cycle(engine, pool, args, min(left, args.sample_seconds))
                    for key in totals:
                        totals[key] += traffic[key]
                    time.sleep(args.idle_seconds)
                    gc.collect()
                    idle = snapshot(Path(folder))
                    growth = trend.observe(idle)
                    row = {"sample": trend.count, "elapsed_seconds": time.monotonic() - started,
                           "cycle_seconds": time.monotonic() - begin, "idle": idle,
                           "traffic": traffic, "growth": growth}
                    samples.write(json.dumps(row, sort_keys=True) + "\n")
                    samples.flush()
                    report.update(samples=trend.count, last_sample=row,
                                  violations=trend.violations())
                    _report(out, report)
            finally:
                engine.close()
        report["status"] = _status(trend, row["elapsed_seconds"], args.duration_seconds)
    except BaseException as exc:
        report.update(status="failed", error_type=type(exc).__name__)
        raise
    finally:
        report["elapsed_seconds"] = time.monotonic() - started
        report["finished_unix"] = time.time()
        if (out / "samples.jsonl").is_file():
            report["samples_sha256"] = evidence.checksum(out / "samples.jsonl")
        _report(out, report)
        if report["status"] == "passed" and not verify(out):
            report["status"] = "failed"
            report["error_type"] = "InconsistentCapture"
            _report(out, report)
    print(json.dumps(report, sort_keys=True))
    return {"passed": 0, "failed": 1, "insufficient_samples": 2, "insufficient_duration": 2}[report["status"]]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--verify", action="store_true", help="verify saved evidence without starting a run")
    for name, default in [("duration", 28800), ("sample", 60), ("idle", 2), ("pause", 0.1)]:
        parser.add_argument("--%s-seconds" % name, type=float, default=default)
    for name, default in [("readers", 2), ("writers", 2), ("batch-events", 128),
                          ("warmup-samples", 3), ("window-samples", 3),
                          ("max-rss-growth-mib", 64), ("max-fd-growth", 4),
                          ("max-thread-growth", 2), ("max-disk-growth-mib", 4),
                          ("max-file-growth", 4)]:
        parser.add_argument("--" + name, type=int, default=default)
    args = parser.parse_args(argv)
    if vars(args).pop("verify"):
        passed = verify(args.out)
        print(json.dumps({"verified": passed}))
        return int(not passed)
    for name, value in vars(args).items():
        if name == "out":
            continue
        least = 0 if name.startswith("max_") or name == "warmup_samples" else 1
        if isinstance(value, float):
            invalid = not math.isfinite(value) or value <= 0
        else:
            invalid = value < least
        if invalid:
            parser.error("invalid --%s" % name.replace("_", "-"))
    if any(value > MAX_LIMITS[key] for key, value in _limits(args).items()):
        parser.error("growth limits cannot exceed the standard soak budget")
    if args.sample_seconds + args.idle_seconds >= MAX_GAP_SECONDS:
        parser.error("leave room for cleanup in every 120-second sampling interval")
    if args.window_samples < 3:
        parser.error("use at least three idle samples per window")
    if args.readers + args.writers > 64 or args.batch_events > 16000:
        parser.error("use at most 64 clients and at most 16000 events per batch")
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
