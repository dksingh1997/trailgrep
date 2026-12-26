"""Shared pieces of the benchmark harness: machine details, result files, statistics."""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import resource
import subprocess
import sys
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

from bench.suite import build_context, load_answer_key, load_queries

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
RAW_DIR = os.path.join(REPO, "bench", "reports", "raw")
DEFAULT_ENGINE_URL = "http://127.0.0.1:7280"
GB = 1000**3


# -- machine ---------------------------------------------------------------------------


def _command(args: Sequence[str]) -> str:
    try:
        done = subprocess.run(
            list(args), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return done.stdout.decode("utf-8", "replace").strip()


def _cpu_model() -> str:
    if sys.platform == "darwin":
        return _command(["sysctl", "-n", "machdep.cpu.brand_string"])
    try:
        with open("/proc/cpuinfo", "r") as handle:
            for line in handle:
                if line.lower().startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor()


def _memory_bytes() -> Optional[int]:
    if sys.platform == "darwin":
        text = _command(["sysctl", "-n", "hw.memsize"])
        return int(text) if text.isdigit() else None
    try:
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    except (ValueError, OSError, AttributeError):
        return None


def machine() -> Dict[str, Any]:
    """The machine a benchmark ran on. Holds no host name, user name or address."""
    memory = _memory_bytes()
    return {
        "cpu": _cpu_model() or "unknown",
        "cores": os.cpu_count(),
        "memory_gb": round(memory / float(1024**3), 1) if memory else None,
        "os": "%s %s" % (platform.system(), platform.release()),
        "arch": platform.machine(),
        "python": platform.python_version(),
    }


# -- time and CPU ----------------------------------------------------------------------


def now_iso() -> str:
    """The current time as `2026-12-24T10:00:00Z`."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def cpu_seconds() -> float:
    """User plus system CPU time of this process and of its finished child processes."""
    own = resource.getrusage(resource.RUSAGE_SELF)
    children = resource.getrusage(resource.RUSAGE_CHILDREN)
    return own.ru_utime + own.ru_stime + children.ru_utime + children.ru_stime


def process_cpu_seconds(pid: Optional[int]) -> Optional[float]:
    """CPU time another process has used so far, read from `ps`; None when it cannot be read."""
    if not pid:
        return None
    text = _command(["ps", "-o", "time=", "-p", str(int(pid))])
    if not text:
        return None
    days = 0
    if "-" in text:
        head, text = text.split("-", 1)
        days = int(head)
    try:
        parts = [float(part) for part in text.split(":")]
    except ValueError:
        return None
    seconds = 0.0
    for part in parts:
        seconds = seconds * 60 + part
    return days * 86400 + seconds


# -- statistics ------------------------------------------------------------------------


def percentile(values: Sequence[float], fraction: float) -> Optional[float]:
    """The `fraction` quantile (0 to 1) with linear interpolation; None for no values."""
    if not values:
        return None
    ordered = sorted(values)
    position = (len(ordered) - 1) * fraction
    low = int(math.floor(position))
    high = min(low + 1, len(ordered) - 1)
    return ordered[low] + (ordered[high] - ordered[low]) * (position - low)


def summarize(values: Sequence[float]) -> Dict[str, Any]:
    """Count, p50, p95, p99, minimum, maximum and mean of a list of latencies."""
    if not values:
        return {
            "count": 0,
            "p50": None,
            "p95": None,
            "p99": None,
            "min": None,
            "max": None,
            "mean": None,
        }
    return {
        "count": len(values),
        "p50": round(percentile(values, 0.50), 3),
        "p95": round(percentile(values, 0.95), 3),
        "p99": round(percentile(values, 0.99), 3),
        "min": round(min(values), 3),
        "max": round(max(values), 3),
        "mean": round(sum(values) / len(values), 3),
    }


def rate(amount: float, seconds: float) -> Optional[float]:
    """`amount / seconds`, or None when no time passed."""
    return amount / seconds if seconds and seconds > 0 else None


def rounded(value: Optional[float], digits: int = 2) -> Optional[float]:
    return None if value is None else round(value, digits)


# -- dataset ---------------------------------------------------------------------------


def load_manifest(folder: str) -> Dict[str, Any]:
    """The generator's `manifest.json` of a dataset folder."""
    with open(os.path.join(folder, "manifest.json"), "r", encoding="utf-8") as handle:
        return json.load(handle)


def dataset_info(folder: str) -> Dict[str, Any]:
    """Sizes and settings of a generated dataset, for the head of every result file."""
    manifest = load_manifest(folder)
    return {
        "generator": manifest.get("generator"),
        "time_range": manifest.get("time_range"),
        "totals": manifest.get("totals"),
        "by_type": manifest.get("by_type"),
        "scenario_instances": manifest.get("scenario_instances"),
    }


def dataset_files(folder: str, source_type: Optional[str] = None) -> List[str]:
    """Absolute paths of the dataset's log files, in manifest order."""
    return [
        os.path.join(folder, item["path"])
        for item in load_manifest(folder)["files"]
        if source_type is None or item["type"] == source_type
    ]


def suite_queries(folder: str, only: Optional[Sequence[str]] = None) -> List[Dict[str, Any]]:
    """The benchmark queries with values from the dataset's answer key filled in."""
    context = build_context(load_answer_key(folder))
    queries = load_queries(context, strict=False)
    if only:
        wanted = set(only)
        unknown = wanted - set(query["id"] for query in queries)
        if unknown:
            raise SystemExit("unknown query id: %s" % ", ".join(sorted(unknown)))
        queries = [query for query in queries if query["id"] in wanted]
    return queries


# -- results ---------------------------------------------------------------------------


def write_result(
    benchmark: str,
    params: Dict[str, Any],
    results: Any,
    started: str,
    dataset: Optional[Dict[str, Any]] = None,
    out_dir: Optional[str] = None,
    label: str = "",
) -> str:
    """Write one benchmark run as JSON under `bench/reports/raw/` and return the path."""
    out_dir = out_dir or RAW_DIR
    os.makedirs(out_dir, exist_ok=True)
    finished = now_iso()
    stamp = finished.replace("-", "").replace(":", "")
    name = "%s-%s%s.json" % (benchmark, stamp, "-" + label if label else "")
    document = {
        "benchmark": benchmark,
        "label": label,
        "started": started,
        "finished": finished,
        "machine": machine(),
        "dataset": dataset,
        "params": params,
        "results": results,
    }
    path = os.path.join(out_dir, name)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=1, sort_keys=True, default=str)
        handle.write("\n")
    return path


def base_parser(description: str, engine: bool = True) -> argparse.ArgumentParser:
    """An argument parser with the options every benchmark shares."""
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument(
        "--data", required=True, help="dataset folder written by `python3 -m bench.gen`"
    )
    parser.add_argument(
        "--out", default=RAW_DIR, help="folder for the raw JSON result (default: bench/reports/raw)"
    )
    parser.add_argument("--label", default="", help="short tag added to the result file name")
    if engine:
        parser.add_argument(
            "--engine-url", default=DEFAULT_ENGINE_URL, help="search engine address"
        )
        parser.add_argument(
            "--index-prefix",
            default="bench",
            help="indexes are <prefix>-cloudtrail, <prefix>-okta and <prefix>-github",
        )
    return parser


def require_engine(engine: Any, url: str) -> None:
    """Stop with a clear message when the engine does not answer."""
    if not engine.health():
        raise SystemExit("the search engine at %s does not answer; start it first" % url)


def wait_until(check: Any, timeout: float, poll: float = 0.25) -> Optional[float]:
    """Call `check()` until it returns something true. Returns the seconds waited, or None on timeout."""
    started = time.monotonic()
    while True:
        if check():
            return time.monotonic() - started
        if time.monotonic() - started >= timeout:
            return None
        time.sleep(poll)


def finish(path: str, summary: Dict[str, Any]) -> None:
    """Print a run's short summary and where the full result went."""
    print(json.dumps(summary, indent=1, sort_keys=True, default=str))
    print("wrote %s" % path)
