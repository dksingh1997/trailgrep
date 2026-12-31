"""Scrape-time node readings. No scans, remote calls, log lines or object names."""

from __future__ import annotations

import math
import os
import tempfile
from typing import Any, Mapping, Optional

from . import telemetry
from ..server.metrics import Sample

_WRITER = """
writer_events_committed_total writer_batch_count_total writer_batch_duration_seconds_total
writer_batch_failed_total writer_last_commit_timestamp_seconds writer_workers_alive
writer_workers_configured writer_workers_stalled writer_worker_restarts_total
writer_partitions_held writer_lease_failures_total writer_lease_lost_total
writer_lease_renewals_total writer_lease_contentions_total writer_checkpoint_failures_total
writer_checkpoint_rechecks_total writer_pending_receipts writer_pending_objects writer_pressure_pauses_total writer_busy_workers
writer_worker_stalls_total writer_last_progress_timestamp_seconds writer_oldest_pending_seconds
writer_index_bytes_total writer_raw_bytes_total writer_pending_bytes writer_events_rejected_total
writer_source_failures_total writer_unsettled_publication_seconds
""".split()
_POOL = """
active capacity queued queue_capacity queued_bytes inflight_bytes byte_capacity
oldest_queued_seconds oldest_active_seconds completed_total rejected_total failed_total
timed_out_total cancelled_total
""".split()
_WORKERS = ("workers_alive", "workers_configured", "worker_restarts_total",
            "last_progress_timestamp_seconds")
_DISK = {
    "available_bytes": lambda s: s.f_bavail * s.f_frsize,
    "total_bytes": lambda s: s.f_blocks * s.f_frsize,
    "free_inodes": lambda s: s.f_favail,
    "total_inodes": lambda s: s.f_files,
}


def _number(value: Any) -> bool:
    return isinstance(value, (float, int)) and math.isfinite(value) and value >= 0


def _scalar(key: str, value: float) -> Sample:
    return Sample("trailgrep_" + key, "counter" if key.endswith("_total") else "gauge",
                  key.replace("_", " ").capitalize() + ".", [({}, value)])


def _histogram(key: str, pair: tuple) -> Sample:
    cumulative, summed = pair
    if (len(cumulative) != len(telemetry.BUCKETS) + 1 or not _number(summed) or
            not all(_number(count) for count in cumulative) or
            list(cumulative) != sorted(cumulative)):
        raise ValueError("invalid worker histogram")
    cells = [v - prior for v, prior in zip(cumulative[:-1], [0, *cumulative])]
    cells.extend([cumulative[-1], summed])
    return Sample("trailgrep_" + key, "histogram", key.replace("_", " ").capitalize() + ".",
                  [({}, cells)])


def application(role: str, stats: Mapping[str, Any]) -> list[Sample]:
    """Strict allowlist, even when another module adds fields to a status response."""
    values = {}
    out = []
    if role == "writer":
        values.update((name, stats.get(name)) for name in _WRITER)
        if "writer_batch_duration_seconds" in stats:
            out.append(_histogram("writer_batch_duration_seconds", stats["writer_batch_duration_seconds"]))
    elif role == "reader":
        for key in ("scans", "pages", "chunks", "refused", "failed", "hung_up", "busy_seconds"):
            values["reader_" + key + "_total"] = stats.get(key)
        pool = stats.get("pool", {})
        for field in _POOL:
            values["search_pool_" + field] = pool.get(field)
        for field in ("hits", "misses", "shared", "evictions", "entries", "bytes",
                      "limit", "pending"):
            kind = "counter" if field in ("hits", "misses", "shared", "evictions") else "gauge"
            name = "limit_bytes" if field == "limit" else field
            if kind == "counter":
                name += "_total"
            readings = []
            for cache in ("reply", "scan"):
                v = stats.get(cache + "_cache", {}).get(field)
                if _number(v):
                    readings.append(({"cache": cache}, v))
            if readings:
                out.append(Sample("trailgrep_reader_cache_" + name, kind,
                                  "Reader cache " + field + ".", readings))
        for field in ("bytes_read", "bytes_written", "cache_hits", "gets", "lists", "puts",
                      "deletes"):
            values["reader_bucket_" + field + "_total"] = stats.get("bucket", {}).get(field)
    for key in _WORKERS:
        field = key
        if role == "writer":
            field = "writer_" + field
        elif field == "workers_configured":
            field = "workers"
        values["node_" + key] = stats.get(field)
    out.extend(_scalar(key, value) for key, value in values.items() if _number(value))
    return out


def _disks(data_dir: Optional[str]) -> list[Sample]:
    paths = {"temp": tempfile.gettempdir(),
             "cache": os.environ.get("TRAILGREP_CHUNK_CACHE_DIR"),
             "index": os.environ.get("TRAILGREP_ENGINE_URL"), "metadata": data_dir}
    disks = {}
    for role, path in paths.items():
        if path and "://" not in str(path):
            try:
                disks[role] = os.statvfs(path)
            except (OSError, AttributeError):
                pass
    return [Sample("trailgrep_node_disk_" + name, "gauge",
                   "Disk " + name.replace("_", " ") + " by volume purpose.",
                   [({"volume": key}, read(stat)) for key, stat in disks.items() if read(stat) >= 0])
            for name, read in _DISK.items() if disks]


def _processes(root: str = "/proc") -> dict[str, float]:
    # The child list is per thread on Linux. Include children started by a
    # request thread and the pool's worker replacement thread as well as PID 1.
    pending = [str(os.getpid())]
    seen: set[str] = set()
    fds = peak = rss = threads = 0
    if not os.path.exists(os.path.join(root, "self", "status")):
        return {}
    while pending and len(seen) < 512:
        pid = pending.pop()
        if pid in seen or not pid.isdigit():
            continue
        seen.add(pid)
        directory = os.path.join(root, pid)
        for line in telemetry._file(os.path.join(directory, "status")).splitlines():
            fields = line.split()
            if len(fields) >= 2 and fields[1].isdigit():
                if fields[0] == "VmRSS:":
                    rss += int(fields[1]) * 1024
                if fields[0] == "Threads:":
                    threads += int(fields[1])
        try:
            open_fds = len(os.listdir(os.path.join(directory, "fd")))
            fds += open_fds
            peak = max(peak, open_fds)
            tasks = os.path.join(directory, "task")
            for tid in os.listdir(tasks):
                pending.extend(telemetry._file(os.path.join(tasks, tid, "children")).split())
        except OSError:
            continue  # exited between reading status and enumerating children
    return {"open_fds": fds, "max_process_fds": peak, "processes": len(seen),
            "threads": threads, "memory_rss_bytes": rss}


def _network() -> dict[str, float]:
    received = sent = 0
    for line in telemetry._file("/proc/self/net/dev").splitlines():
        name, _, rest = line.partition(":")
        fields = rest.split()
        if (name.strip() != "lo" and len(fields) >= 16
                and fields[0].isdigit() and fields[8].isdigit()):
            received += int(fields[0])
            sent += int(fields[8])
    if received or sent:
        return {"network_receive_bytes_total": received, "network_transmit_bytes_total": sent}
    return {}


def _cpu_limit(group: str) -> float:
    try:
        available = len(os.sched_getaffinity(0))
    except (OSError, AttributeError):
        available = os.cpu_count() or 1
    quota = float(available)
    folder = group
    while True:
        words = telemetry._file(os.path.join(folder, "cpu.max")).split()
        if len(words) == 2 and all(w.isdigit() and int(w) > 0 for w in words):
            quota = min(quota, int(words[0]) / int(words[1]))
        if folder == "/sys/fs/cgroup" or not folder.startswith("/sys/fs/cgroup/"):
            return quota
        folder = os.path.dirname(folder)


def resources(role: str, data_dir: Optional[str] = None) -> list[Sample]:
    group = telemetry._group()
    current, limit, passive = telemetry._memory(group)
    cpu = telemetry._pairs(os.path.join(group, "cpu.stat"))
    events = telemetry._pairs(os.path.join(group, "memory.events"))
    values = {**_processes(), **_network(), "cpu_limit_cores": _cpu_limit(group),
              "pressure": int(telemetry.pressure())}
    if "usage_usec" in cpu:
        values["cpu_usage_seconds_total"] = cpu["usage_usec"] / 1e6
    else:
        times = os.times()
        values["cpu_usage_seconds_total"] = times.user + times.system
    if "throttled_usec" in cpu:
        values["cpu_throttled_seconds_total"] = cpu["throttled_usec"] / 1e6
    if current or limit:
        values.update(memory_current_bytes=current, memory_working_set_bytes=max(0, current - passive))
    if limit:
        values["memory_limit_bytes"] = limit
    if "oom_kill" in events:
        values["memory_oom_kills_total"] = events["oom_kill"]
    try:
        import resource
        soft, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
        if soft > 0:
            values["fd_limit"] = soft
    except (ImportError, OSError, ValueError):
        pass
    out = [Sample("trailgrep_node_info", "gauge", "Node role.", [({"role": role}, 1)])]
    out.extend(_scalar("node_" + key, value) for key, value in values.items() if _number(value))
    return out + _disks(data_dir)
