"""Bounded, authenticated measurements of the nine private scale-lab nodes."""

from __future__ import annotations

import concurrent.futures
import json
import math
import os
import re
import threading
import time
import urllib.request
from collections import Counter

from .node_probe import _NoRedirect
from .three_vm import private


GAUGES = {"node_ready", "node_memory_working_set_bytes", "node_cpu_limit_cores",
          "node_open_fds", "node_memory_limit_bytes", "node_threads",
          "writer_pending_objects", "search_pool_queued"}
COUNTERS = {"node_cpu_usage_seconds_total", "node_memory_oom_kills_total",
            "node_network_receive_bytes_total", "node_network_transmit_bytes_total",
            "node_cpu_throttled_seconds_total", "writer_merges_deferred_total",
            "writer_maintenance_failures_total", "writer_segments_created_total",
            "writer_chunks_created_total",
            "writer_events_committed_total", "writer_batch_count_total",
            "writer_batch_duration_seconds_total", "reader_chunks_total",
            "writer_worker_restarts_total", "node_worker_restarts_total",
            "writer_checkpoint_failures_total", "writer_lease_lost_total"}


def targets(nodes):
    """Never forward scrape credentials to arbitrary URLs, proxies or redirects."""
    if not nodes:
        return {}
    addresses = nodes.split(",")
    if len(set(addresses)) != 3 or len(addresses) != 3:
        raise ValueError("Expected three reader addresses")
    result = {}
    for vm, address in zip("abc", addresses):
        match = re.fullmatch(r"https://([0-9.]+):8291", address)
        if not match or not private(match[1]):
            raise ValueError("Use private IPv4 addresses and TLS")
        for port, role in enumerate(("reader", "writer1", "writer2"), 8291):
            result[vm + "-" + role] = "https://%s:%d/metrics" % (match[1], port)
    return result


def parse(text):
    values = {}
    for line in text.splitlines():
        if not line.startswith("trailgrep_"):
            continue
        label, number = line[10:].rsplit(" ", 1)
        name = label.partition("{")[0]
        value = float(number)
        if not math.isfinite(value) or value < 0:
            continue
        if name in GAUGES or name in COUNTERS:
            values[name] = value
        if name == "storage_requests_total":
            op = re.search(r'operation="(get|put|head|delete|list|other)"', label)
            if op:
                key = "ops_" + op[1]
                values[key] = values.get(key, 0) + value
        if name == "writer_batch_duration_seconds_bucket":
            bound = re.search(r'le="([.0-9e+-]+|\+Inf)"', label)
            if bound:
                values["batch_le_" + bound[1]] = value
    return values


def probe(url):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    header = {"Authorization": "Bearer " + os.environ["TRAILGREP_METRICS_TOKEN"]}
    try:
        with opener.open(urllib.request.Request(url, headers=header), timeout=4) as response:
            data = response.read(2 << 20)
        return parse(data.decode())
    except (OSError, ValueError):
        return {}


def rollup(path, names):
    """Report observed deltas only. Restarts and scrape gaps can hide operations."""
    previous = {}
    totals = {name: Counter() for name in names}
    last = {}
    peak_rate = 0
    last_at = None
    with path.open() as source:
        for line in source:
            sample = json.loads(line)
            now = sample["at"]
            last = sample["nodes"]
            committed = 0
            for name in names:
                reading, total = last[name], totals[name]
                if "node_ready" not in reading:
                    total["missed"] += 1
                    continue
                total["samples"] += 1
                if reading["node_ready"] != 1:
                    total["unready"] += 1
                for key in GAUGES - {"node_ready"}:
                    if key in reading:
                        total["peak_" + key] = max(total["peak_" + key], reading[key])
                for key, value in reading.items():
                    if key in GAUGES:
                        continue
                    # A new process can reset an individual counter.
                    prior = previous.get((name, key))
                    previous[name, key] = now, value
                    if prior is None:
                        continue
                    delta = value - prior[1]
                    if delta < 0:
                        total["counter_resets"] += 1
                        delta = value
                    total[key] += delta
                    if key == "writer_events_committed_total":
                        committed += delta
                    if key == "node_cpu_usage_seconds_total" and now > prior[0]:
                        cores = reading.get("node_cpu_limit_cores")
                        if cores:
                            pct = 100 * delta / (now - prior[0]) / cores
                            total["peak_cpu_pct"] = max(pct, total["peak_cpu_pct"])
            if last_at is not None and now > last_at:
                peak_rate = max(peak_rate, committed / (now - last_at))
            last_at = now
    fleet = Counter()
    for total in totals.values():
        fleet.update(total)
    buckets = sorted((float(k[9:]), v) for k, v in fleet.items() if k.startswith("batch_le_"))
    def bound(quantile):
        if buckets and math.isinf(buckets[-1][0]) and buckets[-1][1]:
            return next((b * 1000 for b, n in buckets
                         if n >= quantile * buckets[-1][1] and math.isfinite(b)), None)
        return None

    return {"nodes": totals, "batch_p95_upper_ms": bound(.95),
            "batch_p50_upper_ms": bound(.5), "batch_p99_upper_ms": bound(.99),
            "peak_commit_events_s": peak_rate,
            "storage_requests_observed": {k[4:]: n for k, n in fleet.items() if k.startswith("ops_")},
            "all_ready": all(last.get(n, {}).get("node_ready") == 1 for n in names),
            "active_readers": sum(t["reader_chunks_total"] > 0 for t in totals.values()),
            "active_writers": sum(t["writer_events_committed_total"] > 0 for t in totals.values())}


class Monitor:
    """Scrape off the load generator's timing path, including before and after load."""

    def __init__(self, path, addresses):
        self.path, self.targets = path, targets(addresses)
        self.stop = threading.Event()
        self.summary = {}

    def sample(self):
        values = dict(zip(self.targets, self.pool.map(probe, self.targets.values())))
        with self.path.open("a") as stream:
            print(json.dumps({"at": time.time(), "nodes": values}), file=stream)
        return all(v.get("node_ready") == 1 for v in values.values())

    def loop(self):
        while not self.stop.wait(5):
            self.sample()

    def __enter__(self):
        if self.targets:
            self.pool = concurrent.futures.ThreadPoolExecutor(len(self.targets) + 1)
            try:
                if not self.sample():
                    raise ValueError("Every node must be ready before starting")
                self.task = self.pool.submit(self.loop)
            except BaseException:
                self.pool.shutdown()
                raise
        return self

    def __exit__(self, kind, value, traceback):
        if self.targets:
            self.stop.set()
            try:
                self.task.result()
                self.sample()
                self.summary = rollup(self.path, self.targets)
            finally:
                self.pool.shutdown()
