"""Authenticated probes from a fleet's tools container. Do not persist credentials."""

from __future__ import annotations

import concurrent.futures
import json
import os
import sys
import urllib.request
from typing import Any


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def probe(address: str) -> dict[str, Any]:
    result: dict[str, Any] = {"up": False, "ready": False}
    try:
        token = os.environ["TRAILGREP_METRICS_TOKEN"]
        call = urllib.request.Request("http://" + address + "/metrics",
                                      headers={"Authorization": "Bearer " + token})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
        with opener.open(call, timeout=2) as reply:
            text = reply.read(2 << 20).decode()
        for line in text.splitlines():
            if not line.startswith("trailgrep_"):
                continue
            label, number = line.rsplit(" ", 1)
            name = label.partition("{")[0][10:]
            if name == "node_ready":
                result.update(up=True, ready=float(number) == 1)
            if name in ("node_memory_working_set_bytes", "node_cpu_usage_seconds_total",
                        "node_workers_alive", "node_open_fds", "writer_events_committed_total",
                        "writer_last_progress_timestamp_seconds", "search_pool_active",
                        "search_pool_queued", "writer_lease_lost_total",
                        "writer_checkpoint_rechecks_total", "writer_checkpoint_failures_total",
                        "writer_worker_stalls_total", "node_worker_restarts_total",
                        "writer_worker_restarts_total", "node_memory_oom_kills_total",
                        "node_cpu_limit_cores", "node_memory_limit_bytes",
                        "search_pool_timed_out_total"):
                result[name] = float(number)
    except Exception as err:
        result["error"] = type(err).__name__
    return result


if __name__ == "__main__":
    targets = json.loads(sys.argv[1])
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        print(json.dumps(dict(zip(targets, pool.map(probe, targets.values())))))
