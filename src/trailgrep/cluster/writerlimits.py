"""Bound read-ahead and leave room for publication, checkpoints and cleanup.

A claimer executes one batch at a time. Dividing the node's input allowance
among its claimers bounds queued *input*, not the expanded Python or native
working set. Cgroup pressure is checked separately before taking new work.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from typing import Any, Iterable

from . import telemetry

MAX_INPUT = "TRAILGREP_INGEST_MAX_INFLIGHT_BYTES"
MIN_FREE = "TRAILGREP_INGEST_MIN_FREE_BYTES"
STALL = "TRAILGREP_INGEST_STALL_SECONDS"


def _number(name: str, default: int, low: int, high: int) -> int:
    text = os.environ.get(name, "").strip()
    try:
        value = int(text) if text else default
    except ValueError:
        value = -1
    if not low <= value <= high:
        raise ValueError("%s must be between %d and %d" % (name, low, high))
    return value


def batch_limit(workers: int, requested: int) -> int:
    return min(requested, _number(MAX_INPUT, 512 << 20, 1 << 20, 1 << 40) // workers)


def stall_seconds() -> int:
    return _number(STALL, 600, 3, 86400)


def reserve() -> int:
    return _number(MIN_FREE, 128 << 20, 0, 1 << 50)


def _locations(destination: Any, state: Any) -> Iterable[str]:
    bucket = getattr(destination, "bucket", None)
    paths = [getattr(state, "root", None)]
    if bucket is None:
        paths.append(getattr(destination, "root", None) or getattr(destination, "path", None))
    else:
        paths.extend([getattr(bucket, "folder", None),
                      getattr(getattr(bucket, "cache", None), "directory", None)])
    paths.append(tempfile.gettempdir())
    return {os.path.abspath(path) for path in paths
            if isinstance(path, str) and path and "://" not in path}


def disk_full(destination: Any, state: Any, anticipated: int) -> bool:
    """Inspect existing mounts without creating paths or touching remote stores."""
    floor = reserve() + anticipated
    for path in _locations(destination, state):
        while True:
            try:
                if shutil.disk_usage(path).free < floor:
                    return True
                break
            except FileNotFoundError:
                parent = os.path.dirname(path)
                if path == parent:
                    return True
                path = parent  # an as-yet empty cache may have no directory
            except OSError:
                return True
    return False


def defer_merge(folder: Any, bytes_in: int) -> bool:
    if telemetry.pressure() or disk_full(folder, None, bytes_in):
        telemetry.inc("writer_merges_deferred_total")
        return True
    return False
