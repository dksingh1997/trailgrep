"""Bound read-ahead and leave room for publication, checkpoints and cleanup.

A claimer executes one batch at a time. Dividing the node's input allowance
among its claimers bounds queued *input*, not the expanded Python or native
working set. Cgroup pressure is checked separately before taking new work.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from typing import Any, Iterable, Optional

from . import telemetry
from .limits import number as _number


MAX_INPUT = "TRAILGREP_INGEST_MAX_INFLIGHT_BYTES"
MIN_FREE = "TRAILGREP_INGEST_MIN_FREE_BYTES"
STALL = "TRAILGREP_INGEST_STALL_SECONDS"
MERGE_MEMORY = "TRAILGREP_MERGE_MEMORY_FACTOR"
MERGE_FORCE = "TRAILGREP_MERGE_FORCE_SEGMENTS"
#: How long a file of the source waits before it is read again after a read that
#: failed because of the store: this long after the first such failure, and twice as
#: long after each further one in a row, up to the second number.
OBJECT_RETRY = "TRAILGREP_INGEST_OBJECT_RETRY_SECONDS"
OBJECT_RETRY_MAX = "TRAILGREP_INGEST_OBJECT_RETRY_MAX_SECONDS"
#: The seconds over which a node counts the worker processes it started again
#: (`ingestnode.RESTARTS_VARIABLE` is how many it may start in that time).
RESTART_WINDOW = "TRAILGREP_INGEST_WORKER_RESTART_WINDOW_SECONDS"
CHECK_INDEX = "TRAILGREP_INGEST_CHECK_INDEX"
CHECK_FILES = "TRAILGREP_INGEST_CHECK_FILES"


def batch_limit(workers: int, requested: int) -> int:
    return min(requested, _number(MAX_INPUT, 512 << 20, 1 << 20, 1 << 40) // workers)


def stall_seconds() -> int:
    return _number(STALL, 600, 3, 86400)


def pressure_wait() -> int:
    return _number("TRAILGREP_INGEST_PRESSURE_WAIT_SECONDS", 60, 0, 3600)


def reserve() -> int:
    return _number(MIN_FREE, 128 << 20, 0, 1 << 50)


def object_retry_seconds() -> int:
    """Seconds before a file is read again whose read failed because of the store."""
    return _number(OBJECT_RETRY, 5, 1, 3600)


def object_retry_max_seconds() -> int:
    """The longest such wait: it doubles with every failure in a row up to here."""
    return _number(OBJECT_RETRY_MAX, 300, 1, 86400)


def object_retry_wait(failures: int) -> int:
    """Seconds a file waits after `failures` reads in a row that the store failed:
    the first wait, doubled for each failure after the first, the longest at most."""
    longest = object_retry_max_seconds()
    return min(longest, object_retry_seconds() << min(max(int(failures), 1) - 1, 20))


def check_retry_settings() -> None:
    """Read both waits where a node is started: a malformed one, or a longest wait
    that is shorter than the first, raises `ValueError` there and not at the first
    file the store fails on."""
    if object_retry_max_seconds() < object_retry_seconds():
        raise ValueError("%s must not be less than %s" % (OBJECT_RETRY_MAX, OBJECT_RETRY))


def restart_window() -> int:
    """Seconds a start of a worker process counts against the number a node may start
    again: a start that is longer ago is forgotten, so the allowance comes back by
    itself. 0: every start counts for as long as the node runs, as before 30 December
    2026."""
    return _number(RESTART_WINDOW, 3600, 0, 604800)


def check_index() -> int:
    """When the holder of a part that the job has nothing written down about asks
    the index for events of its files before it reads them
    (`ingestnode.Claimer._not_in_index`), and ingests nothing of a part whose files
    the index already holds. 0: never. 1, the default: where the records the job
    keeps with its index cannot tell (`Claimer._records_tell`). 2: always, which
    also stops a second job over files the index holds."""
    return _number(CHECK_INDEX, 1, 0, 2)


def check_files() -> int:
    """How many file names one such question to the index holds."""
    return _number(CHECK_FILES, 1000, 1, 10000)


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


def _short(path: str, floor: int) -> bool:
    """Whether the mount of `path` has less than `floor` bytes free, or cannot say."""
    while True:
        try:
            return shutil.disk_usage(path).free < floor
        except FileNotFoundError:
            parent = os.path.dirname(path)
            if path == parent:
                return True
            path = parent
        except OSError:
            return True


def disk_full(destination: Any, state: Any, anticipated: int) -> bool:
    """Inspect existing mounts without creating paths or touching remote stores.

    The engine's cache of the bucket holds copies only, so before a mount counts as
    full the cache is asked to give room back, and the mount is looked at again.
    """
    floor = reserve() + anticipated
    release = getattr(getattr(getattr(destination, "bucket", None), "cache", None),
                      "release", None)
    for path in _locations(destination, state):
        if not _short(path, floor):
            continue
        if release is None:
            return True
        try:
            release(floor)
        except Exception:    # the cache is a help; what it cannot do is not an error
            return True
        if _short(path, floor):
            return True
    return False


def merge_factor() -> int:
    """How many times the bytes it reads a merge is taken to need in memory. 0: merges
    are not sized by the memory of the node."""
    return _number(MERGE_MEMORY, 6, 0, 1024)


def merge_force_segments() -> int:
    """From this many segments on, an automatic merge is made although the node is
    short of memory or CPU."""
    return _number(MERGE_FORCE, 256, 2, 1000000)


def check_merge_settings() -> None:
    """Read every setting an automatic merge reads when it starts. A malformed one
    raises `ValueError` here, where a node or an engine is started, and not at the
    first merge, which comes after the batch that set it off was stored."""
    merge_factor()
    merge_force_segments()
    reserve()


def merge_room() -> Optional[int]:
    """The bytes of segments one merge may read so that it fits in the memory this
    node has left; None when nothing bounds it.

    A merge holds the chunks it copies and sorts the words of what it writes in
    memory: several times the bytes it reads (`merge_factor`). What the node has left
    is what it may still use before it counts as short of memory
    (`TRAILGREP_PRESSURE_MEMORY_PERCENT` of its limit). A merge that does not fit is
    killed with its process, and the lock of its index stays taken until its lease
    ends, so the next one is larger still: it is cut down to what fits instead.
    """
    factor = merge_factor()
    if not factor:
        return None
    try:
        used, limit, passive = telemetry._memory(telemetry._group())
    except (OSError, ValueError):
        return None
    if not limit:
        return None
    share = getattr(telemetry.pressure, "memory", 0.9)
    return max(0, int(limit * share) - max(0, used - passive)) // factor


def merge_waits() -> None:
    """Count an automatic merge that was not started."""
    telemetry.inc("writer_merges_deferred_total")


def defer_merge(folder: Any, bytes_in: int, segments: int = 0) -> bool:
    limit = merge_force_segments()
    room = merge_room()
    if (segments < limit and telemetry.pressure()) or (room is not None and bytes_in > room) \
            or disk_full(folder, None, bytes_in):
        merge_waits()
        return True
    return False
