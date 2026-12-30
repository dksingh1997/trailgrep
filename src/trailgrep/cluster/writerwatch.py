"""Watch each claimer's progress independently of the lease renewal thread.

Each child writes one fixed-size shared row. A frozen or killed worker cannot
strand a lock in a scrape or the watchdog, and its replacement keeps cumulative
counters. These snapshots are diagnostic. Only the durable job state can say
what was committed across a crash.
"""

from __future__ import annotations

import time
from typing import Any, Dict, Optional

from . import telemetry

_COUNTERS = ("events_committed_total", "events_rejected_total", "batch_failed_total", "raw_bytes_total",
             "lease_failures_total", "lease_lost_total", "lease_renewals_total",
             "lease_contentions_total", "checkpoint_failures_total", "checkpoint_rechecks_total",
             "pressure_pauses_total",
             "batch_count_total", "batch_duration_seconds_total", "index_bytes_total",
             # Reads of a file of the source that failed because of the store.
             "source_failures_total")
_GAUGES = ("busy_workers", "partitions_held", "pending_receipts", "pending_objects",
           "pending_bytes")
_TIMES = ("last_progress_timestamp_seconds", "last_commit_timestamp_seconds")
_FIELDS = {key: pos for pos, key in enumerate(
    _COUNTERS + _GAUGES + _TIMES + ("deadline", "ready", "since", "oldest_pending", "alive", "recovery_start",
                                    # Since when this worker counts a receipt as pending.
                                    "pending_since"))}
_COUNT = len(_FIELDS)
_WIDTH = _COUNT + len(telemetry.BUCKETS) + 1


def shared_time() -> float:
    """Monotonic seconds with the same origin in the parent and child.

    On macOS before Python 3.10, time.monotonic() starts near zero in every
    spawned interpreter. A worker deadline based on that clock can already be
    expired in its supervisor. Windows has a shared monotonic clock.
    """
    if hasattr(time, "CLOCK_MONOTONIC"):
        return time.clock_gettime(time.CLOCK_MONOTONIC)
    return time.monotonic()


class StopFlag:
    """Only the parent writes the flag. No child can die owning an Event lock."""

    def __init__(self, context: Any):
        self.value = context.RawValue("b", 0)

    def is_set(self) -> bool:
        return bool(self.value.value)

    def set(self) -> None:
        self.value.value = 1

    def wait(self, seconds: float) -> None:
        if not self.is_set():
            time.sleep(min(seconds, 0.25))


class Progress:
    """One producer per row. Renewal counts have a dedicated producer."""

    def __init__(self, seconds: int, context: Any = None):
        self.seconds = seconds
        self.row = [0.0] * _WIDTH if context is None else context.RawArray("d", _WIDTH)
        self.reset()

    def reset(self) -> None:
        for field in _GAUGES + ("ready", "since", "oldest_pending"):
            self.set(field, 0)
        self.set("alive", 1)
        # Startup includes interpreter import, opening the index and verifying
        # the shared job. A short test timeout must not kill a booting child.
        self.set("deadline", shared_time() + max(self.seconds, 30))

    def set(self, field: str, value: float) -> None:
        if field == "pending_receipts":
            # The time this worker's count of pending receipts left zero. The node
            # tells from it how long one worker has had a publication unsettled,
            # whatever its other workers commit meanwhile (`Watch.stats`).
            since = _FIELDS["pending_since"]
            if not value:
                self.row[since] = 0
            elif not self.row[since]:
                self.row[since] = time.time()
        self.row[_FIELDS[field]] = value

    def get(self, field: str) -> float:
        return self.row[_FIELDS[field]]

    def inc(self, field: str, amount: int = 1) -> None:
        self.row[_FIELDS[field]] += amount

    def stale(self, now: float) -> bool:
        return bool(self.get("alive") and now >= self.get("deadline"))

    def failed(self) -> None:
        """The supervisor saw an unexpected death. Keep the first time across failed boots."""
        if not self.get("recovery_start"):
            self.set("recovery_start", shared_time())

    def touch(self, wait: float = 0, ready: bool = True) -> None:
        # Long polling a quiet source or waiting for capacity is intentional.
        now = shared_time()
        self.set("deadline", now + self.seconds + wait)
        self.set("ready", int(ready))
        since = self.get("recovery_start")
        if ready and since:
            self.set("recovery_start", 0)
            telemetry.observe("writer_recovery_seconds", now - since)
        self.set("last_progress_timestamp_seconds", time.time())

    def advancing(self) -> None:
        """Record work on listings or state without announcing a successful recovery.

        Unlike a timer thread, only the claimer that advances the iterator can
        extend its own deadline. Avoid a shared-array write for every object.
        """
        now = shared_time()
        if now + self.seconds - self.get("deadline") >= min(1.0, self.seconds / 3):
            self.set("deadline", now + self.seconds)
            self.set("last_progress_timestamp_seconds", time.time())

    def acquired(self) -> None:
        self.set("partitions_held", 1)
        self.set("since", shared_time())
        self.touch()

    def released(self, unsettled: bool = False) -> None:
        """The part is given back. After a pass that failed with the lease held
        (`unsettled`), the receipts it left pending stay on their gauge: the
        publication is as unsettled as it was, and a gauge that fell to zero between
        two tries would keep the alert on a stalled publication from ever holding.
        The next pass counts them again, or `settled` takes them off."""
        for field in _GAUGES + ("since", "oldest_pending"):
            if not (unsettled and field == "pending_receipts"):
                self.set(field, 0)

    def settled(self) -> None:
        """A pass took no part: what an earlier pass left pending is in the hands of
        another holder, who counts it, or it is done."""
        self.set("pending_receipts", 0)

    def batch(self, start: float, committed: Optional[int]) -> None:
        elapsed = max(0.0, time.monotonic() - start)
        self.inc("batch_count_total")
        self.row[_FIELDS["batch_duration_seconds_total"]] += elapsed
        for i, upper in enumerate(telemetry.BUCKETS):
            if elapsed <= upper:
                self.row[_COUNT + i] += 1
        self.row[_WIDTH - 1] += 1
        if committed is None:
            self.inc("batch_failed_total")
        elif committed:
            self.inc("events_committed_total", committed)
            self.set("last_commit_timestamp_seconds", time.time())
        self.set("busy_workers", 0)
        self.touch(ready=committed is not None)


def unsettled_for(worker: Progress, now: float) -> float:
    """Seconds one worker has had a publication pending and committed nothing: since
    its count of pending receipts left zero, or since its own last commit if that is
    later. Zero for a worker with nothing pending.

    The node's gauges are sums and its commit time is the newest of any worker, so a
    worker that commits hides another whose publication no try can settle. This is the
    one figure that is taken for each worker before the workers are put together."""
    since = worker.get("pending_since")
    if not worker.get("pending_receipts") or not since:
        return 0.0
    return max(0.0, now - max(since, worker.get("last_commit_timestamp_seconds")))


class Watch:
    def __init__(self, workers: int, seconds: int, context: Any = None):
        self.workers = [Progress(seconds, context) for _ in range(workers)]
        self.restarts = self.stalls = 0
        self.stopping = False

    def ready(self) -> bool:
        now = shared_time()
        return not self.stopping and all(
            p.get("alive") and p.get("ready") and not p.stale(now) for p in self.workers)

    def stats(self) -> Dict[str, Any]:
        now = shared_time()
        alive = [p for p in self.workers if p.get("alive")]
        out = {"writer_" + field: sum(p.get(field) for p in self.workers)
               for field in _COUNTERS}
        out.update({"writer_" + field: sum(p.get(field) for p in alive)
                    for field in _GAUGES})
        out.update({"writer_" + field: max(p.get(field) for p in self.workers)
                    for field in _TIMES})
        # Clamp from +Inf down, maintaining cumulative bucket order even
        # if a worker records a new sample while a reader is scraping.
        counts = [sum(p.row[i] for p in self.workers) for i in range(_COUNT, _WIDTH)]
        for i in range(len(counts) - 1, 0, -1):
            counts[i - 1] = min(counts[i - 1], counts[i])
        out.update(
            writer_batch_duration_seconds=(counts, out["writer_batch_duration_seconds_total"]),
            writer_workers_configured=len(self.workers),
            writer_workers_alive=len(alive),
            writer_workers_stalled=sum(p.stale(now) for p in alive),
            writer_worker_restarts_total=self.restarts,
            writer_worker_stalls_total=self.stalls,
            writer_oldest_pending_seconds=max(
                [0.0] + [time.time() - p.get("oldest_pending") for p in alive
                         if p.get("oldest_pending")]),
            writer_unsettled_publication_seconds=max(
                [0.0] + [unsettled_for(p, time.time()) for p in alive]),
        )
        return out
