"""Reading the chunks of one search in worker processes.

A search that has to look at every chunk in its time range (an exact count, an
aggregation) spends its time decoding chunks and checking rows, and that work is the
same for every chunk. `Fan` hands the chunks to a pool of worker processes; each
answers, per chunk, with the count of matches, what the aggregations read and which
rows can be on the page (`search.scan_chunk`), and the search puts the answers
together. When the rows of the page are spread over several chunks, the workers read
those too (`Fan.page`); otherwise the process that asked reads them.

The workers are started the first time a search is large enough, and they stay. They
are started with `spawn`: a program that searches at the top level of its main file
must guard that code with `if __name__ == "__main__":`, as with any use of
`multiprocessing`. That is why the pool is on by default only where the main module is
known to be safe (see `default_workers`), and can be set with
`TRAILGREP_CHUNK_SCAN_WORKERS` (0 turns it off).
"""

from __future__ import annotations

import multiprocessing
import os
import sys
import threading
import time
from collections import OrderedDict
from functools import partial
from multiprocessing.pool import Pool
from typing import Any, Dict, List, Optional, Tuple

from ... import searchguard
from ... import measurements
from .. import EngineError

__all__ = ["Fan", "default_workers", "scan", "page", "WORKERS_VARIABLE",
           "MIN_ROWS_VARIABLE"]

WORKERS_VARIABLE = "TRAILGREP_CHUNK_SCAN_WORKERS"
#: For tests: the fewest rows a search reads before it is fanned out (default MIN_ROWS).
#: With it set, one chunk is enough.
MIN_ROWS_VARIABLE = "TRAILGREP_CHUNK_SCAN_MIN_ROWS"
#: The most worker processes used without being asked for more.
MAX_WORKERS = 8
#: A search is fanned out from this many chunks and this many rows to read.
MIN_CHUNKS = 4
MIN_ROWS = 40000
#: Chunks handed to a worker in one go.
BATCH = 2
#: Seconds a search waits for its workers before it reads the chunks itself.
PATIENCE_SECONDS = 600.0
#: Seconds between two looks, while a search waits, at whether the worker processes
#: are still the ones it started with.
WATCH_SECONDS = 0.5
#: Segment files a worker keeps open.
_OPEN_SEGMENTS = 64
#: Seconds the workers of a pool get to end before they are killed.
CLOSE_SECONDS = 3.0

#: An item of a job: `(segment, chunk ordinal, index name, inside, within, paged)`. The
#: segment is named by its `Segment.locator`: a path, or what opens it in a bucket.
Item = Tuple[Any, int, str, bool, bool, bool]
#: An item of a page: `(segment, chunk ordinal, index name, rows)`.
PageItem = Tuple[Any, int, str, List[int]]


def default_workers() -> int:
    """How many worker processes a new engine uses when it was not told.

    `TRAILGREP_CHUNK_SCAN_WORKERS` when set. Otherwise up to `MAX_WORKERS` (never more
    than the processors, less one) when the program was started as a module
    (`python -m trailgrep ...`, the server, the tests) or through an installed
    command, whose main files are guarded; 0 for a script of your own and inside a
    worker process."""
    text = (os.environ.get(WORKERS_VARIABLE) or "").strip()
    if text:
        try:
            return max(0, min(int(text), 64))
        except ValueError:
            return 0
    if multiprocessing.current_process().name != "MainProcess":
        return 0
    main = sys.modules.get("__main__")
    if getattr(main, "__spec__", None) is None:
        return 0
    return max(0, min(MAX_WORKERS, (os.cpu_count() or 1) - 1))


def _while_reader_lives(target: Any, *args: Any, **kwargs: Any) -> None:
    """Do not leave a read-only scan running when its parent is killed."""
    parent = multiprocessing.parent_process()
    if parent is None:
        raise RuntimeError("a scan worker must have a parent")

    def watch() -> None:
        # The spawn sentinel identifies this parent even if its PID is reused.
        # Waiting on it also works during a long scan or a blocked queue read.
        parent.join()
        os._exit(1)  # No caller, no writes to flush, and shared locks may be orphaned.

    threading.Thread(target=watch, name="trailgrep-reader-parent", daemon=True).start()
    try:
        target(*args, **kwargs)
    except BrokenPipeError:
        # The queue can lose its reader just before the sentinel is signalled.
        # Preserve the exception if the reader is still there. Task exceptions
        # themselves are handled by multiprocessing and returned to the caller.
        parent.join(0.25)
        if parent.is_alive():
            raise
        raise SystemExit(1) from None


class _ScanPool(Pool):
    @staticmethod
    def Process(ctx: Any, *args: Any, **kwargs: Any) -> Any:  # noqa: N802
        # Wrap the pool worker, including the send of its result. A task-level
        # check alone misses a crash between finishing a scan and delivery.
        kwargs["target"] = partial(_while_reader_lives, kwargs["target"])
        return ctx.Process(*args, **kwargs)


# The parent is the only writer. A new generation can reuse a slot immediately:
# queued work from the old generation will see a mismatch and skip its batch.
_TICKETS = None
_ACTIVITY = None


def _attach(slots: Any, tickets: Any, active: Any) -> None:
    global _TICKETS, _ACTIVITY
    row = measurements.attach_worker(slots)
    _ACTIVITY = None if row is None else (active, row)
    _TICKETS = tickets


def _worker_time() -> float:
    # Before Python 3.10 on macOS, time.monotonic() starts near zero in
    # each spawned interpreter. A deadline needs a shared clock origin.
    if hasattr(time, "CLOCK_MONOTONIC"):
        return time.clock_gettime(time.CLOCK_MONOTONIC)
    return time.monotonic()


def _guarded(args: Tuple[Any, ...]) -> Any:
    index, generation, deadline, function, task = args
    if _TICKETS[index] != generation:
        return []  # the parent has already abandoned this generation
    left = deadline - _worker_time()
    if left <= 0:
        raise searchguard.SearchTimeout("scan worker deadline exceeded", status=504)
    with searchguard.budget(left, lambda: _TICKETS[index] != generation):
        if _ACTIVITY is None:
            return function(task)
        active, row = _ACTIVITY
        active[row] = generation
        try:
            return function(task)
        finally:
            active[row] = 0


class Fan(object):
    """A pool of worker processes for the searches of one engine object."""

    def __init__(self, workers: int, reference: bool = False,
                 min_rows: Optional[int] = None) -> None:
        self.workers = max(0, int(workers))
        self.reference = bool(reference)
        if min_rows is None:
            text = (os.environ.get(MIN_ROWS_VARIABLE) or "").strip()
            min_rows = int(text) if text.isdigit() else None
        self.min_chunks = MIN_CHUNKS if min_rows is None else 1
        self.min_rows = MIN_ROWS if min_rows is None else min_rows
        self._pool: Any = None
        #: The worker processes the pool was started with (`_workers_of`).
        self._members: Any = None
        self._lock = threading.Lock()
        self._jobs = 0
        self._generation = 0
        self._running: Dict[Any, int] = {}
        self._draining: Dict[Any, list] = {}
        #: How often the pool was replaced because a worker process ended: under a
        #: search, or between two.
        self.replaced = 0

    def alive(self) -> int:
        """Actual workers. A lazy pool starts with no children."""
        pool = self._pool
        return sum(process.is_alive() for process in list(getattr(pool, "_pool", ())))

    def worth(self, chunks: int, rows: int) -> bool:
        """Whether a search that reads this much is handed to the workers."""
        return self.workers > 1 and chunks >= self.min_chunks and rows >= self.min_rows

    def scan(self, body: Dict[str, Any], items: List[Item],
             weigh: bool = False) -> Optional[List[Any]]:
        """`search.scan_chunk` for every item, in order; None when the workers cannot
        be used (they are then not tried again). With `weigh` the aggregation
        documents of a chunk come with the number of events each stands for."""
        pool, job = self._begin()
        if pool is None:
            return None
        batches = [items[at:at + BATCH] for at in range(0, len(items), BATCH)]
        return self._map(pool, scan, [(job, body, self.reference, batch, weigh)
                                      for batch in batches])

    def page(self, items: List[PageItem]) -> Optional[List[Any]]:
        """For every item, in order, the rows asked for of its chunk as
        `(row, number of the event)` pairs in row order; None when the workers cannot
        be used."""
        pool, _ = self._begin()
        if pool is None:
            return None
        return self._map(pool, page, [(self.reference, [item]) for item in items])

    def _begin(self) -> Tuple[Any, str]:
        """The pool, started when this is its first use, and a name for the job.

        A pool whose worker processes are no longer the ones it was started with is
        left for a new one. A worker that ended while no search waited (it was
        killed, or the machine was out of memory) is not seen by `_map`, which looks
        only while it waits. The pool starts another process in its place; and when
        the one that ended was waiting for a task, it died holding the lock the
        others take a task under, so no task of that pool is taken again. Every
        search then waited `PATIENCE_SECONDS`."""
        left = None
        with self._lock:
            if (self._pool is not None and self._members is not None
                    and _workers_of(self._pool) != self._members):
                left, self._pool = self._pool, None
                self.replaced += 1
            if self._pool is None and self.workers > 1:
                try:
                    ctx = multiprocessing.get_context("spawn")
                    tickets = ctx.RawArray("Q", 1024)
                    active = ctx.RawArray("Q", self.workers)
                    self._pool = _ScanPool(
                        self.workers, context=ctx, initializer=_attach,
                        initargs=(measurements.worker_slots(self.workers), tickets, active))
                    self._pool.active_generations = active
                    self._pool.tickets = tickets
                    self._members = _workers_of(self._pool)
                except (OSError, ValueError, RuntimeError):
                    self.workers = 0
            self._jobs += 1
            pool, job = self._pool, "%d-%d" % (os.getpid(), self._jobs)
        if left is not None:
            threading.Thread(target=_end, args=(left,), name="trailgrep-pool-replace",
                             daemon=True).start()
        return pool, job

    def _map(self, pool: Any, function: Any, tasks: List[Any]) -> Optional[List[Any]]:
        result = self._map_once(pool, function, tasks)
        if result is None and getattr(pool, "stranded", False):
            # Replay the whole read-only job once, never merge a partial result
            # or renew the caller's deadline. Other failures use serial fallback.
            searchguard.check()
            replacement, _ = self._begin()
            if replacement is not None:
                return self._map_once(replacement, function, tasks)
        return result

    def _map_once(self, pool: Any, function: Any, tasks: List[Any]) -> Optional[List[Any]]:
        searchguard.check()
        generation = 0
        remaining = searchguard.remaining()
        ticket = None
        waited = None
        with self._lock:
            if self._pool is not pool:
                return None
            if remaining is not None and hasattr(pool, "tickets"):
                ticket = next((i for i, value in enumerate(pool.tickets) if not value), None)
                if ticket is None:
                    raise EngineError("too many concurrent worker jobs", status=429)
                self._generation += 1
                pool.tickets[ticket] = generation = self._generation
            self._running[pool] = self._running.get(pool, 0) + 1
        try:
            if ticket is not None:
                deadline = _worker_time() + remaining
                tasks = [(ticket, generation, deadline, function, task) for task in tasks]
                function = _guarded
            with self._lock:
                # What the pool was started with, not what it has now: one whose
                # worker ended after `_begin` looked is then seen at the first look.
                if self._pool is not pool:
                    return None
                started_with = self._members
            if started_with is None:
                started_with = _workers_of(pool)
            waited = pool.map_async(function, tasks, 1)
            until = time.monotonic() + PATIENCE_SECONDS
            while True:
                try:
                    delay = max(0.0, min(WATCH_SECONDS, until - time.monotonic()))
                    parts = waited.get(searchguard.wait_time(delay))
                    searchguard.check()
                    break
                except multiprocessing.TimeoutError:
                    searchguard.check()
                    if self._pool is not pool or _workers_of(pool) != started_with:
                        # A worker process ended while this call waited: it was killed,
                        # or the machine was out of memory. A pool starts another in
                        # its place, but it does not say which chunks went with the one
                        # that ended and never hands them out again; and a worker that
                        # ended while it waited for a task still holds the lock the
                        # others take a task under. So this call reads its chunks
                        # itself, at once, and the next one gets a new pool.
                        self._replace(pool)
                        return None
                    if time.monotonic() >= until:
                        raise
        except (searchguard.SearchTimeout, searchguard.SearchCancelled):
            # Invalidate only this generation. Running peers remain eligible.
            if waited is not None and not waited.ready():
                self._abandon(pool, waited, len(tasks), generation)
            raise
        except EngineError:
            raise    # a worker said what is wrong with the index: the pool is fine
        except Exception:  # noqa: BLE001 - a pool that broke: read the chunks here instead
            # A concurrent cancellation can retire this pool between _begin
            # and map_async. Never disable workers belonging to its successor.
            with self._lock:
                if self._pool is not pool:
                    return None
                self._pool = None
                self.workers = 0
            _end(pool)
            return None
        finally:
            with self._lock:
                if ticket is not None:
                    pool.tickets[ticket] = 0
                self._running[pool] -= 1
                if not self._running[pool]:
                    del self._running[pool]
        return [result for part in parts for result in part]

    def _abandon(self, pool: Any, result: Any, count: int, generation: int) -> None:
        with self._lock:
            if pool is not self._pool:
                return
            jobs = self._draining.setdefault(pool, [])
            jobs.append((result, count, time.monotonic(), generation))
            if len(jobs) > 1:
                return
        threading.Thread(target=self._drain, args=(pool,), daemon=True,
                         name="trailgrep-scan-drain").start()

    def _drain(self, pool: Any) -> None:
        # At most one monitor per pool. A healthy peer must never be forced
        # onto serial fallback by a different request's deadline or hang-up.
        while True:
            time.sleep(0.1)
            with self._lock:
                jobs = self._draining[pool]
                jobs[:] = [j for j in jobs if not j[0].ready()]
                if self._pool is not pool or not jobs:
                    del self._draining[pool]
                    return
                now = time.monotonic()
                if pool in self._running:
                    # A large abandoned batch may occupy only one worker. Never
                    # infer saturation from its size when peers are waiting.
                    overdue = {g for _, _, t, g in jobs if g and now - t >= 1.0}
                    active = getattr(pool, "active_generations", ())
                    if len(active) != self.workers or not all(g in overdue for g in active):
                        continue
                    pool.stranded = True
                elif (sum(n for _, n, t, _ in jobs if now - t >= 1.0) < self.workers
                      and all(now - t < 30.0 for _, _, t, _ in jobs)):
                    # Give one stranded worker a longer grace period at idle.
                    continue
                del self._draining[pool]
                self._pool = None
                self.replaced += 1
                break
        _end(pool)

    def _replace(self, pool: Any) -> None:
        """Leave `pool`, unless another call already did: the next call starts a new
        one. The old one is ended beside the searches, which do not wait for it."""
        with self._lock:
            if self._pool is not pool:
                return
            self._pool = None
            self.replaced += 1
        threading.Thread(target=_end, args=(pool,), name="trailgrep-pool-replace",
                         daemon=True).start()

    def close(self) -> None:
        with self._lock:
            pool, self._pool = self._pool, None
        if pool is not None:
            _end(pool)


def _workers_of(pool: Any) -> Any:
    """The process ids of the workers a pool has now, or None where a pool does not
    show them (then nothing is concluded from them)."""
    try:
        return frozenset(process.pid for process in list(pool._pool))
    except (AttributeError, TypeError):
        return None


def _end(pool: Any) -> None:
    """End the workers of a pool, and do not wait for ever. `Pool.terminate` takes the
    lock of the task queue, and a worker that was killed while it waited for a task
    died holding it. That happens when the whole process group is told to stop at
    once, as `systemctl stop` does without `KillMode=mixed`: the program then never
    stopped. Past `CLOSE_SECONDS` the workers are killed and the pool is left."""
    ending = threading.Thread(target=pool.terminate, name="trailgrep-pool-end", daemon=True)
    ending.start()
    ending.join(CLOSE_SECONDS)
    if not ending.is_alive():
        return
    for process in list(getattr(pool, "_pool", None) or []):
        try:
            process.kill()
        except Exception:  # noqa: BLE001 - gone already
            pass


# -- in a worker process --------------------------------------------------------------------

_JOB: List[Any] = [None, None]                      # the id of the last job and its state
_SEGMENTS: "OrderedDict[Any, Any]" = OrderedDict()   # open segments, the oldest first
_FORMATS: Dict[bool, Any] = {}                       # the formats, by `reference`


def _segment(locator: Any, formats: Any) -> Any:
    """The open segment a locator names (`Segment.locator`); the least recently used
    are closed."""
    from .segment import Segment

    segment = _SEGMENTS.get(locator)
    if segment is None:
        if isinstance(locator, str):
            segment = Segment(locator, formats.open_index, sliced=formats.sliced)
        else:
            from .remote import open_segment

            segment = open_segment(locator, formats)
        _SEGMENTS[locator] = segment
        while len(_SEGMENTS) > _OPEN_SEGMENTS:
            _SEGMENTS.popitem(last=False)
    else:
        _SEGMENTS.move_to_end(locator)
    return segment


def scan(task: Tuple[Any, ...]) -> List[Any]:
    """Runs in a worker: the chunks of one batch of one search, as `(name of the job,
    body, reference, items)` and, when the aggregation documents are to be weighed
    (`search.scan_chunk`), True after them."""
    from ..fake import plan_search
    from . import search
    from .store import Formats

    job_id, body, reference, items = task[:4]
    weigh = len(task) > 4 and bool(task[4])
    if _JOB[0] != job_id:
        formats = Formats(True if reference else None)
        _JOB[0], _JOB[1] = job_id, (search.Job(plan_search(body), body, formats.decode,
                                               formats.token_hash), formats)
    job, formats = _JOB[1]
    out = []
    for path, ordinal, index, inside, within, paged in items:
        searchguard.check()
        segment = _segment(path, formats)
        out.append(search.scan_chunk(job, segment, ordinal, index, inside, within, paged,
                                     weigh))
    return out


def page(task: Tuple[bool, List[PageItem]]) -> List[Any]:
    """Runs in a worker: some rows of the chunks of one batch, for the page of a
    search."""
    from . import search
    from .store import Formats

    reference, items = task
    formats = _FORMATS.get(reference)
    if formats is None:
        formats = _FORMATS[reference] = Formats(True if reference else None)
    out = []
    for path, ordinal, index, rows in items:
        searchguard.check()
        segment = _segment(path, formats)
        out.append(search.page_rows(segment, ordinal, index, rows, formats.decode))
    return out
