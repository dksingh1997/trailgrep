"""Background queries: `POST /v1/query/jobs`, `GET` and `DELETE /v1/query/jobs/{id}`.

A job runs in a worker thread as the principal that created it, so the caller's data
scope applies exactly as it does to `POST /v1/query`.

State (status, progress, row count, error, owner, expiry) is a record of the store kind
`query_jobs` with `"record": "job"`. The rows themselves stay in this process's memory
until the job expires; a job found in the store without them (the server restarted) is
reported as `failed` with the code `job_lost`.

More than one process. Two server processes may share a data directory (an `api` and a
`worker` process, or a standby; `trailgrep.server.role`), and each has a manager of its
own over the one store. A job belongs to the process that made it: its record names
that process (`holder`) and when it last said it was alive (`holder_at`, written every
`BEAT_SECONDS` for each job the process holds). Another process leaves such a job
alone: it does not end it as lost when it sweeps, lists or reads. It ends it only when
the holder is known to be gone: it gave the job up when it stopped, it has said nothing
for `HOLDER_SILENT_SECONDS`, or it ran on this machine and its process no longer
exists. A request for the rows of a job that another live process holds is refused
with 409 `job_elsewhere`: the rows are in that process's memory, and an answer of
"done" with no rows would read as an empty result.

Status: `queued` -> `running` -> `done`, `failed` or `cancelled`.

Progress. A query that is only a filter is run over slices of its time range, newest
first, so `progress` is the share of the range read so far and the rows found so far can
be paged while it runs. Any other query (stages, `let`, subqueries) cannot be cut up: it
is one call, and `progress` goes from 0 to 1 when it returns.

Cancelling. Every query a worker runs is run inside a search budget
(`trailgrep.searchguard`) that carries the job's cancel signal. A search asks that budget
between the pieces of work it does, so the search of a job that was cancelled or removed,
or whose server is stopping, ends at its next check: it does not read on to throw the
result away. The job is then `cancelled`, not `failed`.

Ownership. A job belongs to the principal that created it (the API key, or the user's
sessions). Anyone else gets "no such job", whatever their role.

Access. The rows of a job were read under the owner's data scope of that moment: the
indexes their roles open, the filters on them and the fields that are hidden. For every
query a worker makes it reads the owner's rights once, runs the query under exactly
those (`held.current`, `app.query(..., access=...)`) and keeps the mark of that scope
with the rows. The rows are shown only to a caller whose scope is that one now. When it
is not (a role was changed, the account was disabled) the job ends as `failed` with the
code `access_changed` and its rows are dropped; the query can be run again. This is
checked when the job is read, when the jobs are listed and, for a job that runs, before
and after each query it makes, so a job never holds rows of two scopes. A job that has
read nothing yet is not ended: it runs under the scope of the moment it runs.

Limits. One caller may have `query_jobs_max_per_owner` jobs queued or running (a server
setting; ten when it is not set). The next one is refused with 429 `too_many_jobs`. The
whole process takes `query_jobs_max_active` of them (a hundred); past that a new job of
any caller is refused with 429 `job_queue_full`. The counts and the new job are one step
under the manager's lock, so requests that arrive at the same moment cannot all be let
in.

Memory. The rows of all jobs together may take `query_jobs_max_result_bytes` of memory
(a server setting; 512 MiB). What a row takes is estimated from its size as JSON text
(`weigh`). When the rows a job has just read do not fit, results of jobs that are done
are dropped until they do: first those of the caller that holds the most, and of that
caller the one read longest ago. Such a job becomes `failed` with the code
`result_dropped`; the query can be run again. Rows of a job that still runs are never
dropped. A caller that holds less than the one whose job is reading is not pushed out:
when the most is held by the reading job's own caller and it has no finished result
left to give, that job keeps the rows that fit, and says so (`more` and a note).

A job as the API shows it: `job_id`, `status`, `progress` (0 to 1), `query`, `start`,
`end`, `max_rows` (the most rows it keeps), `total_rows` (rows it holds now), `more`,
`error`, `created_at`, `started_at`, `finished_at`, `expires_at`.
`GET /v1/query/jobs/{id}` adds one page of the rows: `offset`, `limit` (the page size)
and `result`, which has the shape `POST /v1/query` returns.

Is the result cut? `more` on the job, and `result.meta.more`, are true when rows that
match are not among the rows the job holds: it reached `max_rows` with events left, a
part of the time range held more events than one query may return, or a scan limit
stopped a read. A note in `result.meta.notes` says which. The answer comes from what
each query reported (`meta.more`), and, for a job that filled up before it reached the
start of its range, from one count of what is left; it is never a guess from row counts.
`more` is false while the job has not finished.

How many match? `result.meta.matched` is what matches in the whole time range when
`result.meta.exact` is true, as for `POST /v1/query`. A job that stops before the start
of its range (it is full, or the memory for rows is) adds that one count of what is
left to what its slices reported, so the number is not the count of the part it read.
When the count is none (the engine cannot answer the filter by itself, or a limit
stopped the count), `exact` is false and `matched` is what was counted.

When the store or a worker fails. What a job is (queued, running, done) is a record in
the store, and a worker reads and writes it. Nothing a job does ends its worker: a read
or a write of the record that fails is tried again for `STORE_PATIENCE_SECONDS`, and
what still fails then is the trouble of that one job. A job whose record cannot be read
ends as `failed` (`internal_error`) without having run. A job whose progress cannot be
written runs on. A job that ended while the store took no write keeps how it ended in
memory (`_Run.owed`); it is shown as failed at once when it failed, and the beat writes
its final state as soon as the store takes it (`JobManager._reconcile`). The beat does
the same for a cancel and for dropped rows whose write failed, and it ends as failed a
job whose worker went without a word. So no job stays `queued` or `running` because of
a failure around it for longer than one beat after the store answers again.

A worker thread that ends all the same (nothing in this module lets it) is replaced:
by itself as its last act, when the next job is made, at the next beat, and at the
scheduler's next tick. So is the thread that beats. A worker says on the job which
thread took it (`_Run.taker`), so the job such a thread had in hand is seen, and ended
as `failed` (`internal_error`), by the same look that replaces the thread: within one
beat. A job whose turn in the queue was lost with a worker is queued again once two
beats in a row have seen it with no worker and an empty queue. `JobManager.health`
counts what went wrong, and the metrics page shows it (`trailgrep.server.selfmetrics`).
"""

import inspect
import json
import math
import os
import queue
import secrets
import socket
import threading
import traceback
from time import monotonic
from typing import Any, Callable, Dict, List, Optional, Tuple

from .. import searchguard
from ..core.diagnostics import failure_trace
from ..engine import EngineError
from ..query import QueryError
from ..query.result import new_meta
from . import settings
from .errors import QueryApiError, bad_request, not_found
from .export import can_slice
from .held import current, scope_mark
from .timerange import rfc3339

__all__ = ["JobManager", "time_slices", "weigh", "KIND", "ACTIVE", "DEFAULT_ROWS", "MAX_PAGE",
           "BEAT_VARIABLE", "BEAT_SECONDS", "HOLDER_SILENT_VARIABLE", "HOLDER_SILENT_SECONDS",
           "STORE_PATIENCE_VARIABLE", "STORE_PATIENCE_SECONDS", "STOP_VARIABLE",
           "STOP_SECONDS"]

KIND = "query_jobs"
ACTIVE = ("queued", "running")
DEFAULT_ROWS = 10000
DEFAULT_PAGE = 100
MAX_PAGE = 10000
MAX_SLICES = 16
MIN_SLICE_SECONDS = 60
#: The server settings `query_jobs_max_per_owner`, `query_jobs_max_active` and
#: `query_jobs_max_result_bytes` when the app has none: the server's own defaults.
MAX_ACTIVE_PER_OWNER = 10
MAX_ACTIVE = 100
MAX_RESULT_BYTES = 512 << 20
#: Bytes of memory a row takes for each byte of its JSON text. Measured on CPython 3.9
#: with events and with table rows read back from JSON: 5.9 and 6.0.
MEMORY_PER_TEXT_BYTE = 6
SWEEP_SECONDS = 60


def _seconds(variable: str, default: float, least: float, most: float) -> float:
    """A number of seconds from the environment, read once when the program starts:
    `default` when the variable is not set or is no number, and never outside `least`
    to `most`."""
    text = os.environ.get(variable, "").strip()
    try:
        found = float(text) if text else default
    except ValueError:
        found = default
    if found != found:  # "nan"
        found = default
    return max(least, min(found, most))


#: A process says this often, on every job it holds, that it is alive
#: (`JobManager.beat`), and looks after its jobs and its workers: it writes the final
#: state of a job that could not be written when the job ended, and replaces a worker
#: thread that ended. `TRAILGREP_QUERY_JOB_BEAT_SECONDS`, from one second to an hour.
BEAT_VARIABLE = "TRAILGREP_QUERY_JOB_BEAT_SECONDS"
DEFAULT_BEAT_SECONDS = 15.0
BEAT_SECONDS_LEAST, BEAT_SECONDS_MOST = 1.0, 3600.0
BEAT_SECONDS = _seconds(BEAT_VARIABLE, DEFAULT_BEAT_SECONDS, BEAT_SECONDS_LEAST,
                        BEAT_SECONDS_MOST)  # type: float
#: A job whose process has said nothing for this long is lost. Several beats and a
#: sweep fit in it, so a process that is busy or was paused for a moment keeps its jobs.
#: `TRAILGREP_QUERY_JOB_HOLDER_SILENT_SECONDS`, up to a week, and never less than
#: `SILENT_BEATS` beats: a silence shorter than the time between two beats would have
#: every job of another process taken for lost. Processes that share a data directory
#: need the same two values.
HOLDER_SILENT_VARIABLE = "TRAILGREP_QUERY_JOB_HOLDER_SILENT_SECONDS"
DEFAULT_HOLDER_SILENT_SECONDS = 90.0
HOLDER_SILENT_MOST = 7 * 86400.0
SILENT_BEATS = 3
HOLDER_SILENT_SECONDS = max(
    _seconds(HOLDER_SILENT_VARIABLE, DEFAULT_HOLDER_SILENT_SECONDS, BEAT_SECONDS_LEAST,
             HOLDER_SILENT_MOST), SILENT_BEATS * BEAT_SECONDS)  # type: float
#: How long a worker tries again when a read or a write of a job's record fails
#: (`JobManager._patiently`), before that failure is the job's. A store that was busy
#: for a moment then costs nobody their job. `0`: one try.
#: `TRAILGREP_QUERY_JOB_STORE_PATIENCE_SECONDS`, up to a minute.
STORE_PATIENCE_VARIABLE = "TRAILGREP_QUERY_JOB_STORE_PATIENCE_SECONDS"
DEFAULT_STORE_PATIENCE_SECONDS = 2.0
STORE_PATIENCE_MOST = 60.0
STORE_PATIENCE_SECONDS = _seconds(STORE_PATIENCE_VARIABLE, DEFAULT_STORE_PATIENCE_SECONDS,
                                  0.0, STORE_PATIENCE_MOST)  # type: float
#: The wait before the second try, doubled before each later one up to the longest.
STORE_FIRST_PAUSE_SECONDS = 0.05
STORE_LONGEST_PAUSE_SECONDS = 0.5
#: How long `JobManager.stop` waits for the workers to end, all of them together. Their
#: searches were told to stop; one that does not look is left to end with the process.
#: `TRAILGREP_QUERY_JOB_STOP_SECONDS`, up to a minute. `0`: no waiting.
STOP_VARIABLE = "TRAILGREP_QUERY_JOB_STOP_SECONDS"
DEFAULT_STOP_SECONDS = 2.0
STOP_SECONDS_MOST = 60.0
STOP_SECONDS = _seconds(STOP_VARIABLE, DEFAULT_STOP_SECONDS, 0.0,
                        STOP_SECONDS_MOST)  # type: float
#: A job has no deadline of its own: the server gives each query a job runs the deadline
#: every search has. The budget a worker opens only carries the job's cancel signal to
#: the running search, and a budget needs a time: this one, which no search reaches.
NO_DEADLINE = 366 * 86400.0
FULL_NOTE = ("Only the first %d %s are kept; narrow the time range, add a filter or raise "
             "`limit`.")
_GAP = "part of the time range matched more events than one query may return"
GAP_NOTE = _GAP + " (%d), so its oldest events were left out; use a shorter time range"
CROWDED_NOTE = ("The memory the server keeps for the rows of query jobs is full (the server "
                "setting `query_jobs_max_result_bytes`), so only the first %d %s are kept; "
                "remove jobs whose rows you have read, or narrow the query.")
ACCESS_CHANGED = {
    "code": "access_changed",
    "message": "What you may read changed after this job read its rows: an index, a filter "
               "or a hidden field of your roles. The rows were dropped. Run the query "
               "again."}
ACCESS_ENDED = {
    "code": "access_changed",
    "message": "The account, session or API key this job ran as is no longer active, so "
               "its rows were dropped. Run the query again once you are signed in."}
#: `_view` was not told the caller's data scope: it compares nothing and shows no rows.
_UNASKED = object()
RESULT_DROPPED = {
    "code": "result_dropped",
    "message": "The server needed the memory this job's rows took for newer results (the "
               "server setting query_jobs_max_result_bytes), so the rows were dropped. Run "
               "the query again."}
#: The record of the job could not be read when its worker came to it.
RECORD_UNREAD = {
    "code": "internal_error",
    "message": "The server could not read the record of this job, so the job did not run. "
               "The error was logged. Run the query again."}
#: The worker of the job met something nobody foresaw, or went without a word.
WORKER_ERROR = {
    "code": "internal_error",
    "message": "The worker that ran this job stopped before the job ended. The error was "
               "logged. Run the query again."}
#: What `JobManager.health` counts.
COUNTS = ("store_errors", "worker_errors", "workers_replaced", "workers_not_started",
          "turns_requeued")


def _place() -> Optional[str]:
    """Where this process's id can be looked up (`trailgrep.store.lease.place_of`), or
    None when that cannot be said: then no holder is taken for gone by its process id."""
    try:
        from ..store.lease import place_of
        return place_of(socket.gethostname())
    except Exception:  # noqa: BLE001 - then only the silence of a holder says it is gone
        return None


def _setting(app: Any, name: str, default: int) -> int:
    """A server setting that is a whole number above zero, or `default` when the app has
    none. The server checks its settings when it starts; an app made by hand may hold
    anything."""
    try:
        value = (getattr(app, "config", None) or {}).get(name)
    except Exception:  # noqa: BLE001 - a stand-in app whose settings cannot be read
        value = None
    if isinstance(value, int) and not isinstance(value, bool) and value >= 1:
        return value
    return default


def _takes(function: Any, parameter: str) -> bool:
    """True when `function` takes the keyword `parameter`."""
    try:
        parameters = inspect.signature(function).parameters
    except (TypeError, ValueError):
        return False
    return parameter in parameters or any(
        item.kind is inspect.Parameter.VAR_KEYWORD for item in parameters.values())


def weigh(row: Any) -> int:
    """About the bytes of memory one row takes: its length as JSON text, times what a
    row in memory takes for each byte of that text."""
    try:
        text = json.dumps(row, default=str, separators=(",", ":"))
    except (TypeError, ValueError):  # keys that are not text, a value that refers to itself
        text = repr(row)
    return MEMORY_PER_TEXT_BYTE * len(text)


def time_slices(start: int, end: int) -> List[Tuple[int, int]]:
    """`[start, end)` cut into at most 16 ranges of at least a minute, newest first."""
    count = max(1, min(MAX_SLICES, (end - start) // MIN_SLICE_SECONDS))
    width = int(math.ceil((end - start) / float(count)))
    slices = []
    upper = end
    while upper > start:
        lower = max(start, upper - width)
        slices.append((lower, upper))
        upper = lower
    return slices


class _AccessChanged(Exception):
    """The owner's data scope is not the one the job's rows were read under."""

    def __init__(self, error: Dict[str, Any]):
        Exception.__init__(self, error["message"])
        self.error = error


class _Run(object):
    """What a job holds in memory: who runs it, its rows and its signals."""

    def __init__(self, principal: Any):
        self.principal = principal
        self.owner = principal.id
        self.cancel = threading.Event()
        self.finished = threading.Event()
        self.columns = None  # type: Optional[List[str]]
        self.rows = []  # type: List[Any]   table rows, or events when `columns` is None
        self.meta = new_meta()
        #: The mark of the data scope every query of the job ran under (`held`). None
        #: until the first of them has returned: until then nothing is held.
        self.scope = None  # type: Optional[str]
        #: About the bytes of memory the rows take (`weigh`).
        self.size = 0
        #: The job is done and holds its result: one that may be dropped to make room.
        self.done = False
        #: When the rows were last added to or read. A count, not a time.
        self.used = 0
        #: Why the rows were taken from a job that held them: what its `error` then is.
        #: The store's record follows; until it has, this is what the job is shown as.
        self.gone = None  # type: Optional[Dict[str, Any]]
        #: How the job ended, when the store did not take the write that says so: what
        #: `JobManager._settle` takes (status, error, rows, more, began). The beat writes
        #: it once the store takes it. None: nothing is owed.
        self.owed = None  # type: Optional[Tuple[Any, ...]]
        #: The worker thread that took the job from the queue. None: no worker has. A
        #: job that is not `finished` and whose taker is no longer alive has no worker:
        #: the manager ends it (`JobManager._orphaned`).
        self.taker = None  # type: Optional[threading.Thread]
        #: The manager saw that the job's worker thread is gone and is ending the job.
        self.orphaned = False
        #: The manager saw the job with no worker and nothing waiting in the queue.
        self.waited = False


class JobManager(object):
    def __init__(self, app: Any, workers: int = 2):
        self.app = app
        self.workers = max(int(workers), 1)
        self._runs = {}  # type: Dict[str, _Run]
        #: The jobs of this process that are queued or running, and whose each is.
        self._active = {}  # type: Dict[str, str]
        #: About the bytes of memory the rows of all jobs take, and the count behind
        #: `_Run.used`.
        self._held = 0
        self._uses = 0
        self._lock = threading.Lock()
        self._queue = queue.Queue()  # type: queue.Queue
        self._threads = []  # type: List[threading.Thread]
        self._stopped = False
        self._swept_at = None  # type: Optional[float]
        #: This process among those that share the store: the mark its jobs carry.
        self._holder = "p_" + secrets.token_hex(8)
        self._pid = os.getpid()
        self._place = _place()
        self._beats = threading.Event()  # set: the thread that beats is to end
        self._beater = None  # type: Optional[threading.Thread]
        #: Worker threads were started once: from then on the ones that end are replaced.
        self._working = False
        #: How many worker threads were ever started: the number in the next one's name.
        self._made = 0
        #: What went wrong around jobs since the process started (`health`). A lock of
        #: its own, so that it can be counted with or without the manager's lock held.
        self._counts = dict.fromkeys(COUNTS, 0)  # type: Dict[str, int]
        self._tally = threading.Lock()

    # -- the API -----------------------------------------------------------------

    def create(self, principal: Any, text: str, start: Optional[int], end: Optional[int],
               limit: Optional[int] = None, max_scan: Optional[int] = None,
               source: str = "api") -> Dict[str, Any]:
        """Check the query, record the job and queue it. Returns the job without rows."""
        from ..query import parse
        if self._stopped:
            raise QueryApiError(503, "unavailable", "The server is shutting down.")
        parse(text)  # a query that does not parse is refused now, not in the worker
        self._sweep_if_due()
        cap = settings.load(self.app)["job_max_rows"]
        if limit is None:
            limit = min(DEFAULT_ROWS, cap)
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise bad_request("`limit` must be a whole number from 1 to %d." % cap, "limit")
        owner = principal.id
        most = _setting(self.app, "query_jobs_max_per_owner", MAX_ACTIVE_PER_OWNER)
        most_of_all = _setting(self.app, "query_jobs_max_active", MAX_ACTIVE)
        now = self.app.now()
        body = {
            "record": "job", "owner": owner, "owner_name": getattr(principal, "username", None),
            "query": text, "start": start, "end": end, "limit": min(limit, cap),
            "max_scan": max_scan, "source": source, "status": "queued", "progress": 0.0,
            "rows": 0, "more": False, "error": None, "created_at": now, "started_at": None,
            "finished_at": None, "expires_at": None,
            # The process that runs it and holds its rows, and its last sign of life.
            "holder": self._holder, "holder_at": now, "holder_pid": self._pid,
            "holder_place": self._place,
        }
        # One step under the lock: the counts, the record and its run. Counted apart from
        # the creating, requests that arrive together would each count before any had
        # made its job, and all be let in. And `_lost` looks under the same lock, so it
        # never sees a new job as one whose rows are gone.
        with self._lock:
            if self._stopped:
                raise QueryApiError(503, "unavailable", "The server is shutting down.")
            mine = sum(1 for holder in self._active.values() if holder == owner)
            if mine >= most:
                raise QueryApiError(429, "too_many_jobs", "You already have %d query jobs "
                                    "queued or running. Wait for one to finish or cancel "
                                    "one." % mine)
            if len(self._active) >= most_of_all:
                raise QueryApiError(429, "job_queue_full", "The server already has %d query "
                                    "jobs queued or running, and takes no more until some "
                                    "of them have finished. Try again later."
                                    % len(self._active))
            record = self.app.store.create(KIND, body, actor=principal)
            self._runs[record.id] = _Run(principal)
            self._active[record.id] = owner
            notes = self._start_workers()
        self._queue.put(record.id)
        for note in notes:
            self._say(note)
        return self._view(record)

    def get(self, principal: Any, job_id: str, offset: int = 0,
            limit: int = DEFAULT_PAGE) -> Dict[str, Any]:
        """The job with one page of its rows (also while it runs, for a sliced query)."""
        record = self._owned(principal, job_id)
        if offset < 0 or limit < 1:
            raise bad_request("`offset` must be 0 or more and `limit` at least 1.", "offset")
        with self._lock:
            here = record.id in self._runs
        if not here and record.body.get("status") in ACTIVE + ("done",):
            # Not lost (`_owned` asked), so another process that is alive holds it.
            raise QueryApiError(409, "job_elsewhere", "Another server process of this data "
                                "directory runs this job and holds its rows. Ask the "
                                "process that started it.")
        return self._view(record, offset, min(limit, MAX_PAGE),
                          self._scope_now(principal, [record]))

    def list(self, principal: Any, limit: int = 50, cursor: Optional[str] = None) -> Dict[str, Any]:
        """The caller's jobs, newest first, without rows."""
        page = self.app.store.list(KIND, {"record": "job", "owner": principal.id}, limit,
                                   cursor, order="desc")
        now = self.app.now()
        shown = [self._lost(record) or record for record in page.items
                 if not self._expired(record, now)]
        mark = self._scope_now(principal, shown)
        items = [self._view(record, mark=mark) for record in shown]
        total = self.app.store.count(KIND, {"record": "job", "owner": principal.id})
        return {"items": items, "total": total, "next": page.next_cursor}

    def cancel(self, principal: Any, job_id: str) -> Dict[str, Any]:
        """Stop a queued or running job and drop its rows: `cancelled` is true and the job
        stays listed as `cancelled` until it expires. A job that had already ended is
        removed with its rows: `cancelled` is false, `removed` is true and `status` is how
        it ended."""
        record = self._owned(principal, job_id)
        with self._lock:
            run = self._runs.get(job_id)
        status = record.body.get("status")
        if status not in ACTIVE:
            self._forget(job_id)
            return {"cancelled": False, "job_id": job_id, "status": status, "removed": True}
        if run is not None:
            run.cancel.set()
        ended = self._end(job_id, "cancelled", None)
        if ended is None or ended.body.get("status") != "cancelled":
            self._forget(job_id)  # it ended on its own a moment earlier
            return {"cancelled": False, "job_id": job_id, "removed": True,
                    "status": ended.body.get("status") if ended is not None else status}
        with self._lock:
            self._active.pop(job_id, None)  # it no longer counts, whatever its worker does
            if run is not None:
                self._release(run)
        return {"cancelled": True, "job_id": job_id, "status": "cancelled", "removed": False}

    def wait(self, job_id: str, timeout: float = 10.0) -> bool:
        """Block until the job's worker is done with it. For tests and in-process callers."""
        with self._lock:
            run = self._runs.get(job_id)
        return run is None or run.finished.wait(timeout)

    def stats(self) -> Dict[str, int]:
        """What the limits count: the jobs queued or running, the jobs that hold rows and
        about the bytes of memory those rows take."""
        with self._lock:
            return {"active": len(self._active),
                    "holding": sum(1 for run in self._runs.values() if run.rows),
                    "bytes": self._held}

    def health(self) -> Dict[str, int]:
        """How the workers of this process are, and what went wrong around its jobs
        since it started.

        `workers`: worker threads that are alive. `workers_missing`: how many fewer
        that is than there should be; above zero for longer than a beat, threads cannot
        be started. `unsettled`: jobs that ended while the store took no write; the
        beat writes them. `store_errors`: reads and writes of a job's record that
        failed. `worker_errors`: jobs whose worker met something nobody foresaw, and
        worker threads that ended. `workers_replaced`: worker threads that had ended
        and were replaced. `workers_not_started`: worker threads that could not be
        started. `turns_requeued`: jobs that had lost their turn in the queue with a
        worker and were queued again."""
        with self._lock:
            alive = sum(1 for thread in self._threads if thread.is_alive())
            wanted = self.workers if self._working and not self._stopped else 0
            unsettled = sum(1 for run in self._runs.values() if run.owed is not None)
        with self._tally:
            found = dict(self._counts)
        found.update({"workers": alive, "workers_missing": max(0, wanted - alive),
                      "unsettled": unsettled})
        return found

    def _count(self, name: str, by: int = 1) -> None:
        with self._tally:
            self._counts[name] = self._counts.get(name, 0) + by

    def _say(self, message: str) -> None:
        """One line in the server's log. Never raises: it is called where a worker or
        the beat has just caught an error, and a log that fails must not end them."""
        try:
            self.app.log(message)
        except Exception:  # noqa: BLE001
            pass

    def _trouble(self, count: str, message: str) -> None:
        """Count and log something that went wrong around a job. Never raises. Not to
        be called with the manager's lock held: a log may take its time."""
        self._count(count)
        self._say(message)

    def _patiently(self, call: Callable[[], Any], seconds: Optional[float] = None) -> Any:
        """`call()`: a read or a write of a job's record. When it raises, it is tried
        again, a little later each time, until `seconds` have gone (`None`:
        `STORE_PATIENCE_SECONDS`) or the server is stopping; then the last error is
        raised. Every try that fails is counted."""
        pause = STORE_FIRST_PAUSE_SECONDS
        until = monotonic() + (STORE_PATIENCE_SECONDS if seconds is None else seconds)
        while True:
            try:
                return call()
            except Exception:  # noqa: BLE001 - whatever the store raises
                self._count("store_errors")
                left = until - monotonic()
                # The wait ends at once when the manager stops.
                if left <= 0 or self._beats.wait(min(pause, left)):
                    raise
                pause = min(pause * 2, STORE_LONGEST_PAUSE_SECONDS)

    # -- service hooks -----------------------------------------------------------

    def _sweep_if_due(self) -> None:
        """Run `tick` when it has not run for a while. The scheduler calls `tick` when
        this is loaded as a service; when it is not, creating a job does the sweeping,
        so the rows of jobs nobody came back for do not stay in memory."""
        now = self.app.now()
        if self._swept_at is not None and 0 <= now - self._swept_at < SWEEP_SECONDS:
            return
        try:
            self.tick(now)
        except Exception as err:  # noqa: BLE001 - housekeeping must not fail a new job
            self.app.log("query jobs were not swept: %s: %s" % (type(err).__name__, err))

    def tick(self, now: float) -> None:
        """Remove expired jobs and mark jobs this process no longer runs as lost. A job
        that cannot be removed or ended does not keep the others from it: every job is
        tried, and the first error is raised when all have been."""
        self._swept_at = now
        self._watch()
        store = self.app.store
        first = None  # type: Optional[Exception]
        for record in store.list_all(KIND, {"record": "job", "expires_at": {"lte": now}}):
            try:
                self._forget(record.id)
            except Exception as err:  # noqa: BLE001 - the others are still removed
                first = err if first is None else first
        for record in store.list_all(KIND, {"record": "job", "status": list(ACTIVE) + ["done"]}):
            if self._expired(record, now):
                # One the loop above could not remove. The next tick removes it; ended
                # as lost here, it would be kept for another while.
                continue
            try:
                self._lost(record)
            except Exception as err:  # noqa: BLE001 - the others are still looked at
                first = err if first is None else first
        if first is not None:
            raise first

    def beat(self) -> None:
        """Say on every job this process holds that the process is alive, so that
        another process on the same store does not take the job for lost. And hear what
        another process did to one of them: a job it cancelled stops here at its next
        check, and the rows of one it removed are dropped.

        The beat also looks after what this process owes: a worker thread that ended is
        replaced (`_watch`), and a job whose worker is through with it and whose record
        does not say how it ended is written as it ended (`_reconcile`).

        A job the store does not answer for does not keep the others from their beat:
        every job is tried, and what failed is logged and counted once all have been."""
        self._watch()
        now = self.app.now()
        with self._lock:
            held = list(self._runs.items())
        missed = 0
        first = None  # type: Optional[Exception]
        for job_id, run in held:
            try:
                self._beat_one(job_id, run, now)
            except Exception as err:  # noqa: BLE001 - the other jobs still beat
                missed += 1
                first = err if first is None else first
        if first is not None:
            self._count("store_errors", missed)
            self._say("query jobs: %d of %d jobs did not say they are alive, or were not "
                      "looked after: %s" % (missed, len(held), failure_trace(first)))

    def _beat_one(self, job_id: str, run: _Run, now: float) -> None:
        # Asked before the record is read: a worker writes how a job ended and only
        # then says it is through. So a job that is through here, and is queued or
        # running in the record read after, has no worker that will still write it.
        through = run.finished.is_set()

        def alive(body: Dict[str, Any]) -> None:
            if body.get("holder") == self._holder \
                    and body.get("status") in ACTIVE + ("done",):
                body["holder_at"] = now
        found = self._mutate(job_id, alive)
        if found is None:
            with self._lock:
                if self._runs.get(job_id) is run:
                    del self._runs[job_id]
                    self._active.pop(job_id, None)
                    self._release(run)
            run.cancel.set()
            return
        status = found.body.get("status")
        if status in ("cancelled", "failed"):
            run.cancel.set()
            with self._lock:
                run.owed = None  # it has ended in the record: nothing is owed any more
        elif through:
            self._reconcile(job_id, run, status)

    def _reconcile(self, job_id: str, run: _Run, status: Optional[str]) -> None:
        """Write how a job ended when its worker is through with it and the record,
        read after that, still says `queued`, `running`, or `done` with rows that were
        taken away. Called by the beat, so it happens within one beat of the store
        taking writes again. Which of four things it is:

        - The worker could not write how the job ended (`_Run.owed`): that is written.
        - The rows were taken and the write that says why failed (`_Run.gone`, set by
          `_view` and `_keep`): the job is written as failed, with that reason.
        - The job was cancelled and the write of `cancel` failed: it is written as
          cancelled. (The signal is also set when the server stops and when the job is
          removed; then the manager is stopped, or the record is gone.)
        - None of these: the worker went without a word. The job is written as failed.
        """
        if self._stopped:
            return
        with self._lock:
            owed, gone = run.owed, run.gone
        if owed is not None:
            self._settle(job_id, run, *owed, patient=False)
        elif gone is not None:
            self._end(job_id, "failed", gone, over=ACTIVE + ("done",), keep_times=True)
        elif status not in ACTIVE:
            return
        elif run.cancel.is_set():
            self._end(job_id, "cancelled", None)
            with self._lock:
                self._active.pop(job_id, None)
                self._release(run)
        else:
            self._trouble("worker_errors", "query job %s: its worker is through with it "
                          "and nothing says how it ended; it is ended as failed" % job_id)
            self._drop(run)
            self._settle(job_id, run, "failed", WORKER_ERROR, patient=False)

    def _beating(self) -> None:
        while not self._beats.wait(BEAT_SECONDS):
            try:
                self.beat()
            except BaseException as err:  # noqa: BLE001 - the next beat tries again
                self._say("query jobs did not say they are alive: %s" % failure_trace(err))

    def stop(self) -> None:
        with self._lock:
            self._stopped = True
            threads, self._threads = self._threads, []
            held = list(self._runs)
            for run in self._runs.values():
                run.cancel.set()
        self._beats.set()
        for _ in threads:
            self._queue.put(None)
        # One time for all of them, and not one for each: the searches were told to
        # stop together, and a server that stops has other things to close.
        until = monotonic() + STOP_SECONDS
        for thread in threads:
            thread.join(max(0.0, until - monotonic()))

        # The rows go with this process. Its jobs are given up, so that the next
        # process to see one ends it as lost at once and does not wait for a silence.
        def give_up(body: Dict[str, Any]) -> None:
            if body.get("holder") == self._holder:
                body["holder"] = None
        for job_id in held:
            try:
                self._mutate(job_id, give_up)
            except Exception:  # noqa: BLE001 - a store that is closing: silence says it
                break

    # -- records -----------------------------------------------------------------

    def _owned(self, principal: Any, job_id: str) -> Any:
        record = self.app.store.find(KIND, job_id)
        if record is None or record.body.get("record") != "job" \
                or record.body.get("owner") != principal.id:
            raise not_found("query job")
        if self._expired(record, self.app.now()):
            self._forget(job_id)
            raise not_found("query job")
        return self._lost(record) or record

    @staticmethod
    def _expired(record: Any, now: float) -> bool:
        expires = record.body.get("expires_at")
        return expires is not None and expires <= now

    def _lost(self, record: Any) -> Optional[Any]:
        """A job whose rows no process holds cannot finish or be read: end it as failed.
        Returns the changed record, or None when the job is not lost: this process holds
        it, or another one that is alive does (`_elsewhere`)."""
        with self._lock:
            held = record.id in self._runs
        if held or record.body.get("status") not in ACTIVE + ("done",) \
                or self._elsewhere(record.body):
            return None
        # Asked again inside the change: its holder may have said it is alive since
        # the record was read.
        ended = self._end(record.id, "failed", {
            "code": "job_lost", "message": "The server restarted before this job's result "
                                           "was read. Start the query again."},
            over=ACTIVE + ("done",), unless=self._elsewhere)
        if ended is not None and ended.body.get("status") in ACTIVE + ("done",):
            return None
        return ended

    def _elsewhere(self, body: Dict[str, Any]) -> bool:
        """Whether another process that is alive holds the job. Not when the job names
        no holder (it was given up, or an earlier release made it), when it names this
        process, when the holder has been silent for too long, or when it ran on this
        machine and its process no longer exists."""
        holder = body.get("holder")
        if not holder or holder == self._holder:
            return False
        seen = body.get("holder_at")
        if isinstance(seen, bool) or not isinstance(seen, (int, float)) \
                or abs(self.app.now() - seen) >= HOLDER_SILENT_SECONDS:
            return False
        pid = body.get("holder_pid")
        if self._place and body.get("holder_place") == self._place and pid != self._pid:
            from ..store.lease import pid_gone
            if pid_gone(pid):
                return False
        return True

    def _end(self, job_id: str, status: str, error: Optional[Dict[str, Any]],
             rows: Optional[int] = None, more: bool = False, over: Tuple[str, ...] = ACTIVE,
             keep_times: bool = False, unless: Any = None,
             started: Optional[float] = None) -> Optional[Any]:
        """Write the final state of a job whose status is one of `over`; any other job
        stays as it ended, so one that is cancelled stays cancelled. `keep_times`: a job
        that had ended keeps the time it ended and the time it expires. `unless`: asked
        with the record as it is at the moment of the change; true leaves the job as it
        is. `started`: when its worker began it, for a record that does not say (the
        write that said so failed)."""
        now = self.app.now()
        ttl = settings.load(self.app)["job_ttl_seconds"]

        def change(body: Dict[str, Any]) -> None:
            if body.get("status") not in over or (unless is not None and unless(body)):
                return
            if started is not None and body.get("started_at") is None:
                body["started_at"] = started
            body["status"] = status
            body["error"] = error
            if not keep_times or body.get("finished_at") is None:
                body["finished_at"] = now
            if not keep_times or body.get("expires_at") is None:
                body["expires_at"] = now + ttl
            if status == "done":
                body["progress"] = 1.0
            if rows is not None:
                body["rows"] = rows
            body["more"] = bool(more) and status == "done"
            if status in ("cancelled", "failed"):
                body["rows"] = 0
        return self._mutate(job_id, change)

    def _mutate(self, job_id: str, change: Any) -> Optional[Any]:
        from ..store import NotFoundError
        try:
            return self.app.store.mutate(KIND, job_id, change)
        except NotFoundError:
            return None  # removed while it ran

    def _forget(self, job_id: str) -> None:
        from ..store import NotFoundError
        with self._lock:
            run = self._runs.pop(job_id, None)
            self._active.pop(job_id, None)
            if run is not None:
                run.cancel.set()
                self._release(run)
        try:
            self.app.store.delete(KIND, job_id)
        except NotFoundError:
            pass

    # -- access ------------------------------------------------------------------

    def _scope_now(self, principal: Any, records: List[Any]) -> Any:
        """The mark of the caller's data scope as it is now, to compare with the scope
        the rows of these jobs were read under (`_view`). `_UNASKED` when none of the
        jobs can hold rows: then nobody's rights are read."""
        if not any(record.body.get("status") in ACTIVE + ("done",) for record in records):
            return _UNASKED
        return scope_mark(self.app, principal)

    # -- memory ------------------------------------------------------------------

    def _release(self, run: _Run) -> None:
        """Called with the lock held. The job's rows go, and their memory is free."""
        self._held -= run.size
        run.size = 0
        run.done = False
        run.columns, run.rows = None, []

    def _touch(self, run: _Run) -> None:
        """Called with the lock held. The rows were just added to or read."""
        self._uses += 1
        run.used = self._uses

    def _keep(self, run: _Run, rows: List[Any], columns: Optional[List[str]] = None) -> int:
        """Add rows to the ones the job holds, as far as the memory for results allows,
        and return how many were added: fewer than given when room could not be made
        for all. Results of finished jobs are dropped to make room (see the module's
        notes for which); the jobs they belonged to are then written as failed."""
        sizes = [weigh(row) for row in rows]
        most = _setting(self.app, "query_jobs_max_result_bytes", MAX_RESULT_BYTES)
        dropped = []  # type: List[str]
        with self._lock:
            if run.cancel.is_set() or run.gone is not None:
                return len(rows)  # the job is ending: its rows are not wanted
            wanted = sum(sizes)
            while self._held + wanted > most:
                victim = self._victim(run, wanted)
                if victim is None:
                    break
                job_id, other = victim
                other.gone = RESULT_DROPPED
                self._release(other)
                dropped.append(job_id)
            room = most - self._held
            count = taken = 0
            for size in sizes:
                if taken + size > room:
                    break
                taken += size
                count += 1
            if columns is not None:
                run.columns = columns
            run.rows.extend(rows[:count])
            run.size += taken
            self._held += taken
            self._touch(run)
        for job_id in dropped:
            try:
                self._end(job_id, "failed", RESULT_DROPPED, over=("done",), keep_times=True)
            except Exception as err:  # noqa: BLE001 - not the trouble of the job that reads
                # The job is shown as failed from what its run holds (`_Run.gone`), and
                # the beat writes it (`_reconcile`).
                self._trouble("store_errors", "query job %s: its rows were dropped and "
                              "that could not be written yet: %s"
                              % (job_id, failure_trace(err)))
        return count

    def _victim(self, run: _Run, wanted: int) -> Optional[Tuple[str, _Run]]:
        """Called with the lock held. The finished result to drop so that `wanted` more
        bytes fit for `run`, or None when `run` is the one that gives way.

        The caller that holds the most gives way first, and the rows that are being
        added count as held by the caller of `run`. Of that caller's finished results
        the one read longest ago goes. When the most is held by the caller of `run` and
        it has no finished result, nothing is dropped: a caller that holds less is not
        pushed out by one that holds more."""
        holds = {run.owner: wanted}  # type: Dict[str, int]
        for other in self._runs.values():
            holds[other.owner] = holds.get(other.owner, 0) + other.size
        choice = None  # type: Optional[Tuple[Tuple[int, bool, int], str, _Run]]
        for job_id, other in self._runs.items():
            if other is run or not other.done or other.size <= 0:
                continue
            rank = (holds[other.owner], other.owner == run.owner, -other.used)
            if choice is None or rank > choice[0]:
                choice = (rank, job_id, other)
        if choice is None or choice[0][0] < holds[run.owner]:
            return None
        return choice[1], choice[2]

    def _view(self, record: Any, offset: Optional[int] = None, limit: Optional[int] = None,
              mark: Any = _UNASKED) -> Dict[str, Any]:
        """The job as the API shows it; with `offset`, also one page of its rows.

        `mark` is the caller's data scope now (`_scope_now`). A job whose rows were read
        under another scope is ended here, under the lock the rows are read under: its
        rows are dropped, a search that still runs for it stops at its next check, and
        it is shown as failed with `access_changed`. Rows are shown only when a mark
        was given and is the one they were read under."""
        size = limit or DEFAULT_PAGE
        shown = None  # type: Optional[Tuple[Optional[List[str]], List[Any], int, Dict[str, Any]]]
        ended = None  # type: Optional[Dict[str, Any]]
        with self._lock:
            run = self._runs.get(record.id)
            if run is not None and mark is not _UNASKED and run.gone is None \
                    and run.scope is not None and run.scope != mark \
                    and record.body.get("status") in ACTIVE + ("done",):
                # No mark (the account is not active) is equal to none.
                ended = run.gone = ACCESS_ENDED if mark is None else ACCESS_CHANGED
                run.cancel.set()
                self._release(run)
                self._active.pop(record.id, None)
            gone = run.gone if run is not None else None
            if offset is not None and run is not None and gone is None \
                    and mark is not _UNASKED and record.body.get("status") in ("running", "done"):
                meta = dict(run.meta)
                for name in ("notes", "indexes"):
                    if isinstance(meta.get(name), list):
                        meta[name] = list(meta[name])  # the worker may still add to them
                shown = (run.columns, run.rows[offset:offset + size], len(run.rows), meta)
                self._touch(run)
        if ended is not None:
            try:
                record = self._end(record.id, "failed", ended, over=ACTIVE + ("done",),
                                   keep_times=True) or record
            except Exception as err:  # noqa: BLE001 - the caller is still told
                # The rows are gone and the run says why: the job is shown as failed
                # below, and the beat writes it (`_reconcile`).
                self._trouble("store_errors", "query job %s: its rows were dropped and "
                              "that could not be written yet: %s"
                              % (record.id, failure_trace(err)))
        body = record.body
        view = {"job_id": record.id, "status": body.get("status"),
                "progress": body.get("progress"), "query": body.get("query"),
                "start": rfc3339(body.get("start")), "end": rfc3339(body.get("end")),
                "max_rows": body.get("limit"), "total_rows": body.get("rows"),
                "more": bool(body.get("more")), "error": body.get("error"),
                "created_at": rfc3339(body.get("created_at")),
                "started_at": rfc3339(body.get("started_at")),
                "finished_at": rfc3339(body.get("finished_at")),
                "expires_at": rfc3339(body.get("expires_at"))}  # type: Dict[str, Any]
        if gone is not None and body.get("status") in ACTIVE + ("done",):
            # The rows were taken away and the store's record has not caught up. A job
            # must never look done with no rows when it was done with rows.
            view.update({"status": "failed", "error": gone, "total_rows": 0, "more": False})
        if offset is None:
            return view
        view.update({"offset": offset, "limit": size, "result": None})
        if shown is not None:
            columns, page, total, meta = shown
            table = columns is not None
            view["total_rows"] = total
            view["result"] = {"columns": columns, "rows": page if table else None,
                              "events": None if table else page, "meta": meta}
        return view

    # -- workers -----------------------------------------------------------------

    def _start_workers(self, leaving: Any = None) -> List[str]:
        """Called with the lock held. Have the thread that beats and every worker
        running: start the ones that are not, which is all of them the first time and
        later those whose thread ended. `leaving`: a thread that is about to end and
        asks for its place to be filled. A thread that cannot be started is asked for
        again at the next call. Never raises. Returns what there is to log, for the
        caller to log once the lock is free."""
        notes = []  # type: List[str]
        if self._stopped:
            return notes
        beater = self._beater
        if beater is None or beater is leaving or not beater.is_alive():
            # Its own thread, and not the scheduler's tick: a process without the worker
            # lease runs no ticks, and it is the one whose jobs another process sweeps.
            try:
                beater = threading.Thread(target=self._beating, daemon=True,
                                          name="trailgrep-query-job-beat")
                beater.start()
                self._beater = beater
            except Exception as err:  # noqa: BLE001 - "can't start new thread"
                self._count("workers_not_started")
                notes.append("query jobs: the thread that says they are alive could not "
                             "be started: %s" % failure_trace(err))
        alive = [thread for thread in self._threads
                 if thread is not leaving and thread.is_alive()]
        ended = len(self._threads) - len(alive)
        self._threads = alive
        if ended:
            self._count("workers_replaced", ended)
            notes.append("query jobs: %d worker thread%s had ended; starting new ones"
                         % (ended, "" if ended == 1 else "s"))
        while len(self._threads) < self.workers:
            try:
                thread = threading.Thread(target=self._worker, daemon=True,
                                          name="trailgrep-query-job-%d" % self._made)
                thread.start()
            except Exception as err:  # noqa: BLE001 - "can't start new thread"
                self._count("workers_not_started")
                notes.append("query jobs: a worker thread could not be started: %s"
                             % failure_trace(err))
                break
            self._made += 1
            self._threads.append(thread)
        self._working = True
        return notes

    def _left_behind(self, leaving: Any = None) -> Tuple[List[str], List[Tuple[str, _Run]]]:
        """Called with the lock held. The jobs a worker thread left behind.

        A job whose worker thread ended with the job in hand is returned, for the
        caller to end once the lock is free (`_orphaned`). A job no worker has, seen
        twice in a row with nothing waiting in the queue, lost its turn with a worker:
        it is queued again. (Seen once, a worker may have just taken its turn and not
        yet said so.) Returns what there is to log, and the jobs to end."""
        notes = []  # type: List[str]
        orphans = []  # type: List[Tuple[str, _Run]]
        if self._stopped:
            return notes, orphans
        idle = self._queue.empty()
        again = []  # type: List[str]
        for job_id, run in self._runs.items():
            if run.finished.is_set() or run.orphaned:
                continue
            taker = run.taker
            if taker is None:
                if idle and run.waited:
                    again.append(job_id)
                run.waited = idle and not run.waited
            elif taker is leaving or not taker.is_alive():
                run.orphaned = True
                orphans.append((job_id, run))
        if again:
            # A turn that is queued twice does no harm: a job is served once (`_serve`).
            self._count("turns_requeued", len(again))
            notes.append("query jobs: %d job%s had lost the turn in the queue and got "
                         "a new one" % (len(again), "" if len(again) == 1 else "s"))
            for job_id in again:
                self._queue.put(job_id)
        return notes, orphans

    def _orphaned(self, job_id: str, run: _Run) -> None:
        """The worker thread that had this job in hand is gone, and nothing will ever
        say how the job ended. It ends as failed: here when the store takes the write,
        at the next beat when it does not (`_reconcile`). Never raises."""
        try:
            self._trouble("worker_errors", "query job %s: the worker thread that had it "
                          "ended; the job is ended as failed" % job_id)
            self._drop(run)
            if not run.cancel.is_set():
                self._settle(job_id, run, "failed", WORKER_ERROR, patient=False)
        except BaseException:  # noqa: BLE001 - the beat ends the job (`_reconcile`)
            pass
        finally:
            with self._lock:
                self._active.pop(job_id, None)
            run.finished.set()

    def _watch(self, leaving: Any = None) -> None:
        """Replace the worker threads, and the thread that beats, that have ended, and
        see to the jobs a worker thread left behind (`_left_behind`). The beat calls
        it, so does the scheduler's tick, and a thread that ends in a way nobody
        foresaw calls it as its last act. Nothing happens before the first job (no
        thread was started yet) and after `stop`. Never raises."""
        try:
            notes = []  # type: List[str]
            orphans = []  # type: List[Tuple[str, _Run]]
            with self._lock:
                if self._working:
                    notes = self._start_workers(leaving)
                    more, orphans = self._left_behind(leaving)
                    notes.extend(more)
            for note in notes:
                self._say(note)
            for job_id, run in orphans:
                self._orphaned(job_id, run)
        except Exception as err:  # noqa: BLE001 - the next beat looks again
            self._say("query jobs: the workers could not be looked after: %s"
                      % failure_trace(err))

    def _worker(self) -> None:
        """What a worker thread runs. `_work` returns when the manager stops. Should it
        ever raise, the thread says so and has its place filled before it ends."""
        try:
            self._work()
        except BaseException as err:  # noqa: BLE001 - so that it is seen and replaced
            self._trouble("worker_errors", "a query job worker ended: %s"
                          % failure_trace(err))
            self._watch(leaving=threading.current_thread())

    def _work(self) -> None:
        while True:
            job_id = self._queue.get()
            if job_id is None:
                return
            self._serve(job_id)

    def _serve(self, job_id: str) -> None:
        """One job, from the queue to its end. Nothing a job does ends its worker.

        The worker says on the job that it has it (`_Run.taker`), so that a job whose
        worker thread ended is seen for what it is. A job another worker has, or one
        that was served, is left alone: its turn came twice."""
        me = threading.current_thread()
        with self._lock:
            run = self._runs.get(job_id)
            if run is None or run.finished.is_set() or run.orphaned:
                return
            if run.taker is not None and run.taker is not me and run.taker.is_alive():
                return
            run.taker = me
        try:
            self._execute(job_id, run)
        except BaseException as err:  # noqa: BLE001 - the worker goes on to the next job
            self._abandon(job_id, run, err)
        finally:
            with self._lock:
                self._active.pop(job_id, None)
            run.finished.set()

    def _abandon(self, job_id: str, run: _Run, err: BaseException) -> None:
        """`_execute` raised: something nobody foresaw. The job ends as failed, here
        when the store takes the write and at the next beat when it does not."""
        try:
            self._trouble("worker_errors", "query job %s: its worker met an error "
                          "nobody foresaw: %s" % (job_id, failure_trace(err)))
            self._drop(run)
            if not run.cancel.is_set():
                self._settle(job_id, run, "failed", WORKER_ERROR, patient=False)
        except BaseException:  # noqa: BLE001 - the beat ends the job (`_reconcile`)
            pass

    def _execute(self, job_id: str, run: _Run) -> None:
        try:
            record = self._patiently(lambda: self.app.store.find(KIND, job_id))
        except Exception as err:  # noqa: BLE001 - whatever the store raises
            self._say("query job %s: its record could not be read, so it did not run: "
                      "%s" % (job_id, failure_trace(err)))
            self._drop(run)
            if not run.cancel.is_set():
                self._settle(job_id, run, "failed", RECORD_UNREAD, patient=False)
            return
        if record is None or run.cancel.is_set() or record.body.get("status") != "queued":
            return
        began = self.app.now()

        def begin(body: Dict[str, Any]) -> None:
            if body.get("status") == "queued":
                body["status"], body["started_at"] = "running", began
        try:
            self._patiently(lambda: self._mutate(job_id, begin))
        except Exception as err:  # noqa: BLE001
            # The job runs all the same. The record says `queued` until the job writes
            # its progress or its end, and both say when it began.
            self._say("query job %s: that it runs could not be written: %s"
                      % (job_id, failure_trace(err)))
        error = None  # type: Optional[Dict[str, Any]]
        try:
            self._run_query(job_id, run, record.body, began)
        except _AccessChanged as err:
            error = err.error
        except QueryError as err:
            error = {"code": "invalid_query", "message": err.message, "position": err.position}
        except EngineError as err:
            error = {"code": "engine_error", "message": "The search engine did not answer: %s"
                                                        % (err,)}
        except BaseException as err:  # noqa: BLE001 - a worker thread outlives any one job
            described = getattr(err, "to_dict", None)
            if isinstance(getattr(err, "status", None), int) and callable(described):
                error = described().get("error")
            else:
                self._say("query job %s failed: %s: %s\n%s" % (
                    job_id, type(err).__name__, err, traceback.format_exc()))
                error = {"code": "internal_error",
                         "message": "Something went wrong on the server. The error was logged."}
        if run.cancel.is_set():
            # Cancelled, removed, or the server is stopping. Whoever set the signal wrote
            # the final state, or leaves the job to be found lost; a cancel whose write
            # failed is written by the beat (`_reconcile`). The signal is what ended the
            # search, with "cancelled": that is not a failure of the job.
            self._drop(run)
        elif error is not None:
            self._drop(run)
            self._settle(job_id, run, "failed", error, began=began)
        else:
            self._settle(job_id, run, "done", None, rows=len(run.rows),
                         more=bool(run.meta.get("more")), began=began)

    def _settle(self, job_id: str, run: _Run, status: str, error: Optional[Dict[str, Any]],
                rows: Optional[int] = None, more: bool = False,
                began: Optional[float] = None, patient: bool = True) -> bool:
        """Write how a job ended, `done` or `failed`, once its worker is through with
        it, and do what follows from what the store then says. `patient`: try again for
        a while when the write fails (`_patiently`); else one try.

        False when the store did not take the write. The job then owes its final state
        (`_Run.owed`): one that failed is shown as failed from now on, one that is done
        keeps its rows, and the next beat that reaches the store writes it
        (`_reconcile`). Never raises."""
        def write() -> Optional[Any]:
            return self._end(job_id, status, error, rows=rows, more=more, started=began)
        try:
            ended = self._patiently(write, None if patient else 0.0)
        except Exception as err:  # noqa: BLE001 - whatever the store raises
            with self._lock:
                run.owed = (status, error, rows, more, began)
                if status == "failed" and run.gone is None:
                    run.gone = error
            self._say("query job %s: that it ended as %s could not be written yet: %s"
                      % (job_id, status, failure_trace(err)))
            return False
        with self._lock:
            run.owed = None
            if status == "done":
                if ended is not None and ended.body.get("status") == "done" \
                        and run.gone is None:
                    run.done = True  # from here on its result may be dropped for room
                    self._touch(run)
                else:
                    self._release(run)  # it was cancelled or removed a moment earlier
        return True

    def _progress(self, job_id: str, change: Callable[[Dict[str, Any]], None]) -> None:
        """Write how far a job is. A write that fails is not the job's trouble: the job
        reads on, and its next slice or its end says where it is."""
        try:
            self._mutate(job_id, change)
        except Exception as err:  # noqa: BLE001 - whatever the store raises
            self._trouble("store_errors", "query job %s: its progress could not be "
                          "written: %s" % (job_id, failure_trace(err)))

    def _drop(self, run: _Run) -> None:
        with self._lock:
            self._release(run)

    def _ask(self, run: _Run, text: str, start: Optional[int], end: Optional[int], limit: int,
             options: Dict[str, Any]) -> Any:
        """One query as the job's owner, which stops at its next check once the job's
        cancel signal is set. A budget inside this one (the server opens one for every
        query) keeps the signal and adds its own deadline.

        The owner's rights are read once, here, and the query runs under exactly those,
        so the job knows the data scope of what it is about to keep. That scope must be
        the one every earlier query of the job ran under, and it must still be the
        owner's scope when the query has returned; else `_AccessChanged` is raised and
        the job keeps nothing. (An app whose `query` takes no `access` reads the rights
        for itself; the two looks around the call then stand in for it.)"""
        access, mark = current(self.app, run.principal)
        if run.scope is not None and mark != run.scope:
            # Something was read already, under another scope: read no further.
            raise _AccessChanged(ACCESS_ENDED if mark is None else ACCESS_CHANGED)
        if access is not None and _takes(self.app.query, "access"):
            options = dict(options, access=access)
        with searchguard.budget(NO_DEADLINE, run.cancel.is_set):
            # An account that is not active reads nothing: the app refuses it.
            result = self.app.query(run.principal, text, start, end, limit=limit, **options)
        after = scope_mark(self.app, run.principal)
        if after is None:
            raise _AccessChanged(ACCESS_ENDED)
        if after != mark:
            raise _AccessChanged(ACCESS_CHANGED)
        with self._lock:
            run.scope = mark
        return result

    def _run_query(self, job_id: str, run: _Run, job: Dict[str, Any],
                   began: Optional[float] = None) -> None:
        from ..query import parse
        text, start, end, limit = job["query"], job.get("start"), job.get("end"), job["limit"]
        options = {"source": job.get("source") or "api"}  # type: Dict[str, Any]
        if job.get("max_scan") is not None:
            options["max_scan"] = job["max_scan"]
        if not can_slice(parse(text), text) or start is None or end is None:
            result = self._ask(run, text, start, end, limit, options)
            meta = dict(new_meta(), **(result.meta or {}))
            meta["notes"] = list(meta.get("notes") or [])
            if result.columns is not None:
                every = list(result.rows or [])
                kept = self._keep(run, every[:limit], list(result.columns))
                if len(every) > limit:
                    meta["more"] = True
                    meta["notes"].append(FULL_NOTE % (limit, "rows"))
                if kept < min(len(every), limit):
                    meta["more"] = True
                    meta["notes"].append(CROWDED_NOTE % (kept, "rows"))
            else:
                every = list(result.events or [])
                kept = self._keep(run, every[:limit])
                if kept < min(len(every), limit):
                    meta["more"] = True
                    meta["notes"].append(CROWDED_NOTE % (kept, "events"))
                elif meta["more"] or len(every) > limit:
                    meta["more"] = True
                    # A read the executor stopped early has its own note, which names the
                    # limit that stopped it.
                    if kept and not meta.get("partial"):
                        meta["notes"].append(FULL_NOTE % (kept, "events"))
            run.meta = meta
            return
        slices = time_slices(start, end)
        meta = run.meta
        for number, (lower, upper) in enumerate(slices):
            if run.cancel.is_set():
                return
            wanted = limit - len(run.rows)
            result = self._ask(run, text, lower, upper, wanted, options)
            got = len(result.events or [])
            kept = self._keep(run, (result.events or [])[:wanted])
            # No room in the memory for results: the job ends here with what it holds.
            crowded = kept < min(got, wanted)
            found = result.meta or {}
            full = len(run.rows) >= limit
            # Does this part of the range hold events the job did not take?
            beyond = bool(found.get("more")) or got > wanted
            for name in ("matched", "scanned", "engine_queries", "engine_ms", "total_ms"):
                meta[name] += found.get(name) or 0
            meta["exact"] = meta["exact"] and bool(found.get("exact", True))
            meta["partial"] = meta["partial"] or bool(found.get("partial"))
            meta["notes"].extend(note for note in found.get("notes") or []
                                 if note not in meta["notes"])
            if isinstance(found.get("indexes"), list):  # the indexes the executor read
                seen = meta.setdefault("indexes", [])
                seen.extend(name for name in found["indexes"] if name not in seen)
            if (full or crowded) and lower > start:
                # The job reads no further back, and it has not reached the start of
                # its range. One count of what is before this slice says whether
                # anything is left, and how much: `matched` is then what matches in the
                # whole range, as it is for the same query run at once, and not what
                # the slices that were read hold.
                rest = self._ask(run, text, start, lower, 0, options)
                left = rest.meta or {}
                beyond = beyond or bool(left.get("more"))
                for name in ("matched", "scanned", "engine_queries", "engine_ms", "total_ms"):
                    meta[name] += left.get(name) or 0
                # A count that is not one, or that a limit stopped, is no total.
                meta["exact"] = meta["exact"] and bool(left.get("exact", True)) \
                    and not left.get("partial")
            if crowded:
                meta["more"] = True
                meta["notes"].append(CROWDED_NOTE % (len(run.rows), "events"))
            elif full:
                if beyond:
                    meta["more"] = True
                    meta["notes"].append(FULL_NOTE % (len(run.rows), "events"))
            elif beyond:
                # Fewer than asked for, yet more match: the server's limit for one query,
                # or a scan limit (then the query's own note says so).
                meta["more"] = meta["partial"] = True
                if not found.get("partial") and not any(
                        note.startswith(_GAP) for note in meta["notes"]):
                    meta["notes"].append(GAP_NOTE % got)
            full = full or crowded
            share = 1.0 if full else (number + 1) / float(len(slices))
            count = len(run.rows)

            def advance(body: Dict[str, Any]) -> None:
                # Also a record that still says `queued`: the write that said the job
                # runs failed (`_execute`), and this one says it with the progress.
                if body.get("status") in ACTIVE:
                    body["status"] = "running"
                    if body.get("started_at") is None:
                        body["started_at"] = began
                    body["progress"], body["rows"] = round(share, 4), count
            self._progress(job_id, advance)
            if full:
                return
