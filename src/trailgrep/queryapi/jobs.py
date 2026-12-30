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
from typing import Any, Dict, List, Optional, Tuple

from .. import searchguard
from ..engine import EngineError
from ..query import QueryError
from ..query.result import new_meta
from . import settings
from .errors import QueryApiError, bad_request, not_found
from .export import can_slice
from .held import current, scope_mark
from .timerange import rfc3339

__all__ = ["JobManager", "time_slices", "weigh", "KIND", "ACTIVE", "DEFAULT_ROWS", "MAX_PAGE"]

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
#: A process says this often, on every job it holds, that it is alive (`JobManager.beat`).
BEAT_SECONDS = 15
#: A job whose process has said nothing for this long is lost. Several beats and a
#: sweep fit in it, so a process that is busy or was paused for a moment keeps its jobs.
HOLDER_SILENT_SECONDS = 90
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
            self._start_workers()
        self._queue.put(record.id)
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
        """Remove expired jobs and mark jobs this process no longer runs as lost."""
        self._swept_at = now
        store = self.app.store
        for record in store.list_all(KIND, {"record": "job", "expires_at": {"lte": now}}):
            self._forget(record.id)
        for record in store.list_all(KIND, {"record": "job", "status": list(ACTIVE) + ["done"]}):
            self._lost(record)

    def beat(self) -> None:
        """Say on every job this process holds that the process is alive, so that
        another process on the same store does not take the job for lost. And hear what
        another process did to one of them: a job it cancelled stops here at its next
        check, and the rows of one it removed are dropped."""
        now = self.app.now()
        with self._lock:
            held = list(self._runs.items())

        def alive(body: Dict[str, Any]) -> None:
            if body.get("holder") == self._holder \
                    and body.get("status") in ACTIVE + ("done",):
                body["holder_at"] = now
        for job_id, run in held:
            found = self._mutate(job_id, alive)
            if found is None:
                with self._lock:
                    if self._runs.get(job_id) is run:
                        del self._runs[job_id]
                        self._active.pop(job_id, None)
                        self._release(run)
                run.cancel.set()
            elif found.body.get("status") in ("cancelled", "failed"):
                run.cancel.set()

    def _beating(self) -> None:
        while not self._beats.wait(BEAT_SECONDS):
            try:
                self.beat()
            except Exception as err:  # noqa: BLE001 - the next beat tries again
                self.app.log("query jobs did not say they are alive: %s: %s"
                             % (type(err).__name__, err))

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
        for thread in threads:
            thread.join(2.0)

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
             keep_times: bool = False, unless: Any = None) -> Optional[Any]:
        """Write the final state of a job whose status is one of `over`; any other job
        stays as it ended, so one that is cancelled stays cancelled. `keep_times`: a job
        that had ended keeps the time it ended and the time it expires. `unless`: asked
        with the record as it is at the moment of the change; true leaves the job as it
        is."""
        now = self.app.now()
        ttl = settings.load(self.app)["job_ttl_seconds"]

        def change(body: Dict[str, Any]) -> None:
            if body.get("status") not in over or (unless is not None and unless(body)):
                return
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
            self._end(job_id, "failed", RESULT_DROPPED, over=("done",), keep_times=True)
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
            record = self._end(record.id, "failed", ended, over=ACTIVE + ("done",),
                               keep_times=True) or record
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

    def _start_workers(self) -> None:
        """Called with the lock held."""
        if self._beater is None:
            # Its own thread, and not the scheduler's tick: a process without the worker
            # lease runs no ticks, and it is the one whose jobs another process sweeps.
            self._beater = threading.Thread(target=self._beating, daemon=True,
                                            name="trailgrep-query-job-beat")
            self._beater.start()
        while len(self._threads) < self.workers:
            thread = threading.Thread(target=self._work, name="trailgrep-query-job-%d"
                                      % len(self._threads), daemon=True)
            self._threads.append(thread)
            thread.start()

    def _work(self) -> None:
        while True:
            job_id = self._queue.get()
            if job_id is None:
                return
            with self._lock:
                run = self._runs.get(job_id)
            if run is None:
                continue
            try:
                self._execute(job_id, run)
            finally:
                with self._lock:
                    self._active.pop(job_id, None)
                run.finished.set()

    def _execute(self, job_id: str, run: _Run) -> None:
        record = self.app.store.find(KIND, job_id)
        if record is None or run.cancel.is_set() or record.body.get("status") != "queued":
            return
        now = self.app.now()

        def begin(body: Dict[str, Any]) -> None:
            if body.get("status") == "queued":
                body["status"], body["started_at"] = "running", now
        self._mutate(job_id, begin)
        error = None  # type: Optional[Dict[str, Any]]
        try:
            self._run_query(job_id, run, record.body)
        except _AccessChanged as err:
            error = err.error
        except QueryError as err:
            error = {"code": "invalid_query", "message": err.message, "position": err.position}
        except EngineError as err:
            error = {"code": "engine_error", "message": "The search engine did not answer: %s"
                                                        % (err,)}
        except Exception as err:  # noqa: BLE001 - a worker thread outlives any one job
            described = getattr(err, "to_dict", None)
            if isinstance(getattr(err, "status", None), int) and callable(described):
                error = described().get("error")
            else:
                self.app.log("query job %s failed: %s: %s\n%s" % (
                    job_id, type(err).__name__, err, traceback.format_exc()))
                error = {"code": "internal_error",
                         "message": "Something went wrong on the server. The error was logged."}
        if run.cancel.is_set():
            # Cancelled, removed, or the server is stopping. Whoever set the signal wrote
            # the final state, or leaves the job to be found lost. The signal is what
            # ended the search, with "cancelled": that is not a failure of the job.
            self._drop(run)
        elif error is not None:
            self._drop(run)
            self._end(job_id, "failed", error)
        else:
            ended = self._end(job_id, "done", None, rows=len(run.rows),
                              more=bool(run.meta.get("more")))
            with self._lock:
                if ended is not None and ended.body.get("status") == "done" \
                        and run.gone is None:
                    run.done = True  # from here on its result may be dropped for room
                    self._touch(run)
                else:
                    self._release(run)  # it was cancelled or removed a moment earlier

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

    def _run_query(self, job_id: str, run: _Run, job: Dict[str, Any]) -> None:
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
            if crowded:
                meta["more"] = True
                meta["notes"].append(CROWDED_NOTE % (len(run.rows), "events"))
            elif full:
                if not beyond and lower > start:
                    # Full before the start of the range: is anything left? One count says.
                    rest = self._ask(run, text, start, lower, 0, options)
                    left = rest.meta or {}
                    beyond = bool(left.get("more"))
                    for name in ("engine_queries", "engine_ms", "total_ms"):
                        meta[name] += left.get(name) or 0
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
                if body.get("status") == "running":
                    body["progress"], body["rows"] = round(share, 4), count
            self._mutate(job_id, advance)
            if full:
                return
