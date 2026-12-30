"""Background queries: `POST /v1/query/jobs`, `GET` and `DELETE /v1/query/jobs/{id}`.

A job runs in a worker thread as the principal that created it, so the caller's data
scope applies exactly as it does to `POST /v1/query`.

State (status, progress, row count, error, owner, expiry) is a record of the store kind
`query_jobs` with `"record": "job"`. The rows themselves stay in this process's memory
until the job expires; a job found in the store without them (the server restarted) is
reported as `failed` with the code `job_lost`.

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

Limits. One caller may have `query_jobs_max_per_owner` jobs queued or running (a server
setting; ten when it is not set). The next one is refused with 429 `too_many_jobs`. The
count and the new job are one step under the manager's lock, so requests that arrive at
the same moment cannot all be let in.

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

import math
import queue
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
from .timerange import rfc3339

__all__ = ["JobManager", "time_slices", "KIND", "ACTIVE", "DEFAULT_ROWS", "MAX_PAGE"]

KIND = "query_jobs"
ACTIVE = ("queued", "running")
DEFAULT_ROWS = 10000
DEFAULT_PAGE = 100
MAX_PAGE = 10000
MAX_SLICES = 16
MIN_SLICE_SECONDS = 60
#: The server setting `query_jobs_max_per_owner` when the app has none.
MAX_ACTIVE_PER_OWNER = 10
SWEEP_SECONDS = 60
#: A job has no deadline of its own: the server gives each query a job runs the deadline
#: every search has. The budget a worker opens only carries the job's cancel signal to
#: the running search, and a budget needs a time: this one, which no search reaches.
NO_DEADLINE = 366 * 86400.0
FULL_NOTE = ("Only the first %d %s are kept; narrow the time range, add a filter or raise "
             "`limit`.")
_GAP = "part of the time range matched more events than one query may return"
GAP_NOTE = _GAP + " (%d), so its oldest events were left out; use a shorter time range"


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


class _Run(object):
    """What a job holds in memory: who runs it, its rows and its signals."""

    def __init__(self, principal: Any):
        self.principal = principal
        self.cancel = threading.Event()
        self.finished = threading.Event()
        self.columns = None  # type: Optional[List[str]]
        self.rows = []  # type: List[Any]   table rows, or events when `columns` is None
        self.meta = new_meta()

    def drop(self) -> None:
        self.columns, self.rows = None, []


class JobManager(object):
    def __init__(self, app: Any, workers: int = 2):
        self.app = app
        self.workers = max(int(workers), 1)
        self._runs = {}  # type: Dict[str, _Run]
        #: The jobs of this process that are queued or running, and whose each is.
        self._active = {}  # type: Dict[str, str]
        self._lock = threading.Lock()
        self._queue = queue.Queue()  # type: queue.Queue
        self._threads = []  # type: List[threading.Thread]
        self._stopped = False
        self._swept_at = None  # type: Optional[float]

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
        now = self.app.now()
        body = {
            "record": "job", "owner": owner, "owner_name": getattr(principal, "username", None),
            "query": text, "start": start, "end": end, "limit": min(limit, cap),
            "max_scan": max_scan, "source": source, "status": "queued", "progress": 0.0,
            "rows": 0, "more": False, "error": None, "created_at": now, "started_at": None,
            "finished_at": None, "expires_at": None,
        }
        # One step under the lock: the count, the record and its run. Counted apart from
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
        return self._view(record, offset, min(limit, MAX_PAGE))

    def list(self, principal: Any, limit: int = 50, cursor: Optional[str] = None) -> Dict[str, Any]:
        """The caller's jobs, newest first, without rows."""
        page = self.app.store.list(KIND, {"record": "job", "owner": principal.id}, limit,
                                   cursor, order="desc")
        now = self.app.now()
        items = [self._view(self._lost(record) or record) for record in page.items
                 if not self._expired(record, now)]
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
            run.drop()
        return {"cancelled": True, "job_id": job_id, "status": "cancelled", "removed": False}

    def wait(self, job_id: str, timeout: float = 10.0) -> bool:
        """Block until the job's worker is done with it. For tests and in-process callers."""
        with self._lock:
            run = self._runs.get(job_id)
        return run is None or run.finished.wait(timeout)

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

    def stop(self) -> None:
        with self._lock:
            self._stopped = True
            threads, self._threads = self._threads, []
            for run in self._runs.values():
                run.cancel.set()
        for _ in threads:
            self._queue.put(None)
        for thread in threads:
            thread.join(2.0)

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
        """A job whose rows this process does not hold cannot finish or be read: end it
        as failed. Returns the changed record, or None when the job is not lost."""
        with self._lock:
            held = record.id in self._runs
        if held or record.body.get("status") not in ACTIVE + ("done",):
            return None
        return self._end(record.id, "failed", {
            "code": "job_lost", "message": "The server restarted before this job's result "
                                           "was read. Start the query again."}, force=True)

    def _end(self, job_id: str, status: str, error: Optional[Dict[str, Any]],
             rows: Optional[int] = None, force: bool = False, more: bool = False) -> Optional[Any]:
        """Write the final state. A job that is already cancelled stays cancelled."""
        now = self.app.now()
        ttl = settings.load(self.app)["job_ttl_seconds"]

        def change(body: Dict[str, Any]) -> None:
            if body.get("status") not in ACTIVE and not force:
                return
            body["status"] = status
            body["error"] = error
            body["finished_at"] = now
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
            run.drop()
        try:
            self.app.store.delete(KIND, job_id)
        except NotFoundError:
            pass

    def _view(self, record: Any, offset: Optional[int] = None,
              limit: Optional[int] = None) -> Dict[str, Any]:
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
        if offset is None:
            return view
        with self._lock:
            run = self._runs.get(record.id)
        view.update({"offset": offset, "limit": limit or DEFAULT_PAGE, "result": None})
        if run is not None and body.get("status") in ("running", "done"):
            page = run.rows[offset:offset + (limit or DEFAULT_PAGE)]
            table = run.columns is not None
            view["total_rows"] = len(run.rows)
            view["result"] = {"columns": run.columns, "rows": page if table else None,
                              "events": None if table else page, "meta": run.meta}
        return view

    # -- workers -----------------------------------------------------------------

    def _start_workers(self) -> None:
        """Called with the lock held."""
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
            run.drop()
        elif error is not None:
            run.drop()
            self._end(job_id, "failed", error)
        else:
            self._end(job_id, "done", None, rows=len(run.rows), more=bool(run.meta.get("more")))

    def _ask(self, run: _Run, text: str, start: Optional[int], end: Optional[int], limit: int,
             options: Dict[str, Any]) -> Any:
        """One query as the job's owner, which stops at its next check once the job's
        cancel signal is set. A budget inside this one (the server opens one for every
        query) keeps the signal and adds its own deadline."""
        with searchguard.budget(NO_DEADLINE, run.cancel.is_set):
            return self.app.query(run.principal, text, start, end, limit=limit, **options)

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
                run.columns, run.rows = list(result.columns), every[:limit]
                if len(every) > limit:
                    meta["more"] = True
                    meta["notes"].append(FULL_NOTE % (limit, "rows"))
            else:
                every = list(result.events or [])
                run.rows = every[:limit]
                if meta["more"] or len(every) > limit:
                    meta["more"] = True
                    # A read the executor stopped early has its own note, which names the
                    # limit that stopped it.
                    if run.rows and not meta.get("partial"):
                        meta["notes"].append(FULL_NOTE % (len(run.rows), "events"))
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
            run.rows.extend((result.events or [])[:wanted])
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
            if full:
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
            share = 1.0 if full else (number + 1) / float(len(slices))
            count = len(run.rows)

            def advance(body: Dict[str, Any]) -> None:
                if body.get("status") == "running":
                    body["progress"], body["rows"] = round(share, 4), count
            self._mutate(job_id, advance)
            if full:
                return
