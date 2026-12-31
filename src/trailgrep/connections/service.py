"""The connections service: `app.service("connections")`.

It is the one object the route modules talk to, and the thing the server ticks. The
work is in the modules next to this one; this file wires them to the app:

    catalog, workbench     GET /v1/sources, test, discover, preview, link
    manager, lifecycle     create, read, change, pause, resume, rotate, delete
    resources, backfill    storage accounts, index rules, collect rules, backfills
    push                   the HTTP and HEC receivers
    runner, monitor        the tick: collect, ingest, meter, health, system detections
    scheduled              the tick: stream readers and threat feeds from the configuration
    landed                 the tick: retention of the objects pushed and pulled events
                           are written to (`landed_retention_days`)

Every tick runs the due work of each active connection. A connection never overlaps
with itself: its run holds a lock, and a tick that finds the lock taken skips it, also
when the connection was changed, paused or rotated while the run went on. After
`start()` the runs go to a small thread pool, so one slow vendor does not hold up the
others; without `start()` (tests) a tick does everything itself, in order.

`stop()` drops the runs that are queued and have not begun, tells the ones that are
under way to stop, and gives them `STOP_SECONDS` to end
(`TRAILGREP_CONNECTIONS_STOP_SECONDS`). A run that is told so ends at its next page or
batch (`run_stop`): it asks the vendor for no further page, reads the stream no
further, takes no further file, and stops in the file it is on after the events it has
read of it. What it has done is written down, so the next run goes on from there. The
server calls `stop` when it stops and when it loses the worker lease, and another
process may run the connections from that moment on.

When the system has no thread to give ("can't start new thread"), a tick goes on. A
run waits for the run threads that are there; when there is none, it is not begun and
is due again at the next tick, and a backfill stays pending until then.
"""

from __future__ import annotations

import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, List, Mapping, Optional

from trailgrep.ingest import MemoryFileState, SqliteFileState
from trailgrep.streams.state import MemoryStreamState, SqliteStreamState

from . import backfill as backfills
from . import landed, lifecycle, manager, monitor, resources, scheduled, unlisted, workbench
from .catalog import build_catalog
from .clients import Clients
from .drafts import read_draft
from .errors import bad
from .push import Receivers
from .runner import Worker
from .runtime import Claims
from .state import RuntimeState

NAME = "connections"
TICK_SECONDS = 10
OFFERS_WARM_SECONDS = 25.0  # how often a tick reads the rule packs, so no request has to
#: rules folder -> when a tick of this process last read the shipped rule packs.
_OFFERS_WARMED: Dict[str, float] = {}
MONITOR_SECONDS = 60.0     # how often health conditions are looked at
PRUNE_SECONDS = 3600.0     # how often hourly history older than four weeks is dropped
RUN_THREADS = 8
BACKFILL_THREADS = 2
#: How long `stop` waits, in all, for the runs and the backfills that are under way.
#: The server is given a minute to stop and has more to stop than this service.
STOP_SECONDS_VARIABLE = "TRAILGREP_CONNECTIONS_STOP_SECONDS"
DEFAULT_STOP_SECONDS = 20.0
STOP_SECONDS_MOST = 600.0


def _stop_seconds() -> float:
    """`TRAILGREP_CONNECTIONS_STOP_SECONDS`, read once when the program starts: from 0
    (do not wait) to `STOP_SECONDS_MOST`; the default when it is not set or is no
    such number."""
    text = os.environ.get(STOP_SECONDS_VARIABLE, "").strip()
    try:
        found = float(text) if text else DEFAULT_STOP_SECONDS
    except ValueError:
        found = DEFAULT_STOP_SECONDS
    if found != found or found < 0:
        found = DEFAULT_STOP_SECONDS
    return min(found, STOP_SECONDS_MOST)


STOP_SECONDS: float = _stop_seconds()

#: What a run that was asked to stop says where it ends inside a poll or a file.
STOPPED = ("the service was asked to stop, so the run ended here; the next run goes on "
           "from what is written down")


class RunStopped(Exception):
    """Raised inside a run that was asked to stop, at the two places where a run cannot
    look at `Live.stop` and return: where the collector of a pull sends a request, and
    where ingest takes the next event of a file (`ConnectionsService.stop_between_requests`,
    `stop_between_events`). The poll ends there. The file is written down as read up to
    that event, like a file the engine stopped half way, and is read on from there.
    `Worker.run` does not take a run that was asked to stop for one that failed."""


def create(app: Any) -> "ConnectionsService":
    return ConnectionsService(app)


class _Handed(object):
    """A call on its way to a run thread. `call` is None once it must not be made: it
    was handed over when the service had no thread at all."""

    __slots__ = ("call", "args")

    def __init__(self, call: Callable[..., Any], args: Any):
        self.call = call  # type: Optional[Callable[..., Any]]
        self.args = args


class ConnectionsService(object):
    """See the module text. `clients` is where every outbound call is made; tests pass
    one built around fake transports."""

    def __init__(self, app: Any, clients: Optional[Clients] = None,
                 state: Optional[RuntimeState] = None, file_state: Any = None,
                 stream_state: Any = None, rules_dir: Optional[str] = None):
        self.app = app
        self.store = app.store
        data_dir = (getattr(app, "config", None) or {}).get("data_dir")
        path = os.path.join(str(data_dir), "connections.db") if data_dir else ":memory:"
        if data_dir:
            os.makedirs(str(data_dir), exist_ok=True)
        self.state = state or RuntimeState(path)
        self.file_state = file_state or (SqliteFileState(path) if data_dir
                                         else MemoryFileState())
        self.stream_state = stream_state or (SqliteStreamState(path) if data_dir
                                             else MemoryStreamState())
        self.clients = clients or Clients(getattr(app, "config", None), clock=self.now)
        self.claims = Claims()
        self.worker = Worker(self)
        self.receivers = Receivers(self)
        self.configured = scheduled.Configured(self)
        self.rules_dir = rules_dir
        self.threaded = False
        self._pool: Optional[ThreadPoolExecutor] = None
        #: Set from `stop` until the next `start`: a queued run does not begin.
        self._stopping = threading.Event()
        #: What the runs that are under way look at (`run_stop`). `stop` sets it and
        #: puts a new one here, for the runs that begin after it.
        self._asked = threading.Event()
        self._lock = threading.Lock()
        #: How many calls the run threads are making now (`_begin`); `_idle` is told
        #: when one ends.
        self._going = 0
        self._idle = threading.Condition(self._lock)
        #: Whether the pool has a thread: one hand-over to it went well.
        self._has_threads = False
        #: For one tick: the system gave no thread and there is none, so nothing more
        #: is handed over; and what the system said when it last refused a thread.
        self._no_thread = False
        self._refused: Optional[str] = None
        self._cancel: Dict[str, threading.Event] = {}
        self._backfill_threads: Dict[str, threading.Thread] = {}
        self._next_monitor = 0.0
        self._next_prune = 0.0
        self._next_landed = 0.0
        #: Held by the one retention sweep that runs (`landed.sweep_safely`).
        self.landed_lock = threading.Lock()

    def now(self) -> float:
        return float(self.app.now())

    # -- catalog and drafts --------------------------------------------------------------

    def sources(self) -> List[Dict[str, Any]]:
        """`GET /v1/sources`: every source type, with the connections that use it."""
        by_type: Dict[str, List[Dict[str, Any]]] = {}
        now = self.now()
        for record in self.store.list_all("connections"):
            found = monitor.evaluate(self, record, now)
            by_type.setdefault(record.body.get("source_type") or "", []).append(
                {"id": record.id, "name": record.body.get("name"),
                 "state": record.body.get("status") or "active", "status": found["status"]})
        return build_catalog(by_type, self.rules_dir)

    def source(self, source_id: str) -> Dict[str, Any]:
        """`GET /v1/sources/{id}`: one source type, exactly as the list shows it."""
        from trailgrep.sources import get_source
        from .catalog import catalog_entry, did_you_mean, suggest
        from .errors import ConnectionsError
        found = get_source(source_id)
        if found is None:
            raise ConnectionsError(
                "There is no source type with the id %s.%s GET /v1/sources lists them, "
                "and ?q= searches by name, id or vendor."
                % (source_id, did_you_mean(source_id)), "not_found", 404,
                suggestions=suggest(source_id) or None)
        now = self.now()
        mine = [{"id": record.id, "name": record.body.get("name"),
                 "state": record.body.get("status") or "active",
                 "status": monitor.evaluate(self, record, now)["status"]}
                for record in self.store.list_all("connections", {"source_type": found.id})]
        return catalog_entry(found, mine, self.rules_dir)

    def test(self, body: Any) -> Dict[str, Any]:
        return workbench.test(self, body)

    def discover(self, body: Any) -> Dict[str, Any]:
        return workbench.discover(self, body)

    def preview(self, body: Any) -> Dict[str, Any]:
        return workbench.preview(self, body)

    def link(self, body: Any) -> Dict[str, Any]:
        return workbench.link(self, body)

    # -- connections ---------------------------------------------------------------------

    def create_connection(self, body: Any, actor: Any = None) -> Dict[str, Any]:
        return manager.create(self, body, actor)

    def get_connection(self, connection_id: str) -> Dict[str, Any]:
        return manager.view(self, manager.get_record(self, connection_id))

    def list_connections(self, limit: int = 50, cursor: Optional[str] = None,
                         filters: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
        return manager.list_views(self, limit, cursor, filters)

    def update_connection(self, connection_id: str, body: Any, actor: Any = None
                          ) -> Dict[str, Any]:
        return lifecycle.update(self, connection_id, body, actor)

    def pause(self, connection_id: str, actor: Any = None) -> Dict[str, Any]:
        return lifecycle.set_status(self, connection_id, "paused", actor)

    def resume(self, connection_id: str, actor: Any = None) -> Dict[str, Any]:
        return lifecycle.set_status(self, connection_id, "active", actor)

    def rotate(self, connection_id: str, body: Any, actor: Any = None) -> Dict[str, Any]:
        return lifecycle.rotate(self, connection_id, body, actor)

    def delete_connection(self, connection_id: str, body: Any, actor: Any = None
                          ) -> Dict[str, Any]:
        return lifecycle.delete(self, connection_id, body, actor)

    def drop_gone(self, connection_id: str) -> bool:
        """Remove the runtime state of a connection that is not in the store any more.
        True when there was no such connection and its state was removed.

        Deleting a connection takes its runtime state away with it. A run of it that
        is under way then, in this process or in the one that holds the lease, goes
        on to its end and writes what every run writes: where it is, its hour, the
        files that still wait. That would stay for ever, and the files with it, which
        the retention of landed objects spares for as long as they are listed. So a
        run that was told to drop what it holds removes it at its end
        (`Worker._done`), and the tick removes it for every connection the worker
        kept something for and that the store does not hold any more.

        An id is given out once. A connection that the worker ran and that is not in
        the store was therefore deleted, and one that is in the store keeps its
        state. Never raises: the run and the tick go on, and the log says what stays.
        """
        try:
            if self.store.find("connections", connection_id) is not None:
                return False
            self.state.delete(connection_id)
            return True
        except Exception as err:  # noqa: BLE001 - tidying up must not stop a tick
            self.app.log("connections: what the last run of the deleted connection %s "
                         "wrote could not be removed and stays in the runtime state: "
                         "%s: %s" % (connection_id, type(err).__name__, err))
            return False

    def health(self, connection_id: str) -> Dict[str, Any]:
        return monitor.view(self, manager.get_record(self, connection_id))

    def health_summaries(self) -> List[Dict[str, Any]]:
        """One row per connection, for a health page: id, name, type, status, reason,
        last event, lag and volume."""
        now = self.now()
        rows = []
        for record in self.store.list_all("connections"):
            found = monitor.evaluate(self, record, now)
            row = {"connection_id": record.id, "name": record.body.get("name"),
                   "source_type": record.body.get("source_type")}
            row.update(monitor.summary(found))
            rows.append(row)
        return rows

    #: The name the health service looks for (`trailgrep.health.checks.check_sources`).
    health_all = health_summaries

    def delays(self, now: Optional[float] = None) -> List[Dict[str, Any]]:
        """How long after data became available each connection indexed it, for the
        overall health check. One entry per connection, cheap to ask (no engine call):

            {"connection_id": "con_...", "name": "Production CloudTrail",
             "source_type": "aws:cloudtrail", "method": "s3", "paused": False,
             "delayed": False,
             "delay": {"p50": 41.2, "p95": 97.0, "measured_events": 1840,
                       "window": "15m", "window_start": "2026-12-24T10:15:00Z",
                       "basis": "object_modified", "expected_seconds": 900.0,
                       "sustained": False}}

        `delay` is None when no live-tailed data was measured in the last 24 hours: a
        connection that only backfilled, replayed old files or was seeded has no delay.
        `delayed` is true only for a delay that lasted two measured windows and is
        above what is normal for the source (`delay.sustained`), and never for a
        paused connection. Seconds throughout.
        """
        from . import delay as measure
        now = self.now() if now is None else float(now)
        rows = []
        for record in self.store.list_all("connections"):
            body = record.body
            method, source_type = body.get("method") or "", body.get("source_type") or ""
            found = measure.figure(
                self.state.delay_windows(record.id, now - measure.SHOWN_SECONDS), now,
                measure.expected_seconds(source_type, method))
            paused = body.get("status") == "paused"
            rows.append({"connection_id": record.id, "name": body.get("name"),
                         "source_type": source_type, "method": method, "paused": paused,
                         "delayed": bool(found and found["sustained"] and not paused),
                         "delay": found})
        return rows

    # -- backfills -----------------------------------------------------------------------

    def cancel_event(self, backfill_id: str) -> threading.Event:
        with self._lock:
            return self._cancel.setdefault(backfill_id, threading.Event())

    def forget_cancel(self, backfill_id: str) -> None:
        with self._lock:
            self._cancel.pop(backfill_id, None)

    def estimate(self, body: Any) -> Dict[str, Any]:
        """What a backfill would read, in objects, GB and time, without starting it: for
        a saved index rule (`index_rule_id`), a saved connection (`connection_id`), or
        an S3 draft exactly as `POST /v1/connections` takes it."""
        if not isinstance(body, dict):
            raise bad("Send a JSON object with `index_rule_id` or `connection_id`, or the "
                      "draft of an S3 connection.")
        rule_id = body.get("index_rule_id")
        if rule_id is None and body.get("connection_id") is not None:
            rule_id = manager.get_record(self, body["connection_id"]).body.get("index_rule_id")
        if rule_id is None and body.get("source_type") is not None:
            return backfills.estimate_draft(self, read_draft(self.store, body), body)
        if rule_id is None:
            raise bad("Say what to estimate: send `index_rule_id`, `connection_id`, or the "
                      "draft of an S3 connection (`source_type`, the bucket and the prefix).")
        return backfills.estimate(self, resources.need(self, "index_rules", rule_id), body)

    def start_backfill(self, body: Any, actor: Any = None) -> Dict[str, Any]:
        if not isinstance(body, dict):
            raise bad("Send a JSON object with `index_rule_id` or `connection_id`.")
        rule_id = body.get("index_rule_id")
        connection_id = body.get("connection_id")
        if rule_id is None and connection_id is not None:
            rule_id = manager.get_record(self, connection_id).body.get("index_rule_id")
        return backfills.start(self, rule_id, actor, body, connection_id)

    def _run_backfills(self, threaded: Optional[bool] = None) -> int:
        """Run (or, on a started service, start) the pending backfills. Returns how
        many were run or started.

        threaded: what the tick decided when it began. A service that was stopped
        since then starts no backfill, and the tick does not run one itself."""
        threaded = self.threaded if threaded is None else threaded
        pending = [record.id for record in
                   self.store.list_all("backfills", {"status": "pending"})]
        count = 0
        for backfill_id in pending:
            if not threaded:
                if self._run_backfill(backfill_id) is not None:
                    count += 1
                continue
            with self._lock:
                if self._stopping.is_set():
                    break
                alive = {key: thread for key, thread in self._backfill_threads.items()
                         if thread.is_alive()}
                self._backfill_threads = alive
                if backfill_id in alive or len(alive) >= BACKFILL_THREADS:
                    continue
                thread = threading.Thread(target=self._run_backfill, args=(backfill_id,),
                                          name="trailgrep-backfill-" + backfill_id, daemon=True)
                try:
                    # Under the lock, and kept only once it runs: `stop` joins what it
                    # finds here, and a thread that never started cannot be joined.
                    thread.start()
                except RuntimeError as err:
                    refused = "%s: %s" % (type(err).__name__, err)
                else:
                    refused = None
                    self._backfill_threads[backfill_id] = thread
            if refused is not None:
                # Nothing was taken: the backfill is pending as before, and so are the
                # ones after it. The next tick starts them.
                self.app.log("connections: the system gave no thread for the backfill %s "
                             "(%s). It stays pending and is started at the next tick."
                             % (backfill_id, refused))
                break
            count += 1
        return count

    def _run_backfill(self, backfill_id: str) -> Optional[str]:
        """Run one backfill (`backfills.run`): its final status, or None when there
        was nothing to do.

        A backfill is deleted with its connection or its index rule, also while it
        runs. It is told to stop, and when it has stopped it has no record to write
        its end into: the worker fails on the record that is gone. That is how such
        a backfill ends, and no error of the tick. What it wrote after the delete is
        removed: its progress, and for a connection that is gone the hours and the
        refused records it counted for it (`drop_gone`). The answer is `deleted`.
        Any other failure is raised as before.
        """
        record = self.store.find("backfills", backfill_id)
        connection_id = record.body.get("connection_id") if record is not None else None
        try:
            return backfills.run(self, backfill_id)
        except Exception as err:  # noqa: BLE001 - raised again unless the record is gone
            try:
                gone = self.store.find("backfills", backfill_id) is None
            except Exception:  # noqa: BLE001 - the store cannot say: the first error
                gone = False
            if not gone:
                raise
            self.app.log("connections: the backfill %s was deleted while it ran, with "
                         "its connection or its index rule. It stopped (%s); the events "
                         "it had indexed stay." % (backfill_id, type(err).__name__))
            try:
                self.state.delete_backfill(backfill_id)
            except Exception as failed:  # noqa: BLE001 - tidying up; the tick goes on
                self.app.log("connections: the progress of the deleted backfill %s could "
                             "not be removed and stays in the runtime state: %s: %s"
                             % (backfill_id, type(failed).__name__, failed))
            if connection_id:
                self.drop_gone(connection_id)
            return "deleted"

    # -- telling a run to stop -----------------------------------------------------------

    def run_stop(self) -> threading.Event:
        """For a run that begins now: the event that is set when the service is asked
        to stop while the run is under way. The worker keeps it as `Live.stop`, and the
        run looks at it between its pages and its batches and ends there:

            storage  before each poll of the queue and each file of a listing; a
                     listing that was cut short is made again by the next run, from
                     the same place
            pull     before the vendor is asked; a poll that was under way ends at its
                     next request and what it had read is not kept, so the cursor
                     stays and the next run asks for it again
            push     before each buffer file
            stream   before each read; what was read is in buffer files that are on
                     the list of what waits, and their positions are committed
            any      inside a file, before the next event: the events read so far are
                     sent, and the file is written down as read up to there

        Such a run writes neither that it went well nor that it failed: the error
        streak of the connection and the time of its next run stay as they were, for
        the process that runs the connection next.

        `stop` sets the event and puts a new one in its place. So a run knows only of
        a stop that came while it was under way, also when the service was started
        again since; and a tick that is called on a stopped service does its work as
        it did before `start`."""
        return self._asked

    @staticmethod
    def stop_between_events(live: Any, hook: Any) -> Callable[[Any], None]:
        """The hook ingest calls with every event of a file (`runtime.event_hook`,
        which may be None), made to end the run of `live` there once it was asked to
        stop. Ingest takes what the hook raises for the end of the run: it sends the
        events the hook has passed, writes down how many of the file the engine has,
        and raises `RunAborted`. The event at which it is raised was not handed to
        `hook`, and is read again by the next run."""
        def on_event(event: Any) -> None:
            if live.stop.is_set():
                raise RunStopped(STOPPED)
            if hook is not None:
                hook(event)
        return on_event

    @staticmethod
    def stop_between_requests(live: Any, collector: Any) -> None:
        """Make the collector of a pull connection send no request once the run of
        `live` was asked to stop: the request raises `RunStopped` instead, which ends
        the poll, and a pause between two tries of a request ends at once. A poll
        reads up to twenty pages and waits up to a minute for a vendor that says
        "later", so without this a run that was told to stop would go on for minutes.

        This holds for a collector of `trailgrep.collect`, which sends through its
        `transport` and pauses with its `sleep`. Any other (a test's) is polled as it
        is, and a `sleep` that is not the real one is left alone: it does not wait."""
        transport = getattr(collector, "transport", None)
        if not callable(transport):
            return

        def send(request: Any) -> Any:
            if live.stop.is_set():
                raise RunStopped(STOPPED)
            return transport(request)
        collector.transport = send
        if getattr(collector, "sleep", None) is time.sleep:
            collector.sleep = lambda seconds: live.stop.wait(seconds)

    # -- the tick ------------------------------------------------------------------------

    def start(self) -> None:
        """Run connections on threads from now on, and pick up backfills that an earlier
        process left half done: they start again and skip the files that are finished."""
        self._continue_backfills(("scanning", "running"))
        with self._lock:
            self._pool = ThreadPoolExecutor(max_workers=RUN_THREADS,
                                            thread_name_prefix="trailgrep-connection")
            self._has_threads = False
            self._stopping.clear()
            self.threaded = True

    def _continue_backfills(self, left: Any = ()) -> None:
        """Make pending again the backfills an earlier process left in one of the
        `left` statuses, and the ones a shutdown stopped: `cancelled` without a person
        having asked for it. A backfill that needed longer to stop than `stop` waited
        is found here, at the next start."""
        for record in self.store.list_all("backfills"):
            status = record.body.get("status")
            if status in left or (
                    status == "cancelled"
                    and not self.state.backfill(record.id).get("cancel_requested")):
                # Stopped by the shutdown, not by a person: continue after the restart.
                self.store.patch("backfills", record.id, {"status": "pending"})

    def stop(self) -> None:
        """Stop starting new work, ask backfills to stop, and close what is open.

        A run that a tick queued and that has not begun is dropped: it is due again at
        the next tick of whichever process runs the connections then. The runs that
        are under way are told to stop and end at their next page or batch
        (`run_stop`). They and the backfills get `STOP_SECONDS` in all to end. What
        takes longer (a request to a vendor or to a store that does not come back) is
        left to end by itself and is named in the log; nothing of it is lost, because
        a run continues from what it saved, as it does after a crash."""
        self._stopping.set()
        with self._lock:
            self.threaded = False
            # After `_stopping`, which `_run_queued` relies on. The runs under way are
            # told; one that begins from here on has another event (`run_stop`).
            self._asked.set()
            self._asked = threading.Event()
            for event in self._cancel.values():
                event.set()
            threads = list(self._backfill_threads.values())
            pool, self._pool = self._pool, None
        deadline = time.monotonic() + STOP_SECONDS
        if pool is not None:
            # What is queued is dropped here, and what a thread takes up from now on
            # is not begun (`_begin`): only the calls under way are waited for.
            pool.shutdown(wait=False, cancel_futures=True)
            with self._lock:
                while self._going and time.monotonic() < deadline:
                    self._idle.wait(max(0.0, deadline - time.monotonic()))
                going = self._going
            if going:
                self.app.log("connections: %d run(s) were still going %s seconds after "
                             "the service was asked to stop and are left to end by "
                             "themselves (%s)" % (going, STOP_SECONDS, STOP_SECONDS_VARIABLE))
        for thread in threads:
            thread.join(timeout=max(0.0, deadline - time.monotonic()))
        late = [thread.name for thread in threads if thread.is_alive()]
        if late:
            self.app.log("connections: %d backfill(s) had not stopped %s seconds after "
                         "the service was asked to stop; they continue at the next "
                         "start (%s)" % (len(late), STOP_SECONDS, ", ".join(sorted(late))))
        self._continue_backfills()
        self.worker.close()

    def _submit(self, call: Callable[..., Any], *args: Any) -> bool:
        """Hand a call to the run threads of a started service. False when it was not
        taken: the service was not started, it is stopping, or the system gave no
        thread for it and the service has none. What was not taken is due again at
        the next tick."""
        handed = _Handed(call, args)
        with self._lock:
            if not self.threaded or self._pool is None or self._no_thread:
                return False
            try:
                self._pool.submit(self._begin, handed)
            except RuntimeError as err:
                # "can't start new thread": the pool wanted one more thread for this
                # call and the system had none. The pool has put the call in its queue
                # before it asked.
                self._refused = "%s: %s" % (type(err).__name__, err)
                if not self._has_threads:
                    # Nobody is there to take it. Left as it is, it would be begun
                    # ticks later, when a thread can be started again, beside the run
                    # that tick hands over: so it is taken back, and this tick hands
                    # over nothing more.
                    handed.call = handed.args = None
                    self._no_thread = True
                    return False
                # A thread that is there takes it as soon as it is free.
            else:
                self._has_threads = True
        return True

    def _begin(self, handed: _Handed) -> None:
        """On a run thread: make the call that was handed over, unless it was taken
        back or the service was stopped in the meantime."""
        with self._lock:
            call, args = handed.call, handed.args
            if call is None or self._stopping.is_set():
                return
            self._going += 1
        try:
            call(*args)
        finally:
            with self._lock:
                self._going -= 1
                self._idle.notify_all()

    def tick(self, now: Optional[float] = None) -> Dict[str, int]:
        """Run every active connection's due work, then pending backfills, then the
        health checks when they are due, and once an hour the retention of landed
        objects (`landed.sweep`). Returns counts, for logs and tests: `ran` and
        `skipped` connections, `backfills` run (or started, on a started service) and
        `detections` raised or cleared by the health checks. What the configuration
        started on this tick is in `self.configured.last`: `streams` created or changed
        and threat-intelligence `feeds` refreshed."""
        now = self.now() if now is None else float(now)
        ran = skipped = 0
        # Decided once: a service that is stopped during this tick hands out nothing
        # more (`_submit` answers False) and the tick does not do the work itself.
        threaded = self.threaded and self._pool is not None
        self._no_thread, self._refused = False, None
        # First what the configuration asks for, so a stream entry runs on this tick.
        self.configured.tick(now, self._submit if threaded else None)
        if threaded:
            # Beside the runs, never in a request: see `keep_offers_warm`.
            self._submit(self.keep_offers_warm)
        seen = set()
        for record in self.store.list_all("connections"):
            seen.add(record.id)
            if record.body.get("status") == "paused":
                continue
            if threaded:
                if self._submit(self._run_queued, record, now):
                    ran += 1
                else:
                    skipped += 1
            elif self._run_safely(record, now):
                ran += 1
            else:
                skipped += 1
        for gone in [key for key in list(self.worker._lives) if key not in seen]:
            self.worker.forget(gone)
            # Deleted, by another process or while a run was queued: what its last
            # run wrote after that. A run that still goes on does this at its end.
            self.drop_gone(gone)
        ran_backfills = self._run_backfills(threaded)
        # What a process that is gone did not live to count (`Worker.settle_due`):
        # also on a server that ingests nothing now.
        if threaded:
            self._submit(self.worker.settle_due, now)
        else:
            self.worker.settle_due(now)
        # After a restore: say so once every push connection has looked through its
        # buffer files (`trailgrep.server.restored`, the part `buffers`).
        unlisted.settle_safely(self)
        changes = 0
        if now >= self._next_monitor:
            self._next_monitor = now + MONITOR_SECONDS
            changes = len(monitor.check(self, now))
        if now >= self._next_prune:
            self._next_prune = now + PRUNE_SECONDS
            self.state.prune(now)
        if now >= self._next_landed:
            if not threaded:
                self._next_landed = now + landed.SWEEP_SECONDS
                landed.sweep_safely(self, now)
            elif self._submit(landed.sweep_safely, self, now):
                # Listing a large store takes a while: beside the runs, not before them.
                self._next_landed = now + landed.SWEEP_SECONDS
        if self._no_thread:
            self.app.log("connections: the system gave no thread to run on (%s), and "
                         "the service has none yet. %d run(s) were not begun and are due "
                         "again at the next tick." % (self._refused, skipped))
        elif self._refused is not None:
            self.app.log("connections: the system gave no further thread to run on "
                         "(%s). The runs wait for the threads that are there."
                         % (self._refused,))
        return {"ran": ran, "skipped": skipped, "backfills": ran_backfills,
                "detections": changes}

    def keep_offers_warm(self, moment: Optional[float] = None) -> bool:
        """Read the shipped rule packs when that was last done `OFFERS_WARM_SECONDS` ago
        or more. True when they were read.

        A connection view says which rule packs exist for its source
        (`trailgrep.detect.offers.pack_offers`). The packs are a thousand files: reading
        them takes about two seconds the first time and a few tenths of a second each
        time `pack_offers` looks again, which it does when its copy is 30 seconds old.
        A started service does that reading here, on its scheduler, more often than
        that, so `GET /v1/connections` always finds a fresh copy and never reads the
        disk itself. Never raises.
        """
        import time
        root = self.rules_dir or self.app.config.get("rules_dir")
        key = str(root or "")
        moment = time.monotonic() if moment is None else moment
        last = _OFFERS_WARMED.get(key)
        if last is not None and moment - last < OFFERS_WARM_SECONDS:
            return False
        _OFFERS_WARMED[key] = moment
        try:
            from trailgrep.detect.offers import pack_offers  # imported where it is called
            pack_offers(self.store, ["-"], root, refresh=True)   # no source is named "-"
        except Exception as err:  # noqa: BLE001 - a view then reads the packs itself
            self.app.log("connections: the rule packs could not be read ahead: %s: %s"
                         % (type(err).__name__, err))
            return False
        return True

    def _run_queued(self, record: Any, now: float) -> bool:
        """A run on a run thread. One that a thread takes up after `stop` was called
        does not begin."""
        # Taken before the look at `_stopping`, never after: a `stop` that comes
        # between the two has set this event, so the run that begins all the same is
        # one that was told to stop (`run_stop`).
        asked = self.run_stop()
        if self._stopping.is_set():
            return False
        return self._run_safely(record, now, asked)

    def _run_safely(self, record: Any, now: float,
                    asked: Optional[threading.Event] = None) -> bool:
        """Run one connection; an error of the run is logged and never raised. asked:
        what the run looks at to know that it was told to stop, for a run on a run
        thread; a run the tick makes itself takes it when it begins."""
        try:
            if asked is None:
                return self.worker.run(record, now)
            return self.worker.run(record, now, asked)
        except Exception as err:  # noqa: BLE001 - one connection must not stop the tick
            self.app.log("connections: the run of %s stopped: %s: %s"
                         % (record.id, type(err).__name__, err))
            return False

    def check_health(self, now: Optional[float] = None) -> List[Dict[str, Any]]:
        """Look at every connection's health conditions now and raise or clear system
        detections. The tick does this once a minute."""
        return monitor.check(self, self.now() if now is None else float(now))


__all__ = ["ConnectionsService", "NAME", "RunStopped", "TICK_SECONDS", "create"]
