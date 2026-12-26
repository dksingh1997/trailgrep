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
with itself: its run holds a lock, and a tick that finds the lock taken skips it. After
`start()` the runs go to a small thread pool, so one slow vendor does not hold up the
others; without `start()` (tests) a tick does everything itself, in order.
"""

from __future__ import annotations

import os
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, List, Mapping, Optional

from trailgrep.ingest import MemoryFileState, SqliteFileState
from trailgrep.streams.state import MemoryStreamState, SqliteStreamState

from . import backfill as backfills
from . import landed, lifecycle, manager, monitor, resources, scheduled, workbench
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


def create(app: Any) -> "ConnectionsService":
    return ConnectionsService(app)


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
        self._lock = threading.Lock()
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

    def _run_backfills(self) -> int:
        """Run (or, on a started service, start) the pending backfills. Returns how
        many were run or started."""
        pending = [record.id for record in
                   self.store.list_all("backfills", {"status": "pending"})]
        count = 0
        for backfill_id in pending:
            if not self.threaded:
                if backfills.run(self, backfill_id) is not None:
                    count += 1
                continue
            with self._lock:
                alive = {key: thread for key, thread in self._backfill_threads.items()
                         if thread.is_alive()}
                self._backfill_threads = alive
                if backfill_id in alive or len(alive) >= BACKFILL_THREADS:
                    continue
                thread = threading.Thread(target=backfills.run, args=(self, backfill_id),
                                          name="trailgrep-backfill-" + backfill_id, daemon=True)
                self._backfill_threads[backfill_id] = thread
            thread.start()
            count += 1
        return count

    # -- the tick ------------------------------------------------------------------------

    def start(self) -> None:
        """Run connections on threads from now on, and pick up backfills that an earlier
        process left half done: they start again and skip the files that are finished."""
        for record in self.store.list_all("backfills"):
            if record.body.get("status") in ("scanning", "running"):
                self.store.patch("backfills", record.id, {"status": "pending"})
        self._pool = ThreadPoolExecutor(max_workers=RUN_THREADS,
                                        thread_name_prefix="trailgrep-connection")
        self.threaded = True

    def stop(self) -> None:
        """Stop starting new work, ask backfills to stop, and close what is open."""
        self.threaded = False
        with self._lock:
            for event in self._cancel.values():
                event.set()
            threads = list(self._backfill_threads.values())
        if self._pool is not None:
            self._pool.shutdown(wait=True)
            self._pool = None
        for thread in threads:
            thread.join(timeout=30.0)
        for record in self.store.list_all("backfills"):
            if record.body.get("status") == "cancelled" \
                    and not self.state.backfill(record.id).get("cancel_requested"):
                # Stopped by the shutdown, not by a person: continue after the restart.
                self.store.patch("backfills", record.id, {"status": "pending"})
        self.worker.close()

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
        # First what the configuration asks for, so a stream entry runs on this tick.
        self.configured.tick(
            now, self._pool.submit if self.threaded and self._pool is not None else None)
        if self.threaded and self._pool is not None:
            # Beside the runs, never in a request: see `keep_offers_warm`.
            self._pool.submit(self.keep_offers_warm)
        seen = set()
        for record in self.store.list_all("connections"):
            seen.add(record.id)
            if record.body.get("status") == "paused":
                continue
            if self.threaded and self._pool is not None:
                self._pool.submit(self._run_safely, record, now)
                ran += 1
            elif self._run_safely(record, now):
                ran += 1
            else:
                skipped += 1
        for gone in [key for key in list(self.worker._lives) if key not in seen]:
            self.worker.forget(gone)
        ran_backfills = self._run_backfills()
        changes = 0
        if now >= self._next_monitor:
            self._next_monitor = now + MONITOR_SECONDS
            changes = len(monitor.check(self, now))
        if now >= self._next_prune:
            self._next_prune = now + PRUNE_SECONDS
            self.state.prune(now)
        if now >= self._next_landed:
            self._next_landed = now + landed.SWEEP_SECONDS
            if self.threaded and self._pool is not None:
                # Listing a large store takes a while: beside the runs, not before them.
                self._pool.submit(landed.sweep_safely, self, now)
            else:
                landed.sweep_safely(self, now)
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

    def _run_safely(self, record: Any, now: float) -> bool:
        try:
            return self.worker.run(record, now)
        except Exception as err:  # noqa: BLE001 - one connection must not stop the tick
            self.app.log("connections: the run of %s stopped: %s: %s"
                         % (record.id, type(err).__name__, err))
            return False

    def check_health(self, now: Optional[float] = None) -> List[Dict[str, Any]]:
        """Look at every connection's health conditions now and raise or clear system
        detections. The tick does this once a minute."""
        return monitor.check(self, self.now() if now is None else float(now))


__all__ = ["ConnectionsService", "NAME", "TICK_SECONDS", "create"]
