"""Which process does the background work: the worker lease, seen from the server.

    coordinator = Coordinator(app, mode="auto", timeout=30)
    coordinator.step()      # one decision: take, renew or lose the lease
    coordinator.start()     # decide now, then keep deciding on a thread
    coordinator.status()    # for GET /v1/status and the health page
    coordinator.shared()    # the other live processes on this data directory

Two server processes on one data directory would both run the scheduler, the collectors
and the detections. With the lease (`trailgrep.store.lease`) only the holder does:

- `auto` (the default): take the lease when it is free and run the background work.
  When another process holds it, serve the API only and look again every few seconds;
  take over when the holder has not renewed for `timeout` seconds.
- `api`: never take the lease. Serve the API only.
- `worker`: as `auto`, and the HTTP API answers health requests only (`OPEN_PATHS`):
  liveness, readiness, health, status and metrics. A probe asks every role the same.

A holder renews every `renew` seconds. A holder that finds the lease gone (it was
suspended for longer than the timeout and another process took over) stops its
background work at once and becomes a standby.

A restart does not wait for the timeout. A process that is stopped (`stop`, which the
server calls on Ctrl-C and on SIGTERM) gives the lease up, and one that was killed
leaves a row naming a process that no longer exists: a process that starts in the same
place takes the lease at once (`trailgrep.store.lease`, `pid_gone`). A holder on another
host, or in another container, is only ever replaced after the timeout.

What a process without the lease does not do: start services, run service ticks or
housekeeping. It still writes the `_usage` events of its own requests
(`app.flush_local`). Work a request saves in the store (a pending backfill, a case
notification in the outbox) is done by the holder. Work a request hands to a service's
own thread (an alert delivery queued by the detect service) waits until that process
holds the lease, because the thread is started with the services. A second process is
therefore a standby for fail-over and a guard against a second copy started by
accident, not a way to spread load.
`docs/site/operations/running-more-than-one.md` says the same to operators.
"""

import os
import secrets
import socket
import threading
from typing import Any, Callable, Dict, Optional

from trailgrep.store import timestamp
from trailgrep.store.lease import DEFAULT_TIMEOUT, Lease, pid_gone, place_of

__all__ = ["Coordinator", "MODES", "PRIMARY", "STANDBY", "API", "WORKER", "INACTIVE",
           "OPEN_PATHS", "open_path"]

MODES = ("auto", "api", "worker")
PRIMARY, STANDBY, API, WORKER = "primary", "standby", "api", "worker"
#: The role of a process that has not started as a server (a command that works on the
#: data directory, a test): it takes no part in the lease and will not take over.
INACTIVE = "inactive"
#: What a `worker` process still answers over HTTP: liveness, readiness, health, status,
#: metrics. Readiness is there because the probe of a deployment asks every process
#: the same question, whatever its role: a worker that answered `worker_only` to it
#: would never count as ready.
OPEN_PATHS = ("/healthz", "/readyz", "/metrics", "/v1/health", "/v1/status")


def open_path(path: str) -> bool:
    """True for a path a `worker` process answers."""
    return any(path == prefix or path.startswith(prefix + "/") for prefix in OPEN_PATHS)


class Coordinator(object):
    """Takes, renews and gives up the worker lease for one `App`.

    on_gain, on_loss: called when this process starts and stops holding the lease
    (default: `app.start_background` and `app.stop_background`). They run under the
    coordinator's lock, never both at once, and an error in one is logged.
    gone: says whether a process id no longer exists on this machine (default
    `trailgrep.store.lease.pid_gone`); False turns the early take-over off.
    host, pid, place: what this process writes into the lease (default: its own).
    """

    def __init__(self, app: Any, mode: str = "auto", timeout: float = DEFAULT_TIMEOUT,
                 renew: Optional[float] = None, holder: Optional[str] = None,
                 on_gain: Optional[Callable[[], Any]] = None,
                 on_loss: Optional[Callable[[], Any]] = None,
                 gone: Any = None, host: Optional[str] = None, pid: Optional[int] = None,
                 place: Optional[str] = None):
        if mode not in MODES:
            raise ValueError("role must be auto, api or worker, not %r" % (mode,))
        self.app = app
        self.mode = mode
        self.timeout = float(timeout)
        #: Three renewals fit into one timeout, so a single slow write is not a loss.
        self.renew_seconds = float(renew) if renew else max(0.5, self.timeout / 6.0)
        self.holder = holder or "h_%s" % secrets.token_hex(8)
        if host is None:
            try:
                host = socket.gethostname()
            except Exception:  # noqa: BLE001 - a host without a name still gets a lease
                host = None
        self._gone = None if gone is False else (gone if callable(gone) else pid_gone)
        self.lease = Lease(app.store, self.holder, host=host,
                           pid=os.getpid() if pid is None else pid,
                           place=place if place is not None else place_of(host))
        self.holding = False
        #: True between `start` and `stop`: this process takes part in the lease.
        self.active = False
        self.since = None  # type: Optional[float]
        self.last_error = None  # type: Optional[str]
        self._renewed = None  # type: Optional[float]
        self._on_gain = on_gain
        self._on_loss = on_loss
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread = None  # type: Optional[threading.Thread]

    # -- one decision ------------------------------------------------------------------

    def _call(self, hook: Optional[Callable[[], Any]], fallback: str) -> None:
        run = hook if hook is not None else getattr(self.app, fallback, None)
        if not callable(run):
            return
        try:
            run()
        except Exception as err:  # noqa: BLE001 - the lease must still be kept or given up
            self.app.log("role: %s failed: %s: %s" % (fallback, type(err).__name__, err))

    def step(self, now: Optional[float] = None) -> bool:
        """Take, renew or lose the lease. Returns whether this process holds it. A store
        that cannot be written counts as "not renewed": the holder keeps working until
        the timeout would let another process in, then stops."""
        moment = self.app.now() if now is None else float(now)
        with self._lock:
            try:
                if self.mode == "api":
                    held = False
                else:
                    held = self.lease.renew(moment) if self.holding else \
                        self.lease.acquire(moment, self.timeout, gone=self._gone)
                self.last_error = None
                if held:
                    self._renewed = moment
            except Exception as err:  # noqa: BLE001
                self.last_error = "%s: %s" % (type(err).__name__, err)
                self.app.log("role: the lease could not be written: %s" % self.last_error)
                last = self._renewed if self._renewed is not None else moment
                held = self.holding and moment - last <= self.timeout
            if held and not self.holding:
                self.holding, self.since = True, moment
                self.app.log("role: this process (%s) holds the worker lease and runs the "
                             "background work%s" % (self.holder, self._taken_words()))
                self._call(self._on_gain, "start_background")
            elif not held and self.holding:
                self.holding, self.since = False, moment
                self.app.log("role: this process (%s) lost the worker lease; its "
                             "background work stops" % self.holder)
                self._call(self._on_loss, "stop_background")
            elif held:
                # Still the holder: what the start could not get (a thread the system
                # refused) is asked for again, so it does not take a restart.
                self._call(None, "keep_background")
            try:
                self.lease.beat(moment, self.role)
            except Exception as err:  # noqa: BLE001 - the list of processes is advisory
                self.last_error = "%s: %s" % (type(err).__name__, err)
            return self.holding

    def _taken_words(self) -> str:
        """What to add to the log line when the lease was taken from a dead holder."""
        taken = self.lease.taken or {}
        before = taken.get("from") or {}
        if taken.get("reason") != "gone":
            return ""
        return ("; the holder before it (%s, process %s on this host) no longer exists, so "
                "the timeout was not waited for" % (before.get("holder"), before.get("pid")))

    # -- the thread --------------------------------------------------------------------

    def _loop(self) -> None:
        while not self._stop.wait(self.renew_seconds):
            try:
                if not self.step():
                    flush = getattr(self.app, "flush_local", None)
                    if callable(flush):
                        flush()
            except Exception as err:  # noqa: BLE001
                self.app.log("role: %s: %s" % (type(err).__name__, err))

    def start(self, threaded: bool = True) -> bool:
        """Decide now and, with `threaded`, keep deciding in the background. Returns
        whether this process holds the lease after the first decision."""
        self.active = True
        held = self.step()
        if threaded and self._thread is None:
            self._stop.clear()
            thread = threading.Thread(target=self._loop, name="trailgrep-role", daemon=True)
            # Kept once it runs. A thread the system refused ("can't start new thread")
            # is not one for `stop` to wait for: that raises, and the lease is kept.
            thread.start()
            self._thread = thread
        return held

    def stop(self, timeout: float = 5.0) -> None:
        """Stop deciding, stop the background work and give the lease up, so that a
        standby need not wait for the timeout."""
        self._stop.set()
        thread, self._thread = self._thread, None
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout)
        with self._lock:
            if self.holding:
                self.holding, self.since = False, None
                self._call(self._on_loss, "stop_background")
                try:
                    self.lease.release()
                except Exception as err:  # noqa: BLE001 - it runs out by itself
                    self.app.log("role: the lease was not released: %s: %s"
                                 % (type(err).__name__, err))
            try:
                self.lease.forget()
            except Exception:  # noqa: BLE001 - the row ages out by itself
                pass
            self.active = False

    # -- reading -----------------------------------------------------------------------

    @property
    def role(self) -> str:
        """`primary` (holds the lease), `worker` (holds it, API closed), `standby` (will
        take over), `api` (never will) or `inactive` (not started: no part in it)."""
        if self.holding:
            return WORKER if self.mode == "worker" else PRIMARY
        if not self.active:
            return INACTIVE
        return API if self.mode == "api" else STANDBY

    def status(self, now: Optional[float] = None) -> Dict[str, Any]:
        """What `GET /v1/status` shows: this process's role and who holds the lease."""
        moment = self.app.now() if now is None else float(now)
        found = None  # type: Optional[Dict[str, Any]]
        try:
            found = self.lease.read()
        except Exception as err:  # noqa: BLE001 - status must answer
            self.last_error = "%s: %s" % (type(err).__name__, err)
        holder = None
        if found is not None:
            age = max(0.0, moment - found["renewed"])
            holder = {"id": found["holder"], "host": found["host"], "pid": found["pid"],
                      "acquired_at": timestamp(found["acquired"]),
                      "renewed_at": timestamp(found["renewed"]),
                      "seconds_since_renewal": round(age, 3),
                      "live": age <= self.timeout,
                      "this_process": found["holder"] == self.holder}
        return {"id": self.holder, "role": self.role, "mode": self.mode,
                "holds_lease": self.holding, "runs_background_work": self.holding,
                "api_open": not (self.mode == "worker"),
                "lease": {"timeout_seconds": self.timeout,
                          "renew_seconds": self.renew_seconds, "holder": holder},
                "processes": self.processes(moment),
                "error": self.last_error}

    def shared(self, now: Optional[float] = None) -> list:
        """The other processes seen on this data directory within the timeout."""
        return [row for row in self.processes(now) if not row["this_process"]]

    def claim_run(self, job: str, slot: int, now: float) -> bool:
        """The scheduler's run key (`Lease.claim_run`). Before `start` there is no rule:
        a test or a tool that drives the scheduler by hand runs what it asks for."""
        if not self.active:
            return True
        return self.lease.claim_run(job, slot, now)

    def may_run(self) -> bool:
        """Whether this process may run scheduled jobs now. Before `start` it may."""
        return self.holding or not self.active

    def processes(self, now: Optional[float] = None) -> list:
        """Every process seen on this data directory within the timeout, this one
        included once it has made its first decision."""
        moment = self.app.now() if now is None else float(now)
        try:
            found = self.lease.processes(moment, self.timeout)
        except Exception as err:  # noqa: BLE001 - status must answer
            self.last_error = "%s: %s" % (type(err).__name__, err)
            return []
        return [{"id": row["holder"], "role": row["role"], "host": row["host"],
                 "pid": row["pid"], "started_at": timestamp(row["started"]),
                 "seen_at": timestamp(row["seen"]),
                 "this_process": row["holder"] == self.holder} for row in found]
