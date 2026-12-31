"""The intake service: `app.service("intake")`.

It owns the syslog listeners. The OTLP and Elasticsearch-compatible doors are plain
request handlers and need no service; they are in `otlp` and `elastic`.

    start()   bind every enabled listener and start the flusher thread
    tick()    bring the running listeners in line with the stored ones, retry the
              ones that failed to bind, publish their state for other processes
    stop()    close the sockets and store what was buffered; what cannot be stored
              now is kept on disk and stored after the next start
              (`trailgrep.intake.spool`)

The flusher is the thread that stores what the listeners have buffered, about once a
second. When it cannot be started ("can't start new thread"), or has ended although
nobody stopped the service, the tick stores in its place and asks for the thread
again, at most every `FLUSHER_RETRY_SECONDS`
(`TRAILGREP_INTAKE_FLUSHER_RETRY_SECONDS`). Nothing a flush raises ends the thread.

What the threads do is shown, not only logged: `state()` is what the metrics page
reads (`trailgrep.server.selfmetrics`), and `trouble()` says in words what is wrong
now, a listener that is `failed`, a flusher that is not there or kept lines that could
not be read, for the health answer (`trailgrep.health.checks.check_sources`).

Only a started service binds sockets. The server starts services in the process that
does the background work, so with several processes on one data directory there is
still one set of listeners. Without `start()` (tests, a process that only serves the
API) a tick stores what is buffered itself and nothing listens.
"""

from __future__ import annotations

import os
import re
import threading
from typing import Any, Callable, Dict, List, Optional

from . import endpoints
from .errors import bad, not_found
from .listener import FAILED
from .listeners import Listeners
from .spool import FOLDER as SPOOL_FOLDER

NAME = "intake"
TICK_SECONDS = 5
FLUSH_SECONDS = 1.0
#: How soon the flusher thread is asked for again after it could not be started. The
#: tick looks, so a time below `TICK_SECONDS` means "at every tick". Long enough that a
#: system out of threads is not asked for one more often than it has to be.
#: `TRAILGREP_INTAKE_FLUSHER_RETRY_SECONDS`, from a tenth of a second to an hour.
FLUSHER_RETRY_VARIABLE = "TRAILGREP_INTAKE_FLUSHER_RETRY_SECONDS"
DEFAULT_FLUSHER_RETRY_SECONDS = 5.0
FLUSHER_RETRY_LEAST, FLUSHER_RETRY_MOST = 0.1, 3600.0


def _flusher_retry_seconds() -> float:
    """`TRAILGREP_INTAKE_FLUSHER_RETRY_SECONDS`, read once when the program starts:
    the default when it is not set or is no number, and never outside its range."""
    text = os.environ.get(FLUSHER_RETRY_VARIABLE, "").strip()
    try:
        found = float(text) if text else DEFAULT_FLUSHER_RETRY_SECONDS
    except ValueError:
        found = DEFAULT_FLUSHER_RETRY_SECONDS
    if found != found:  # "nan"
        found = DEFAULT_FLUSHER_RETRY_SECONDS
    return max(FLUSHER_RETRY_LEAST, min(found, FLUSHER_RETRY_MOST))


FLUSHER_RETRY_SECONDS = _flusher_retry_seconds()  # type: float
#: How many failed listeners the health answer names; the others are counted.
TROUBLE_NAMED = 3
_RECEIVER_ID = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")


def create(app: Any) -> "IntakeService":
    return IntakeService(app)


class IntakeService(object):
    """See the module text. `layer` is where sockets come from and `spawn` starts a
    thread; tests pass stand-ins for both and `flusher=False`."""

    def __init__(self, app: Any, layer: Any = None,
                 spawn: Optional[Callable[[Callable[[], None], str], Any]] = None,
                 flusher: bool = True):
        self.app = app
        self.listeners = Listeners(app, layer=layer, spawn=spawn)
        self._with_flusher = flusher
        #: The flusher thread, kept only once it was started; None when there is none.
        self._flusher: Optional[threading.Thread] = None
        #: What tells that one thread to end. Each thread has its own, so one that
        #: outlived the wait of `stop` ends too, also when the service starts again.
        self._stop = threading.Event()
        #: Guards the two above, `_wanted` and `_retry_at`.
        self._lock = threading.Lock()
        self._wanted = False        # started and not stopped: the flusher should run
        self._retry_at = 0.0        # the app's clock: no new try to start it before
        #: Times the flusher could not be started, and times it was found ended and
        #: another one was started.
        self.flusher_not_started = 0
        self.flusher_restarts = 0

    # -- lifecycle -------------------------------------------------------------------

    def start(self) -> None:
        """Never raises: a listener that cannot bind is `failed` and says why, and a
        flusher that cannot be started is asked for again by the tick."""
        self.listeners.start()
        with self._lock:
            self._wanted = self._with_flusher
        self._ensure_flusher(self._now())
        self.listeners.publish(self._flusher_state())

    def stop(self) -> None:
        with self._lock:
            self._wanted = False
            flusher, self._flusher = self._flusher, None
            self._stop.set()
        if flusher is not None and flusher is not threading.current_thread():
            flusher.join(5.0)
        self.listeners.stop()

    def tick(self, now: Optional[float] = None) -> Dict[str, int]:
        self.listeners.reconcile(now)
        stored = 0
        if not self.flushing:
            # No thread stores now: none is wanted (a process that was not started),
            # or it could not be started, or it ended. The tick stores in its place.
            stored = self.listeners.flush()
            self._ensure_flusher(self._now() if now is None else now)
        self.listeners.publish(self._flusher_state())
        return {"listeners": len(self.listeners.running()), "stored": stored}

    @property
    def flushing(self) -> bool:
        """Whether the flusher thread is there to store what the listeners buffer."""
        flusher = self._flusher
        return flusher is not None and flusher.is_alive()

    def _flusher_state(self) -> Dict[str, Any]:
        """The flusher of this process: whether one should run (`wanted`), whether one
        does (`running`), and the two counts."""
        with self._lock:
            wanted = self._wanted
        return {"wanted": wanted, "running": self.flushing,
                "not_started": self.flusher_not_started,
                "restarts": self.flusher_restarts}

    def state(self) -> Dict[str, Any]:
        """The threads of the intake in this process, for the metrics page: `flusher`
        (see `_flusher_state`) and one entry per running listener (`Listeners.threads`).
        A process that was not started runs none, so both say nothing there. It reads
        what is in memory."""
        return {"flusher": self._flusher_state(), "listeners": self.listeners.threads()}

    def trouble(self) -> List[Dict[str, str]]:
        """What is wrong with the syslog intake now, for the health answer: an entry
        for the listeners that are `failed`, one for a flusher that should run and
        does not, and one for files of kept lines that could not be read and were set
        aside. Each has `headline` (a few words), `summary` and `fix`. Empty when
        nothing is wrong. A process that does not run the listeners says what the one
        that does last reported, as `GET /v1/intake/listeners` does."""
        found = []  # type: List[Dict[str, str]]
        failed = [item for item in self.listeners.list()["items"]
                  if item.get("status") == FAILED]
        if failed:
            named = ", ".join("\"%s\" (%s port %s)" % (
                item.get("name") or item.get("id"), item.get("protocol"), item.get("port"))
                for item in failed[:TROUBLE_NAMED])
            if len(failed) > TROUBLE_NAMED:
                named += " and %d more" % (len(failed) - TROUBLE_NAMED,)
            one = len(failed) == 1
            first = failed[0]
            found.append({
                "headline": "%d syslog %s not listening" % (
                    len(failed), "listener is" if one else "listeners are"),
                "summary": "%d syslog %s not listening and %s nothing in: %s" % (
                    len(failed), "listener is" if one else "listeners are",
                    "takes" if one else "take", named),
                "fix": "The syslog listener \"%s\": %s" % (
                    first.get("name") or first.get("id"),
                    first.get("status_reason") or "GET /v1/intake/listeners says why "
                                                  "it is not listening.")})
        flusher = self._flusher_state() if self.listeners.started \
            else self.listeners.flusher_elsewhere()
        if flusher.get("wanted") and not flusher.get("running"):
            tried = flusher.get("not_started")
            tried = tried if isinstance(tried, int) and not isinstance(tried, bool) else 0
            how = "has ended" if not tried else (
                "is not running (%d failed %s to start it since the server started)"
                % (tried, "try" if tried == 1 else "tries"))
            found.append({
                "headline": "syslog lines are stored late",
                "summary": "the thread that stores the lines of the syslog listeners %s, "
                           "so the lines are stored every %d seconds until one runs"
                           % (how, TICK_SECONDS),
                "fix": "The server asks for the thread that stores syslog lines again by "
                       "itself. One that cannot be started means the server is short of "
                       "memory or at its limit of threads: see the server log. Until "
                       "then a busy UDP listener can fill its buffer and drop lines "
                       "(`dropped.buffer_full`)."})
        aside = self.listeners.unreadable()
        if aside:
            one = len(aside) == 1
            named = ", ".join(aside[:TROUBLE_NAMED])
            if len(aside) > TROUBLE_NAMED:
                named += " and %d more" % (len(aside) - TROUBLE_NAMED,)
            found.append({
                "headline": "kept syslog lines could not be read",
                "summary": "%d file%s of syslog lines that were kept when a listener "
                           "stopped could not be read and %s set aside: %s"
                           % (len(aside), "" if one else "s", "was" if one else "were",
                              named),
                "fix": "The lines in %s not stored. The server log says why %s could "
                       "not be read. %s in the folder `%s` of the data directory: look "
                       "at %s, then delete or move %s, and this goes away."
                       % ("it were" if one else "them were", "it" if one else "each",
                          "It is" if one else "They are", SPOOL_FOLDER,
                          "it" if one else "them", "it" if one else "them")})
        return found

    def _now(self) -> float:
        return float(self.app.now())

    def _say(self, message: str) -> None:
        """One line in the server's log. Never raises: it is called where an error was
        just caught, and a log that fails must not end the flusher."""
        try:
            self.app.log(message)
        except Exception:  # noqa: BLE001
            pass

    def _ensure_flusher(self, now: float) -> bool:
        """Have the flusher running in a service that was started with one: start it
        when there is none, or when the one there has ended. A thread that cannot be
        started is asked for again after `FLUSHER_RETRY_SECONDS`. True when one runs.
        Never raises."""
        note = None
        with self._lock:
            if not self._wanted:
                return False
            before = self._flusher
            if before is not None and before.is_alive():
                return True
            if now < self._retry_at:
                return False
            stop = threading.Event()
            try:
                flusher = threading.Thread(target=self._flush_loop, args=(stop,),
                                           name="trailgrep-intake-flush", daemon=True)
                flusher.start()
            except Exception as err:  # noqa: BLE001 - "can't start new thread"
                self._flusher = None
                self._retry_at = now + FLUSHER_RETRY_SECONDS
                self.flusher_not_started += 1
                note = ("intake: the thread that stores buffered syslog lines could not "
                        "be started: %s: %s. The tick stores them meanwhile, and the "
                        "thread is asked for again." % (type(err).__name__, err))
            else:
                self._flusher, self._stop, self._retry_at = flusher, stop, 0.0
                if before is not None:
                    self.flusher_restarts += 1
                    note = ("intake: the thread that stores buffered syslog lines had "
                            "ended; another one was started")
                elif self.flusher_not_started:
                    note = ("intake: the thread that stores buffered syslog lines was "
                            "started")
        if note is not None:
            self._say(note)
        return self.flushing

    def _flush_loop(self, stop: threading.Event) -> None:
        while not stop.wait(FLUSH_SECONDS):
            try:
                self.listeners.flush()
            except BaseException as err:  # noqa: BLE001 - the lines stay buffered
                self._say("intake: buffered syslog lines were not stored: %s: %s"
                          % (type(err).__name__, err))

    # -- the catalogue ---------------------------------------------------------------

    def endpoints(self, receiver_id: Optional[str] = None,
                  listener_id: Optional[str] = None) -> Dict[str, Any]:
        """`GET /v1/intake/endpoints`: the doors, with the receiver and the listener
        filled into the snippets when the caller names them."""
        if receiver_id is not None:
            if not _RECEIVER_ID.match(receiver_id):
                raise bad("`receiver_id` must be the id of a push connection's receiver, "
                          "such as cr_01J...; leave it out for snippets with a "
                          "placeholder.", field="receiver_id")
            connections = getattr(self.app, "services", {}).get("connections")
            if connections is not None:
                found = connections.store.find("collect_rules", receiver_id)
                if found is None or found.body.get("mode") != "push":
                    raise not_found("There is no push receiver with the id %s. GET "
                                    "/v1/connections lists the push connections; a "
                                    "connection's receiver id is `receiver.id`."
                                    % (receiver_id,))
        listener = None
        if listener_id is not None:
            listener = self.listeners.get(listener_id)
        config = getattr(self.app, "config", None) or {}
        return endpoints.catalog(config.get("public_url"), receiver_id, listener)


__all__ = ["FLUSHER_RETRY_SECONDS", "FLUSHER_RETRY_VARIABLE", "FLUSH_SECONDS",
           "IntakeService", "NAME", "TICK_SECONDS", "create"]
