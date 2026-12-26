"""The intake service: `app.service("intake")`.

It owns the syslog listeners. The OTLP and Elasticsearch-compatible doors are plain
request handlers and need no service; they are in `otlp` and `elastic`.

    start()   bind every enabled listener and start the flusher thread
    tick()    bring the running listeners in line with the stored ones, retry the
              ones that failed to bind, publish their state for other processes
    stop()    close the sockets and store what was buffered

Only a started service binds sockets. The server starts services in the process that
does the background work, so with several processes on one data directory there is
still one set of listeners. Without `start()` (tests, a process that only serves the
API) a tick stores what is buffered itself and nothing listens.
"""

from __future__ import annotations

import re
import threading
from typing import Any, Callable, Dict, Optional

from . import endpoints
from .errors import bad, not_found
from .listeners import Listeners

NAME = "intake"
TICK_SECONDS = 5
FLUSH_SECONDS = 1.0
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
        self._flusher: Optional[threading.Thread] = None
        self._stop = threading.Event()

    # -- lifecycle -------------------------------------------------------------------

    def start(self) -> None:
        """Never raises: a listener that cannot bind is `failed` and says why."""
        self.listeners.start()
        self.listeners.publish()
        if self._with_flusher and self._flusher is None:
            self._stop.clear()
            self._flusher = threading.Thread(target=self._flush_loop,
                                             name="trailgrep-intake-flush", daemon=True)
            self._flusher.start()

    def stop(self) -> None:
        self._stop.set()
        flusher, self._flusher = self._flusher, None
        if flusher is not None and flusher is not threading.current_thread():
            flusher.join(5.0)
        self.listeners.stop()

    def tick(self, now: Optional[float] = None) -> Dict[str, int]:
        self.listeners.reconcile(now)
        stored = self.listeners.flush() if self._flusher is None else 0
        self.listeners.publish()
        return {"listeners": len(self.listeners.running()), "stored": stored}

    def _flush_loop(self) -> None:
        while not self._stop.wait(FLUSH_SECONDS):
            try:
                self.listeners.flush()
            except Exception as err:  # noqa: BLE001 - the lines stay buffered
                self.app.log("intake: buffered syslog lines were not stored: %s: %s"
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


__all__ = ["FLUSH_SECONDS", "IntakeService", "NAME", "TICK_SECONDS", "create"]
