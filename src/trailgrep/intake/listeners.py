"""The syslog listeners an administrator has set up: stored, checked, started, stopped.

    GET/POST /v1/intake/listeners, GET/PUT/DELETE /v1/intake/listeners/{id}

A listener is `{"name", "protocol": "udp"|"tcp"|"tls", "host", "port", "receiver_id",
"allow": [CIDR, ...], "tls": {"cert", "key"}, "enabled"}`. It is bound to the receiver
of one push connection: every line it takes goes where a line posted to the Splunk HEC
raw endpoint with that connection's token would go, so the connection's source type
decides how the line is parsed.

Stored. The listeners are one setting in the metadata store (`intake_listeners`), so
they survive a restart and every process of an install sees the same list. The process
that does the background work binds the sockets: it starts them when it starts, and
`reconcile` (every tick) brings what runs in line with what is stored, which is how a
change made through another process arrives. A listener that cannot bind is `failed`
with the reason and is tried again every `RETRY_SECONDS`; it never stops the server. A
listener whose connection was deleted is `failed` too, and its port is closed. So is
one whose thread could not be started: nothing would read its port. A listener whose
thread ended although nobody stopped it gets another thread at the next tick.
`RETRY_SECONDS` is `TRAILGREP_INTAKE_LISTENER_RETRY_SECONDS`.

What a read shows beside the stored fields: `status` (`listening`, `failed`,
`disabled`, `stopped`), `status_reason`, `last_error`, `counters` and how much is
buffered. A process that does not run the listeners itself shows what the one that
does last wrote to `intake-listeners.json` in the data directory. The same file says
whether that process has the thread that stores the buffered lines (`flusher`).

Counted for the metrics page, for each listener, since the server started: how often
its thread had ended and was started again (`restarts`), and how often a try to start
the listener failed (`start_failures`). `threads()` gives both.

Kept over a stop. A listener that stops (the server stops, or the listener was changed,
disabled or deleted) stores what it had buffered. What its receiver does not take at
that moment is kept in the data directory (`trailgrep.intake.spool`), counted as
`kept` and not as dropped, and stored later, each line once:

- A listener that starts takes the lines that were kept for it and hands them over
  before the ones that arrive, to the receiver it has now. They leave the disk as they
  are stored, so a start that is killed half way hands over what is still there. A
  listener whose port or protocol was changed keeps its lines, and each is stored
  with the protocol it arrived over.
- Lines of a listener that is not there to take them (it was deleted or disabled, or
  its receiver is gone) are handed, at every `reconcile`, to the receiver they were
  taken in for. When that receiver is gone too they are dropped, counted under
  `no_receiver` and logged.
- A file of kept lines that cannot be read is set aside and named in the log, in the
  listener's `last_error` and by `unreadable()`, which the health answer reads. The
  listener starts without it.

Only a started process does any of this: the one that runs the listeners. Without a
data directory nothing can be kept, and a line that could not be stored at the stop is
dropped and counted under `not_stored`, as a line is that does not fit in the file or
that the disk does not take.
"""

from __future__ import annotations

import errno
import ipaddress
import json
import os
import threading
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from trailgrep.store import new_id, timestamp

from . import door, syslog
from .errors import DoorRejected, IntakeError, bad, conflict, not_found
from .listener import (FAILED, FLUSH_BYTES, FLUSH_LINES, LISTENING, STOPPED, Counters,
                       Listener, SocketLayer, explain_bind)
from .listener import record as line_record
from .spool import Line, Spool, Unreadable, fit

SETTING = "intake_listeners"
STATE_FILE = "intake-listeners.json"
MAX_LISTENERS = 64
MAX_ALLOW = 256
#: How long a listener that is `failed` waits before it is tried again: its port could
#: not be opened, its thread could not be started, or its connection was deleted.
#: `TRAILGREP_INTAKE_LISTENER_RETRY_SECONDS`, from one second to an hour.
RETRY_VARIABLE = "TRAILGREP_INTAKE_LISTENER_RETRY_SECONDS"
DEFAULT_RETRY_SECONDS = 30.0
RETRY_LEAST, RETRY_MOST = 1.0, 3600.0


def _retry_seconds() -> float:
    """`TRAILGREP_INTAKE_LISTENER_RETRY_SECONDS`, read once when the program starts:
    the default when it is not set or is no number, and never outside its range."""
    text = os.environ.get(RETRY_VARIABLE, "").strip()
    try:
        found = float(text) if text else DEFAULT_RETRY_SECONDS
    except ValueError:
        found = DEFAULT_RETRY_SECONDS
    if found != found:  # "nan"
        found = DEFAULT_RETRY_SECONDS
    return max(RETRY_LEAST, min(found, RETRY_MOST))


RETRY_SECONDS = _retry_seconds()  # type: float
STATE_FRESH_SECONDS = 60.0
FLUSH_ROUNDS = 8

PROTOCOLS = ("udp", "tcp", "tls")
FIELDS = ("name", "protocol", "host", "port", "receiver_id", "allow", "tls", "enabled")
#: What a read adds. A PUT may send these back; they are ignored, not refused.
READ_ONLY = ("id", "created_at", "updated_at", "status", "status_reason", "last_error",
             "counters", "buffered", "connection_id", "max_message_bytes")
DEFAULT_HOST = "0.0.0.0"
DEFAULT_UDP_BYTES = 64 * 1024
DEFAULT_TCP_BYTES = 256 * 1024
DISABLED = "disabled"


def _family(protocol: str) -> str:
    return "udp" if protocol == "udp" else "tcp"


def _overlap(first: str, second: str) -> bool:
    """Whether two bind addresses take the same port away from each other."""
    if first == second or "::" in (first, second):
        return True
    return "0.0.0.0" in (first, second) and ":" not in first and ":" not in second


class Listeners(object):
    """The stored listeners and the ones running in this process."""

    def __init__(self, app: Any, layer: Any = None,
                 spawn: Optional[Callable[[Callable[[], None], str], Any]] = None):
        self.app = app
        self.layer = layer or SocketLayer()
        self.spawn = spawn
        self.started = False
        self._lock = threading.RLock()
        self._running: Dict[str, Listener] = {}
        self._bound: Dict[str, Tuple[Any, ...]] = {}   # what each was started with
        self._retry_at: Dict[str, float] = {}
        self._counters: Dict[str, Counters] = {}
        #: By listener: times its thread had ended and was started again, and times a
        #: try to start the listener failed. Kept as long as the listener is stored.
        self._restarts: Dict[str, int] = {}
        #: How often this was stopped. A `reconcile` that began before a stop starts
        #: nothing after it, also when the service was started again in between.
        self._stops = 0
        self._start_failures: Dict[str, int] = {}
        #: By listener: how many lines at the head of its file of kept lines the
        #: receiver has taken although the file could not be written since. They are
        #: not handed over again by this process.
        self._handed: Dict[str, int] = {}
        #: By listener: why its kept lines still wait, as last written to the log, so
        #: that the log says it once and not at every tick.
        self._waiting: Dict[str, str] = {}

    # -- settings --------------------------------------------------------------------

    def _config(self, name: str, default: Any) -> Any:
        config = getattr(self.app, "config", None) or {}
        value = config.get(name)
        return default if value is None else value

    def max_bytes(self, protocol: str) -> int:
        if protocol == "udp":
            return int(self._config("intake_udp_max_bytes", DEFAULT_UDP_BYTES))
        return int(self._config("intake_tcp_max_bytes", DEFAULT_TCP_BYTES))

    # -- the stored list -------------------------------------------------------------

    def records(self) -> List[Dict[str, Any]]:
        value = self.app.store.get_setting(SETTING, None)
        found = value.get("items") if isinstance(value, dict) else None
        return [dict(item) for item in found or [] if isinstance(item, dict)]

    def _save(self, items: List[Dict[str, Any]], actor: Any = None) -> None:
        self.app.store.set_setting(SETTING, {"items": items}, actor=actor)

    def _need(self, items: List[Dict[str, Any]], ident: Any) -> Dict[str, Any]:
        for item in items:
            if item.get("id") == ident:
                return item
        raise not_found("There is no listener with the id %s. GET /v1/intake/listeners "
                        "lists them." % (ident,))

    # -- checking a request ----------------------------------------------------------

    def _check(self, body: Any) -> Dict[str, Any]:
        """The stored fields of a request body, with defaults. Raises a 400 that names
        the field and says what it must be."""
        if not isinstance(body, dict):
            raise bad("The request body must be a JSON object.")
        unknown = sorted(name for name in body if name not in FIELDS + READ_ONLY)
        if unknown:
            raise bad("Unknown field%s: %s. A listener has: %s."
                      % ("" if len(unknown) == 1 else "s", ", ".join(unknown),
                         ", ".join(FIELDS)), field=unknown[0])
        name = body.get("name")
        if not isinstance(name, str) or not name.strip() or name != name.strip() \
                or len(name) > 128:
            raise bad("Give the listener a `name` of 1 to 128 characters without a space "
                      "at either end.", field="name")
        protocol = body.get("protocol")
        if protocol not in PROTOCOLS:
            raise bad("`protocol` must be udp, tcp or tls.", field="protocol")
        host = body.get("host", DEFAULT_HOST)
        try:
            if not isinstance(host, str):
                raise ValueError(host)
            host = str(ipaddress.ip_address(host.strip()))
        except ValueError:
            raise bad("`host` must be an IP address of this machine: 0.0.0.0 for every "
                      "IPv4 address (the default), :: for IPv6 as well, or one address "
                      "such as 10.0.0.5.", field="host")
        port = body.get("port")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise bad("`port` must be a whole number from 1 to 65535.", field="port")
        if port < 1024 and not self._config("intake_allow_low_ports", False):
            raise bad("Port %d is below 1024, which needs administrator rights on most "
                      "systems. Use a port above 1024 (5514 is common) and forward 514 to "
                      "it, or set TRAILGREP_INTAKE_ALLOW_LOW_PORTS=true when the server may "
                      "bind low ports." % (port,), field="port")
        receiver_id = body.get("receiver_id")
        if not isinstance(receiver_id, str) or not receiver_id:
            raise bad("`receiver_id` must be the id of a push connection's receiver. "
                      "Create one with POST /v1/connections and \"method\": \"push\"; "
                      "its `receiver.id` is the value.", field="receiver_id")
        allow = body.get("allow")
        allow = [] if allow is None else allow
        if not isinstance(allow, list) or len(allow) > MAX_ALLOW:
            raise bad("`allow` must be a list of at most %d CIDR blocks, such as "
                      "[\"10.0.0.0/8\"]. Leave it out to accept every sender."
                      % (MAX_ALLOW,), field="allow")
        try:
            allow = [str(network) for network in syslog.parse_allow(allow)]
        except ValueError as err:
            raise bad("`allow`: %s." % (err,), field="allow")
        enabled = body.get("enabled", True)
        if not isinstance(enabled, bool):
            raise bad("`enabled` must be true or false.", field="enabled")
        return {"name": name, "protocol": protocol, "host": host, "port": port,
                "receiver_id": receiver_id, "allow": allow,
                "tls": self._check_tls(protocol, body.get("tls")), "enabled": enabled}

    @staticmethod
    def _check_tls(protocol: str, tls: Any) -> Optional[Dict[str, str]]:
        if protocol != "tls":
            if tls:
                raise bad("`tls` only applies to a listener with protocol tls. Remove it, "
                          "or set `protocol` to tls.", field="tls")
            return None
        if not isinstance(tls, dict) or set(tls) - {"cert", "key"} \
                or not all(isinstance(tls.get(name), str) and tls.get(name)
                           for name in ("cert", "key")):
            raise bad("A tls listener needs `tls`: {\"cert\": \"/path/to/fullchain.crt\", "
                      "\"key\": \"/path/to/private\"}: the PEM file with the certificate "
                      "and its intermediates, and the PEM file with its private key.",
                      field="tls")
        from trailgrep.server.tls import check_files
        problems = [problem.replace("tls_cert", "tls.cert").replace("tls_key", "tls.key")
                    for problem in check_files(tls["cert"], tls["key"])]
        if problems:
            raise bad("The TLS files cannot be used: %s." % ("; ".join(problems),),
                      field="tls")
        return {"cert": tls["cert"], "key": tls["key"]}

    def _check_receiver(self, receiver_id: str) -> None:
        try:
            door.receiver(self.app, receiver_id)
        except DoorRejected as err:
            if err.status == 404:
                raise bad(err.message, field="receiver_id")
            if err.code == "paused":
                return  # a paused connection may have a listener; lines wait until it resumes
            raise IntakeError(err.message, err.code, err.status)

    def _check_free(self, items: List[Dict[str, Any]], wanted: Mapping[str, Any],
                    own_id: Optional[str]) -> None:
        """Refuse a name or a port another listener already has, and a port another
        program holds."""
        for item in items:
            if item.get("id") == own_id:
                continue
            if item.get("name") == wanted["name"]:
                raise conflict("A listener named %r already exists. Choose another name."
                               % (wanted["name"],), "name_taken", field="name")
            if wanted["enabled"] and item.get("enabled") \
                    and _family(item.get("protocol", "")) == _family(wanted["protocol"]) \
                    and item.get("port") == wanted["port"] \
                    and _overlap(str(item.get("host")), wanted["host"]):
                raise conflict("%s port %d is already used by the listener %r (%s). Choose "
                               "another port, or disable that listener first."
                               % (_family(wanted["protocol"]).upper(), wanted["port"],
                                  item.get("name"), item.get("id")),
                               "port_in_use", field="port", listener_id=item.get("id"))
        if not wanted["enabled"]:
            return
        address = (_family(wanted["protocol"]), wanted["host"], wanted["port"])
        for item in items:
            if item.get("id") == own_id and item.get("enabled") and address == (
                    _family(str(item.get("protocol"))), item.get("host"), item.get("port")):
                return  # it holds this very port already, here or in the worker process
        try:
            self.layer.probe(wanted["protocol"], wanted["host"], wanted["port"])
        except OSError as err:
            reason = explain_bind(err, wanted["protocol"], wanted["host"], wanted["port"])
            if getattr(err, "errno", None) == errno.EADDRINUSE:
                raise conflict(reason, "port_in_use", field="port")
            field = "host" if getattr(err, "errno", None) == errno.EADDRNOTAVAIL else "port"
            raise IntakeError(reason, "cannot_listen", 400, field=field)

    # -- create, change, delete ------------------------------------------------------

    def create(self, body: Any, actor: Any = None) -> Dict[str, Any]:
        wanted = self._check(body)
        self._check_receiver(wanted["receiver_id"])
        with self._lock, self.app.store.transaction():
            items = self.records()
            if len(items) >= MAX_LISTENERS:
                raise conflict("This install already has %d listeners, which is the most "
                               "it keeps. Delete one you no longer need." % (MAX_LISTENERS,),
                               "too_many_listeners")
            self._check_free(items, wanted, None)
            now = timestamp(self.app.now())
            record = dict(wanted, id=new_id("lsn", self.app.now()), created_at=now,
                          updated_at=now)
            items.append(record)
            self._save(items, actor)
        self.reconcile()
        return self.view(record)

    def update(self, ident: str, body: Any, actor: Any = None) -> Dict[str, Any]:
        wanted = self._check(body)
        self._check_receiver(wanted["receiver_id"])
        with self._lock, self.app.store.transaction():
            items = self.records()
            record = self._need(items, ident)
            self._check_free(items, wanted, ident)
            record.update(wanted)
            record["updated_at"] = timestamp(self.app.now())
            self._save(items, actor)
            self._retry_at.pop(ident, None)   # a failed one is tried with the new settings now
        self.reconcile()
        return self.view(record)

    def delete(self, ident: str, actor: Any = None) -> Dict[str, Any]:
        with self._lock, self.app.store.transaction():
            items = self.records()
            record = self._need(items, ident)
            self._save([item for item in items if item.get("id") != ident], actor)
        self.reconcile()
        with self._lock:
            self._counters.pop(ident, None)
            self._restarts.pop(ident, None)
            self._start_failures.pop(ident, None)
        return record

    # -- reading ---------------------------------------------------------------------

    def get(self, ident: str) -> Dict[str, Any]:
        return self.view(self._need(self.records(), ident))

    def list(self) -> Dict[str, Any]:
        items = [self.view(record) for record in self.records()]
        return {"items": items, "next": None, "total": len(items)}

    def view(self, record: Mapping[str, Any]) -> Dict[str, Any]:
        """A stored listener with its state in the process that runs it."""
        shown = {name: record.get(name) for name in ("id",) + FIELDS
                 + ("created_at", "updated_at")}
        shown["max_message_bytes"] = self.max_bytes(str(record.get("protocol")))
        shown.update(self._state(record))
        return shown

    def _state(self, record: Mapping[str, Any]) -> Dict[str, Any]:
        ident = str(record.get("id"))
        with self._lock:
            running = self._running.get(ident) if record.get("enabled") else None
        if running is not None:
            return self._live(running)
        # What waits on disk is said also of a listener that does not run.
        empty = dict(Counters().view(), buffered=0, kept=self._spool().count(ident))
        if not record.get("enabled"):
            return {"status": DISABLED, "status_reason": None, "last_error": None,
                    "counters": empty}
        if not self.started:
            remote = self._read_state().get(ident)
            if isinstance(remote, dict):
                if isinstance(remote.get("counters"), dict):
                    # A process of an older build did not say it.
                    remote["counters"].setdefault("kept", empty["kept"])
                return remote
            return {"status": STOPPED,
                    "status_reason": "The listeners run in the process that does the "
                                     "background work, and it has not reported this one "
                                     "yet. It starts within a few seconds of that "
                                     "process starting.",
                    "last_error": None, "counters": empty}
        return {"status": STOPPED, "status_reason": "It starts within a few seconds.",
                "last_error": None, "counters": empty}

    def _live(self, running: Listener) -> Dict[str, Any]:
        counters = running.counters.view()
        counters["buffered"] = len(running.buffer)
        # The lines kept at an earlier stop: the ones this listener holds to hand
        # over, or, for one that cannot (its receiver is gone), the ones on disk.
        counters["kept"] = running.kept if running.keep is not None \
            else self._spool().count(running.id)
        return {"status": running.status, "status_reason": running.reason,
                "last_error": running.last_error, "counters": counters}

    # -- running ---------------------------------------------------------------------

    @staticmethod
    def _signature(record: Mapping[str, Any]) -> Tuple[Any, ...]:
        tls = record.get("tls") or {}
        return (record.get("protocol"), record.get("host"), record.get("port"),
                tls.get("cert"), tls.get("key"))

    def running(self) -> List[Listener]:
        with self._lock:
            return list(self._running.values())

    def start(self) -> None:
        """Start every enabled listener. A failure is recorded on the listener."""
        with self._lock:
            self.started = True
            # What a write of kept lines that was killed left behind.
            self._spool().sweep()
        self.reconcile()

    def stop(self) -> None:
        """Close every socket, then store what the listeners had taken in, and keep on
        disk what cannot be stored now. From here on nothing starts: a `reconcile`
        that was under way (a tick, the end of a request) finds the stop when it gets
        the lock, and ends without starting anything."""
        with self._lock:
            self.started = False
            self._stops += 1
            for ident in list(self._running):
                self._stop_one(ident)
            self._write_state({})

    def reconcile(self, now: Optional[float] = None) -> None:
        """Make what runs match what is stored. Does nothing in a process that has not
        been started: that one does not bind sockets. Nor in one that was stopped
        while this read the stored listeners: whether it runs is decided again under
        the lock that `stop` closes the sockets under. Never raises."""
        with self._lock:
            if not self.started:
                return
            stops = self._stops
        moment = self.app.now() if now is None else now
        try:
            stored = {str(record.get("id")): record for record in self.records()}
            wanted = {ident: record for ident, record in stored.items()
                      if record.get("enabled")}
        except Exception as err:  # noqa: BLE001 - keep what runs; try again next tick
            self.app.log("intake: the stored listeners could not be read: %s: %s"
                         % (type(err).__name__, err))
            return
        with self._lock:
            if not self.started or self._stops != stops:
                return      # stopped since this began: what it read is of before
            for ident in [ident for ident in self._running if ident not in wanted
                          or self._bound.get(ident) != self._signature(wanted[ident])]:
                self._stop_one(ident)
            for ident, record in wanted.items():
                running = self._running.get(ident)
                if running is None:
                    self._start_one(record, moment)
                    continue
                running.receiver_id = record.get("receiver_id")
                running.networks = self._networks(record)
                if running.status == FAILED:
                    if moment >= self._retry_at.get(ident, 0):
                        self._stop_one(ident)
                        self._start_one(record, moment)
                elif self._receiver_gone(record):
                    # Its connection was deleted: close the port, so senders see it.
                    self._stop_one(ident)
                    self._start_one(record, moment)
                elif running.status == LISTENING and not running.serving:
                    # The thread that reads its port ended and nobody stopped it.
                    if running.ensure():
                        self._restarts[ident] = self._restarts.get(ident, 0) + 1
                        self.app.log("intake: the thread of listener %s had ended and "
                                     "was started again" % (ident,))
                    else:
                        self._not_started(ident)
                        self._retry_at[ident] = moment + RETRY_SECONDS
                        self.app.log("intake: listener %s stopped listening: %s"
                                     % (ident, running.reason))
            self._hand_kept(stored)

    @staticmethod
    def _networks(record: Mapping[str, Any]) -> List[Any]:
        try:
            return syslog.parse_allow(record.get("allow") or [])
        except ValueError:
            return syslog.parse_allow(["255.255.255.255/32"])  # unreadable: let no one in

    def _start_one(self, record: Mapping[str, Any], now: float) -> None:
        ident = str(record.get("id"))
        protocol = str(record.get("protocol"))
        listener = Listener(ident, protocol, str(record.get("host")),
                            int(record.get("port") or 0), self.max_bytes(protocol),
                            str(record.get("receiver_id")), layer=self.layer,
                            clock=self.app.now, allow=self._networks(record),
                            tls=record.get("tls"), spawn=self.spawn,
                            counters=self._counters.setdefault(ident, Counters()))
        self._running[ident] = listener
        self._bound[ident] = self._signature(record)
        gone = self._receiver_gone(record)
        if not gone:
            # Before its port is open, so that they go first. The lines of a listener
            # without a receiver are not its to hand over (`_hand_kept`).
            self._take_kept(listener)
        if gone:
            listener.status, listener.reason = FAILED, gone
            self._not_started(ident)
            self._retry_at[ident] = now + RETRY_SECONDS
            self.app.log("intake: listener %s was not started: %s" % (ident, gone))
        elif listener.start():
            self._retry_at.pop(ident, None)
            self.app.log("intake: listener %s is listening on %s %s:%s"
                         % (ident, protocol, record.get("host"), record.get("port")))
        else:
            self._not_started(ident)
            self._retry_at[ident] = now + RETRY_SECONDS
            self.app.log("intake: listener %s could not start: %s" % (ident, listener.reason))

    def _not_started(self, ident: str) -> None:
        self._start_failures[ident] = self._start_failures.get(ident, 0) + 1

    def threads(self) -> List[Dict[str, Any]]:
        """The listeners that run in this process, for the metrics page: `id`,
        `protocol`, whether a thread reads the port now (`listening`), and the two
        counts. It reads what is in memory and asks the store nothing."""
        with self._lock:
            return [{"id": ident, "protocol": running.protocol,
                     "listening": running.status == LISTENING and running.serving,
                     "restarts": self._restarts.get(ident, 0),
                     "start_failures": self._start_failures.get(ident, 0)}
                    for ident, running in sorted(self._running.items())]

    def _receiver_gone(self, record: Mapping[str, Any]) -> Optional[str]:
        """Why the listener's receiver cannot be delivered to any more, or None while it
        is there (paused counts as there: the lines wait)."""
        try:
            door.receiver(self.app, str(record.get("receiver_id")))
        except DoorRejected as err:
            if err.status == 404:
                return "%s Point the listener at another receiver, or delete it." % (
                    err.message,)
        except Exception:  # noqa: BLE001 - not knowing is not the same as gone
            return None
        return None

    def _stop_one(self, ident: str) -> None:
        listener = self._running.pop(ident, None)
        self._bound.pop(ident, None)
        self._retry_at.pop(ident, None)
        if listener is None:
            return
        listener.stop()
        self._flush_one(listener)       # what it had taken in is still stored
        why: List[str] = []
        kept, lost = listener.put_away(
            lambda lines: self._keep_at_stop(listener, lines, why), "not_stored")
        if kept:
            self.app.log("intake: listener %s stopped with %d lines that could not be "
                         "stored. They are kept in %s and stored after its next start"
                         % (ident, kept, self._spool().path(ident)))
        if lost:
            self.app.log("intake: listener %s stopped with %d lines that could not be "
                         "stored%s" % (ident, lost, "".join(why)))

    # -- kept over a stop ------------------------------------------------------------

    def _spool(self) -> Spool:
        """The folder of kept lines of this install's data directory."""
        return Spool.under(self._config("data_dir", None))

    def _lines(self, listener: Listener, items: List[Any]) -> List[Line]:
        """What the buffer of a listener holds, as kept lines: each with the receiver
        the listener has now, which is where it would have gone."""
        receiver_id = str(listener.receiver_id)
        return [(text, peer, at, size, transport, receiver_id)
                for text, peer, at, size, transport in items]

    def _take_kept(self, listener: Listener) -> None:
        """Give a listener that is about to start the lines that were kept for it:
        they go into its buffer before its port is open, so they are handed over
        before what arrives. Their file stays as it is until they are stored; from
        here on the listener brings it in line (`_rewrite`). A file that cannot be
        read is set aside, and the listener starts without it."""
        spool = self._spool()
        if not spool.usable(listener.id):
            return
        try:
            lines = spool.read(listener.id)
        except Unreadable as err:
            listener.note(self._set_aside(spool, listener.id, err))
            lines = []
        # Not again what this process handed over while the listener was not there
        # and could not take out of the file: the listener does that with its flush.
        handed = self._handed.pop(listener.id, 0)
        lines = lines[handed:]
        self._waiting.pop(listener.id, None)
        listener.restore([line[:5] for line in lines],
                         lambda items: self._rewrite(listener, items))
        listener.behind = bool(handed)
        if lines:
            self.app.log("intake: listener %s starts with %d lines that were kept when "
                         "it last stopped" % (listener.id, len(lines)))

    def _set_aside(self, spool: Spool, ident: str, err: BaseException) -> str:
        """A file of kept lines cannot be read: move it out of the way and say so in
        the log. Returns the sentence, for the listener's `last_error`."""
        name = spool.set_aside(ident)
        said = ("The lines that were kept for this listener when it last stopped "
                "cannot be read: %s. They were not stored. %s"
                % (err, "The file was set aside as %s in %s."
                   % (name, spool.folder) if name else
                   "The file %s could not be moved out of the way."
                   % (spool.path(ident),)))
        self.app.log("intake: listener %s: %s" % (ident, said))
        return said

    def _rewrite(self, listener: Listener, items: List[Any]) -> bool:
        """Make the file of kept lines of a running listener hold `items`, the ones
        that are still buffered. False when it could not be written; the listener
        asks again with its next flush. Called under the listener's flush lock, from
        whichever thread stores: it takes no other lock."""
        try:
            self._spool().write(listener.id, self._lines(listener, items))
        except Exception as err:  # noqa: BLE001 - the lines are stored; say what stays
            if not listener.behind:
                self._say("intake: the kept lines of listener %s that were stored could "
                          "not be taken out of %s: %s: %s. It is tried again; should the "
                          "server be killed before that, they are stored once more at "
                          "its next start" % (listener.id, self._spool().path(listener.id),
                                              type(err).__name__, err))
            return False
        return True

    def _say(self, message: str) -> None:
        """One line in the server's log, from a thread that must not end on it."""
        try:
            self.app.log(message)
        except Exception:  # noqa: BLE001
            pass

    def _keep_at_stop(self, listener: Listener, items: List[Any], why: List[str]) -> int:
        """Keep on disk what a stopped listener still holds. Returns how many of the
        lines, from the oldest, are kept; `why` gets the reason when some are not.
        Lines that are in the file already (kept at an earlier stop, and not stored
        since) stay before the new ones, in their order. Never raises."""
        ident = listener.id
        spool = self._spool()
        if not spool.usable(ident):
            return 0        # no data directory: as it always was
        holds = listener.keep is not None
        if holds and not listener.behind and listener.kept == len(items):
            return len(items)       # the file is what the buffer holds
        try:
            before: List[Line] = []
            if not holds:
                # A listener that never took its file (its receiver was gone when
                # it started): what is there stays, and this is added to it.
                try:
                    before = spool.read(ident)[self._handed.get(ident, 0):]
                except Unreadable as err:
                    self._set_aside(spool, ident, err)
            lines = before + self._lines(listener, items)
            room = fit(lines)
            spool.write(ident, lines[:room])
            self._handed.pop(ident, None)
        except Exception as err:  # noqa: BLE001 - a stop goes on
            why.append(": they could not be kept in %s either (%s: %s)"
                       % (spool.path(ident), type(err).__name__, err))
            # What the file held before is still in it.
            return listener.kept if holds and not listener.behind else 0
        kept = max(0, room - len(before))
        if kept < len(items):
            why.append(": %s holds the most lines that are kept for one listener"
                       % (spool.path(ident),))
        return kept

    def _hand_kept(self, stored: Mapping[str, Mapping[str, Any]]) -> None:
        """Hand over the kept lines of every listener that is not there to do it: one
        that was deleted or disabled, and one whose receiver is gone. They go to the
        receiver they were taken in for; when that is gone as well they are dropped,
        counted under `no_receiver` and logged. Lines of a listener that runs, or
        that will be started, are left for it. Called by `reconcile`, under the
        lock. Never raises."""
        try:
            spool = self._spool()
            for ident in spool.idents():
                running = self._running.get(ident)
                if running is not None and running.keep is not None:
                    continue
                record = stored.get(ident)
                if record is not None and record.get("enabled") \
                        and not self._receiver_gone(record):
                    continue    # it starts, or is tried again, and takes them then
                self._hand_one(spool, ident)
        except Exception as err:  # noqa: BLE001 - what is kept stays; next tick
            self.app.log("intake: kept syslog lines could not be handed over: %s: %s"
                         % (type(err).__name__, err))

    def _hand_one(self, spool: Spool, ident: str) -> None:
        """The kept lines of one listener that is not there, to the receivers they
        were taken in for, in their order. A batch leaves the file when its receiver
        took it. Stops at the first receiver that does not take lines now (paused,
        storage down): what is behind it waits with it, so the order holds."""
        try:
            lines = spool.read(ident)
        except Unreadable as err:
            self._set_aside(spool, ident, err)
            return
        handed = self._handed.get(ident, 0)
        lines = lines[handed:]
        if handed:
            # Stored at an earlier tick, and the file could not be written then.
            try:
                spool.write(ident, lines)
                self._handed.pop(ident, None)
            except Exception:  # noqa: BLE001 - said when it first failed
                pass
        counters = self._counters.get(ident)
        while lines:
            receiver_id = lines[0][5]
            same = 0
            while same < len(lines) and lines[same][5] == receiver_id:
                same += 1
            # As many as one flush of a running listener hands over.
            size, count = 0, 0
            while count < min(same, FLUSH_LINES) and (
                    not count or size + lines[count][3] <= FLUSH_BYTES):
                size += lines[count][3]
                count += 1
            unwritable: List[int] = []
            try:
                service, connection, collect = door.receiver(self.app, receiver_id)
                door.keep(service, connection, collect,
                          [line_record(ident, text, peer, at, transport)
                           for text, peer, at, _, transport, _ in lines[:count]],
                          size, "syslog", unwritable)
            except DoorRejected as err:
                if err.status != 404:
                    self._waits(ident, len(lines), err.message)
                    return
                # Every line for that receiver, not only this batch.
                count = same
                if counters is not None:
                    counters.drop("no_receiver", count)
                self.app.log("intake: %d kept lines of listener %s were dropped: %s"
                             % (count, ident, err.message))
            except Exception as err:  # noqa: BLE001 - they stay kept
                self._waits(ident, len(lines), "%s: %s" % (type(err).__name__, err))
                return
            else:
                taken = count - len(unwritable)
                if counters is not None:
                    counters.kept(taken)
                    if unwritable:
                        counters.drop("not_writable", len(unwritable))
                self.app.log("intake: %d kept lines of listener %s were stored for the "
                             "receiver %s" % (taken, ident, receiver_id))
            lines = lines[count:]
            try:
                spool.write(ident, lines)
                self._handed.pop(ident, None)
            except Exception as err:  # noqa: BLE001 - they are stored; not again here
                self._handed[ident] = self._handed.get(ident, 0) + count
                self._waits(ident, len(lines),
                            "the lines that were stored could not be taken out of %s "
                            "(%s: %s); should the server be killed before that works, "
                            "they are stored once more at its next start"
                            % (spool.path(ident), type(err).__name__, err))
                return
        self._waiting.pop(ident, None)

    def _waits(self, ident: str, count: int, why: str) -> None:
        """Kept lines of a listener that is not there could not be handed over now.
        Said in the log when the reason is a new one, not at every tick."""
        if self._waiting.get(ident) != why:
            self._waiting[ident] = why
            self.app.log("intake: %d kept lines of listener %s wait in %s: %s"
                         % (count, ident, self._spool().path(ident), why))

    def unreadable(self) -> List[str]:
        """The names of the files of kept lines that could not be read and were set
        aside, for the health answer. Any process may ask: it only lists a folder."""
        return self._spool().aside()

    # -- storing ---------------------------------------------------------------------

    def flush(self) -> int:
        """Store what every listener has buffered. Returns how many lines were stored.
        Never raises: a listener whose lines cannot be stored keeps them and says why."""
        return sum(self._flush_one(listener) for listener in self.running())

    def _flush_one(self, listener: Listener) -> int:
        stored = 0

        def store(records: List[Dict[str, Any]], size: int) -> int:
            # How many of the lines can never be written. They are in the connection's
            # rejected records; the others are stored, and none is tried again.
            service, connection, collect = door.receiver(self.app, listener.receiver_id)
            unwritable: List[int] = []
            door.keep(service, connection, collect, records, size, "syslog", unwritable)
            return len(unwritable)

        for _ in range(FLUSH_ROUNDS):
            try:
                count = listener.flush(store)
            except DoorRejected as err:
                if err.status == 404:
                    listener.discard("no_receiver")
                listener.note(err.message)
                break
            except Exception as err:  # noqa: BLE001 - the lines stay buffered
                listener.note("The lines could not be stored: %s: %s. They are kept and "
                              "tried again." % (type(err).__name__, err))
                break
            stored += count
            if not count or not len(listener.buffer):
                break
        return stored

    # -- what another process sees ---------------------------------------------------

    def _state_path(self) -> Optional[str]:
        folder = self._config("data_dir", None)
        return os.path.join(str(folder), STATE_FILE) if folder else None

    def publish(self, flusher: Optional[Mapping[str, Any]] = None) -> None:
        """Write the state of the running listeners where other processes of this
        install read it, and with it what the service says of its flusher. Never
        raises. A stopped process writes nothing: `stop` wrote that none runs, and a
        tick that was under way must not write over that."""
        with self._lock:
            if self.started:
                self._write_state({listener.id: self._live(listener)
                                   for listener in self.running()}, flusher)

    def _write_state(self, listeners: Dict[str, Any],
                     flusher: Optional[Mapping[str, Any]] = None) -> None:
        path = self._state_path()
        if path is None:
            return
        saved = {"at": self.app.now(), "listeners": listeners}  # type: Dict[str, Any]
        if flusher is not None:
            saved["flusher"] = dict(flusher)
        try:
            scratch = "%s.%d.tmp" % (path, os.getpid())
            with open(scratch, "w", encoding="utf-8") as handle:
                json.dump(saved, handle)
            os.replace(scratch, path)
        except OSError as err:
            self.app.log("intake: the listener state could not be written to %s: %s"
                         % (path, err.strerror or err))

    def _read_state(self, part: str = "listeners") -> Dict[str, Any]:
        """One part of what the process that runs the listeners last wrote:
        `listeners` or `flusher`. Empty when there is none, or it is too old."""
        path = self._state_path()
        if path is None:
            return {}
        try:
            with open(path, "r", encoding="utf-8") as handle:
                saved = json.load(handle)
            if abs(self.app.now() - float(saved.get("at") or 0)) > STATE_FRESH_SECONDS:
                return {}
            found = saved.get(part)
            return found if isinstance(found, dict) else {}
        except (OSError, ValueError, TypeError, AttributeError):
            return {}

    def flusher_elsewhere(self) -> Dict[str, Any]:
        """What the process that runs the listeners last said of its flusher; empty in
        that process itself, and when nothing recent was written."""
        return {} if self.started else self._read_state("flusher")


__all__ = ["DEFAULT_TCP_BYTES", "DEFAULT_UDP_BYTES", "DISABLED", "FIELDS", "Listeners",
           "MAX_LISTENERS", "RETRY_SECONDS", "RETRY_VARIABLE", "SETTING"]
