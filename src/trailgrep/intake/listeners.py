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
from .listener import (FAILED, LISTENING, STOPPED, Counters, Listener, SocketLayer,
                       explain_bind)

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
        empty = dict(Counters().view(), buffered=0)
        if not record.get("enabled"):
            return {"status": DISABLED, "status_reason": None, "last_error": None,
                    "counters": empty}
        with self._lock:
            running = self._running.get(ident)
        if running is not None:
            return self._live(running)
        if not self.started:
            remote = self._read_state().get(ident)
            if isinstance(remote, dict):
                return remote
            return {"status": STOPPED,
                    "status_reason": "The listeners run in the process that does the "
                                     "background work, and it has not reported this one "
                                     "yet. It starts within a few seconds of that "
                                     "process starting.",
                    "last_error": None, "counters": empty}
        return {"status": STOPPED, "status_reason": "It starts within a few seconds.",
                "last_error": None, "counters": empty}

    @staticmethod
    def _live(running: Listener) -> Dict[str, Any]:
        counters = running.counters.view()
        counters["buffered"] = len(running.buffer)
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
        self.reconcile()

    def stop(self) -> None:
        """Close every socket, then store what the listeners had taken in. From here on
        nothing starts: a `reconcile` that was under way (a tick, the end of a request)
        finds the stop when it gets the lock, and ends without starting anything."""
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
            wanted = {str(record.get("id")): record for record in self.records()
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
        lost = listener.discard("not_stored")
        if lost:
            self.app.log("intake: listener %s stopped with %d lines that could not be "
                         "stored" % (ident, lost))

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
