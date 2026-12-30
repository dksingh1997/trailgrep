"""Alert destinations as the detect service keeps them: create, change, test, list.

Sinks live in the metadata store (kind `sinks`); their secrets are encrypted there and
come back redacted. This module is the only place in the detection engine that reads
them in the clear (`store.reveal`), right before a message is sent or a changed sink is
checked. Nothing it returns holds a secret.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

from .alerting import epoch, iso
from .delivery import delivery_record

__all__ = ["SinkAdmin", "SinkProblem", "sink_view", "SEVERITIES", "ROUTING"]

SEVERITIES = ("info", "low", "medium", "high", "critical")
#: What decides which alerts a sink gets. A change that leaves one of them out, and
#: gives no `routes` either, keeps what is stored (`SinkAdmin.update`).
ROUTING = ("min_severity", "include_tags", "exclude_tags", "rule_ids", "exclude_rule_ids")
_VIEW_KEYS = ("id", "kind", "status", "routes", "last_delivery_at", "failures_24h", "last_error",
              "last_error_at", "created_at", "updated_at", "created_by", "updated_by",
              "deliveries", "breaker")
_FIXES = {
    "url_not_allowed": "The address is not allowed. Use a public https address, or set "
                       "allow_private or allow_http on the sink if that is intended.",
    "transport_error": "The destination did not answer. Check the address and that this "
                       "server can reach it.",
    "transport_refused": "The destination refused the connection. Check the address.",
    "build_error": "The message could not be built. Check the sink's templates.",
    "circuit_open": "Earlier deliveries failed, so the sink is paused for a short while. "
                    "Try again in a minute.",
    "sink_disabled": "The sink is disabled. Enable it first.",
    "unreadable_secret": "The sink's secret cannot be read. Enter it again and save.",
}


class SinkProblem(ValueError):
    """A sink that cannot be saved or used. `field` names what to change."""

    def __init__(self, message: str, field: Optional[str] = None, status: int = 400):
        ValueError.__init__(self, message)
        self.message = message
        self.field = field
        self.status = status


def _routes(body: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Routing as a list of conditions, for display."""
    route: Dict[str, Any] = {}
    lowest = body.get("min_severity")
    if lowest in SEVERITIES:
        route["severity"] = [name for name in reversed(SEVERITIES)
                             if SEVERITIES.index(name) >= SEVERITIES.index(lowest)]
    for key, name in (("include_tags", "tags"), ("exclude_tags", "not_tags"),
                      ("rule_ids", "rule_ids"), ("exclude_rule_ids", "not_rule_ids")):
        if body.get(key):
            route[name] = list(body[key])
    return [route] if route else []


def sink_view(record: Any, deliveries: Optional[List[Dict[str, Any]]] = None,
              now: Optional[float] = None, breaker: Optional[str] = None,
              counts: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """A stored sink (secrets already redacted by the store) with its delivery health.

    counts: `delivery_counts` of the detection store for this sink, made over every
    delivery to it. Without them the health is worked out from `deliveries`, which is
    then all the caller has."""
    body = dict(record.body)
    out = dict(body)
    out["id"] = record.id
    out["kind"] = body.get("type")
    out["enabled"] = body.get("enabled", True) is not False
    out["routes"] = _routes(body)
    last_ok = last_error = last_error_at = None
    failures = 0
    newest = None
    for item in deliveries or []:
        moment = epoch(item.get("time"))
        status = item.get("status")
        if status == "delivered":
            if last_ok is None or (moment or 0) > (epoch(last_ok) or 0):
                last_ok = item.get("time")
        elif status == "failed":
            if now is None or moment is None or moment >= now - 86400:
                failures += 1
            if last_error_at is None or (moment or 0) >= (epoch(last_error_at) or 0):
                last_error_at = item.get("time")
                last_error = item.get("error") or item.get("reason")
        if status in ("delivered", "failed") and (
                newest is None or (moment or 0) >= (epoch(newest.get("time")) or 0)):
            newest = item
    if counts is not None:
        last_ok, last_error_at = counts["last_delivered_at"], counts["last_failed_at"]
        last_error, failures = counts["last_error"], counts["failures"]
        newest = {"status": counts["newest"]} if counts["newest"] else None
    if not out["enabled"]:
        status = "disabled"
    elif breaker in ("open", "half_open") or (newest is not None
                                               and newest.get("status") == "failed"):
        status = "failing"
    else:
        status = "healthy"
    out.update({"status": status, "last_delivery_at": last_ok, "failures_24h": failures,
                "last_error": last_error if status == "failing" else None,
                "last_error_at": last_error_at, "breaker": breaker or "closed",
                "created_at": record.created_at, "updated_at": record.updated_at})
    return out


class SinkAdmin(object):
    """store: `trailgrep.store.Store`. detections: a `DetectionStore` (delivery records).
    transport, sleep, now, state, base_url: passed to `trailgrep.sinks` when a test is sent."""

    def __init__(self, store: Any, detections: Any, transport: Any = None,
                 sleep: Optional[Callable[[float], Any]] = None,
                 now: Optional[Callable[[], float]] = None, state: Any = None,
                 base_url: Optional[str] = None) -> None:
        self.store = store
        self.detections = detections
        self.transport = transport
        self.sleep = sleep
        self.now = now
        self.state = state
        self.base_url = base_url

    # -- reading -----------------------------------------------------------------

    def _view(self, record: Any) -> Dict[str, Any]:
        # Counted by the store over every delivery to this sink, not over the newest few.
        now = self.now() if self.now else None
        counts = self.detections.delivery_counts(
            record.id, since=now - 86400 if now is not None else None)
        breaker = None
        if self.state is not None:
            try:
                breaker = self.state.breaker_status(record.id)
            except Exception:  # noqa: BLE001
                breaker = None
        return sink_view(record, None, now, breaker, counts=counts)

    def list(self) -> List[Dict[str, Any]]:
        return [self._view(record) for record in self.store.list_all("sinks")]

    def get(self, sink_id: str) -> Optional[Dict[str, Any]]:
        record = self.store.find("sinks", sink_id)
        return self._view(record) if record is not None else None

    def revealed(self) -> List[Dict[str, Any]]:
        """Every sink with its secrets, for delivery. A sink whose secret cannot be read
        is left out; the caller sees it as an unknown sink."""
        out = []
        for record in self.store.list_all("sinks"):
            found = self._reveal(record.id)
            if found is not None:
                out.append(found)
        return out

    def _reveal(self, sink_id: str) -> Optional[Dict[str, Any]]:
        try:
            record = self.store.reveal("sinks", sink_id)
        except Exception:  # noqa: BLE001 - missing, or a secret that cannot be decrypted
            return None
        sink = dict(record.body)
        sink["id"] = record.id
        return sink

    # -- writing -----------------------------------------------------------------

    @staticmethod
    def _body(raw: Any) -> Dict[str, Any]:
        if not isinstance(raw, dict):
            raise SinkProblem("A sink is an object with a name, a type and a config.")
        body = {key: value for key, value in raw.items() if key not in _VIEW_KEYS}
        if "type" not in body and isinstance(raw.get("kind"), str):
            body["type"] = raw["kind"]
        routes = raw.get("routes")
        if isinstance(routes, list) and routes and isinstance(routes[0], dict):
            route = routes[0]
            wanted = [name for name in route.get("severity") or [] if name in SEVERITIES]
            if wanted and "min_severity" not in body:
                body["min_severity"] = min(wanted, key=SEVERITIES.index)
            for name, key in (("tags", "include_tags"), ("not_tags", "exclude_tags"),
                              ("rule_ids", "rule_ids"), ("not_rule_ids", "exclude_rule_ids")):
                if route.get(name) and key not in body:
                    body[key] = list(route[name])
        if not isinstance(body.get("config"), dict):
            raise SinkProblem("`config` is required: the settings of the destination.", "config")
        return body

    def _check(self, body: Dict[str, Any], stored: Optional[Dict[str, Any]] = None) -> None:
        """Validate with `trailgrep.sinks`. Secrets the caller left redacted are checked
        with their stored values."""
        from trailgrep.sinks import SinkError, validate_sink
        from trailgrep.store import secrets

        def redacted(value: Any) -> bool:
            # What a read shows in place of a secret: the store's marker, in either form.
            if hasattr(secrets, "is_marker"):
                return bool(secrets.is_marker(value))
            return value == secrets.REDACTED

        candidate = dict(body)
        config = dict(candidate.get("config") or {})
        kept = (stored or {}).get("config") or {}

        def restore(target: Dict[str, Any], source: Any) -> None:
            for key, value in list(target.items()):
                before = source.get(key) if isinstance(source, dict) else None
                if redacted(value):
                    if before is not None:
                        target[key] = before
                elif isinstance(value, dict):
                    target[key] = dict(value)
                    restore(target[key], before)

        restore(config, kept)
        candidate["config"] = config
        try:
            validate_sink(candidate)
        except SinkError as err:
            raise SinkProblem(str(err), getattr(err, "field", None))

    @staticmethod
    def _routing(body: Dict[str, Any], raw: Dict[str, Any],
                 stored: Optional[Dict[str, Any]] = None) -> None:
        """A change that says nothing about where alerts go changes nothing about it.

        The rest of a sink is replaced by what is sent. A routing restriction is kept
        when the request names neither it nor `routes`: a form that shows two of the
        five must not remove the other three, and so send a destination alerts it was
        told to leave out. `routes`, when it is sent, is the whole routing. A
        restriction named with null is removed, and so is one that is an empty list."""
        whole = isinstance(raw.get("routes"), list)
        for key in ROUTING:
            if key in body:
                if body[key] is None:
                    del body[key]
            elif not whole and (stored or {}).get(key):
                body[key] = stored[key]

    def create(self, raw: Any, actor: Any = None) -> Dict[str, Any]:
        body = self._body(raw)
        self._routing(body, raw)
        self._check(body)
        return self._view(self.store.create("sinks", body, actor=actor))

    def update(self, sink_id: str, raw: Any, actor: Any = None) -> Optional[Dict[str, Any]]:
        """Replace a sink with what is sent, keeping the routing it does not name
        (`_routing`). None when there is no such sink.

        What is kept is taken from the sink as it is stored at the moment it is
        written, inside the store's write (`Store.mutate`), and the result is checked
        there too. Read before the write, the stored routing could be a moment old: a
        restriction another administrator saved in between, in this process or in
        another one on the same data directory, was then written over by a request
        that never named it, and the destination got alerts it had just been told to
        leave out."""
        from trailgrep.store import NotFoundError

        if not self.store.exists("sinks", sink_id):
            return None
        sent = self._body(raw)

        def change(stored: Dict[str, Any]) -> Dict[str, Any]:
            body = dict(sent)
            self._routing(body, raw, stored)
            self._check(body, self._reveal(sink_id))
            return body

        try:
            saved = self.store.mutate("sinks", sink_id, change, actor=actor)
        except NotFoundError:      # deleted since the look above
            return None
        return self._view(saved)

    def delete(self, sink_id: str, actor: Any = None) -> bool:
        from trailgrep.store import NotFoundError

        if not self.store.exists("sinks", sink_id):
            return False
        try:
            self.store.delete("sinks", sink_id, actor=actor)
        except NotFoundError:      # deleted by someone else since the look above
            return False
        if self.state is not None:
            try:
                self.state.reset(sink_id)
            except Exception:  # noqa: BLE001
                pass
        return True

    # -- the "send test event" action --------------------------------------------

    def test(self, sink_id: str) -> Optional[Dict[str, Any]]:
        """Send a marked test alert through the sink and say what happened. None when
        there is no such sink."""
        from trailgrep import sinks as sink_api

        if not self.store.exists("sinks", sink_id):
            return None
        sink = self._reveal(sink_id)
        if sink is None:
            return {"delivered": False, "status": None, "took_ms": None, "reason":
                    "unreadable_secret", "detail": "The sink's secret cannot be read.",
                    "fix": _FIXES["unreadable_secret"], "attempts": 0}
        options: Dict[str, Any] = {}
        if self.state is not None:
            options["state"] = self.state
        if self.base_url:
            options["base_url"] = self.base_url
        result = sink_api.send_test(sink, self.transport, self.sleep, self.now, **options)
        data = result.to_dict()
        moment = self.now() if self.now else None
        try:
            record = delivery_record(result, {"detection_id": data.get("detection_id")}, None,
                                     moment)
            record["test"] = True
            self.detections.record_delivery(record)
        except Exception:  # noqa: BLE001 - the answer matters more than the record
            pass
        attempts = data.get("attempts") or []
        took = sum(int(item.get("latency_ms") or 0) for item in attempts) if attempts else None
        delivered = data.get("status") == "delivered"
        name = sink.get("name") or sink.get("type")
        if delivered:
            detail, fix = "%s accepted the test message." % name, None
        else:
            reason = data.get("reason") or data.get("status")
            detail = "The test message to %s was not delivered: %s." % (
                name, data.get("error") or reason)
            fix = _FIXES.get(str(reason))
            if fix is None and data.get("http_status") in (401, 403):
                fix = "The destination rejected the credentials. Enter the secret again."
            elif fix is None and data.get("http_status") == 404:
                fix = "The destination does not know this address. Check the URL or key."
            elif fix is None:
                fix = "Check the sink's settings and try again."
        return {"delivered": delivered, "status": data.get("http_status"), "took_ms": took,
                "detail": detail, "fix": fix, "reason": data.get("reason"),
                "attempts": len(attempts), "sent_at": iso(moment) if moment is not None else None}
