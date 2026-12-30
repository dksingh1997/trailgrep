"""Delivery of detections to sinks, off the evaluation path.

    deliverer = Deliverer(store, sinks, transport=...)
    deliverer.submit(detection, rule, alert_id)     # returns at once; never raises
    deliverer.drain()                               # send what is queued (tests, shutdown)
    deliverer.start() / deliverer.stop()            # or let a worker thread do it

The evaluator only puts work on a queue. Retries, backoff and timeouts happen in
`trailgrep.sinks.deliver`, on the worker thread, so a slow or dead destination never holds
up an evaluation (docs/spec/detections.md, section 4). Every outcome is written to the
detection store as a delivery record with all its attempts.

A rule that names `sinks` is delivered to those sinks, by name. A rule that names none
is offered to every sink; each sink's own routing (`min_severity`, tags, rule ids)
decides whether it takes it.

**Stopping.** `stop()` does not drop what `submit` accepted: the worker sends what is
queued before it ends, for at most the timeout of `stop` (`STOP_SECONDS`). What could
not be sent in that time is recorded as a failed delivery with the reason `shutdown`, so
that it is seen on the alert and on the health page. The queue itself is in memory: a
process that is killed loses what was queued and not yet sent (the alerts themselves are
in the store).

An alert that is held for a digest is in memory too, so a stop sends every open digest
(and every rate-limit summary) at once, in that same time, without waiting for its
window to close. An alert that is still held after that (the time was over, or the
destination's breaker is open) is recorded as a failed delivery with the reason
`shutdown`, one record per alert: a restart begins with no digest.
"""

from __future__ import annotations

import queue
import threading
from typing import Any, Callable, Dict, List, Optional, Sequence

from .alerting import iso

__all__ = ["Deliverer", "deliver", "select_sinks", "delivery_record"]

MAX_QUEUE = 10000
FLUSH_SECONDS = 5.0
#: How long `stop` lets the worker go on sending what is queued.
STOP_SECONDS = 5.0
_KEPT = ("status", "sink_id", "sink_name", "sink_type", "detection_id", "action", "reason",
         "error", "http_status", "attempts", "idempotency_key", "template_errors")


def _as_dict(value: Any) -> Dict[str, Any]:
    if isinstance(value, dict):
        return value
    to_dict = getattr(value, "to_dict", None)
    return dict(to_dict()) if callable(to_dict) else {}


def select_sinks(names: Optional[Sequence[str]], sinks: Sequence[Any]) -> List[Any]:
    """The sinks a detection goes to: those named (by name, else by id), in the order
    named; every sink when no name is given. A name with no sink gives a placeholder
    `{"name": name, "missing": True}` so the miss is recorded, not lost."""
    sinks = [_as_dict(sink) for sink in sinks]
    if not names:
        return sinks
    by_name = {sink.get("name"): sink for sink in sinks}
    by_id = {sink.get("id"): sink for sink in sinks}
    chosen = []
    for name in names:
        chosen.append(by_name.get(name) or by_id.get(name) or {"name": name, "missing": True})
    return chosen


def delivery_record(result: Any, detection: Dict[str, Any], alert_id: Optional[str],
                    moment: Optional[float]) -> Dict[str, Any]:
    """A delivery result as stored: no secrets (the sinks package redacts its results)."""
    data = _as_dict(result)
    record = {key: data.get(key) for key in _KEPT}
    record["detection_id"] = record.get("detection_id") or detection.get("detection_id")
    record["rule_id"] = detection.get("rule_id")
    record["alert_id"] = alert_id
    record["time"] = iso(moment) if moment is not None else detection.get("_time")
    return record


def deliver(detection: Any, sinks: Sequence[Any], store: Any = None, rule: Any = None,
            alert_id: Optional[str] = None, transport: Any = None,
            sleep: Optional[Callable[[float], Any]] = None, now: Any = None,
            **options: Any) -> List[Dict[str, Any]]:
    """Send one detection to its sinks now and return one delivery record per sink (plus
    one per digest or rate-limit summary that went out with it). Records are written to
    `store` when it is given. Never raises for a delivery problem.

    sinks: every configured sink, as dicts with their secrets. The rule's `sinks` names
    (from `rule`, else from the detection) choose among them.
    """
    from trailgrep import sinks as sink_api

    detection = _as_dict(detection)
    rule_dict = _as_dict(rule) if rule is not None else None
    names = (rule_dict or {}).get("sinks") or detection.get("sinks")
    moment = now() if callable(now) else now
    if not isinstance(moment, (int, float)):
        moment = None
    records: List[Dict[str, Any]] = []

    def keep(result: Any) -> None:
        record = delivery_record(result, detection, alert_id, moment)
        if store is not None:
            try:
                record = store.record_delivery(record)
            except Exception as err:  # noqa: BLE001 - a full disk must not lose the result
                record["store_error"] = "%s: %s" % (type(err).__name__, err)
        records.append(record)

    for sink in select_sinks(names, sinks):
        if sink.get("missing"):
            keep({"status": "failed", "sink_name": sink.get("name"), "reason": "unknown_sink",
                  "error": "No sink is named %s." % sink.get("name"), "action": "trigger",
                  "attempts": []})
            continue
        try:
            result = sink_api.deliver(detection, sink, transport, sleep, now, rule=rule_dict,
                                      **options)
        except Exception as err:  # noqa: BLE001 - deliver() should not raise; be sure
            keep({"status": "failed", "sink_id": sink.get("id"), "sink_name": sink.get("name"),
                  "sink_type": sink.get("type"), "reason": "internal_error",
                  "error": type(err).__name__, "action": "trigger", "attempts": []})
            continue
        for flushed in getattr(result, "flushed", None) or []:
            keep(flushed)
        keep(result)
    return records


class Deliverer(object):
    """A queue between the evaluator and the sinks.

    store: a `DetectionStore`; every outcome is recorded there.
    sinks: a list of sink dicts (with secrets), or a callable returning that list. It is
        called on the sending side, so secrets are read only when something is sent.
    transport, sleep, now, state, base_url: passed to `trailgrep.sinks.deliver`.
    """

    def __init__(self, store: Any, sinks: Any = (), transport: Any = None,
                 sleep: Optional[Callable[[float], Any]] = None, now: Any = None,
                 state: Any = None, base_url: Optional[str] = None,
                 max_queue: int = MAX_QUEUE, log: Optional[Callable[[str], None]] = None):
        self.store = store
        self._sinks = sinks
        self.transport = transport
        self.sleep = sleep
        self.now = now
        self.state = state
        self.base_url = base_url
        self.log = log
        self._queue: "queue.Queue[Any]" = queue.Queue(maxsize=max_queue)
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self._drain_until = 0.0         # the worker sends what is queued until then
        self.sent = 0
        self.dropped = 0

    def sinks(self) -> List[Dict[str, Any]]:
        found = self._sinks() if callable(self._sinks) else self._sinks
        return [_as_dict(sink) for sink in (found or [])]

    @property
    def pending(self) -> int:
        return self._queue.qsize()

    def _options(self) -> Dict[str, Any]:
        if self.state is None:
            # One state per deliverer: digests, rate windows and breakers are not shared
            # with whatever else delivers in this process.
            from trailgrep.sinks import DeliveryState
            self.state = DeliveryState()
        options: Dict[str, Any] = {"state": self.state}
        if self.base_url:
            options["base_url"] = self.base_url
        return options

    def submit(self, detection: Dict[str, Any], rule: Any = None,
               alert_id: Optional[str] = None) -> bool:
        """Queue a detection for delivery. Returns at once. False when the queue is full;
        that is recorded as a failed delivery so it shows on the health page."""
        try:
            self._queue.put_nowait((dict(detection), rule, alert_id))
            return True
        except queue.Full:
            self.dropped += 1
            try:
                self.store.record_delivery(delivery_record(
                    {"status": "failed", "reason": "queue_full", "action": "trigger",
                     "error": "The delivery queue is full.", "attempts": []},
                    detection, alert_id, None))
            except Exception:  # noqa: BLE001
                pass
            return False

    def _send(self, item: Any) -> List[Dict[str, Any]]:
        detection, rule, alert_id = item
        try:
            records = deliver(detection, self.sinks(), self.store, rule, alert_id,
                              self.transport, self.sleep, self.now, **self._options())
        except Exception as err:  # noqa: BLE001 - the worker must survive anything
            if self.log is not None:
                self.log("delivery of %s failed: %s: %s" % (
                    detection.get("detection_id"), type(err).__name__, err))
            return []
        self.sent += 1
        return records

    def drain(self, limit: Optional[int] = None) -> List[Dict[str, Any]]:
        """Send what is queued, on the calling thread. Returns the delivery records."""
        records: List[Dict[str, Any]] = []
        count = 0
        while limit is None or count < limit:
            try:
                item = self._queue.get_nowait()
            except queue.Empty:
                break
            records.extend(self._send(item))
            count += 1
        return records

    def flush(self, force: bool = False) -> List[Dict[str, Any]]:
        """Send digests whose window closed and rate-limit summaries whose minute is over."""
        from trailgrep import sinks as sink_api
        try:
            results = sink_api.flush_due(self.sinks(), self.transport, self.sleep, self.now,
                                         force=force, **self._options())
        except Exception as err:  # noqa: BLE001
            if self.log is not None:
                self.log("flushing digests failed: %s: %s" % (type(err).__name__, err))
            return []
        moment = self.now() if callable(self.now) else self.now
        records = []
        for result in results:
            record = delivery_record(result, {}, None,
                                     moment if isinstance(moment, (int, float)) else None)
            try:
                record = self.store.record_delivery(record)
            except Exception:  # noqa: BLE001
                pass
            records.append(record)
        return records

    # -- worker thread -----------------------------------------------------------

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._work, name="trailgrep-delivery", daemon=True)
        self._thread.start()

    def _work(self) -> None:
        import time
        flushed = time.monotonic()
        while True:
            stopping = self._stop.is_set()
            if stopping and time.monotonic() >= self._drain_until:
                break                        # `stop` records what is left
            try:
                # After `stop` the queue is emptied, not waited on.
                item = self._queue.get_nowait() if stopping else self._queue.get(timeout=0.5)
            except queue.Empty:
                if stopping:
                    break
                item = None
            if item is not None:
                self._send(item)
            if not stopping and time.monotonic() - flushed >= FLUSH_SECONDS:
                flushed = time.monotonic()
                self.flush()                 # digests and rate-limit summaries that are due
        if time.monotonic() < self._drain_until:
            # The stop, with time left: what is held for a digest is in memory and would
            # go with the process, so it is sent now, before its window closes.
            self.flush(force=True)

    def stop(self, timeout: float = STOP_SECONDS) -> None:
        """Stop the worker. It first sends what is queued, for at most `timeout`
        seconds: a detection that `submit` accepted is not dropped by a stop. What is
        still queued after that time is taken off the queue and recorded as a failed
        delivery (`reason: shutdown`), and counted in `dropped`. An open digest is sent
        in that time as well, and an alert still held for one afterwards is recorded
        the same way. Without a worker (`start` was not called) nothing is sent here:
        the caller drains, and flushes with `flush(force=True)`."""
        import time
        timeout = max(0.0, float(timeout))
        self._drain_until = time.monotonic() + timeout
        self._stop.set()
        thread = self._thread
        if thread is None:
            return
        thread.join(timeout)
        self._thread = None
        left = self._abandon() + self._abandon_held()
        if (left or thread.is_alive()) and self.log is not None:
            self.log("delivery stopped after %.1f seconds with %d alert(s) not sent%s"
                     % (timeout, left, " and one still being sent" if thread.is_alive() else ""))

    def _abandon(self) -> int:
        """Take what is still queued off the queue and record each as a delivery that
        failed because the server stopped. Returns how many."""
        count = 0
        while True:
            try:
                detection, _, alert_id = self._queue.get_nowait()
            except queue.Empty:
                return count
            count += 1
            self.dropped += 1
            try:
                self.store.record_delivery(delivery_record(
                    {"status": "failed", "reason": "shutdown", "action": "trigger",
                     "error": "The server stopped before this alert was sent.",
                     "attempts": []}, detection, alert_id, None))
            except Exception:  # noqa: BLE001 - the stop goes on
                pass

    def _abandon_held(self) -> int:
        """Take the alerts that are still held for a digest out of the state and record
        each as a delivery that failed because the server stopped: an open digest is in
        memory, and the process that starts next has none. Returns how many."""
        state = self.state
        if state is None:
            return 0
        with state.lock:
            held = [(sink_id, list((digest or {}).get("items") or []))
                    for sink_id, digest in state.digests.items()]
            state.digests.clear()
        if not any(items for _, items in held):
            return 0
        known: Dict[Any, Dict[str, Any]] = {}
        try:
            for sink in self.sinks():
                known[sink.get("id") or sink.get("name")] = sink
        except Exception:  # noqa: BLE001 - the stop goes on, the records name the id
            pass
        count = 0
        for sink_id, items in held:
            sink = known.get(sink_id) or {}
            for detection in items:
                count += 1
                self.dropped += 1
                try:
                    self.store.record_delivery(delivery_record(
                        {"status": "failed", "reason": "shutdown", "action": "trigger",
                         "sink_id": sink_id, "sink_name": sink.get("name"),
                         "sink_type": sink.get("type"), "attempts": [],
                         "error": "The server stopped before the digest with this alert "
                                  "was sent."},
                        detection, detection.get("alert_id"), None))
                except Exception:  # noqa: BLE001 - the stop goes on
                    pass
        return count

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()
