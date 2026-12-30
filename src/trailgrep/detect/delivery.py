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

**What waits is written down.** With a detection store that is kept in the metadata
store (the server's), everything that waits to be sent is a row of a journal there
(`trailgrep.detect.held`) from the moment it is accepted until its outcome is recorded:
an alert `submit` took and the worker has not finished with, an alert held for the
digest of a sink, and an alert a rate limit held back for its summary. A process that
is killed therefore loses none of them. `start()` reads the journal back:

- A queued alert is delivered. A sink that already has a delivery record for it (the
  kill came between two sinks) is not sent it again.
- An open digest goes on with the window it had: it is sent when that window ends, and
  at once when it ended while no process ran. The same holds for a summary.
- A digest or summary that was being sent when the process was killed is sent again
  at once, with the same alerts and so the same message id and idempotency key. Its
  delivery record and the end of its journal rows are one transaction: when the record
  is there, it is not sent again.

So an alert is delivered at least once, and exactly once except for a message whose
send was under way at the kill: the destination may have accepted that one before the
record was written. Destinations that take an idempotency key see the same key twice.

**Stopping.** `stop()` does not drop what `submit` accepted: the worker sends what is
queued before it ends, for at most the timeout of `stop` (`STOP_SECONDS`), and it sends
every open digest (and every rate-limit summary) at once in that same time, without
waiting for its window to close. What is still waiting after that (the time was over,
or the destination's breaker is open) stays in the journal and is taken up by the next
`start()`.

**Without a journal** (a detection store in memory: tests, backtests) the queue and the
digests are in memory only. A stop then records what it could not send as failed
deliveries with the reason `shutdown`, one record per alert, so that it is seen on the
alert and on the health page; a kill loses what waited.
"""

from __future__ import annotations

import queue
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from .alerting import iso
from .held import DIGEST, QUEUED, SUMMARY, journal_of

__all__ = ["Deliverer", "deliver", "select_sinks", "delivery_record"]

MAX_QUEUE = 10000
FLUSH_SECONDS = 5.0
#: How long `stop` lets the worker go on sending what is queued.
STOP_SECONDS = 5.0
_KEPT = ("status", "sink_id", "sink_name", "sink_type", "detection_id", "action", "reason",
         "error", "http_status", "attempts", "idempotency_key", "template_errors")
#: What a rate window that is read back from the journal has sent: alerts are only held
#: back once the limit of the minute is reached, so the ones that follow are held too.
_LIMIT_REACHED = 1 << 30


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


def _sink_id(sink: Dict[str, Any]) -> str:
    """What the sinks package calls this sink in its results (`SinkView.id`)."""
    return str(sink.get("id") or sink.get("name") or str(sink.get("type") or "").strip().lower())


def _write(store: Any, record: Dict[str, Any], journal: Any = None,
           batch: Optional[str] = None) -> Dict[str, Any]:
    """Write a delivery record. For a digest or summary whose alerts a journal held
    (`batch`), the record and the end of those rows are one transaction: after a kill
    there is the record and nothing held, or no record and the alerts still held. A
    record that cannot be written does not lose the result (`store_error`), and what
    went out is then taken from the journal on its own, so that it is not sent again."""
    try:
        if journal is not None and batch:
            with journal.transaction():
                written = store.record_delivery(record)
                journal.settle(batch)
            return written
        return store.record_delivery(record)
    except Exception as err:  # noqa: BLE001 - a full disk must not lose the result
        record = dict(record)
        record["store_error"] = "%s: %s" % (type(err).__name__, err)
        if journal is not None and batch:
            try:
                journal.settle(batch)
            except Exception:  # noqa: BLE001 - then a restart sends it again
                pass
        return record


def deliver(detection: Any, sinks: Sequence[Any], store: Any = None, rule: Any = None,
            alert_id: Optional[str] = None, transport: Any = None,
            sleep: Optional[Callable[[float], Any]] = None, now: Any = None, *,
            handled: Optional[Tuple[Set[str], Set[str]]] = None,
            action: str = "trigger", **options: Any) -> List[Dict[str, Any]]:
    """Send one detection to its sinks now and return one delivery record per sink (plus
    one per digest or rate-limit summary that went out with it). Records are written to
    `store` when it is given. Never raises for a delivery problem.

    sinks: every configured sink, as dicts with their secrets. The rule's `sinks` names
    (from `rule`, else from the detection) choose among them.
    handled: the ids and the names of the sinks that have a delivery record for this
    detection already (`Deliverer` gives them for an alert it takes up after a kill):
    those are left out, so that a sink is not sent the same alert twice.
    action: `trigger`, or `resolve` for an alert that was closed.
    """
    from trailgrep import sinks as sink_api

    detection = _as_dict(detection)
    rule_dict = _as_dict(rule) if rule is not None else None
    names = (rule_dict or {}).get("sinks") or detection.get("sinks")
    moment = now() if callable(now) else now
    if not isinstance(moment, (int, float)):
        moment = None
    records: List[Dict[str, Any]] = []

    journal = getattr(options.get("state"), "journal", None)

    def keep(result: Any) -> None:
        record = delivery_record(result, detection, alert_id, moment)
        batch = getattr(result, "batch", None)
        if store is not None:
            record = _write(store, record, journal, batch)
        elif journal is not None and batch:
            try:
                journal.settle(batch)
            except Exception:  # noqa: BLE001 - then a restart sends it again
                pass
        records.append(record)

    for sink in select_sinks(names, sinks):
        if handled is not None and (
                sink.get("name") in handled[1] if sink.get("missing")
                else _sink_id(sink) in handled[0]):
            continue
        if sink.get("missing"):
            keep({"status": "failed", "sink_name": sink.get("name"), "reason": "unknown_sink",
                  "error": "No sink is named %s." % sink.get("name"), "action": action,
                  "attempts": []})
            continue
        try:
            result = sink_api.deliver(detection, sink, transport, sleep, now, rule=rule_dict,
                                      action=action, **options)
        except Exception as err:  # noqa: BLE001 - deliver() should not raise; be sure
            keep({"status": "failed", "sink_id": sink.get("id"), "sink_name": sink.get("name"),
                  "sink_type": sink.get("type"), "reason": "internal_error",
                  "error": type(err).__name__, "action": action, "attempts": []})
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
    journal: where what waits to be sent is written as well (`held.Journal`). Left
        out, a store that is kept in the metadata store gets one and a store in memory
        gets none (the module text says what each means).
    """

    def __init__(self, store: Any, sinks: Any = (), transport: Any = None,
                 sleep: Optional[Callable[[float], Any]] = None, now: Any = None,
                 state: Any = None, base_url: Optional[str] = None,
                 max_queue: int = MAX_QUEUE, log: Optional[Callable[[str], None]] = None,
                 journal: Any = None):
        self.store = store
        self._sinks = sinks
        self.transport = transport
        self.sleep = sleep
        self.now = now
        self.state = state
        self.base_url = base_url
        self.log = log
        if journal is None:
            journal = getattr(state, "journal", None) or journal_of(store)
        self.journal = journal
        if state is not None and journal is not None and getattr(state, "journal", None) is None:
            state.journal = journal
        # One entry: (detection, rule, alert id, its row in the journal or None, whether
        # it was read back from the journal, the action: `trigger` or `resolve`).
        self._queue: "queue.Queue[Any]" = queue.Queue(maxsize=max_queue)
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self._drain_until = 0.0         # the worker sends what is queued until then
        self._restored = False          # the journal was read back at least once
        # `submit` writes an alert down and then queues it; `_restore` empties the queue
        # and fills it from what is written. One at a time, or an alert that is written
        # between the two steps of the other would be set aside until the next start.
        self._gate = threading.RLock()
        self._said: Set[str] = set()
        self.sent = 0
        self.dropped = 0
        #: Alerts a stop left in the journal for the next start, at the last stop.
        self.waiting = 0

    def sinks(self) -> List[Dict[str, Any]]:
        found = self._sinks() if callable(self._sinks) else self._sinks
        return [_as_dict(sink) for sink in (found or [])]

    @property
    def pending(self) -> int:
        return self._queue.qsize()

    def _say(self, text: str, once: Optional[str] = None) -> None:
        if once is not None:
            if once in self._said:
                return
            self._said.add(once)
        if self.log is not None:
            try:
                self.log(text)
            except Exception:  # noqa: BLE001 - a broken log stops nothing
                pass

    def _moment(self) -> float:
        moment = self.now() if callable(self.now) else self.now
        return float(moment) if isinstance(moment, (int, float)) \
            and not isinstance(moment, bool) else time.time()

    def _options(self) -> Dict[str, Any]:
        if self.state is None:
            # One state per deliverer: digests, rate windows and breakers are not shared
            # with whatever else delivers in this process.
            from trailgrep.sinks import DeliveryState
            self.state = DeliveryState()
        if self.journal is not None and getattr(self.state, "journal", None) is None:
            self.state.journal = self.journal
        options: Dict[str, Any] = {"state": self.state}
        if self.base_url:
            options["base_url"] = self.base_url
        return options

    def submit(self, detection: Dict[str, Any], rule: Any = None,
               alert_id: Optional[str] = None, action: str = "trigger") -> bool:
        """Queue a detection for delivery. Returns at once. False when the queue is full;
        that is recorded as a failed delivery so it shows on the health page. With a
        journal the alert is written there first, so that it is delivered by the next
        start when this process is killed before the worker has sent it.

        action: `trigger` for an alert that was opened; `resolve` for one that was
        closed, which goes the same way (the journal, the worker, the retries and the
        delivery record) and is sent to the sinks that have such a notion."""
        seq = None
        try:
            with self._gate:
                if self.journal is not None:
                    try:
                        seq = self.journal.hold(QUEUED, "", self._moment(), {
                            "detection": dict(detection), "alert_id": alert_id,
                            "rule": _as_dict(rule) if rule is not None else None,
                            "action": action})
                    except Exception as err:  # noqa: BLE001 - queued in memory all the same
                        self._say("an alert was queued for delivery in memory only, the "
                                  "journal could not be written: %s: %s"
                                  % (type(err).__name__, err), once="journal")
                self._queue.put_nowait((dict(detection), rule, alert_id, seq, False, action))
            return True
        except queue.Full:
            self._drop(seq)
            self.dropped += 1
            try:
                self.store.record_delivery(delivery_record(
                    {"status": "failed", "reason": "queue_full", "action": action,
                     "error": "The delivery queue is full.", "attempts": []},
                    detection, alert_id, None))
            except Exception:  # noqa: BLE001
                pass
            return False

    def _drop(self, seq: Optional[int]) -> None:
        """The worker has finished with a queued alert: take its row out of the journal."""
        if seq is None or self.journal is None:
            return
        try:
            self.journal.drop([seq])
        except Exception as err:  # noqa: BLE001 - a restart looks at its records first
            self._say("a delivered alert could not be taken out of the journal: %s: %s"
                      % (type(err).__name__, err), once="drop")

    def _handled(self, detection: Dict[str, Any], action: str = "trigger",
                 again: bool = True) -> Optional[Tuple[Set[str], Set[str]]]:
        """The sinks (ids, names) that have a delivery record of this action for this
        detection: for an alert that is taken up after a kill, the ones it reached
        before. A resolve asks this every time, also when it is not taken up after a
        kill (`again` is False): an alert that is closed, reopened and closed once more
        tells a destination once, so the sinks that were told are left out then."""
        identity = detection.get("detection_id")
        if not identity:
            return None
        try:
            records = self.store.list_deliveries(detection_id=identity)
        except Exception:  # noqa: BLE001 - then every sink is sent it: at least once
            return None
        records = [record for record in records
                   if (record.get("action") or "trigger") == action
                   and (again or record.get("status") == "delivered")]
        return ({str(record["sink_id"]) for record in records if record.get("sink_id")},
                {str(record["sink_name"]) for record in records if record.get("sink_name")})

    def _send(self, item: Any) -> List[Dict[str, Any]]:
        detection, rule, alert_id, seq, again, action = item
        try:
            records = deliver(detection, self.sinks(), self.store, rule, alert_id,
                              self.transport, self.sleep, self.now,
                              handled=self._handled(detection, action, again)
                              if again or action == "resolve" else None,
                              action=action, **self._options())
        except Exception as err:  # noqa: BLE001 - the worker must survive anything
            self._say("delivery of %s failed: %s: %s" % (
                detection.get("detection_id"), type(err).__name__, err))
            if again:
                # It failed in the process before this one as well, or was never
                # tried: either way it is not kept for a third process.
                try:
                    self.store.record_delivery(delivery_record(
                        {"status": "failed", "reason": "internal_error", "action": action,
                         "error": type(err).__name__, "attempts": []},
                        detection, alert_id, None))
                except Exception:  # noqa: BLE001
                    pass
                self._drop(seq)
            return []
        self.sent += 1
        self._drop(seq)
        return records

    def drain(self, limit: Optional[int] = None) -> List[Dict[str, Any]]:
        """Send what is queued, on the calling thread. Returns the delivery records."""
        if not self._restored:
            self._restore()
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
        """Send digests whose window closed and rate-limit summaries whose minute is over,
        and what a killed process was sending."""
        from trailgrep import sinks as sink_api
        if not self._restored:
            self._restore()
        try:
            sinks = self.sinks()
            results = sink_api.flush_due(sinks, self.transport, self.sleep, self.now,
                                         force=force, **self._options())
        except Exception as err:  # noqa: BLE001
            self._say("flushing digests failed: %s: %s" % (type(err).__name__, err))
            return []
        moment = self.now() if callable(self.now) else self.now
        records = []
        for result in results:
            record = delivery_record(result, {}, None,
                                     moment if isinstance(moment, (int, float)) else None)
            records.append(_write(self.store, record, self.journal,
                                  getattr(result, "batch", None)))
        self._orphans(sinks)
        return records

    def _orphans(self, sinks: Sequence[Dict[str, Any]]) -> int:
        """Alerts that are held for a sink that is no longer there (it was removed while
        they waited, by this process, by another one or while none ran) can never be
        sent. Each is recorded as a failed delivery and is no longer held. Returns how
        many."""
        state = self.state
        if state is None:
            return 0
        with state.lock:
            held_for = set(state.digests) | set(state.interrupted) | {
                sink_id for sink_id, rate in state.rates.items() if rate.get("held_count")}
            gone = held_for - {_sink_id(sink) for sink in sinks}
            lost: List[Tuple[str, Dict[str, Any]]] = []
            for sink_id in gone:
                digest = state.digests.pop(sink_id, None) or {}
                lost.extend((sink_id, item) for item in digest.get("items") or [])
                for kind, _batch, items, _total in state.interrupted.pop(sink_id, None) or []:
                    if kind == DIGEST:
                        lost.extend((sink_id, item) for item in items)
                state.rates.pop(sink_id, None)
        for sink_id in gone:
            if self.journal is not None:
                try:
                    self.journal.forget(sink_id)
                except Exception:  # noqa: BLE001 - seen again at the next start
                    pass
        for sink_id, detection in lost:
            try:
                self.store.record_delivery(delivery_record(
                    {"status": "failed", "reason": "unknown_sink", "action": "trigger",
                     "sink_id": sink_id, "attempts": [],
                     "error": "The sink was removed before the digest with this alert "
                              "was sent."},
                    detection, detection.get("alert_id"), None))
            except Exception:  # noqa: BLE001
                pass
        return len(lost)

    # -- what a process that starts finds ------------------------------------------

    def _restore(self) -> None:
        """Take up what the journal holds: what a process before this one accepted and
        did not finish (it was killed, or it stopped with no time left), and what this
        one left there at a stop. Memory gives way to the journal, which is what the
        process that holds the worker lease last wrote. `start` calls this every time,
        `drain` and `flush` the first time for a deliverer that is driven by hand."""
        self._restored = True
        journal = self.journal
        if journal is None:
            return
        with self._gate:
            self._take_up(journal, self._options()["state"])

    def _take_up(self, journal: Any, state: Any) -> None:
        try:
            rows = journal.rows()
        except Exception as err:  # noqa: BLE001 - go on with what memory has
            self._say("the alerts that wait to be sent could not be read from the journal: "
                      "%s: %s" % (type(err).__name__, err))
            return
        from trailgrep.sinks.delivery import MAX_HELD
        unwritten = []                  # accepted here while the journal could not be written
        while True:
            try:
                item = self._queue.get_nowait()
            except queue.Empty:
                break
            if item[3] is None:
                unwritten.append(item)
        queued: List[Dict[str, Any]] = []
        taken: Dict[Tuple[str, str], List[Any]] = {}
        with state.lock:
            state.digests.clear()
            state.interrupted.clear()
            for rate in state.rates.values():
                rate["held"], rate["held_count"] = [], 0
            for row in rows:
                kind, sink_id, body = row["kind"], row["sink_id"], row["body"]
                if kind == QUEUED:
                    queued.append(row)
                elif kind not in (DIGEST, SUMMARY) or not body:
                    continue
                elif row["batch"] is not None:      # it was being sent
                    entry = taken.setdefault((sink_id, row["batch"]),
                                             [kind, row["batch"], [], 0])
                    entry[3] += 1
                    if kind == DIGEST or len(entry[2]) < MAX_HELD:
                        entry[2].append(body)
                elif kind == DIGEST:
                    digest = state.digests.setdefault(
                        sink_id, {"opened_at": row["opened_at"], "items": []})
                    digest["items"].append(body)
                else:
                    rate = state.rates.get(sink_id)
                    if rate is None or not rate.get("held_count"):
                        rate = {"start": row["opened_at"], "sent": _LIMIT_REACHED,
                                "held": [], "held_count": 0}
                        state.rates[sink_id] = rate
                    rate["held_count"] += 1
                    if len(rate["held"]) < MAX_HELD:
                        rate["held"].append(body)
            for (sink_id, _batch), entry in taken.items():
                state.interrupted.setdefault(sink_id, []).append(tuple(entry))
        for item in unwritten:
            try:
                self._queue.put_nowait(item)
            except queue.Full:
                break
        unread = []
        for row in queued:
            body = row["body"]
            detection = body.get("detection")
            if not isinstance(detection, dict) or not detection:
                unread.append(row["seq"])
                continue
            try:
                self._queue.put_nowait((detection, body.get("rule"), body.get("alert_id"),
                                        row["seq"], True,
                                        "resolve" if body.get("action") == "resolve"
                                        else "trigger"))
            except queue.Full:          # the rest stays in the journal for the next start
                break
        if unread:
            self._say("%d queued alert(s) in the journal could not be read and were "
                      "removed" % len(unread))
            try:
                journal.drop(unread)
            except Exception:  # noqa: BLE001
                pass

    # -- worker thread -----------------------------------------------------------

    def start(self) -> None:
        """Start the worker. It first takes up what the journal holds (`_restore`)."""
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._restore()
        self._thread = threading.Thread(target=self._work, name="trailgrep-delivery", daemon=True)
        self._thread.start()

    def _work(self) -> None:
        # The first look at what is due comes at once: a window may have ended, and a
        # digest may have been on its way, while no process ran.
        flushed = time.monotonic() - FLUSH_SECONDS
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
        seconds: a detection that `submit` accepted is not dropped by a stop. An open
        digest is sent in that time as well. What still waits after that time stays in
        the journal for the next `start` (`waiting` counts it); without a journal it is
        taken off the queue and out of the digests and recorded as failed deliveries
        (`reason: shutdown`), and counted in `dropped`. Without a worker (`start` was
        not called) nothing is sent here: the caller drains, and flushes with
        `flush(force=True)`."""
        timeout = max(0.0, float(timeout))
        self._drain_until = time.monotonic() + timeout
        self._stop.set()
        thread = self._thread
        if thread is None:
            return
        thread.join(timeout)
        self._thread = None
        self.waiting = 0
        left = self._abandon() + self._abandon_held()
        if left or self.waiting or thread.is_alive():
            self._say("delivery stopped after %.1f seconds with %d alert(s) not sent%s%s" % (
                timeout, left,
                " and %d left in the journal for the next start" % self.waiting
                if self.waiting else "",
                " and one still being sent" if thread.is_alive() else ""))

    def _abandon(self) -> int:
        """Take what is still queued off the queue. An alert that is in the journal
        stays there for the next start (`waiting`); any other is recorded as a delivery
        that failed because the server stopped. Returns how many were recorded so."""
        count = 0
        while True:
            try:
                detection, _, alert_id, seq, _again, action = self._queue.get_nowait()
            except queue.Empty:
                return count
            if seq is not None:
                self.waiting += 1
                continue
            count += 1
            self.dropped += 1
            try:
                self.store.record_delivery(delivery_record(
                    {"status": "failed", "reason": "shutdown", "action": action,
                     "error": "The server stopped before this alert was sent.",
                     "attempts": []}, detection, alert_id, None))
            except Exception:  # noqa: BLE001 - the stop goes on
                pass

    def _abandon_held(self) -> int:
        """Take the alerts that are still held for a digest out of the state. With a
        journal they stay there, and the next start goes on with the digest (`waiting`).
        Without one each is recorded as a delivery that failed because the server
        stopped: the digest was in memory, and the process that starts next has none.
        Returns how many were recorded so."""
        state = self.state
        if state is None:
            return 0
        if self.journal is not None:
            with state.lock:
                self.waiting += sum(len((digest or {}).get("items") or [])
                                    for digest in state.digests.values())
                self.waiting += sum(len(items) for waiting in state.interrupted.values()
                                    for _kind, _batch, items, _total in waiting)
                # Memory gives way to the journal: whichever process starts next reads
                # it, and this one reads it again when it is started again.
                state.digests.clear()
                state.interrupted.clear()
                for rate in state.rates.values():
                    rate["held"], rate["held_count"] = [], 0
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
