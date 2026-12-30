"""Delivery of detections to sinks, off the evaluation path.

    deliverer = Deliverer(store, sinks, transport=...)
    raise_alert(deliverer, store.add_alerted, detection, rule)  # the alert, and its delivery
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
an alert `submit` took and no worker has finished with, an alert held for the digest of
a sink, and an alert a rate limit held back for its summary. A process that is killed
therefore loses none of them. `raise_alert` writes the row in the transaction that
opens the alert, so there is no moment at which an alert is open and its delivery is
not written down: a kill leaves both, or neither.

**A resolve waits for a sink that cannot take it.** An alert that was closed goes the
way of one that was opened, with the action `resolve` (a row of its own kind). A sink
whose limit of the minute is used up, or whose circuit is open, does not get a record
that says so and nothing more, as an alert does: the resolve is written down for that
sink, and every flush offers it again until the sink takes it (`deliver`, `_resolves`).

**The journal is the queue.** `submit` writes the row and tells the worker; it keeps
nothing in memory. The worker takes up the rows that nobody holds (`_look`): at once
for an alert this process accepted, and every `LOOK_SECONDS` for the ones it was not
told about. Those are what a process without a worker accepted (several processes
share a metadata store, and only the one with the worker lease delivers), what a
deliverer that stopped gave back, and what one that was killed left behind. No process
has to be started again for any of them. A row that is taken up:

- A queued alert is delivered. When somebody held it before, a sink that already has a
  delivery record for it (the kill came between two sinks) is not sent it again.
- An open digest goes on with the window it had: it is sent when that window ends, and
  at once when it ended while nobody delivered. The same holds for a summary.
- A digest or summary that was being sent when its process was killed is sent again
  at once, with the same alerts and so the same message id and idempotency key. Its
  delivery record and the end of its journal rows are one transaction: when the record
  is there, it is not sent again.

**One deliverer for every row.** At a hand-over of the worker lease two processes
deliver for a while. Every row has one holder (`held.Claimant`, one per deliverer), a
claim is one write transaction, and a deliverer asks the journal before it sends: a
queued alert goes out when its row is still its own, and a digest is made from the
rows the journal says are its own, not from what memory has. So two deliverers never
send the same row. A deliverer says that it is alive a few times in `CLAIM_SECONDS`.
What it holds is free for another when it stops, when its process is seen to be gone,
and when it has given no sign of life for that long.

So an alert is delivered at least once, and exactly once except for a message whose
send was under way when its process was killed, or lasted longer than `CLAIM_SECONDS`
without a sign of life: the destination may have accepted that one before the record
was written. Destinations that take an idempotency key see the same key twice.

**Stopping.** `stop()` does not drop what `submit` accepted: the worker sends what is
queued before it ends, for at most the timeout of `stop` (`STOP_SECONDS`), and it sends
every open digest (and every rate-limit summary) at once in that same time, without
waiting for its window to close. What is still waiting after that (the time was over,
or the destination's breaker is open) stays in the journal and is given back there, so
that whoever delivers next takes it up at once.

**A worker that could not be started.** The system can refuse the worker's thread
("can't start new thread"). `start` then raises what the system raised, and the
deliverer is `expected` and not `running`: alerts are accepted and wait. It is asked
for again (`retry`) by the next alert that is accepted and by whoever keeps the
background work going (the server, at every renewal of its worker lease), no sooner
than `START_RETRY_SECONDS` after the refused start, until it runs. Every refused start
is counted (`start_failures`) and logged. A `stop` after a refused start is a stop
like any other: nothing is waited for, and what waits is kept or recorded as above.

**Without a journal** (a detection store in memory: tests, backtests) the queue and the
digests are in memory only. A stop then records what it could not send as failed
deliveries with the reason `shutdown`, one record per alert, so that it is seen on the
alert and on the health page; a kill loses what waited.
"""

from __future__ import annotations

import contextlib
import os
import queue
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from .alerting import iso
from .held import (BEATS, DIGEST, QUEUED, RESOLVE, RESOLVE_HELD, SUMMARY, WORK, Claimant, Full,
                   journal_of)

__all__ = ["Deliverer", "deliver", "raise_alert", "select_sinks", "delivery_record",
           "LOOK_VARIABLE", "LOOK_SECONDS", "CLAIM_VARIABLE", "CLAIM_SECONDS",
           "START_RETRY_VARIABLE", "START_RETRY_SECONDS",
           "RESOLVE_HOLD_VARIABLE", "RESOLVE_HOLD_SECONDS"]


def _seconds(variable: str, default: float, least: float, most: float) -> float:
    """A number of seconds from the environment, read once when the program starts:
    from `least` to `most`; the default when it is not set or is no number."""
    text = os.environ.get(variable, "").strip()
    try:
        found = float(text) if text else default
    except ValueError:
        found = default
    if found != found:
        found = default
    return max(least, min(found, most))


MAX_QUEUE = 10000
FLUSH_SECONDS = 5.0
#: How long `stop` lets the worker go on sending what is queued.
STOP_SECONDS = 5.0
#: How long a worker with nothing to do waits before it looks around again.
IDLE_SECONDS = 0.5
#: How often the worker looks into the journal for alerts it does not hold yet: what a
#: process accepted that does not deliver (it has no worker lease), and what another
#: deliverer gave back or left behind. `TRAILGREP_DETECT_DELIVERY_LOOK_SECONDS`, from
#: 0.2 to 60 seconds. An alert that this process accepted itself does not wait for it.
LOOK_VARIABLE = "TRAILGREP_DETECT_DELIVERY_LOOK_SECONDS"
DEFAULT_LOOK_SECONDS = 2.0
LEAST_LOOK_SECONDS = 0.2
MOST_LOOK_SECONDS = 60.0
LOOK_SECONDS = _seconds(LOOK_VARIABLE, DEFAULT_LOOK_SECONDS, LEAST_LOOK_SECONDS,
                        MOST_LOOK_SECONDS)
#: How long what a deliverer holds in the journal stays its own without a sign of life
#: from it; after that another deliverer takes it over and sends it.
#: `TRAILGREP_DETECT_DELIVERY_CLAIM_SECONDS`, from 15 to 3,600 seconds. A deliverer gives
#: a sign of life between the attempts of a delivery, not during one, so the time must
#: be longer than the longest `timeout_seconds` of a sink: with a shorter one, a
#: destination that answers that slowly can be sent the same alert by two processes.
CLAIM_VARIABLE = "TRAILGREP_DETECT_DELIVERY_CLAIM_SECONDS"
DEFAULT_CLAIM_SECONDS = 60.0
LEAST_CLAIM_SECONDS = 15.0
MOST_CLAIM_SECONDS = 3600.0
CLAIM_SECONDS = _seconds(CLAIM_VARIABLE, DEFAULT_CLAIM_SECONDS, LEAST_CLAIM_SECONDS,
                         MOST_CLAIM_SECONDS)
#: After a start of the worker's thread that the system refused ("can't start new
#: thread"), how long until it is asked for again: by the next alert that is accepted,
#: and by the server at every renewal of its worker lease.
#: `TRAILGREP_DETECT_DELIVERY_START_RETRY_SECONDS`, from a tenth of a second to an hour.
START_RETRY_VARIABLE = "TRAILGREP_DETECT_DELIVERY_START_RETRY_SECONDS"
DEFAULT_START_RETRY_SECONDS = 5.0
LEAST_START_RETRY_SECONDS = 0.1
MOST_START_RETRY_SECONDS = 3600.0
START_RETRY_SECONDS = _seconds(START_RETRY_VARIABLE, DEFAULT_START_RETRY_SECONDS,
                               LEAST_START_RETRY_SECONDS, MOST_START_RETRY_SECONDS)
#: How long a resolve waits for a sink that could not take it (its rate limit was used
#: up, its circuit was open) before it is given up and recorded as failed
#: (`hold_expired`). `TRAILGREP_DETECT_RESOLVE_HOLD_SECONDS`, from a minute to 30 days.
RESOLVE_HOLD_VARIABLE = "TRAILGREP_DETECT_RESOLVE_HOLD_SECONDS"
DEFAULT_RESOLVE_HOLD_SECONDS = 86400.0
LEAST_RESOLVE_HOLD_SECONDS = 60.0
MOST_RESOLVE_HOLD_SECONDS = 2592000.0
RESOLVE_HOLD_SECONDS = _seconds(RESOLVE_HOLD_VARIABLE, DEFAULT_RESOLVE_HOLD_SECONDS,
                                LEAST_RESOLVE_HOLD_SECONDS, MOST_RESOLVE_HOLD_SECONDS)
#: How many resolves that waited for a sink one flush brings to an end. The rest follow
#: at the next flush, so that a sink that takes messages again after a long time does
#: not keep the worker from the alerts in its queue.
RESOLVES_A_FLUSH = 50
#: The clock a refused start is timed with.
_clock = time.monotonic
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


def _named(sink: Dict[str, Any]) -> Dict[str, Any]:
    """The sink as a delivery record names it."""
    return {"sink_id": sink.get("id"), "sink_name": sink.get("name"),
            "sink_type": sink.get("type")}


def _reopened(store: Any, alert_id: Optional[str]) -> bool:
    """Whether the alert of a resolve that waited is open again: there is nothing to
    tell then. False when that cannot be said (no store, no such alert, an error): the
    resolve goes out."""
    get_alert = getattr(store, "get_alert", None)
    if not alert_id or not callable(get_alert):
        return False
    try:
        alert = get_alert(alert_id)
    except Exception:  # noqa: BLE001 - then it is sent: at least once
        return False
    return isinstance(alert, dict) and alert.get("status") not in (None, "closed")


def _opened(state: Any, sink: Dict[str, Any]) -> Optional[float]:
    """When the circuit of a sink was last opened; None while it is closed."""
    breakers = getattr(state, "breakers", None)
    breaker = breakers.get(_sink_id(sink)) if isinstance(breakers, dict) else None
    return breaker.get("opened_at") if isinstance(breaker, dict) else None


def _waits(result: Any, state: Any, sink: Dict[str, Any],
           opened: Optional[float]) -> Optional[str]:
    """Why a sink did not take a resolve that is to be offered to it again: `rate_limit`
    (the limit of its minute is used up) or `circuit_open` (its circuit is open, or
    this was the one trial of an open circuit and it failed, which opened it again).
    None for an outcome that stands, a failure after the retries of a closed circuit
    among them. opened: when the circuit was opened, as it was before the offer."""
    status = _as_dict(result).get("status")
    if status == "rate_limited":
        return "rate_limit"
    if status == "circuit_open":
        return "circuit_open"
    if status == "failed" and opened is not None and _opened(state, sink) not in (None, opened):
        return "circuit_open"
    return None


def _hold_resolve(journal: Any, state: Any, store: Any, sink: Dict[str, Any],
                  detection: Dict[str, Any], rule: Any, alert_id: Optional[str],
                  moment: Optional[float], record: Dict[str, Any]) -> Any:
    """Write a resolve down for a sink that cannot take it now (`held.RESOLVE_HELD`),
    held by the deliverer of `state`: `Deliverer.flush` offers it to the sink again.
    Returns the delivery record that says so, written in the same transaction as the
    row. False when the sink holds a resolve of this alert already: nothing is
    written. None when it could not be written: it is not sent later, and the caller
    records the outcome as it is."""
    body = {"detection_id": detection.get("detection_id"), "detection": detection,
            "rule": rule, "alert_id": alert_id}
    try:
        with journal.transaction():
            _seq, written = journal.hold_once(
                RESOLVE_HELD, _sink_id(sink), time.time() if moment is None else moment,
                body, owner=getattr(state, "owner", None))
            if not written:
                return False
            return store.record_delivery(record) if store is not None else record
    except Exception:  # noqa: BLE001 - a full disk, a busy database
        return None


def _end(store: Any, record: Dict[str, Any], journal: Any, seq: int) -> Dict[str, Any]:
    """Write the delivery record of a resolve that waited for a sink and take its row
    out of the journal: both, or neither. A record that cannot be written does not
    lose the result (`store_error`), and the row is then removed on its own, so that
    what went out is not sent again."""
    try:
        with journal.transaction():
            written = store.record_delivery(record)
            journal.drop([seq])
        return written
    except Exception as err:  # noqa: BLE001 - a full disk must not lose the result
        record = dict(record)
        record["store_error"] = "%s: %s" % (type(err).__name__, err)
        try:
            journal.drop([seq])
        except Exception:  # noqa: BLE001 - then it is offered again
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
    action: `resolve` for an alert that was closed. A sink that cannot take a resolve
    now, because the limit of its minute is used up or its circuit is open, has it
    written down in the journal of the delivery state (`held.RESOLVE_HELD`) and is
    offered it again by `Deliverer.flush`; the record says `queued` with the reason
    (`rate_limit`, `circuit_open`). Without a journal there is nowhere to keep it: the
    record says `rate_limited` or `circuit_open`, and it is not sent later. A resolve
    of an alert that is open again is not sent (`skipped`, `alert_reopened`).
    """
    from trailgrep import sinks as sink_api

    detection = _as_dict(detection)
    rule_dict = _as_dict(rule) if rule is not None else None
    names = (rule_dict or {}).get("sinks") or detection.get("sinks")
    moment = now() if callable(now) else now
    if not isinstance(moment, (int, float)):
        moment = None
    records: List[Dict[str, Any]] = []

    state = options.get("state")
    journal = getattr(state, "journal", None)
    reopened = action == "resolve" and _reopened(store, alert_id)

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
        if reopened:
            keep(dict(_named(sink), status="skipped", reason="alert_reopened", action=action,
                      attempts=[]))
            continue
        opened = _opened(state, sink)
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
        cause = _waits(result, state, sink, opened) \
            if action == "resolve" and journal is not None else None
        if cause is not None:
            record = dict(delivery_record(result, detection, alert_id, moment),
                          status="queued", reason=cause)
            held = _hold_resolve(journal, state, store, sink, detection, rule_dict, alert_id,
                                 moment, record)
            if held is not None:
                if held is not False:
                    records.append(held)
                continue
        keep(result)
    return records


def raise_alert(deliverer: Any,
                open_alert: Callable[[Dict[str, Any]], Optional[Dict[str, Any]]],
                detection: Dict[str, Any], rule: Any = None) -> Optional[Dict[str, Any]]:
    """Open the alert of a detection and queue its delivery: both, or neither.

    open_alert: writes the detection and its alert and returns the alert (a store's
        `add_alerted`). None says that nothing was written, because the detection is
        there already; nothing is queued then. What it raises is raised here.
    rule: the rule as a dict, or a callable that gives it. It is called for an alert
        that was opened only.
    deliverer: a `Deliverer`; None when the alert is not to be delivered.

    The id of the alert is put into the detection (`alert_id`), and the alert is
    returned. With a deliverer that has a journal, the row of the delivery is written
    in the transaction that writes the alert: a process that is killed at any moment
    leaves the alert with its delivery waiting, or neither of them. It cannot leave
    an alert that is open and that nobody will ever be told about. Any other deliverer
    is given the alert after it was written.
    """
    accept = getattr(deliverer, "accept", None)
    transaction = getattr(deliverer, "transaction", None)
    if not callable(accept) or not callable(transaction):
        alert = open_alert(detection)
        if alert is not None:
            detection["alert_id"] = alert.get("id")
            if deliverer is not None:
                deliverer.submit(detection, rule() if callable(rule) else rule,
                                 alert.get("id"))
        return alert
    with transaction():
        alert = open_alert(detection)
        if alert is None:
            return None
        detection["alert_id"] = alert.get("id")
        if callable(rule):
            rule = rule()
        ticket = accept(detection, rule, alert.get("id"))
    deliverer.submit(detection, rule, alert.get("id"), ticket=ticket)
    return alert


class Deliverer(object):
    """A queue between the evaluator and the sinks.

    store: a `DetectionStore`; every outcome is recorded there.
    sinks: a list of sink dicts (with secrets), or a callable returning that list. It is
        called on the sending side, so secrets are read only when something is sent.
    transport, sleep, now, state, base_url: passed to `trailgrep.sinks.deliver`.
    journal: where what waits to be sent is written (`held.Journal`). Left out, a store
        that is kept in the metadata store gets one and a store in memory gets none
        (the module text says what each means).
    look_seconds: how often the worker looks into the journal for what it does not hold
        yet (`LOOK_SECONDS` when left out).
    claim_seconds: how long what this deliverer holds stays its own without a sign of
        it (`CLAIM_SECONDS` when left out).
    start_retry_seconds: how long after a start of the worker that the system refused
        it is asked for again (`START_RETRY_SECONDS` when left out).
    """

    def __init__(self, store: Any, sinks: Any = (), transport: Any = None,
                 sleep: Optional[Callable[[float], Any]] = None, now: Any = None,
                 state: Any = None, base_url: Optional[str] = None,
                 max_queue: int = MAX_QUEUE, log: Optional[Callable[[str], None]] = None,
                 journal: Any = None, look_seconds: Optional[float] = None,
                 claim_seconds: Optional[float] = None,
                 start_retry_seconds: Optional[float] = None):
        self.store = store
        self._sinks = sinks
        self.transport = transport
        self.sleep = sleep
        self.now = now
        self.state = state
        self.base_url = base_url
        self.log = log
        self.look_seconds = float(LOOK_SECONDS if look_seconds is None else look_seconds)
        self.claim_seconds = float(CLAIM_SECONDS if claim_seconds is None else claim_seconds)
        if journal is None:
            journal = getattr(state, "journal", None) or journal_of(store, self._moment)
        self.journal = journal
        #: Who this deliverer is to the journal: what it holds there is its own.
        self.claimant: Optional[Claimant] = None
        if journal is not None:
            self.claimant = getattr(state, "owner", None) or Claimant(self.claim_seconds)
            self.claimant.period = self.claim_seconds
        self._attach(state)
        # One entry: (detection, rule, alert id, its row in the journal or None, whether
        # somebody held that row before, the action: `trigger` or `resolve`). With a
        # journal the queue holds what this deliverer has claimed there; `submit` only
        # writes the row.
        self._queue: "queue.Queue[Any]" = queue.Queue(maxsize=max_queue)
        self.start_retry_seconds = max(0.0, float(
            START_RETRY_SECONDS if start_retry_seconds is None else start_retry_seconds))
        #: The worker is meant to run: `start` was called, and `stop` not since.
        self.expected = False
        #: Starts of the worker's thread that the system refused: all of them, and the
        #: ones in a row since it last ran.
        self.start_failures = 0
        self.start_refused = 0
        self._retry_at: Optional[float] = None  # no new start before this moment
        self._starting = threading.Lock()
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self._wake = threading.Event()  # something was accepted: the worker need not wait
        self._drain_until = 0.0         # the worker sends what is queued until then
        self._looking = threading.Lock()
        self._more = False              # the journal held more than the queue had room for
        self._busy: Optional[int] = None    # the row of the alert that is being sent
        self._beaten = time.monotonic()
        self._said: Set[str] = set()
        self.sent = 0
        self.dropped = 0
        #: Alerts a stop left in the journal for whoever delivers next, at the last stop.
        self.waiting = 0

    def _attach(self, state: Any) -> None:
        """A delivery state writes what it holds into this deliverer's journal, under
        this deliverer's name."""
        if state is None or self.journal is None:
            return
        if getattr(state, "journal", None) is None:
            state.journal = self.journal
        if getattr(state, "owner", None) is None:
            state.owner = self.claimant

    def sinks(self) -> List[Dict[str, Any]]:
        found = self._sinks() if callable(self._sinks) else self._sinks
        return [_as_dict(sink) for sink in (found or [])]

    @property
    def pending(self) -> int:
        """How many alerts wait for a worker, and resolves of closed ones: with a
        journal, the ones written there, whichever process accepted them."""
        waiting = self._queue.qsize()
        if self.journal is not None:
            try:
                return max(waiting, sum(self.journal.count(kind) for kind in WORK))
            except Exception:  # noqa: BLE001 - then what this process holds
                pass
        return waiting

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
        self._attach(self.state)
        options: Dict[str, Any] = {"state": self.state}
        if self.base_url:
            options["base_url"] = self.base_url
        return options

    # -- a sign of life ----------------------------------------------------------

    def _beat(self) -> None:
        """Say in the journal that this deliverer is still here, a few times in the time
        its claims last. Called wherever the worker makes a step."""
        if self.journal is None or self.claimant is None:
            return
        if time.monotonic() - self._beaten < self.claim_seconds / BEATS:
            return
        self._beaten = time.monotonic()
        try:
            self.journal.beat(self.claimant)
        except Exception:  # noqa: BLE001 - said again at the next step
            pass

    def _pause(self, seconds: float) -> None:
        """The wait between two attempts of one delivery, with a sign of life before
        it: a destination that is retried for long does not cost the claims."""
        self._beat()
        (self.sleep if callable(self.sleep) else time.sleep)(seconds)

    def _sleeper(self) -> Any:
        """What the sinks wait with. Without a journal, and with a fixed time (where the
        sinks move their own clock instead of waiting), what the caller gave."""
        if self.journal is None:
            return self.sleep
        if self.sleep is None and self.now is not None and not callable(self.now):
            return None
        return self._pause

    # -- accepting ---------------------------------------------------------------

    def transaction(self) -> Any:
        """A transaction of the store the journal is in: what `accept` writes inside it
        is kept or undone together with what else is written there. Without a journal
        there is nothing to keep together, and this is no transaction."""
        if self.journal is None:
            return contextlib.nullcontext()
        return self.journal.transaction()

    def accept(self, detection: Dict[str, Any], rule: Any = None,
               alert_id: Optional[str] = None, action: str = "trigger") -> Optional[int]:
        """Write an alert down for delivery and return the number of its row. It is not
        queued here: `submit(..., ticket=<the number>)` does that, and a worker that
        looks into the journal finds it without. Called inside a transaction of the
        store, the row is kept or undone with what else is written there.

        None when there is no journal, or it could not be written: `submit` then queues
        the alert in memory. 0 when as many alerts wait as the queue allows: that is
        recorded as a failed delivery, and `submit` returns False for it.

        A resolve is a row of its own kind (`held.RESOLVE`), not a queued alert with
        a mark in it: a process that does not know the kind leaves the row alone, where
        it would send a queued alert as an alert that was opened."""
        if self.journal is None:
            return None
        kind = RESOLVE if action == "resolve" else QUEUED
        try:
            return self.journal.hold(kind, "", self._moment(), {
                "detection": dict(detection), "alert_id": alert_id,
                "rule": _as_dict(rule) if rule is not None else None, "action": action},
                most=self._queue.maxsize if self._queue.maxsize > 0 else None)
        except Full:
            self._refuse(detection, alert_id, action)
            return 0
        except Exception as err:  # noqa: BLE001 - it is queued in memory all the same
            self._say("an alert was queued for delivery in memory only, the journal "
                      "could not be written: %s: %s" % (type(err).__name__, err),
                      once="journal")
            return None

    def _refuse(self, detection: Dict[str, Any], alert_id: Optional[str],
                action: str = "trigger") -> None:
        self.dropped += 1
        try:
            self.store.record_delivery(delivery_record(
                {"status": "failed", "reason": "queue_full", "action": action,
                 "error": "The delivery queue is full.", "attempts": []},
                detection, alert_id, None))
        except Exception:  # noqa: BLE001
            pass

    def submit(self, detection: Dict[str, Any], rule: Any = None,
               alert_id: Optional[str] = None, ticket: Optional[int] = None,
               action: str = "trigger") -> bool:
        """Queue a detection for delivery. Returns at once. False when the queue is full;
        that is recorded as a failed delivery so it shows on the health page.

        action: `trigger` for an alert that was opened; `resolve` for one that was
        closed, which goes the same way (a row of the journal that one deliverer
        holds, the retries, the delivery record) to the sinks that have such a notion.

        With a journal the alert is written there (`accept`; `ticket` says that the
        caller has done so already) and the worker is told. It is then delivered by
        whichever process does the delivery work: this one, at once, when its worker
        runs; another one, when it next looks into the journal; the next one that
        starts, when this process is killed first."""
        if ticket is None:
            ticket = self.accept(detection, rule, alert_id, action)
        if ticket is not None:
            self._wake.set()
            self._want()
            return ticket > 0
        try:
            self._queue.put_nowait((dict(detection), rule, alert_id, None, False, action))
        except queue.Full:
            self._refuse(detection, alert_id, action)
            return False
        self._wake.set()
        self._want()
        return True

    def _want(self) -> None:
        """An alert was accepted and needs the worker: one that is meant to run and
        does not is asked for again."""
        if self.expected and not self.running:
            self.retry()

    # -- what the journal holds ----------------------------------------------------

    def _look(self) -> int:
        """Take up what the journal holds and no deliverer has: what a process accepted
        that does not deliver, what one that was killed left, what one that stopped
        gave back, and what this one accepted a moment ago. Each row is claimed first
        (`held.Journal.claim`), so that of two deliverers that look at the same moment
        one gets it. Queued alerts go on the queue, as many as it has room for; alerts
        held for a digest or a summary join the ones held here, with the window they
        had; a digest or summary that was being sent is sent again at the next flush.
        Returns how many queued alerts were taken."""
        journal = self.journal
        if journal is None or self.claimant is None:
            return 0
        with self._looking:
            room = None
            if self._queue.maxsize > 0:
                room = max(0, self._queue.maxsize - self._queue.qsize())
            try:
                rows = journal.claim(self.claimant, self.claim_seconds, room)
            except Exception as err:  # noqa: BLE001 - go on with what memory has
                self._say("the alerts that wait to be sent could not be read from the "
                          "journal: %s: %s" % (type(err).__name__, err), once="look")
                return 0
            self._beaten = time.monotonic()
            queued = [row for row in rows if row["kind"] in WORK]
            self._more = room is not None and len(queued) >= room
            self._hold([row for row in rows if row["kind"] not in WORK])
            return self._enqueue(queued)

    def _hold(self, rows: List[Dict[str, Any]]) -> None:
        """Rows of digests and summaries that are this deliverer's now, into the state
        the sinks send from."""
        if not rows:
            return
        from trailgrep.sinks.delivery import MAX_HELD
        state = self._options()["state"]
        taken: Dict[Tuple[str, str], List[Any]] = {}
        with state.lock:
            for row in rows:
                kind, sink_id, body = row["kind"], row["sink_id"], row["body"]
                if kind not in (DIGEST, SUMMARY) or not body:
                    continue
                if row["batch"] is not None:        # it was being sent
                    entry = taken.setdefault((sink_id, row["batch"]),
                                             [kind, row["batch"], [], 0])
                    entry[3] += 1
                    if kind == DIGEST or len(entry[2]) < MAX_HELD:
                        entry[2].append(body)
                elif kind == DIGEST:
                    digest = state.digests.setdefault(
                        sink_id, {"opened_at": row["opened_at"], "items": []})
                    digest["opened_at"] = min(digest["opened_at"], row["opened_at"])
                    digest["items"].append(body)
                else:
                    rate = state.rates.get(sink_id)
                    if rate is None:
                        rate = {"start": row["opened_at"], "sent": _LIMIT_REACHED,
                                "held": [], "held_count": 0}
                        state.rates[sink_id] = rate
                    elif not rate.get("held_count"):
                        rate["start"] = min(rate["start"], row["opened_at"])
                    rate["held_count"] += 1
                    if len(rate["held"]) < MAX_HELD:
                        rate["held"].append(body)
            for (sink_id, _batch), entry in taken.items():
                state.interrupted.setdefault(sink_id, []).append(tuple(entry))

    def _enqueue(self, rows: List[Dict[str, Any]]) -> int:
        """Claimed rows of queued alerts onto the queue. One that cannot be read is
        removed; one the queue has no room for after all is given back."""
        count = 0
        unread: List[int] = []
        back: List[int] = []
        for row in rows:
            body = row["body"]
            detection = body.get("detection")
            if not isinstance(detection, dict) or not detection:
                unread.append(row["seq"])
                continue
            if back:
                back.append(row["seq"])
                continue
            try:
                # A resolve by its kind; by the mark in a queued row for one that the
                # version before this kind wrote.
                self._queue.put_nowait((detection, body.get("rule"), body.get("alert_id"),
                                        row["seq"], bool(row.get("again")),
                                        "resolve" if row["kind"] == RESOLVE
                                        or body.get("action") == "resolve" else "trigger"))
                count += 1
            except queue.Full:
                back.append(row["seq"])
        try:
            if unread:
                self._say("%d queued alert(s) in the journal could not be read and were "
                          "removed" % len(unread))
                self.journal.drop(unread)
            if back:
                self._more = True
                self.journal.free(back)
        except Exception:  # noqa: BLE001 - they are taken again when the claim ends
            pass
        return count

    def _mine(self, seq: int) -> bool:
        """Whether a queued alert is still this deliverer's to send. It is not when
        another one took it over while this one gave no sign of life."""
        try:
            return bool(self.journal.owns(self.claimant, seq))
        except Exception as err:  # noqa: BLE001 - sent: at least once
            self._say("the journal could not be asked whether a queued alert is still "
                      "held here: %s: %s" % (type(err).__name__, err), once="owns")
            return True

    def _drop(self, seq: Optional[int]) -> None:
        """The worker has finished with a queued alert: take its row out of the journal."""
        if seq is None or self.journal is None:
            return
        try:
            self.journal.drop([seq])
        except Exception as err:  # noqa: BLE001 - whoever takes it looks at its records
            self._say("a delivered alert could not be taken out of the journal: %s: %s"
                      % (type(err).__name__, err), once="drop")

    def _handled(self, detection: Dict[str, Any], action: str = "trigger",
                 again: bool = True) -> Optional[Tuple[Set[str], Set[str]]]:
        """The sinks (ids, names) that have a delivery record of this action for this
        detection: for an alert that somebody held before, the ones it reached then. A
        resolve asks this every time, also when nobody held it before (`again` is
        False): an alert that is closed, reopened and closed once more tells a
        destination once, so the sinks that were told are left out then."""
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
        if seq is not None and self.journal is not None and not self._mine(seq):
            return []                   # another deliverer sends it, or has
        self._busy = seq
        try:
            records = deliver(detection, self.sinks(), self.store, rule, alert_id,
                              self.transport, self._sleeper(), self.now,
                              handled=self._handled(detection, action, again)
                              if again or action == "resolve" else None,
                              action=action, **self._options())
        except Exception as err:  # noqa: BLE001 - the worker must survive anything
            self._say("delivery of %s failed: %s: %s" % (
                detection.get("detection_id"), type(err).__name__, err))
            if again:
                # It failed for the one that held it before as well, or was never
                # tried: either way it is not kept for a third.
                try:
                    self.store.record_delivery(delivery_record(
                        {"status": "failed", "reason": "internal_error", "action": action,
                         "error": type(err).__name__, "attempts": []},
                        detection, alert_id, None))
                except Exception:  # noqa: BLE001
                    pass
                self._drop(seq)
            elif seq is not None and self.journal is not None:
                try:                    # tried once more, by whoever takes it next
                    self.journal.free([seq])
                    self._more = True
                except Exception:  # noqa: BLE001 - taken again when the claim ends
                    pass
            self._busy = None
            return []
        self.sent += 1
        self._drop(seq)
        self._busy = None
        return records

    def _next(self) -> Any:
        try:
            return self._queue.get_nowait()
        except queue.Empty:
            return None

    def drain(self, limit: Optional[int] = None) -> List[Dict[str, Any]]:
        """Send what is queued, on the calling thread: with a journal, what it holds
        and no other deliverer has. Returns the delivery records."""
        records: List[Dict[str, Any]] = []
        count = 0
        while limit is None or count < limit:
            item = self._next()
            if item is None:
                if not self._look():
                    break
                continue
            records.extend(self._send(item))
            count += 1
        return records

    def flush(self, force: bool = False) -> List[Dict[str, Any]]:
        """Send digests whose window closed and rate-limit summaries whose minute is over,
        and what a deliverer that is gone was sending. Then offer the resolves that
        wait for a sink to it again (`_resolves`)."""
        from trailgrep import sinks as sink_api
        self._look()
        try:
            sinks = self.sinks()
            results = sink_api.flush_due(sinks, self.transport, self._sleeper(), self.now,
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
        records.extend(self._resolves(sinks))
        self._orphans(sinks)
        return records

    def _resolves(self, sinks: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Offer the resolves that wait for a sink (`held.RESOLVE_HELD`) to it again:
        the ones this deliverer holds, oldest first. A sink that still cannot take one
        (the limit of its minute is used up, its circuit is open, or the one trial of
        its circuit failed) keeps what waits for it until the next flush. Every other
        outcome stands, and its delivery record and the end of the row are one
        transaction. Three are not offered and are recorded so: the sink is gone
        (`failed`, `unknown_sink`), the alert is open again (`skipped`,
        `alert_reopened`), and it waited longer than `RESOLVE_HOLD_SECONDS` (`failed`,
        `hold_expired`). At most `RESOLVES_A_FLUSH` come to an end in one call.
        Returns the delivery records written. Never raises."""
        journal = self.journal
        if journal is None or self.claimant is None:
            return []
        records: List[Dict[str, Any]] = []
        try:
            rows = journal.listed(RESOLVE_HELD, self.claimant)
            if not rows:
                return []
            from trailgrep import sinks as sink_api
            known = {_sink_id(sink): sink for sink in sinks}
            options = self._options()
            state, moment = options["state"], self._moment()
            blocked: Set[str] = set()
            ended = 0
            for seq, sink_id, opened_at in rows:
                if ended >= RESOLVES_A_FLUSH:
                    break                           # the rest at the next flush
                if sink_id in blocked:
                    continue
                body = journal.read(self.claimant, seq)
                if body is None:
                    continue                        # another deliverer offers it, or has
                detection, alert_id = body.get("detection"), body.get("alert_id")
                if not isinstance(detection, dict) or not detection:
                    journal.drop([seq])             # it cannot be read: nothing to send
                    continue
                sink = known.get(sink_id)
                if sink is None:
                    outcome: Any = {
                        "status": "failed", "sink_id": sink_id, "reason": "unknown_sink",
                        "action": "resolve", "attempts": [],
                        "error": "The sink was removed before it was told that this alert "
                                 "is closed."}
                elif moment - opened_at >= RESOLVE_HOLD_SECONDS:
                    outcome = dict(
                        _named(sink), status="failed", reason="hold_expired",
                        action="resolve", attempts=[],
                        error="The sink could not be told that this alert is closed in "
                              "%d seconds." % RESOLVE_HOLD_SECONDS)
                elif _reopened(self.store, alert_id):
                    outcome = dict(_named(sink), status="skipped", reason="alert_reopened",
                                   action="resolve", attempts=[])
                else:
                    opened = _opened(state, sink)
                    busy, self._busy = self._busy, seq  # a stop leaves it this one's
                    try:
                        outcome = sink_api.deliver(
                            detection, sink, self.transport, self._sleeper(), self.now,
                            rule=body.get("rule"), action="resolve", **options)
                    finally:
                        self._busy = busy
                    for flushed in getattr(outcome, "flushed", None) or []:
                        records.append(_write(
                            self.store, delivery_record(flushed, {}, None, moment), journal,
                            getattr(flushed, "batch", None)))
                    if _waits(outcome, state, sink, opened) is not None:
                        blocked.add(sink_id)        # it still cannot: at the next flush
                        continue
                records.append(_end(self.store, delivery_record(outcome, detection, alert_id,
                                                                moment), journal, seq))
                ended += 1
        except Exception as err:  # noqa: BLE001 - what is left is offered at the next flush
            self._say("the resolves that wait for a sink could not all be offered again: "
                      "%s: %s" % (type(err).__name__, err), once="resolves")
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
                except Exception:  # noqa: BLE001 - seen again at the next look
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

    # -- worker thread -----------------------------------------------------------

    def start(self) -> None:
        """Start the worker. It first takes up what the journal holds (`_look`). Asking
        again while it runs changes nothing. When the system gives no thread, what it
        raised is raised here; the worker is then `expected` and not `running`, and
        `retry` asks for it again."""
        with self._starting:
            self.expected = True
            if not self.running:
                self._begin()

    def retry(self) -> bool:
        """Start the worker when it is meant to run and does not: after a start the
        system refused, once `start_retry_seconds` have passed since, and at once for a
        thread that ended. True when the worker runs. Never raises, and starts nothing
        before `start` or after `stop`."""
        with self._starting:
            if not self.expected:
                return False
            if self.running:
                return True
            if self._retry_at is not None and _clock() < self._retry_at:
                return False
            try:
                self._begin()
            except Exception:  # noqa: BLE001 - counted and logged where it was raised
                return False
            return True

    def _begin(self) -> None:
        """Start the worker's thread; the caller holds `_starting`. A refused start is
        counted, logged and raised."""
        ended, self._thread = self._thread is not None, None
        self._stop.clear()
        thread = threading.Thread(target=self._work, name="trailgrep-delivery", daemon=True)
        try:
            thread.start()
        except Exception as err:  # noqa: BLE001 - "can't start new thread"
            self.start_failures += 1
            self.start_refused += 1
            self._retry_at = _clock() + self.start_retry_seconds
            self._say("delivery: the thread that sends alerts could not be started (%d in "
                      "a row); alerts are accepted and none is sent until it runs; asked "
                      "for again in %g seconds: %s" % (
                          self.start_refused, self.start_retry_seconds, type(err).__name__))
            raise
        # Kept once it runs. A thread the system would not start is not one to wait
        # for in `stop`.
        self._thread = thread
        self._retry_at = None
        if self.start_refused:
            self._say("delivery: the thread that sends alerts runs, after %d refused "
                      "starts" % self.start_refused)
            self.start_refused = 0
        elif ended:
            self._say("delivery: the thread that sends alerts had ended and was started "
                      "again")

    def _work(self) -> None:
        # The first look at what is due comes at once: a window may have ended, and a
        # digest may have been on its way, while no process ran.
        flushed = time.monotonic() - FLUSH_SECONDS
        looked: Optional[float] = None  # when the journal was last looked into
        asked = True                    # an alert was accepted since
        while True:
            stopping = self._stop.is_set()
            if stopping and time.monotonic() >= self._drain_until:
                break                        # `stop` sees to what is left
            if self._wake.is_set():
                self._wake.clear()
                asked = True
            item = self._next()
            if item is None and self.journal is not None:
                # Nothing in hand: what was accepted here a moment ago, and on a period
                # what another process accepted or gave back.
                moment = time.monotonic()
                if asked or stopping or self._more or looked is None \
                        or moment - looked >= self.look_seconds:
                    asked, looked = False, moment
                    if self._look():
                        continue
            if item is not None:
                self._send(item)
            elif stopping:
                break                        # after `stop` the queue is emptied, not waited on
            else:
                self._wake.wait(min(IDLE_SECONDS, self.look_seconds))
            self._beat()
            if not stopping and time.monotonic() - flushed >= FLUSH_SECONDS:
                flushed = time.monotonic()
                self.flush()                 # digests and rate-limit summaries that are due
        if time.monotonic() < self._drain_until:
            # The stop, with time left: an open digest is sent now, before its window
            # closes, so that it does not wait for whoever delivers next.
            self.flush(force=True)

    def stop(self, timeout: float = STOP_SECONDS) -> None:
        """Stop the worker. It first sends what is queued, for at most `timeout`
        seconds: a detection that `submit` accepted is not dropped by a stop. An open
        digest is sent in that time as well. What still waits after that time stays in
        the journal and is given back there, so that whoever delivers next takes it up
        at once (`waiting` counts it); without a journal it is taken off the queue and
        out of the digests and recorded as failed deliveries (`reason: shutdown`), and
        counted in `dropped`. That also holds for a worker that was meant to run and
        that the system gave no thread for: there is nothing to wait for. Without a
        worker (`start` was not called) nothing is sent here: the caller drains, and
        flushes with `flush(force=True)`."""
        timeout = max(0.0, float(timeout))
        self._drain_until = time.monotonic() + timeout
        with self._starting:
            expected, self.expected = self.expected, False
            self._retry_at, self.start_refused = None, 0
            self._stop.set()
            self._wake.set()
            thread = self._thread
        if thread is None and not expected:
            if self.journal is not None:
                self.waiting = 0
                self._abandon(keep=True)
                self._abandon_held()
                self._release(False)
            return
        if thread is not None:
            thread.join(timeout)
        self._thread = None
        self.waiting = 0
        left = self._abandon() + self._abandon_held()
        sending = thread is not None and thread.is_alive()
        self._release(sending)
        if left or self.waiting or sending:
            self._say("delivery stopped after %.1f seconds with %d alert(s) not sent%s%s" % (
                timeout, left,
                " and %d left in the journal for whoever delivers next" % self.waiting
                if self.waiting else "",
                " and one still being sent" if sending else ""))

    def _release(self, sending: bool) -> None:
        """Give back what this deliverer holds in the journal. While its worker is
        still in a send (`sending`), what is being sent stays its own."""
        if self.journal is None or self.claimant is None:
            return
        try:
            self.journal.release(self.claimant, whole=not sending, busy=self._busy)
        except Exception as err:  # noqa: BLE001 - free when the claim ends
            self._say("what waits could not be given back in the journal: %s: %s"
                      % (type(err).__name__, err), once="release")

    def _abandon(self, keep: bool = False) -> int:
        """Take what is still queued off the queue. An alert that is in the journal
        stays there for whoever delivers next (`waiting`); any other is recorded as a
        delivery that failed because the server stopped, or with `keep` put back.
        Returns how many were recorded so."""
        count = 0
        kept = []
        while True:
            item = self._next()
            if item is None:
                break
            detection, _, alert_id, seq, _again, action = item
            if seq is not None:
                self.waiting += 1
                continue
            if keep:
                kept.append(item)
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
        for item in kept:
            try:
                self._queue.put_nowait(item)
            except queue.Full:
                break
        return count

    def _abandon_held(self) -> int:
        """Take the alerts that are still held for a digest out of the state. With a
        journal they stay there, and whoever delivers next goes on with the digest
        (`waiting`). Without one each is recorded as a delivery that failed because the
        server stopped: the digest was in memory, and the process that starts next has
        none. Returns how many were recorded so."""
        state = self.state
        if state is None:
            return 0
        if self.journal is not None:
            with state.lock:
                self.waiting += sum(len((digest or {}).get("items") or [])
                                    for digest in state.digests.values())
                self.waiting += sum(len(items) for waiting in state.interrupted.values()
                                    for _kind, _batch, items, _total in waiting)
                # Memory gives way to the journal: whoever delivers next takes it from
                # there, and so does this one when it is started again.
                state.digests.clear()
                state.interrupted.clear()
                for rate in state.rates.values():
                    rate["held"], rate["held_count"] = [], 0
                    rate.pop("loose", None)
                    rate.pop("loose_count", None)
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
