"""Case changes reach the destinations: the store's change hook, an outbox, the sinks.

    install(app)        # once, when the app is built: listen to changes of cases
    drain(app)          # the scheduler: send what waits

Nothing in `trailgrep.cases` calls this. The store tells it about every change of a case
record (`Store.on_change`), inside the transaction of that change. An event (a case was
opened, its status changed, it got an owner) is written to the outbox there, so it is
committed with the change and undone with it. Any server process may make the change.

The process that does the background work drains the outbox every few seconds. Each
event becomes a message (`trailgrep.sinks.cases`) and is sent as an alert is, with what
the `detect` service's deliverer sends with: it is offered to every sink, each sink's
routing decides, and the retries, digests, rate limits and the delivery log are the
same.

**The outbox is the queue.** An event is in it from the transaction of the change until
its outcome is in the delivery log for every sink, and it is sent from there: it is not
handed to a queue in memory on the way. So nothing has to have room for it, no record
ever says that an event was dropped for want of room, and a process that is killed
takes no event with it. What holds:

- A process that is killed, at any point, leaves the event in the outbox, and the
  process that next does the background work sends it. Before an event is sent the
  outbox notes that its delivery began (`Outbox.begin`). An event that carries the
  note when it is taken was under way in a run that did not finish: the sinks that
  have a delivery record for it are left out. Delivery is therefore at least once, and
  exactly once except for the one sink whose send was under way at the kill (that
  destination may have accepted the message before the record was written; it sees
  the same idempotency key again).
- Without a kill an event is sent once. When the store refuses the acknowledgement
  after the send, the run fails, and the next one acknowledges the event and does not
  send it again.
- A store that cannot be read or written fails the run. The scheduler logs that and
  shows the job as failing, the events wait, and nothing is sent whose outcome could
  not be written down.

One run goes on for at most `RUN_SECONDS` (`TRAILGREP_CASE_EVENTS_RUN_SECONDS`) and
`batch * rounds` events; what is left waits for the next run, a few seconds later. A
run ends between two events when the process may no longer do the background work
(another one took the worker lease), so that two processes do not send the same event.

Without the `detect` service the events wait (at most
`trailgrep.store.outbox.MAX_ROWS`; what the outbox removes beyond that is logged), and
with no sink configured they are acknowledged without a message.
"""

import os
import threading
import time
from typing import Any, Dict, Optional, Set, Tuple

from trailgrep.sinks import cases as messages
from trailgrep.store import outbox as boxes
from trailgrep.store.outbox import Outbox

__all__ = ["install", "drain", "outbox", "BATCH", "ROUNDS", "RUN_SECONDS", "RUN_VARIABLE"]

BATCH = 100
ROUNDS = 10
#: How long one run of `drain` goes on taking events from the outbox. A destination
#: that answers slowly must not keep the scheduler's job running for so long that it
#: looks stuck; the events that are left are sent by the next run.
#: `TRAILGREP_CASE_EVENTS_RUN_SECONDS`, from one second to fifteen minutes.
RUN_VARIABLE = "TRAILGREP_CASE_EVENTS_RUN_SECONDS"
DEFAULT_RUN_SECONDS = 60.0
RUN_LEAST, RUN_MOST = 1.0, 900.0


def _run_seconds() -> float:
    """`TRAILGREP_CASE_EVENTS_RUN_SECONDS`, read once when the program starts: the
    default when it is not set or is no number, and never outside its range."""
    text = os.environ.get(RUN_VARIABLE, "").strip()
    try:
        found = float(text) if text else DEFAULT_RUN_SECONDS
    except ValueError:
        found = DEFAULT_RUN_SECONDS
    if found != found:  # "nan"
        found = DEFAULT_RUN_SECONDS
    return max(RUN_LEAST, min(found, RUN_MOST))


RUN_SECONDS = _run_seconds()  # type: float
#: The clock a run is timed with. Sends take real time, whatever clock the app has.
_clock = time.monotonic
_MAKE = threading.Lock()


class _Work(object):
    """What one process remembers about its own delivery of case events."""

    def __init__(self) -> None:
        #: One run at a time: two would send the same event twice.
        self.lock = threading.Lock()
        #: The event this process sent and could not acknowledge (the store refused the
        #: write), or None. It is acknowledged by the next run, not sent again. There is
        #: at most one: a run ends at the acknowledgement that fails.
        self.unacked = None  # type: Optional[int]
        #: How many removed events (`Outbox.trimmed`) the log was told about.
        self.trim_said = 0


def outbox(app: Any) -> Outbox:
    found = getattr(app, "_case_outbox", None)
    if found is None:
        found = app._case_outbox = Outbox(app.store)
    return found


def _work(app: Any) -> _Work:
    found = getattr(app, "_case_work", None)
    if found is None:
        with _MAKE:
            found = getattr(app, "_case_work", None)
            if found is None:
                found = app._case_work = _Work()
    return found


def install(app: Any) -> bool:
    """Start listening to changes of cases. False when the store has no change hooks."""
    register = getattr(app.store, "on_change", None)
    if not callable(register):
        return False
    box = outbox(app)
    work = _work(app)

    def changed(change: Dict[str, Any]) -> None:
        after = change.get("after")
        try:
            for event, entry in messages.events_of(change.get("before"), after):
                box.add(messages.TOPIC,
                        messages.outbox_body(event, change["id"], after, entry))
        except Exception as err:
            # The store counts this and lets the change through. Say that the change
            # will not be told, or nothing would.
            app.log("a change of the case %s will not be told to the destinations: its "
                    "event could not be written to the outbox: %s: %s"
                    % (change.get("id"), type(err).__name__, err))
            raise
        if box.trimmed > work.trim_said:
            app.log("%d case event(s) were removed from the outbox unsent: more than %d "
                    "waited to be sent" % (box.trimmed - work.trim_said, boxes.MAX_ROWS))
            work.trim_said = box.trimmed

    try:
        register("cases", changed)
    except Exception as err:  # noqa: BLE001 - a store without the kind: nothing to tell
        app.log("case messages are off: %s: %s" % (type(err).__name__, err))
        return False
    return True


def _base_url(app: Any) -> Optional[str]:
    config = getattr(app, "config", None)
    get = getattr(config, "get", None)
    return (get("public_url") or None) if callable(get) else None


def _may_run(app: Any) -> bool:
    """Whether this process may do the background work now (it holds the worker lease,
    or takes no part in it). An app without a coordinator may."""
    may = getattr(getattr(app, "coordinator", None), "may_run", None)
    return bool(may()) if callable(may) else True


def _handled(store: Any, message: Dict[str, Any]) -> Tuple[Set[str], Set[str]]:
    """The sinks (ids, names) that have a delivery record for this event: the ones it
    reached in a run that did not finish. A store that cannot say raises: sent to every
    sink on a guess, the event could reach one of them twice."""
    records = store.list_deliveries(detection_id=message["detection_id"])
    return ({str(record["sink_id"]) for record in records if record.get("sink_id")},
            {str(record["sink_name"]) for record in records if record.get("sink_name")})


def _send(app: Any, deliverer: Any, message: Dict[str, Any], again: bool) -> None:
    """Send one message to its sinks and write the delivery records. again: the event
    was under way before, so the sinks that have a record of it are left out."""
    from trailgrep.detect.delivery import deliver
    store = deliverer.store
    options = {"state": deliverer.state}  # type: Dict[str, Any]
    if getattr(deliverer, "base_url", None):
        options["base_url"] = deliverer.base_url
    records = deliver(message, deliverer.sinks(), store, messages.case_rule(message), None,
                      deliverer.transport, deliverer.sleep, deliverer.now,
                      handled=_handled(store, message) if again else None, **options)
    for record in records:
        if record.get("store_error"):
            app.log("the delivery of the case event %s to %s (%s) could not be written "
                    "to the delivery log: %s" % (
                        message["detection_id"],
                        record.get("sink_name") or record.get("sink_id") or "a sink",
                        record.get("status"), record["store_error"]))


def _handle(app: Any, deliverer: Any, box: Outbox, work: _Work, row: Dict[str, Any],
            base: Optional[str]) -> bool:
    """Send one waiting event and acknowledge it. True when it was sent; False when
    there was nothing to send (it left the outbox since it was taken, or no message can
    be made of it). Raises when the store fails; the event then waits for the next
    run."""
    seq = row["seq"]
    sent = work.unacked == seq              # by the run before this one
    if not sent:
        work.unacked = None
        body = row["body"]
        try:
            message = messages.case_message(body["event"], body["case_id"],
                                            body.get("case") or {}, body.get("entry"), base)
        except Exception as err:  # noqa: BLE001 - a message that cannot be made
            app.log("a case event was dropped: %s: %s" % (type(err).__name__, err))
        else:
            if not box.begin(seq):
                return False
            _send(app, deliverer, message, row["started"] is not None)
            work.unacked, sent = seq, True
    box.ack([seq])
    work.unacked = None
    return sent


def drain(app: Any, batch: int = BATCH, rounds: int = ROUNDS) -> int:
    """Send the case events that wait in the outbox, oldest first. Returns how many
    were sent and left the outbox. An event leaves it once its outcome is recorded;
    one that could not be handled to its end stays for the next run."""
    deliverer = getattr(app.services.get("detect"), "deliverer", None)
    if getattr(deliverer, "state", None) is None \
            or not callable(getattr(deliverer, "sinks", None)):
        return 0
    work = _work(app)
    if not work.lock.acquire(False):
        return 0                            # a run of this process is under way
    try:
        box = outbox(app)
        base = _base_url(app)
        until = _clock() + RUN_SECONDS
        moved = 0
        for _ in range(rounds):
            waiting = box.take(messages.TOPIC, batch)
            for row in waiting:
                if not _may_run(app) or (moved and _clock() >= until):
                    return moved
                if _handle(app, deliverer, box, work, row, base):
                    moved += 1
            if len(waiting) < max(1, int(batch)):
                break
        return moved
    finally:
        work.lock.release()
