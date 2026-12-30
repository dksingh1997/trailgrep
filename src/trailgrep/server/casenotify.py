"""Case changes reach the destinations: the store's change hook, an outbox, the sinks.

    install(app)        # once, when the app is built: listen to changes of cases
    drain(app)          # the scheduler: send what waits
    with untold(app):   # changes of cases that are not news: they write no event

Nothing in `trailgrep.cases` calls this. The store tells it about every change of a case
record (`Store.on_change`), inside the transaction of that change. An event (a case was
opened, its status changed, it got an owner) is written to the outbox there, so it is
committed with the change and undone with it. Any server process may make the change.
A change whose event cannot be written is not made: it fails with the error of the
write, so that no change of a case goes untold in silence.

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
`batch * rounds` events; what is left waits for the next run, a few seconds later.

**One process sends.** Several processes can share a data directory, and the one that
holds the worker lease does the background work. A run ends between two events when the
process may no longer do it. What a process knows of the lease is what it found when it
last renewed it, though: one that was suspended for longer than the lease's timeout
wakes up as the holder it was, and one that stops takes no part in the lease any more
while a run of its job may still be inside a slow send. So a run that starts in a
process that takes part in the lease asks the store. The note that a delivery begins
and a look at the lease are one transaction (`_handle`): a process that the store does
not name as the holder begins no event, and its run ends. No other process can take the
lease between the look and the note.

One event stays open at a hand-over: the one whose send was under way when the lease
moved. The old holder cannot take its request back, and the new one cannot know whether
it arrived, so it sends the event to the sinks that have no delivery record for it, as
after a kill. That destination can get the message twice, with one idempotency key.

Without the `detect` service the events wait (at most
`trailgrep.store.outbox.MAX_ROWS`; what the outbox removes beyond that is logged), and
with no sink configured they are acknowledged without a message.

**What is told to nobody.** The loader of the demo data opens and resolves cases that
are dated days ago, and nothing of the demo is sent to a destination: not its alerts,
and not its cases. It makes them inside `untold(app)` (`app.cases_untold()`, because
the demo imports nothing of the server): a change of a case that the thread makes in
that block writes no event, so no event of it ever waits and no process sends one.
What anyone does to those cases afterwards is told as always.

**What is shown of it.** `figures(app)` says how the outbox stands and what this
process did with it: how many events wait, on how many of them a delivery began and is
not acknowledged, how long the oldest has waited and whether that is too long
(`LATE_SECONDS`, `TRAILGREP_CASE_EVENTS_LATE_SECONDS`), how many were sent, how many
failed, how many were removed beyond the limit. The status answer (`GET /v1/status`,
`case_events`), the metrics page (`samples`) and the health check of the destinations
(`app.case_events`) all show these figures, so that events that pile up are seen.

An event is late when it has waited longer than `LATE_SECONDS` and whoever sends has had
the chance to send it. The bound is never shorter than thirty seconds and the job runs
every five, so what waits between two runs of a server that works is not late. A
server that starts with events left from before it stopped has not had its chance
until its first run has ended (`_Work.runs`); a process that never sends itself, because
another one does the background work, allows for the period of the job and one whole
run after its own start.
"""

import contextlib
import os
import threading
import time
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple

from trailgrep.sinks import cases as messages
from trailgrep.store import outbox as boxes
from trailgrep.store.outbox import Outbox

from .metrics import Sample

__all__ = ["install", "drain", "outbox", "figures", "samples", "untold", "BATCH", "ROUNDS",
           "RUN_SECONDS", "RUN_VARIABLE", "LATE_SECONDS", "LATE_VARIABLE"]

BATCH = 100
ROUNDS = 10
#: How long one run of `drain` goes on taking events from the outbox. A destination
#: that answers slowly must not keep the scheduler's job running for so long that it
#: looks stuck; the events that are left are sent by the next run.
#: `TRAILGREP_CASE_EVENTS_RUN_SECONDS`, from one second to fifteen minutes.
RUN_VARIABLE = "TRAILGREP_CASE_EVENTS_RUN_SECONDS"
DEFAULT_RUN_SECONDS = 60.0
RUN_LEAST, RUN_MOST = 1.0, 900.0
#: How long an event may wait in the outbox before it is late. Health then says that
#: case messages are not going out (the part "Alert destinations" is degraded). An
#: event normally leaves within seconds; a destination that answers slowly, or many
#: events at once, can keep one for minutes.
#: `TRAILGREP_CASE_EVENTS_LATE_SECONDS`, from thirty seconds to one day.
LATE_VARIABLE = "TRAILGREP_CASE_EVENTS_LATE_SECONDS"
DEFAULT_LATE_SECONDS = 900.0
LATE_LEAST, LATE_MOST = 30.0, 86400.0
#: What the delivery log says of a destination that did not get its message: the
#: delivery failed, or the destination is resting after it failed repeatedly.
NOT_DELIVERED = ("failed", "circuit_open")


def _seconds(variable: str, default: float, least: float, most: float) -> float:
    """A number of seconds from the environment, read once when the program starts:
    the default when it is not set or is no number, and never outside its range."""
    text = os.environ.get(variable, "").strip()
    try:
        found = float(text) if text else default
    except ValueError:
        found = default
    if found != found:  # "nan"
        found = default
    return max(least, min(found, most))


def _run_seconds() -> float:
    """`TRAILGREP_CASE_EVENTS_RUN_SECONDS`."""
    return _seconds(RUN_VARIABLE, DEFAULT_RUN_SECONDS, RUN_LEAST, RUN_MOST)


def _late_seconds() -> float:
    """`TRAILGREP_CASE_EVENTS_LATE_SECONDS`."""
    return _seconds(LATE_VARIABLE, DEFAULT_LATE_SECONDS, LATE_LEAST, LATE_MOST)


RUN_SECONDS = _run_seconds()  # type: float
LATE_SECONDS = _late_seconds()  # type: float
#: The clock a run is timed with. Sends take real time, whatever clock the app has.
_clock = time.monotonic
_MAKE = threading.Lock()


class _Work(object):
    """What one process remembers about its own delivery of case events."""

    def __init__(self, since: float = 0.0) -> None:
        #: One run at a time: two would send the same event twice.
        self.lock = threading.Lock()
        #: The event this process sent and could not acknowledge (the store refused the
        #: write), or None. It is acknowledged by the next run, not sent again. There is
        #: at most one: a run ends at the acknowledgement that fails.
        self.unacked = None  # type: Optional[int]
        #: How many removed events (`Outbox.trimmed`) the log was told about.
        self.trim_said = 0
        #: Events this process took through delivery since it started: `sent` with no
        #: destination failing, `failed` with one that did not get its message, or with
        #: no message that could be made of the event. Counted under `lock`.
        self.sent = 0
        self.failed = 0
        #: `on` is set in a thread while its changes of cases are told to nobody
        #: (`untold`).
        self.quiet = threading.local()
        #: Runs of `drain` in this process that came to an end, with or without an
        #: error, and when this process began (the store's clock). `figures` calls an
        #: event late only when whoever sends has had the chance to send it (`_chance`).
        self.runs = 0
        self.since = since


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
                found = app._case_work = _Work(outbox(app).store.now())
    return found


def _chance(work: _Work, now: float) -> bool:
    """Whether whoever sends the case events has had the time to send what waited when
    this process started: a run of this process came to an end, or the process has
    been there for the period of the job and one whole run (the process that does the
    background work, this one or another, has run by then)."""
    if work.runs:
        return True
    from .scheduler import DRAIN_SECONDS
    return now - work.since >= DRAIN_SECONDS + RUN_SECONDS


def figures(app: Any) -> Dict[str, Any]:
    """How the outbox of the case events stands, and what this process did with it:

    - `waiting`: events in the outbox, that is accepted with a change of a case and
      not acknowledged yet;
    - `begun`: of those, the events whose delivery began and is not acknowledged: the
      one that is being sent, or one that a run which did not finish left behind;
    - `oldest_seconds`: how long the oldest of them has waited, 0 when none waits;
    - `late`: whether that is longer than `LATE_SECONDS`, and whoever sends has had
      the chance to send it (`_chance`): a server that has just started with events
      left from before is not late before its first run;
    - `removed`: events the outbox dropped unsent because more than
      `trailgrep.store.outbox.MAX_ROWS` waited, ever;
    - `sent`: events this process took through delivery since it started without a
      destination failing: each destination took the message, holds it for a digest or
      a summary, or does not want it;
    - `failed`: events this process took through delivery of which a destination did
      not get its message (the delivery log says `failed` or `circuit_open`), and
      events no message could be made of.

    The first five are read from the store: every process of a data directory says
    the same. The last two are this process's own, and only the one that does the
    background work counts any. An event that is held for a digest counts as sent
    when it is held; what becomes of the digest is in the delivery log. Raises when
    the store cannot be read."""
    box, work = outbox(app), _work(app)
    found = box.figures(messages.TOPIC)
    now = box.store.now()
    waited = 0.0 if found["oldest"] is None else round(max(0.0, now - found["oldest"]), 3)
    return {"waiting": found["waiting"], "begun": found["begun"], "oldest_seconds": waited,
            "late": waited > LATE_SECONDS and _chance(work, now),
            "sent": work.sent, "failed": work.failed, "removed": found["removed"]}


def samples(found: Dict[str, Any]) -> List[Sample]:
    """What `figures` returned, as it stands on the metrics page."""
    return [Sample("trailgrep_case_events_" + name, kind, text, [({}, found[key])])
            for name, kind, key, text in (
                ("waiting", "gauge", "waiting",
                 "Case events that wait in the store to be sent to the destinations."),
                ("begun", "gauge", "begun",
                 "Waiting case events whose delivery began and is not acknowledged."),
                ("oldest_seconds", "gauge", "oldest_seconds",
                 "Seconds the oldest waiting case event has waited; 0 when none waits."),
                ("sent_total", "counter", "sent",
                 "Case events this process took through delivery without a "
                 "destination failing."),
                ("failed_total", "counter", "failed",
                 "Case events this process took through delivery of which a destination "
                 "did not get its message, or no message could be made."),
                ("removed_total", "counter", "removed",
                 "Case events removed from the store unsent because more waited than "
                 "it keeps."))]


@contextlib.contextmanager
def untold(app: Any) -> Iterator[None]:
    """The changes of cases that this thread makes inside the block write no event: no
    destination is told of them, now or later. For changes that are not news, as the
    cases of the demo data are. What other threads change meanwhile, and what this
    thread changes after the block, is told as always."""
    quiet = _work(app).quiet
    before = getattr(quiet, "on", False)
    quiet.on = True
    try:
        yield
    finally:
        quiet.on = before


def install(app: Any) -> bool:
    """Start listening to changes of cases. False when the store has no change hooks."""
    #: For the health check of the destinations, which imports nothing of the server.
    app.case_events = lambda: figures(app)
    #: For the loader of the demo data, which imports nothing of the server either.
    app.cases_untold = lambda: untold(app)
    register = getattr(app.store, "on_change", None)
    if not callable(register):
        return False
    box = outbox(app)
    work = _work(app)

    def changed(change: Dict[str, Any]) -> None:
        if getattr(work.quiet, "on", False):
            return                          # not news (`untold`): no event is written
        after = change.get("after")
        try:
            for event, entry in messages.events_of(change.get("before"), after):
                box.add(messages.TOPIC, messages.outbox_body(
                    event, change["id"], after, entry, boxes.MAX_BODY_BYTES))
        except Exception as err:
            # A change that cannot be told is not made: the store undoes it and gives
            # this error to whoever asked for the change (`on_change(..., must=True)`).
            # An event is never left out in silence.
            app.log("a change of the case %s was refused: its event for the destinations "
                    "could not be written to the outbox: %s: %s"
                    % (change.get("id"), type(err).__name__, err))
            raise
        if box.trimmed > work.trim_said:
            app.log("%d case event(s) were removed from the outbox unsent: more than %d "
                    "waited to be sent" % (box.trimmed - work.trim_said, boxes.MAX_ROWS))
            work.trim_said = box.trimmed

    try:
        register("cases", changed, must=True)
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


class _Lost(Exception):
    """The store does not name this process as the holder of the worker lease: its run
    ends, and the event waits for the process that holds it."""


def _leased(app: Any) -> Optional[Any]:
    """The coordinator of a process that takes part in the worker lease now: it was
    started and is not stopped. None for a process that takes no part, as a tool or a
    test that works on a data directory without starting a server, and for an app
    whose coordinator has no lease in the store to look at."""
    coordinator = getattr(app, "coordinator", None)
    if not getattr(coordinator, "active", False) \
            or not callable(getattr(getattr(coordinator, "lease", None), "read", None)):
        return None
    return coordinator


def _holds(coordinator: Any) -> bool:
    """Whether the store says that this process holds the worker lease. What the
    process believes (`_may_run`) is some seconds old; this is read now. Raises when
    the store cannot say: an event is not sent on a guess."""
    found = coordinator.lease.read()
    return found is not None and found.get("holder") == coordinator.holder


def _handled(store: Any, message: Dict[str, Any]) -> Tuple[Set[str], Set[str]]:
    """The sinks (ids, names) that have a delivery record for this event: the ones it
    reached in a run that did not finish. A store that cannot say raises: sent to every
    sink on a guess, the event could reach one of them twice."""
    records = store.list_deliveries(detection_id=message["detection_id"])
    return ({str(record["sink_id"]) for record in records if record.get("sink_id")},
            {str(record["sink_name"]) for record in records if record.get("sink_name")})


def _send(app: Any, deliverer: Any, message: Dict[str, Any], again: bool) -> bool:
    """Send one message to its sinks and write the delivery records. again: the event
    was under way before, so the sinks that have a record of it are left out. Returns
    False when a sink did not get the message (`NOT_DELIVERED`)."""
    from trailgrep.detect.delivery import deliver
    store = deliverer.store
    options = {"state": deliverer.state}  # type: Dict[str, Any]
    if getattr(deliverer, "base_url", None):
        options["base_url"] = deliverer.base_url
    records = deliver(message, deliverer.sinks(), store, messages.case_rule(message), None,
                      deliverer.transport, deliverer.sleep, deliverer.now,
                      handled=_handled(store, message) if again else None, **options)
    reached = True
    for record in records:
        # A digest or a summary that went out with it has a record of its own id.
        if record.get("detection_id") == message["detection_id"] \
                and record.get("status") in NOT_DELIVERED:
            reached = False
        if record.get("store_error"):
            app.log("the delivery of the case event %s to %s (%s) could not be written "
                    "to the delivery log: %s" % (
                        message["detection_id"],
                        record.get("sink_name") or record.get("sink_id") or "a sink",
                        record.get("status"), record["store_error"]))
    return reached


def _handle(app: Any, deliverer: Any, box: Outbox, work: _Work, row: Dict[str, Any],
            base: Optional[str], leased: Any = None) -> bool:
    """Send one waiting event and acknowledge it. True when it was sent; False when
    there was nothing to send (it left the outbox since it was taken, or no message can
    be made of it). Raises when the store fails; the event then waits for the next
    run. An event is counted (`_Work.sent`, `_Work.failed`) once: when its send has
    ended, or when it has left the outbox for one no message can be made of.

    leased: the coordinator of the process, when the run started while it took part
    in the worker lease (`_leased`). The delivery then begins only when the store names
    this process as the holder, and `_Lost` is raised when it does not."""
    seq = row["seq"]
    sent = work.unacked == seq              # by the run before this one
    unreadable = False
    if not sent:
        work.unacked = None
        body = row["body"]
        try:
            message = messages.case_message(body["event"], body["case_id"],
                                            body.get("case") or {}, body.get("entry"), base)
        except Exception as err:  # noqa: BLE001 - a message that cannot be made
            app.log("a case event was dropped: %s: %s" % (type(err).__name__, err))
            unreadable = True
        else:
            # One transaction, so one hold of the store's write lock: no process takes
            # the lease between the look at it and the note that the delivery began.
            with box.store.transaction():
                if leased is not None and not _holds(leased):
                    raise _Lost()
                begun = box.begin(seq)
            if not begun:
                return False
            reached = _send(app, deliverer, message, row["started"] is not None)
            work.unacked, sent = seq, True
            if reached:
                work.sent += 1
            else:
                work.failed += 1
    box.ack([seq])
    work.unacked = None
    if unreadable:
        work.failed += 1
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
        # A run that starts under the worker lease stays under it, also when the
        # process stops taking part in the lease while the run is inside a send.
        leased = _leased(app)
        for _ in range(rounds):
            waiting = box.take(messages.TOPIC, batch)
            for row in waiting:
                if not _may_run(app) or (moved and _clock() >= until):
                    return moved
                try:
                    if _handle(app, deliverer, box, work, row, base, leased):
                        moved += 1
                except _Lost:
                    return moved
            if len(waiting) < max(1, int(batch)):
                break
        return moved
    finally:
        work.runs += 1                      # it ended: the events have had their chance
        work.lock.release()
