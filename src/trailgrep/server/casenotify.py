"""Case changes reach the destinations: the store's change hook, an outbox, the sinks.

    install(app)        # once, when the app is built: listen to changes of cases
    drain(app)          # the scheduler: hand what waits to the delivery queue

Nothing in `trailgrep.cases` calls this. The store tells it about every change of a case
record (`Store.on_change`), inside the transaction of that change. An event (a case was
opened, its status changed, it got an owner) is written to the outbox there, so it is
committed with the change and undone with it. Any server process may make the change.

The process that does the background work drains the outbox every few seconds. Each
event becomes a message (`trailgrep.sinks.cases`) that goes to the `detect` service's
delivery queue, as an alert does: it is offered to every sink, each sink's routing
decides, retries and the delivery log are the same. An event is acknowledged once the
queue took it. Without the `detect` service the events wait (at most
`trailgrep.store.outbox.MAX_ROWS`), and with no sink configured they are acknowledged
without a message.
"""

from typing import Any, Dict, Optional

from trailgrep.sinks import cases as messages
from trailgrep.store.outbox import Outbox

__all__ = ["install", "drain", "outbox", "BATCH", "ROUNDS"]

BATCH = 100
ROUNDS = 10


def outbox(app: Any) -> Outbox:
    found = getattr(app, "_case_outbox", None)
    if found is None:
        found = app._case_outbox = Outbox(app.store)
    return found


def install(app: Any) -> bool:
    """Start listening to changes of cases. False when the store has no change hooks."""
    register = getattr(app.store, "on_change", None)
    if not callable(register):
        return False
    box = outbox(app)

    def changed(change: Dict[str, Any]) -> None:
        after = change.get("after")
        for event, entry in messages.events_of(change.get("before"), after):
            box.add(messages.TOPIC, messages.outbox_body(event, change["id"], after, entry))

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


def drain(app: Any, batch: int = BATCH, rounds: int = ROUNDS) -> int:
    """Hand waiting case events to the delivery queue. Returns how many were handed
    over. An event stays in the outbox when the queue did not take it."""
    detect = app.services.get("detect")
    deliverer = getattr(detect, "deliverer", None)
    submit = getattr(deliverer, "submit", None)
    if not callable(submit):
        return 0
    box = outbox(app)
    base = _base_url(app)
    moved = 0
    for _ in range(rounds):
        waiting = box.take(messages.TOPIC, batch)
        if not waiting:
            break
        done = []
        for row in waiting:
            body = row["body"]
            try:
                message = messages.case_message(body["event"], body["case_id"],
                                                body.get("case") or {}, body.get("entry"),
                                                base)
            except Exception as err:  # noqa: BLE001 - a message that cannot be made
                app.log("a case event was dropped: %s: %s" % (type(err).__name__, err))
                done.append(row["seq"])
                continue
            if not submit(message, messages.case_rule(message), None):
                break                       # the queue is full: try again next time
            done.append(row["seq"])
            moved += 1
        box.ack(done)
        if len(done) < len(waiting) or len(waiting) < batch:
            break
    return moved
