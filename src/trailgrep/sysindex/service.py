"""The `sysindex` service: owner of the `_audit`, `_usage` and `_detections` indexes.

    service = app.service("sysindex")
    service.write_audit({"action": "query.run", "actor": request.principal, ...})
    service.write_usage({"metric": "bytes_ingested", "amount": 52000, "index": "main"})
    service.write_detection(detection)
    service.tick(now)        # every 5 seconds: drain the audit outbox, flush, report losses
    service.stop()           # one more round; what is still unwritten goes to the store

Other features never write to these indexes themselves (docs/spec/server.md section 5).
Nothing here waits for the engine without a limit: the writer's requests and the
creation of an index are waited for `REQUEST_SECONDS` at most (`trailgrep.sysindex.writer`),
the flush and the drain of the outbox of one round `FLUSH_SECONDS` each in all, and
`stop` gives its last round `STOP_SECONDS`.
What a server has buffered when it stops while the engine is away is not lost with it:
`keep` writes it to the store, and the tick of the server that runs next writes it to
its index from there (`drain_kept`). It leaves the store when the engine has it.
What waits in the store when a server begins its work may be in the index already,
without the store knowing: the server before stored it and was killed before it could
say so, or wrote nothing down (an older release), or the store is a backup that was
restored beside an index that went on. Those events are looked for in the index before
they are sent (`_marked`, `trailgrep.sysindex.writer.Doubt`); what comes after is not.
The event shapes are in `trailgrep.sysindex.events`; buffering and retry in
`trailgrep.sysindex.writer`; roll-ups and the cost estimate in `trailgrep.sysindex.usage`.
"""

import os
import threading
import time
from collections import deque
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from trailgrep.store.outbox import MAX_BODY_BYTES, Outbox
from trailgrep.store.usage import USAGE_METRICS

from . import events as shapes
from . import usage as rollups
from .journal import Journal
from .names import AUDIT, DETECTIONS, SYSTEM_INDEXES, USAGE, SystemIndex, resolve_index
from .writer import Doubt, Writer, seconds_setting

NAME = "sysindex"
TICK_SECONDS = 5
#: Seconds `stop` waits for its last round, which writes what is buffered. An engine
#: that does not answer must not keep the process from stopping. 0: do not wait.
STOP_VARIABLE = "TRAILGREP_SYSINDEX_STOP_SECONDS"
DEFAULT_STOP_SECONDS = 10.0
STOP_SECONDS_MOST = 600.0
STOP_SECONDS: float = seconds_setting(STOP_VARIABLE, DEFAULT_STOP_SECONDS, 0.0,
                                      STOP_SECONDS_MOST)

#: Days the built-in indexes keep events when no setting says otherwise.
DEFAULT_RETENTION_DAYS = {AUDIT: 2555, USAGE: 1095, DETECTIONS: 1095}
SETTING = "sysindex"                       # store setting: {"retention_days": {"audit": 400}}
CONFIG_KEY = "sysindex_retention_days"     # app config: {"audit": 400}
OUTBOX_BATCH = 500
OUTBOX_ROUNDS = 20                         # at most 10,000 outbox events per tick
#: Where a server that stops leaves the events it could not write: one topic of the
#: store's outbox per index. A message holds events of about `KEPT_BYTES` together,
#: `KEPT_EVENTS` at most, so that it is one request to the engine.
KEPT_TOPIC = "sysindex.kept."
KEPT_BYTES = MAX_BODY_BYTES // 2
KEPT_EVENTS = 400
KEPT_MESSAGES = 50                         # written in one tick, per index
NO_PRICE_TABLE = ("Amounts are turned off in the `pricing` setting, so the lines carry GB "
                  "only. Save a price table there, or remove the setting to see the list "
                  "price of the hosted service.")


#: The part of the note of a restore that this service settles.
RESTORED_PART = "audit"


def _restore_note() -> Any:
    """The module that keeps the note a restore leaves in the store. Imported when it
    is used: `trailgrep.server` imports this package."""
    from trailgrep.server import restored
    return restored


def _count(value: Any) -> int:
    """A count as it was written down: a whole number that is not negative, else 0."""
    if isinstance(value, bool) or not isinstance(value, int):
        return 0
    return max(0, value)


def _scope(index: str, seq: int) -> str:
    """The name under which the requests for one kept message are written down."""
    return "%s.kept.%d" % (index, seq)


def _parts(events: List[Dict[str, Any]]) -> List[List[Dict[str, Any]]]:
    """Events in runs of about `KEPT_BYTES` and `KEPT_EVENTS` at most, in order: one
    run is one message."""
    parts, part, size = [], [], 0   # type: ignore[var-annotated]
    for event in events:
        weight = shapes.encoded_size(event)
        if part and (size + weight > KEPT_BYTES or len(part) >= KEPT_EVENTS):
            parts.append(part)
            part, size = [], 0
        part.append(event)
        size += weight
    if part:
        parts.append(part)
    return parts


def keep_usage(store: Any, events: List[Mapping], now: float) -> int:
    """Write usage events that no `sysindex` service took to the store, the way a
    server that stops leaves its own: the service of the server that runs next writes
    them to `_usage` (`drain_kept`). For the server app, whose `record_usage` keeps the
    events in memory while it has no such service. Returns how many were kept: an
    event that has no place in the index (no metric, an amount that is no number) or
    is too large to keep is not. All that can be kept or nothing: what the store
    raises is raised, and then nothing was written."""
    nonce, docs = os.urandom(6).hex(), []
    for number, event in enumerate(events):
        try:
            docs.append(shapes.finish(
                shapes.usage_event(event, now, "%s#%d" % (nonce, number)), now))
        except Exception:  # noqa: BLE001 - not an event of the index
            continue
    kept, done, work = Outbox(store), 0, deque(_parts(docs))
    with store.transaction():
        while work:
            part = work.popleft()
            try:
                kept.add(KEPT_TOPIC + USAGE, {"events": part})
                done += len(part)
            except ValueError:
                if len(part) > 1:
                    half = len(part) // 2
                    work.appendleft(part[half:])
                    work.appendleft(part[:half])
    return done


class _Place(object):
    """The store and the engine, for what asks for them as it asks an app."""

    def __init__(self, store: Any, engine: Any) -> None:
        self.store, self.engine = store, engine


def create(app: Any) -> "SysIndexService":
    return SysIndexService(app.store, app.engine, now=app.now, log=getattr(app, "log", None),
                           config=getattr(app, "config", None))


class SysIndexService(object):
    """See the module docstring.

    store: `trailgrep.store.Store` (audit outbox, usage counters, settings).
    engine: `trailgrep.engine.Engine` with `create_index` and `ingest`.
    now: clock in epoch seconds. log: one-line messages for the server log.
    writer_options: limits passed to `trailgrep.sysindex.writer.Writer` (tests shrink them).
    """

    def __init__(self, store: Any, engine: Any, now: Optional[Callable[[], float]] = None,
                 log: Optional[Callable[[str], None]] = None,
                 config: Optional[Mapping] = None, **writer_options: Any) -> None:
        self.store = store
        self.engine = engine
        self.now = now or time.time
        self.log = log
        self.config = dict(config or {})
        # Where the requests for the events of the audit outbox are written down, so
        # that a restart, a kill or a second process stores none of them twice.
        self.journal = Journal(store)
        writer_options.setdefault("journal", self.journal)
        # Where what is buffered at a stop waits for the next server.
        self.kept = Outbox(store)
        self.writer = Writer(engine, now=self.now, log=log, **writer_options)
        self._missing = [entry.index for entry in SYSTEM_INDEXES]
        self._nonce = os.urandom(6).hex()
        self._sequence = 0
        self._reports = {}  # type: Dict[str, int]
        # The loss report of an index that was sent and is not known to be written:
        # the event and the counts it reports. It is sent again as it is.
        self._reporting = {}  # type: Dict[str, Any]
        self._lock = threading.Lock()
        self._last_error = None  # type: Optional[str]
        # The creation of an index that is with the engine: its name, its thread and
        # what became of it. One at a time, so a hung engine holds one thread.
        self._creating = None  # type: Optional[tuple]
        # The line between what waited in the store when this server began its work
        # and what came after (`_marked`): the largest id of the audit outbox then,
        # and that moment. None until the first pass.
        self._doubt = None  # type: Optional[Tuple[int, float]]
        #: Whether the store was restored from a backup and its audit outbox has not
        #: been compared with `_audit` since (`_restored_open`). None: not read yet.
        self._restored = None  # type: Optional[bool]

    # -- lifecycle -------------------------------------------------------------------

    def retention_days(self) -> Dict[str, Optional[int]]:
        """Retention per built-in index: the `sysindex` setting in the store, else
        `sysindex_retention_days` in the app config, else the default. 0 or null in a
        setting means "keep for ever"."""
        chosen = dict(DEFAULT_RETENTION_DAYS)  # type: Dict[str, Optional[int]]
        configured = self.config.get(CONFIG_KEY)
        setting = None
        try:
            setting = self.store.get_setting(SETTING)
        except Exception:  # noqa: BLE001 - a store problem must not stop the service
            setting = None
        stored = setting.get("retention_days") if isinstance(setting, Mapping) else None
        for source in (configured, stored):
            if not isinstance(source, Mapping):
                continue
            for name in chosen:
                if name not in source:
                    continue
                days = source[name]
                if days is None or days == 0:
                    chosen[name] = None
                elif isinstance(days, int) and not isinstance(days, bool) and days > 0:
                    chosen[name] = days
        return chosen

    def ensure_indexes(self) -> bool:
        """Create the engine indexes that are missing. Returns True when all exist. A
        failure is logged once and tried again on the next tick."""
        if not self._missing:
            return True
        retention = self.retention_days()
        for name in list(self._missing):
            if not self._create(name, retention.get(name)):
                return False
            self._missing.remove(name)
        return True

    def _create(self, name: str, days: Optional[int]) -> bool:
        """Have the engine create one index, on a thread of its own, and wait for it
        no longer than the writer waits for a request. True when the index is there.
        While a creation has not come back no second one is started.

        The period is decided with the gate of the index held and from its record
        (`lifecycle.retention.create_index`): the record of a built-in index can be
        under legal hold while the engine does not have the index (a new or an emptied
        engine under a store that was kept), and then it is made without a period."""
        def run(box: Dict[str, Any]) -> None:
            try:
                from ..lifecycle import retention
                retention.create_index(_Place(self.store, self.engine), name, days,
                                       exist_ok=True)
                box["made"] = True
            except Exception as err:  # noqa: BLE001 - the engine may not be up yet
                box["error"] = "%s: %s" % (type(err).__name__, err)

        with self._lock:
            creating = self._creating
            if creating is not None and creating[0] != name and not creating[1].is_alive():
                creating = self._creating = None    # of an index that is not asked for
            if creating is None:
                box = {}  # type: Dict[str, Any]
                thread = threading.Thread(target=run, args=(box,),
                                          name="trailgrep-sysindex-create", daemon=True)
                try:
                    thread.start()
                except Exception as err:  # noqa: BLE001 - "can't start new thread"
                    self._problem("cannot create the %s index yet: %s: %s"
                                  % (name, type(err).__name__, err))
                    return False
                creating = self._creating = (name, thread, box)
        made, thread, box = creating
        thread.join(self.writer.request_seconds)
        if thread.is_alive():
            self._problem("the engine has not answered the creation of the %s index; "
                          "it is waited for, and nothing is created meanwhile" % made)
            return False
        with self._lock:
            if self._creating is creating:
                self._creating = None
        if made != name:
            return False            # another index's creation ended; this one is next
        if not box.get("made"):
            self._problem("cannot create the %s index yet: %s"
                          % (name, box.get("error") or "the creation ended without a word"))
            return False
        return True

    def start(self) -> None:
        # What waits in the store now may have been sent by the server before.
        self._doubt = None
        self._restored = None
        self.ensure_indexes()

    def _marked(self) -> Tuple[int, float]:
        """The line between what waited in the store when this server began its work
        and what came after: the largest id of the audit outbox at its first pass
        after `start` (0 when nothing waited), and that moment.

        Of an event at or before the line this server cannot say that the index is
        without it. The server that ran before may have stored it and been killed
        before it took it out of the store; an older release wrote no such request
        down; and a store that was restored from a backup holds what waited when the
        backup was made, beside an index that went on. Such an event is looked for in
        the index before it is sent. An event behind the line was recorded while this
        server did the work, and costs no question."""
        marked = self._doubt
        if marked is None:
            marked = self._doubt = (self.store.last_audit_id() or 0, self.now())
        return marked

    def _restored_open(self) -> bool:
        """Whether the store was restored from a backup and its audit outbox has not
        been compared with `_audit` since: the part `audit` of the note a restore
        leaves in the store (`trailgrep.server.restored`) is open.

        A restored store says what waited when the backup was made; the index went
        on, and has most of it. While the part is open every event the pass reads is
        looked for in `_audit` before it is sent, and the pass that got through the
        whole outbox that way settles the part, in the transaction that takes its
        last events out of the store. The note is read at the first pass after
        `start` and then only while it is open, so a server that was not restored
        reads it once. A note that cannot be read is read again at the next pass."""
        if self._restored is None:
            try:
                self._restored = bool(_restore_note().waits(self.store, RESTORED_PART))
            except Exception as err:  # noqa: BLE001 - the store is away: next pass
                self._problem("the note of a restore could not be read: %s: %s"
                              % (type(err).__name__, err))
                return False
        return self._restored

    def _doubted(self, raws: List[Mapping], docs: List[Dict[str, Any]], ids: List[int],
                 moment: float, every: bool = False) -> Optional[Doubt]:
        """What the writer is told of one read of the audit outbox: which of its
        events waited when this server began (`_marked`), since when nobody else can
        have sent them, and the time range that holds them. None when none did.
        every: all of them are in doubt, the store was restored (`_restored_open`)."""
        mark, since = self._marked()
        old = [number for number, one in enumerate(ids) if every or one <= mark]
        if not old:
            return None
        span = None
        if all(shapes.own_time(raws[number], moment) for number in old):
            span = shapes.time_span(docs[number]["_time"] for number in old)
        start, end = span or (None, None)
        return Doubt([docs[number]["_id"] for number in old], since, start, end)

    def stop(self) -> None:
        """Last chance to write what is buffered: one more round, waited for no longer
        than `STOP_SECONDS`. The log says what was left unwritten when it did not end."""
        moment = self.now()
        thread = threading.Thread(target=self.tick, args=(moment,),
                                  name="trailgrep-sysindex-stop", daemon=True)
        try:
            thread.start()
        except Exception:  # noqa: BLE001 - no thread: the round is made here, with
            self.tick(moment)             # the writer's own limits on every request
            return
        thread.join(STOP_SECONDS)
        if thread.is_alive() and self.log is not None:
            self.log("sysindex: the last round did not end within %g seconds; %d events "
                     "that were buffered are not written" % (STOP_SECONDS,
                                                             self.writer.buffered()))
        self.keep()

    def keep(self) -> int:
        """Write what is buffered and not written to the store, for the server that
        runs next: `drain_kept` in its tick writes it to its index. Called when this
        server stops, after the last round. Returns how many events were kept.

        A request the engine could not tell of is kept with what `resolve` takes, so
        that it is asked about and not sent again on a guess. What is with the engine
        in a request at this moment is not kept: nobody knows what becomes of it. What
        the store does not take stays in memory, and the log says that it is lost with
        this server. Losses that are counted and not reported yet go to the store's
        audit outbox, so the report is written after the restart. Never raises."""
        try:
            return self._keep()
        except Exception as err:  # noqa: BLE001 - a stop must go on
            self._problem("what was buffered could not be kept at the stop: %s: %s"
                          % (type(err).__name__, err))
            return 0

    def _say(self, line: str) -> None:
        """One line for the log. A log that fails must not stop the keeping."""
        if self.log is None:
            return
        try:
            self.log(line)
        except Exception:  # noqa: BLE001
            pass

    def _put(self, index: str, part: List[Dict[str, Any]],
             request: Optional[Dict[str, Any]], before: int) -> None:
        """Write one run of events to the store as a message. A run of a request the
        engine could not tell of gets the record of that request beside it, in the
        same transaction (`trailgrep.sysindex.journal`, in the scope of the message):
        whoever writes the message asks the engine about it first."""
        with self.store.transaction():
            seq = self.kept.add(KEPT_TOPIC + index, {"events": part})
            if request is None:
                return
            pending = request["pending"]
            # The counts of `pending` start at the first event of the request; what
            # the engine refused of it is counted with the first run only.
            refused = request["refused"] if not before else max(
                request["refused"], _count(pending.get("rejected")))
            self.journal.claim(_scope(index, seq), [event.get("_id") for event in part],
                               pending, (), None, request["known"] + before, refused)

    def _keep(self) -> int:
        total = 0
        for index, handed in sorted(self.writer.hand_over().items()):
            # (events, the request they are of or None, how many events before them)
            work = deque((part, None, 0) for part in _parts(handed["events"]))
            for request in handed["held"]:
                before = 0
                for part in _parts(request["events"]):
                    work.append((part, request, before))
                    before += len(part)
            kept = 0
            while work:
                part, request, before = work.popleft()
                try:
                    self._put(index, part, request, before)
                    kept += len(part)
                except ValueError:
                    if len(part) > 1:
                        # Too large as the store writes it: two smaller messages.
                        half = len(part) // 2
                        work.appendleft((part[half:], request, before + half))
                        work.appendleft((part[:half], request, before))
                    else:
                        self.writer.lose(index, part)   # one event too large to keep
                except Exception as err:  # noqa: BLE001 - the store is away
                    # This run and the ones after it stay in memory, as they were.
                    rest, left = [(part, request, before)] + list(work), 0
                    for events, asked, done in rest:
                        if asked is not None:
                            left += self.writer.take_back(
                                index, events, asked["pending"], asked["known"] + done,
                                asked["refused"])
                    for events, asked, done in reversed(rest):
                        if asked is None:
                            left += self.writer.take_back(index, events)
                    self._say("sysindex: %d events of the %s index could not be kept in "
                              "the store at the stop (%s: %s); they are lost with this "
                              "server" % (left, index, type(err).__name__, err))
                    break
            total += kept
            if kept:
                self._say("sysindex: %d events of the %s index were not written when the "
                          "server stopped; they are kept in the store and written by the "
                          "server that runs next" % (kept, index))
            if handed["flying"]:
                self._say("sysindex: %d events of the %s index are with the engine in a "
                          "request that has not ended; they are not kept, and are lost if "
                          "the request fails after this server has ended"
                          % (handed["flying"], index))
        self._keep_reports()
        return total

    def _keep_reports(self) -> None:
        """Losses that are counted and not written to `_audit` yet go to the audit
        outbox of the store, which the server that runs next drains."""
        for index, counts in sorted(self.writer.take_unreported().items()):
            entry = resolve_index(index)
            query_name = entry.query_name if entry else index
            now = self.now()
            doc = shapes.drop_report(query_name, counts, now, "stop")
            try:
                self.store.record_audit(
                    None, "sysindex.drop", resource=dict(doc["target"]), outcome="failure",
                    detail=dict(doc["detail"], source="system"))
            except Exception as err:  # noqa: BLE001 - the store is away
                self._say("sysindex: the loss of %d events of %s could not be recorded "
                          "at the stop (%s: %s)" % (
                              (counts.get("dropped") or 0) + (counts.get("rejected") or 0),
                              query_name, type(err).__name__, err))
                continue
            self._reporting.pop(index, None)
            self.writer.mark_reported(index, counts)

    def drain_kept(self) -> int:
        """Write what a server that stopped left in the store to its index. Returns
        how many events were written and taken out of the store.

        A message stays in the store until the engine has its events. It is sent as
        the audit outbox is: the request is written down before the engine publishes
        it (`trailgrep.sysindex.journal`, in a scope of the message, which says that
        this request is being made and what the engine takes to say what became of
        it), and the message goes in the transaction that removes that record. So a
        stop or a kill at any moment loses nothing of it: the server that runs next
        finds the message, asks the engine about the request that is written down, and
        sends what is not stored. Two servers that find the same message publish it
        once. The events of every message are looked for in the index before they are
        sent (`trailgrep.sysindex.writer.Doubt`), so a message is written once also
        where nothing is written down: with an engine that cannot name a request
        before it stores it, after a kill between its answer and the removal, and in a
        store that was restored from a backup which held the message.

        One call waits for the engine no longer than the writer's `flush_seconds` in
        all, and writes `KEPT_MESSAGES` of an index at most; the rest is the next
        tick's."""
        until = time.monotonic() + self.writer.flush_seconds
        written = 0
        for entry in SYSTEM_INDEXES:
            index = entry.index
            for row in self.kept.take(KEPT_TOPIC + index, KEPT_MESSAGES):
                since = self._marked()[1]
                left = until - time.monotonic()
                if left <= 0:
                    return written
                seq = row["seq"]
                found = row["body"].get("events")
                events = [event for event in found if isinstance(event, dict)] \
                    if isinstance(found, list) else []
                if not events:
                    self._problem("a message of the %s index that a stopped server left "
                                  "holds no events and was removed" % index)
                elif not self.writer.send(index, events, within=left,
                                          waiting=lambda seq=seq: self.kept.begin(seq),
                                          scope=_scope(index, seq),
                                          doubt=self._kept_doubt(events, since)):
                    if self.writer.unsure(index, events):
                        continue        # the engine cannot tell of it: the next may go
                    break               # the engine fails: the next tick tries again
                with self.store.transaction():
                    self.kept.ack([seq])
                    self.writer.settled(index, events)
                written += len(events)
        return written

    @staticmethod
    def _kept_doubt(events: List[Dict[str, Any]], since: float) -> Doubt:
        """What the writer is told of a message a stopped server left: every event
        of it may be in the index already. A server sent it and was killed before it
        took it out of the store, or the store is a backup that held it. Messages are
        left at a stop only, so the question costs the usual writing nothing."""
        start, end = shapes.time_span(event.get("_time") for event in events) or (None, None)
        return Doubt(None, since, start, end)

    def _problem(self, message: str) -> None:
        if message != self._last_error:
            self._last_error = message
            if self.log is not None:
                self.log("sysindex: " + message)

    # -- writing ---------------------------------------------------------------------

    def write_audit(self, event: Mapping) -> str:
        """Record an audit event (shape: `trailgrep.sysindex.events`). Returns its `_id`.
        Raises ValueError when the event has no `action`."""
        now = self.now()
        doc = shapes.finish(shapes.audit_event(event, now), now)
        self.writer.add(AUDIT, doc)
        return doc["_id"]

    def write_usage(self, event: Mapping) -> str:
        """Record a usage event in the `_usage` index. Returns its `_id`.

        This writes the index only. `record_usage` also adds to the store's counters,
        which the usage page and the cost estimate read; use one of the two per fact.
        """
        now = self.now()
        with self._lock:
            self._sequence += 1
            key = "%s#%d" % (self._nonce, self._sequence)
        doc = shapes.finish(shapes.usage_event(event, now, key), now)
        self.writer.add(USAGE, doc)
        return doc["_id"]

    def write_detection(self, detection: Any) -> str:
        """Record a detection (docs/spec/detections.md section 3). Returns its `_id`.
        Writing the same `detection_id` again is a no-op."""
        now = self.now()
        doc = shapes.finish(shapes.detection_event(detection, now), now)
        self.writer.add(DETECTIONS, doc)
        return doc["_id"]

    def record_usage(self, metric: str, amount: Any, **dimensions: Any) -> str:
        """What `app.record_usage` does: add to the store's daily counters and write the
        `_usage` event. Dimensions: `index`, `source_type`, `connection_id`, `actor`,
        `source`, `when`."""
        event = dict(dimensions, metric=metric, amount=amount)
        now = self.now()
        with self._lock:
            self._sequence += 1
            key = "%s#%d" % (self._nonce, self._sequence)
        doc = shapes.finish(shapes.usage_event(event, now, key), now)
        name, whole = doc["metric"], int(round(doc["amount"]))
        if name in USAGE_METRICS and whole > 0:
            ingest = name in rollups.INGEST_METRICS
            source = doc.get("source_type") if ingest else doc.get("source")
            if source is not None and not shapes._SOURCE.match(source):
                source = None
            actor = None if ingest else (doc.get("actor") or {}).get("id")
            self.store.add_usage(index=doc.get("index"), actor=actor, source=source,
                                 when=doc["_time"], **{name: whole})
        self.writer.add(USAGE, doc)
        return doc["_id"]

    # -- the tick --------------------------------------------------------------------

    def drain_outbox(self, now: Optional[float] = None) -> int:
        """Move the store's audit outbox into the `_audit` index. Returns how many events
        were acknowledged. An event leaves the outbox only after the engine accepted it,
        so an engine failure loses nothing; the next tick tries again.

        Two kinds of event stay in the outbox while the pass reads on behind them,
        oldest first, so that neither keeps a later event out of the index. An event
        that cannot be put into the shape of the index was not sent: the log says so
        at every pass. An event of a request the engine cannot tell of is held, asked
        about at every pass and never sent again on a guess; what is behind it is
        written again once the writer writes to the index (`unsure_seconds`). Asked
        later, the engine says "stored", and the event leaves the outbox at that pass,
        or "not stored", and it is sent then, once, from its place at the front.

        An event is stored once, also when the process stops or is killed between the
        engine's answer and the acknowledgement, and when a second process holds the
        same events: the writer writes each request down in the store before the
        engine publishes it (`trailgrep.sysindex.journal`), asks about what is written
        down before it sends, and the record goes with the acknowledgement.

        A store that was restored from a backup is not trusted at all: until its
        outbox has been compared with `_audit` every event it reads is looked for
        there first, and the pass that got to the end of the outbox with every
        question answered settles the part `audit` of the restore's note in the
        transaction of its acknowledgement (`_restored_open`). A look that was not
        complete settles nothing, and the next pass looks again.

        Where nothing is written down the index itself is asked. The events that
        waited when this server began its work (`_marked`) are looked for in `_audit`
        by their `_id` before they are sent, and the ones it has leave the outbox
        without being sent: after a server of a release that wrote no request down,
        after a kill on an engine or an index that names no request, and after a
        restore of the store. An event recorded since then is not asked for.

        One call waits for the engine no longer than the writer's `flush_seconds` in
        all, however many batches the outbox holds; the rest is the next tick's."""
        moment = self.now() if now is None else float(now)
        until = time.monotonic() + self.writer.flush_seconds
        moved = 0
        self._marked()      # the first pass draws the line, also when nothing waits
        restored = self._restored_open()
        asked = True        # every question of this pass to the index was answered
        behind = None       # type: Optional[int]      # the last outbox id that was read
        head = None         # type: Optional[frozenset] # the `_id`s of the first read
        for _ in range(OUTBOX_ROUNDS):
            if time.monotonic() >= until:
                break
            read = self.store.drain_audit(OUTBOX_BATCH) if behind is None \
                else self.store.drain_audit(OUTBOX_BATCH, after=behind)
            if not read:
                if restored and asked and self.writer.asks(AUDIT):
                    self._settle_restored()     # the pass read to the end of the outbox
                break
            behind = read[-1]["id"]
            docs, ids, raws = [], [], []
            for event in read:
                try:
                    docs.append(shapes.finish(shapes.audit_event(event, moment), moment))
                    ids.append(event["id"])
                    raws.append(event)
                except ValueError as err:
                    self._problem("an audit outbox event could not be indexed and stays "
                                  "in the outbox: %s" % (err,))
            if head is None:
                head = frozenset(doc["_id"] for doc in docs)
            if ids and not self.writer.send(
                    AUDIT, docs, waiting=lambda ids=ids: self._wait(ids),
                    within=until - time.monotonic(),
                    where=dict((doc["_id"], one) for doc, one in zip(docs, ids)),
                    present=lambda row, head=head: self._waits(row, head),
                    doubt=self._doubted(raws, docs, ids, moment, every=restored)):
                states = self.writer.state(AUDIT, docs)
                if any(state is False for state in states):
                    break               # the engine fails or is not through: next tick
                # Every event of this read is written, or is one the engine cannot
                # tell of. The written ones go; the pass reads on behind the others.
                docs = [doc for doc, state in zip(docs, states) if state]
                ids = [one for one, state in zip(ids, states) if state]
            asked = asked and self.writer.asks(AUDIT)
            last = len(read) < OUTBOX_BATCH
            if ids or (last and restored and asked):
                with self.store.transaction():
                    if ids:
                        moved += self.store.ack_audit(ids)
                        self.writer.settled(AUDIT, docs)
                    if last and restored and asked:
                        self._settle_restored()
            if last:
                break
        return moved

    def _settle_restored(self) -> None:
        """The audit outbox of a restored store has been compared with `_audit`: say
        so in the note of the restore, in the caller's transaction when it has one,
        so that the note and the events that left the outbox are kept or undone
        together. Not while messages a stopped server left for `_audit` still wait:
        they are of the restored store too."""
        if self.kept.backlog(KEPT_TOPIC + AUDIT):
            return
        if _restore_note().settle(self.store, RESTORED_PART):
            self._say("sysindex: the audit events that waited in the restored store "
                      "were compared with the _audit index; the ones it had were not "
                      "written a second time")
        self._restored = None       # read again: the transaction may yet be undone

    def _wait(self, ids: List[int]) -> bool:
        """Whether every one of these outbox events still waits in the store. Asked by
        the writer in the transaction that writes a request down: events that another
        process has written and acknowledged meanwhile are not published again."""
        return len(self.store.audit_events(ids)) == len(ids)

    def _waits(self, row: Any, head: frozenset) -> bool:
        """Whether an event of a request that is written down (`journal.Claim`) still
        waits in the audit outbox. Asked by the writer before it sends: a record whose
        events have all left the outbox goes.

        The record names the outbox rows of its events, and an outbox id is never
        given twice. A record without them was written by a server that read no
        further than the oldest events of the outbox, so its events, while they wait,
        are among the first that a pass reads (`head`: their `_id`s)."""
        if row.where is not None:
            return bool(self.store.audit_events(row.where))
        return bool(head.intersection(row.ids))

    def flush(self) -> bool:
        """Send everything that is buffered now. True when nothing is left waiting."""
        return self.writer.flush()

    def _report_losses(self, now: float) -> int:
        """Write one `sysindex.drop` audit event per index that lost events.

        A report says what was lost when it was made, and has an id of its own. One
        that could not be written (the engine failed, or could not tell) is sent again
        as it is, and only its own counts are taken off when it is written: what was
        lost meanwhile is in the next report. Made anew with the newer counts under
        the same id, it was taken for a repeat of the one already stored, and the
        newer losses were marked as reported without being written anywhere."""
        written = 0
        for index in sorted(set(self._reporting) | set(self.writer.take_unreported())):
            entry = resolve_index(index)
            query_name = entry.query_name if entry else index
            # First the report that waits, then one for what was lost since.
            for _ in range(2):
                waiting = self._reporting.get(index)
                if waiting is None:
                    counts = self.writer.take_unreported().get(index)
                    if not counts:
                        break
                    number = self._reports.get(index, 0)
                    self._reports[index] = number + 1
                    key = "%s#%s#%d" % (self._nonce, index, number)
                    doc = shapes.finish(shapes.drop_report(query_name, counts, now, key), now)
                    waiting = self._reporting[index] = (doc, dict(counts))
                doc, counts = waiting
                if not self.writer.send(AUDIT, [doc]):
                    return written
                if self._reporting.get(index) is not waiting:
                    return written      # a stop has recorded it in the store meanwhile
                del self._reporting[index]
                self.writer.mark_reported(index, counts)
                written += 1
                if self.log is not None:
                    self.log("sysindex: %d events for %s were dropped and %d were refused "
                             "by the engine; recorded in _audit as sysindex.drop"
                             % (counts.get("dropped") or 0, query_name,
                                counts.get("rejected") or 0))
        return written

    def tick(self, now: Optional[float] = None) -> Dict[str, Any]:
        """One round: create missing indexes, write what a stopped server left,
        drain the audit outbox, flush the buffers, report losses. Never raises;
        problems are logged and show in `stats()`."""
        moment = self.now() if now is None else float(now)
        done = {"indexes_ready": False, "restored": 0, "drained": 0, "flushed": False,
                "loss_reports": 0}  # type: Dict[str, Any]
        steps = (
            ("indexes_ready", self.ensure_indexes),
            ("restored", self.drain_kept),
            ("drained", lambda: self.drain_outbox(moment)),
            ("flushed", self.flush),
            ("loss_reports", lambda: self._report_losses(moment)),
        )
        for name, step in steps:
            try:
                done[name] = step()
            except Exception as err:  # noqa: BLE001 - one bad step must not stop the rest
                self._problem("%s failed: %s: %s" % (name, type(err).__name__, err))
        return done

    def stats(self) -> Dict[str, Any]:
        """The writer's counters (`trailgrep.sysindex.writer.Writer.stats`), plus the audit
        outbox backlog and the indexes not created yet."""
        found = self.writer.stats()
        try:
            found["outbox_backlog"] = self.store.audit_backlog()
        except Exception:  # noqa: BLE001
            found["outbox_backlog"] = None
        found["missing_indexes"] = list(self._missing)
        found["last_problem"] = self._last_error
        return found

    # -- names -----------------------------------------------------------------------

    @staticmethod
    def resolve_index(name: Any) -> Optional[SystemIndex]:
        """`trailgrep.sysindex.resolve_index`: `_audit` to its engine index and permission."""
        return resolve_index(name)

    @staticmethod
    def event_shapes() -> List[Dict[str, Any]]:
        """One example event per built-in index."""
        return shapes.sample_events()

    # -- usage and cost --------------------------------------------------------------

    def usage_summary(self, start: Any = None, end: Any = None, by: Any = "day") -> Dict[str, Any]:
        """Usage between two days from the store's counters, grouped by `day`, `index`,
        `source_type` or `connection`. See `trailgrep.sysindex.usage.usage_summary`."""
        return rollups.usage_summary(self.store, start, end, by, now=self.now(),
                                     engine=self.engine)

    @staticmethod
    def estimate_cost(usage: Any, price_table: Any) -> Dict[str, Any]:
        """See `trailgrep.sysindex.usage.estimate_cost`."""
        return rollups.estimate_cost(usage, price_table)

    def price_table(self) -> Any:
        return rollups.configured_price_table(self.store, self.config)

    def _pricing(self, price_table: Any = None) -> Any:
        """`(table, basis, off)`: the price table in force, where it comes from, and
        whether amounts are turned off."""
        table = price_table if price_table is not None else self.price_table()
        basis = "price_table"
        if table is None:
            table, basis = rollups.LIST_PRICE_TABLE, "hosted_price"
        off = isinstance(table, Mapping) and bool(table.get("off"))
        return table, basis, off

    def projected_total(self, estimate: Mapping, scale: float,
                        price_table: Any = None) -> Optional[float]:
        """The amount of the whole month if every index keeps taking in data at the rate
        of `estimate` (a month-to-date estimate): its bytes times `scale`, priced again.
        Pricing again matters: the base fee of the month is counted once and is not
        scaled, and with a free allowance the amount does not grow in a straight line.
        None when amounts are off."""
        table, _, off = self._pricing(price_table)
        if off:
            return None
        rows = [{"index": line.get("index"), "profile": line.get("profile"),
                 "retention_days": line.get("retention_days"),
                 "retention_tier": line.get("retention_tier"),
                 "bytes_ingested": int(line.get("bytes_ingested", 0) * scale)}
                for line in estimate.get("lines") or ()]
        return rollups.estimate_cost(rows, table)["total"]

    def quote(self, gb_per_day: Any, profile: str = "lean", retention_days: Any = 30,
              hosted_index: bool = False) -> Dict[str, Any]:
        """What a steady ingest would cost under the deployment's own price table, else
        the list price. See `trailgrep.sysindex.usage.quote`."""
        table, basis, off = self._pricing(None)
        own = None if off or basis == "hosted_price" else table
        result = rollups.quote(gb_per_day, profile, retention_days, hosted_index, own)
        if off:
            result["note"] = NO_PRICE_TABLE + " The figures use the list price."
        return result

    def estimate(self, start: Any = None, end: Any = None,
                 price_table: Any = None) -> Dict[str, Any]:
        """The cost estimate for a range (default: this UTC month to date).

        The price table is `price_table`, else the deployment's own (`pricing` setting,
        `price_table` in the config), else the list price of the hosted service. `basis`
        says which: `price_table` or `hosted_price`. A deployment that wants no amounts
        saves `{"off": true}` as its `pricing` setting: the lines then carry GB only,
        `priced` is false and `basis` is `unpriced`.

        A range that spans calendar months is estimated month by month, so each month
        is charged the base fee of the table once and gets its free allowance once, and
        none of an allowance moves to another month. A month counts whole for the base
        fee, however few of its days are in the range: a month-to-date estimate shows
        the base fee of the whole month (`base_amount`, beside `usage_amount`).

        An index whose profile is not known is priced as the profile new indexes get;
        `notes` names such indexes and `note` repeats the sentence."""
        now = self.now()
        if start in (None, "") and end in (None, ""):
            first, last = rollups.month_to_date(now)
        else:
            first, last = rollups.day_range(start, end, now)
        table, basis, off = self._pricing(price_table)
        per_month = [rollups.usage_summary(self.store, low, high, "index", now=now,
                                           engine=self.engine)["items"]
                     for low, high in rollups.months_between(first, last)]
        result = rollups.estimate_months(per_month, {} if off else table)
        result["start"], result["end"] = first, last
        result["priced"] = not off
        result["basis"] = "unpriced" if off else basis
        result["free_gb_per_month"] = (
            0 if off else rollups.gb(rollups.free_allowance_bytes(table)))
        if off:
            result["note"] = NO_PRICE_TABLE
            result["notes"] = []        # nothing is priced, so no profile was assumed
            for line in result["lines"]:
                line["reason"] = NO_PRICE_TABLE
        elif basis == "hosted_price":
            result["note"] = rollups.LIST_PRICE_NOTE
        if result.get("notes"):
            # `note` is the one text a page shows under the amount; it must say when an
            # index was priced without knowing its profile.
            parts = [result["note"]] if result.get("note") else []
            result["note"] = " ".join(parts + list(result["notes"]))
        return result
