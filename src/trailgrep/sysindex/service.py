"""The `sysindex` service: owner of the `_audit`, `_usage` and `_detections` indexes.

    service = app.service("sysindex")
    service.write_audit({"action": "query.run", "actor": request.principal, ...})
    service.write_usage({"metric": "bytes_ingested", "amount": 52000, "index": "main"})
    service.write_detection(detection)
    service.tick(now)        # every 5 seconds: drain the audit outbox, flush, report losses

Other features never write to these indexes themselves (docs/spec/server.md section 5).
Nothing here waits for the engine without a limit: the writer's requests and the
creation of an index are waited for `REQUEST_SECONDS` at most (`trailgrep.sysindex.writer`),
the flush and the drain of the outbox of one round `FLUSH_SECONDS` each in all, and
`stop` gives its last round `STOP_SECONDS`.
The event shapes are in `trailgrep.sysindex.events`; buffering and retry in
`trailgrep.sysindex.writer`; roll-ups and the cost estimate in `trailgrep.sysindex.usage`.
"""

import os
import threading
import time
from typing import Any, Callable, Dict, List, Mapping, Optional

from trailgrep.store.usage import USAGE_METRICS

from . import events as shapes
from . import usage as rollups
from .journal import Journal
from .names import AUDIT, DETECTIONS, SYSTEM_INDEXES, USAGE, SystemIndex, resolve_index
from .writer import Writer, seconds_setting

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
NO_PRICE_TABLE = ("Amounts are turned off in the `pricing` setting, so the lines carry GB "
                  "only. Save a price table there, or remove the setting to see the list "
                  "price of the hosted service.")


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
        While a creation has not come back no second one is started."""
        def run(box: Dict[str, Any]) -> None:
            try:
                self.engine.create_index(name, retention_days=days, exist_ok=True)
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
        self.ensure_indexes()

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

        An event is stored once, also when the process stops or is killed between the
        engine's answer and the acknowledgement, and when a second process holds the
        same events: the writer writes each request down in the store before the
        engine publishes it (`trailgrep.sysindex.journal`), asks about what is written
        down before it sends, and the record goes with the acknowledgement.

        One call waits for the engine no longer than the writer's `flush_seconds` in
        all, however many batches the outbox holds; the rest is the next tick's."""
        moment = self.now() if now is None else float(now)
        until = time.monotonic() + self.writer.flush_seconds
        moved = 0
        for _ in range(OUTBOX_ROUNDS):
            if time.monotonic() >= until:
                break
            waiting = self.store.drain_audit(OUTBOX_BATCH)
            if not waiting:
                break
            docs = []
            for event in waiting:
                try:
                    docs.append(shapes.finish(shapes.audit_event(event, moment), moment))
                except ValueError as err:
                    self._problem("an audit outbox event could not be indexed and was "
                                  "skipped: %s" % (err,))
            ids = [event["id"] for event in waiting]
            if not self.writer.send(AUDIT, docs, waiting=lambda ids=ids: self._wait(ids),
                                    within=until - time.monotonic()):
                break
            with self.store.transaction():
                moved += self.store.ack_audit(ids)
                self.writer.settled(AUDIT, docs)
            if len(waiting) < OUTBOX_BATCH:
                break
        return moved

    def _wait(self, ids: List[int]) -> bool:
        """Whether every one of these outbox events still waits in the store. Asked by
        the writer in the transaction that writes a request down: events that another
        process has written and acknowledged meanwhile are not published again."""
        return len(self.store.audit_events(ids)) == len(ids)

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
        """One round: create missing indexes, drain the audit outbox, flush the buffers,
        report losses. Never raises; problems are logged and show in `stats()`."""
        moment = self.now() if now is None else float(now)
        done = {"indexes_ready": False, "drained": 0, "flushed": False,
                "loss_reports": 0}  # type: Dict[str, Any]
        steps = (
            ("indexes_ready", self.ensure_indexes),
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
