"""The running side: one connection's due work per tick, never overlapping itself.

    storage  read the notification queue, or list the prefix for new objects, and ingest
             them through `IngestRunner`
    pull     run the collector from its saved cursor, write the events to a buffer
             object, ingest it, and only then save the new cursor
    push     ingest the buffer objects the receivers wrote
    stream   read the stream into buffer objects, then ingest them

Everything is written to object storage before it is indexed, and every object goes
through the same ingest pipeline, so a pulled or pushed event is parsed, normalised,
metered and matched against detection rules exactly like one that arrived in a bucket.

Cursor safety for pull. The events of a poll and the cursor that follows them are
saved together as `pending` before anything is indexed, with the buffer objects they
go into and, for each object, the ids of its events (`runtime.event_id`). While
`pending` exists the vendor is not polled again; the same buffer objects are retried,
and the ingest file state remembers how many events of each the engine already
accepted. The cursor moves only when every pending object is indexed, so an engine
failure neither loses events nor reads them from the vendor twice.

The poll is saved before its buffer objects are written, with the keys they will have
(`Worker._buffer_poll`, `Worker._write_poll`). A run that stops in between leaves a
poll of which objects are not there, and that is asked for again like any poll that
lost an object. So there is never an object under the prefix of the connection that
nothing knows of: such an object would be one that "was not read yet" for a backfill,
which would index its events a second time.

A pending object that is not in the store any more, or that cannot be read to its end,
is asked for again: the cursor stays and the run fails, so the next one asks the vendor
from the same position. That answer holds the whole poll again, so what is indexed of
it is not taken a second time (`Worker._ask_again`, `Worker._taken_again`):

    an object indexed to its end    its events are left out of the answer; an object
                                    that went after that is not missed at all
    an object indexed in part       written again from the answer with the same events
                                    in the same order, and read on where it stopped
    an object nothing was sent of   its events are in the answer and are buffered and
                                    indexed like those of any poll

Stopping. A run that is under way when the service is asked to stop (the server stops,
or it lost the worker lease and another process runs the connections) ends at its next
page or batch, and the next run goes on from what is written down: `Live.stop`,
`ConnectionsService.run_stop`.

Times. Object timestamps come from the storage system, so "is this object new" is
decided against the real clock. Everything else uses the app's clock.
"""

from __future__ import annotations

import os
import threading
import time
from typing import Any, Dict, List, Optional

from trailgrep.ingest import (DONE, FAILED, PARTIAL, FileRecord, IngestRunner, PushBuffer,
                              RunAborted, Totals)
from trailgrep.ingest.push import MAX_BYTES, NotWritable, encode_event
from trailgrep.objstore import LocalStore

from . import cloudstorage, delay, quality, unlisted
from . import rejects as rejected
from .checks import scrub
from .drafts import ACCOUNT_SECRETS, duration_seconds, join_config
from .errors import ConnectionsError
from .ingestrules import build_rule, collect_prefix, compile_checked
from . import metering
from .metering import Batch, MeteredEngine, rfc3339
from .runtime import (Answer, BufferGone, ClaimedState, Kept, PrefixedStreamState,
                      RecordingBuffer, StoreAway, buffer_ids, buffer_payload, event_hook,
                      event_id, explain, not_among, pack_ids, unpack_ids, unwritable_text)

LIST_SECONDS = 60.0            # how often an S3 prefix without a queue is listed
LIST_GRACE_SECONDS = 900.0     # objects this much older than the last listing are settled
WARM_START_SECONDS = 86400.0   # a new S3 connection reads the newest file when it is this young
QUEUE_POLLS = 20               # receive calls per run while the queue keeps answering
QUEUE_DEPTH_SECONDS = 60.0     # how often the depth of a notification queue is asked for
QUEUE_DELAY_LOOKUPS = 5        # objects per queue poll whose last-modified time is looked up
PENDING_PER_RUN = 500          # buffer objects indexed per run
#: Runs in a row that look for a pushed or streamed buffer object that is not in the
#: store before it is given up as a file that failed. A disk that is not mounted lists
#: as empty and comes back, so one look is not enough; an object that stays away is
#: lost, and its sender has to send it again.
GONE_ATTEMPTS_VARIABLE = "TRAILGREP_CONNECTIONS_GONE_ATTEMPTS"
DEFAULT_GONE_ATTEMPTS = 3
GONE_ATTEMPTS_MOST = 1000
STREAM_STEPS = 20              # stream reads per run while they return events
MAX_BACKOFF_SECONDS = 900.0
FIRST_BACKOFF_SECONDS = 10.0
THROTTLE_SECONDS = 60.0
NEVER = 365 * 86400.0          # a buffer age that never passes: callers flush themselves
#: Polls for which a pull keeps what it remembers of a poll it had to ask for again
#: (`Worker._ask_again`). The first answer holds that poll whole unless the vendor cut
#: it short; what it left out comes with the next ones. A vendor that answers a
#: question in many small parts needs more of them.
REFETCH_POLLS_VARIABLE = "TRAILGREP_CONNECTIONS_REFETCH_POLLS"
DEFAULT_REFETCH_POLLS = 5
REFETCH_POLLS_MOST = 1000
#: Where a buffer object of a saved poll stands (`Worker._look`).
FINISHED, READY, LOST = "finished", "ready", "lost"
BUFFER_FIX = ("Check that the disk or bucket that holds Trailgrep's own files is mounted "
              "and that no lifecycle rule removes files under collect/.")
INTERRUPTED_FIX = ("Nothing is lost and nothing has to be done: the run that made the poll "
                   "stopped half way, and the next run asks the vendor for its events "
                   "again.")
BUFFER_AWAY_FIX = ("Check that the disk or bucket that holds Trailgrep's own files can be "
                   "read. Nothing is lost: Trailgrep keeps retrying and indexes the files "
                   "when it can read them.")
STORE_AWAY_FIX = ("Check that the bucket or folder of this connection can be read (a disk "
                  "that answers errors, a bucket that is throttled or away). Nothing is "
                  "lost: Trailgrep keeps retrying and indexes the files when it can read "
                  "them.")


def _whole_number(variable: str, default: int, most: int) -> int:
    """An environment variable that is a whole number from 1 to `most`: the default
    when it is not set or is no such number, `most` when it is more than that."""
    text = os.environ.get(variable, "").strip()
    try:
        found = int(text) if text else default
    except ValueError:
        found = default
    if found < 1:
        found = default
    return min(found, most)


def _gone_attempts() -> int:
    """`TRAILGREP_CONNECTIONS_GONE_ATTEMPTS`, read once when the program starts: a
    whole number from 1 to `GONE_ATTEMPTS_MOST`; the default when it is not set or is
    no such number."""
    return _whole_number(GONE_ATTEMPTS_VARIABLE, DEFAULT_GONE_ATTEMPTS, GONE_ATTEMPTS_MOST)


def _refetch_polls() -> int:
    """`TRAILGREP_CONNECTIONS_REFETCH_POLLS`, read once when the program starts: a
    whole number from 1 to `REFETCH_POLLS_MOST`; the default when it is not set or is
    no such number."""
    return _whole_number(REFETCH_POLLS_VARIABLE, DEFAULT_REFETCH_POLLS, REFETCH_POLLS_MOST)


GONE_ATTEMPTS: int = _gone_attempts()
REFETCH_POLLS: int = _refetch_polls()


class Live(object):
    """What one connection needs while it runs. Built once, kept until a setting
    changes. `lock` is held for the length of a run, which is what stops a slow run
    from overlapping with the next tick."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        # Set by `Worker.forget` while a run holds the lock: the run drops it at its end.
        self.stale = False
        # While a run goes on: set when the service is asked to stop. The run looks at
        # it between its pages and batches and ends there (`ConnectionsService.run_stop`).
        self.stop = threading.Event()
        self.signature: Any = None
        self.plan: Any = None
        self.store: Any = None
        self.runner: Any = None
        self.files: Any = None
        self.queue: Any = None
        self.collector: Any = None
        self.stream: Any = None
        self.buffer: Any = None
        self.settings: Dict[str, Any] = {}
        self.interval = 0.0
        self.arrived = False
        self.method = ""
        # While a run measures delays: the objects that settled, with the time.
        self.finished: Optional[List[Any]] = None
        # While a run goes on: where the records it refuses are collected.
        self.rejects: Any = None
        # While a run goes on: what it counted about the data itself (`quality.note`).
        self.quality: Optional[Dict[str, Any]] = None
        # While a run goes on: the files it could not read because the store failed.
        self.away: Optional[List[Any]] = None
        # How many of them `_count` has still to leave out of the files that failed.
        self.spared = 0
        # While a push connection runs: the objects on its list whose files have not
        # got their final names (`unlisted.finishing`).
        self.finishing: Optional[List[str]] = None


class _Named(object):
    """A buffer object by its key and by what the store called it."""

    def __init__(self, key: str, etag: str) -> None:
        self.key, self.etag = key, etag


def object_info(store: Any, key: str) -> Any:
    """The listing entry of one key, or None when the object is gone."""
    for info in store.list(key):
        if info.key == key:
            return info
    return None


def _still_growing(live: Live, key: str, at: float) -> bool:
    """True for an object the live reader leaves for later: an hourly blob of an Azure
    container whose hour is not over (see `cloudstorage.readable_from`)."""
    ready = cloudstorage.readable_from(live.settings, key)
    return ready is not None and at < ready


def _folder_must_exist(live: Live) -> None:
    """Fail the run of a local storage account whose folder is not there any more.

    A folder that is missing lists as empty, so without this a connection whose disk
    was unmounted or whose folder was renamed would look like a source that has nothing
    to send, and its health would never say why."""
    if live.settings.get("type") != "local" or not isinstance(live.store, LocalStore):
        return
    if not os.path.isdir(live.store.root):
        raise ConnectionsError(
            "There is no folder at %s on the Trailgrep server any more, so no file of "
            "this connection can be read. Put the folder back (a disk that is not "
            "mounted is the usual cause), or give the connection the folder that holds "
            "the log files." % (live.settings.get("path") or live.store.root,))


class Worker(object):
    """Runs connections for the service."""

    def __init__(self, svc: Any):
        self.svc = svc
        self._lives: Dict[str, Live] = {}
        self._buffers: Dict[str, RecordingBuffer] = {}
        self._guard = threading.Lock()
        #: Connection id to when this process last looked through the folder of a push
        #: connection to its end (`unlisted.look`).
        self.looked: Dict[str, float] = {}
        #: True once this process saw that no restore waits for the buffer files.
        self.restore_over = False

    # -- per-connection objects ----------------------------------------------------------

    def live(self, connection_id: str) -> Live:
        with self._guard:
            return self._lives.setdefault(connection_id, Live())

    def buffer(self, connection_id: str, collect_rule_id: str,
               source_type: str) -> RecordingBuffer:
        """The buffer a push receiver or a stream writes through. Every object it
        writes is remembered as pending before the caller is told it was stored."""
        with self._guard:
            found = self._buffers.get(connection_id)
            if found is None:
                inner = PushBuffer(self.svc.clients.system_store(),
                                   collect_prefix(collect_rule_id), source_type,
                                   max_bytes=MAX_BYTES, max_age=NEVER, clock=self.svc.now)
                found = self._buffers[connection_id] = RecordingBuffer(
                    inner, lambda key: self.svc.state.add_pending(connection_id, [key]))
            return found

    def forget(self, connection_id: str) -> None:
        """Drop what is cached for a connection (it was changed, paused or deleted).

        A run that is under way keeps what it works with, and above all its lock: the
        next tick must still find the connection taken. It drops it when it ends
        (`_done`), and the run after that builds everything again."""
        with self._guard:
            self._buffers.pop(connection_id, None)
            live = self._lives.get(connection_id)
            if live is None:
                return
            if not live.lock.acquire(False):
                live.stale = True
                return
            del self._lives[connection_id]
        try:
            self._close(live)
        finally:
            live.lock.release()

    def _done(self, connection_id: str, live: Live) -> None:
        """The end of a run: give the connection free, and first drop what `forget` had
        to leave to the run. Under the guard, so that a `forget` either finds the run
        still there or finds the connection free. A connection that was deleted
        during the run has its state removed again, with what the run wrote since."""
        with self._guard:
            if not live.stale:
                live.lock.release()
                return
        try:
            self._close(live)
        finally:
            with self._guard:
                live.stale = False
                if self._lives.get(connection_id) is live:
                    del self._lives[connection_id]
                live.lock.release()
        self.svc.drop_gone(connection_id)

    def close(self) -> None:
        for connection_id in list(self._lives):
            self.forget(connection_id)

    @staticmethod
    def _close(live: Live) -> None:
        for part in (live.stream, live.queue):
            closer = getattr(part, "close", None)
            if closer is not None:
                try:
                    closer()
                except Exception:  # noqa: BLE001 - closing must not stop a rebuild
                    pass
        live.stream = live.queue = live.collector = live.runner = None
        live.signature = None

    def _build(self, record: Any, live: Live) -> None:
        svc, store, body = self.svc, self.svc.store, record.body
        rule = store.get("index_rules", body.get("index_rule_id") or "")
        collect = store.find("collect_rules", body.get("collect_rule_id") or "")
        account = store.find("storage_accounts", body.get("storage_account_id") or "")
        detect = svc.app.services.get("detect")
        signature = (record.version, rule.version, collect.version if collect else 0,
                     account.version if account else 0, id(detect))
        if live.signature == signature:
            return
        self._close(live)
        method, source_type = body["method"], body["source_type"]
        live.method = method
        live.plan = compile_checked(build_rule(rule.id, rule.body))
        live.files = ClaimedState(svc.file_state, svc.claims, record.id)
        live.buffer = None
        engine = MeteredEngine(
            svc.app.engine, lambda batch: self.on_batch(record.id, source_type, batch, live),
            clock=svc.now,
            published=delay.published_reader(source_type) if method == "pull" else None,
            on_failure=lambda err, index, batch: self.not_counted(record.id, err, index, batch),
            intend=lambda key, entry: metering.write_down(
                svc.store, svc.state, record.id, key,
                dict(entry, connection_id=record.id, source_type=source_type), svc.now()))
        if method == "s3":
            live.settings = store.reveal("storage_accounts", account.id).body if account else {}
            live.store = svc.clients.object_store(live.settings)
            local = live.settings.get("type") == "local"
            interval = (body.get("config") or {}).get("interval")
            live.interval = float(duration_seconds(interval, "interval")) if interval \
                else (0.0 if local else LIST_SECONDS)
            if live.settings.get("queue_url") and not local:
                from trailgrep.aws.sqs import S3EventSource
                live.queue = S3EventSource(svc.clients.queue(live.settings), wait_seconds=0,
                                           clock=svc.now)
        else:
            live.store = svc.clients.system_store()
            saved = store.reveal("collect_rules", collect.id).body if collect else {}
            live.settings = join_config(saved.get("config") or {})
            live.interval = float(duration_seconds(saved.get("interval") or "1m", "interval"))
            if method == "pull":
                live.collector = svc.clients.collector(source_type, dict(live.settings))
                svc.stop_between_requests(live, live.collector)
            elif method == "stream":
                from trailgrep.streams.runner import StreamRunner
                with self._guard:
                    # The reader before this one may have left events in its buffer
                    # that it could not write. It did not commit them, so this reader
                    # reads them again, and must not find them in the buffer as well.
                    self._buffers.pop(record.id, None)
                live.buffer = self.buffer(record.id, collect.id, source_type)
                source = svc.clients.stream_source(
                    dict(live.settings), PrefixedStreamState(svc.stream_state, record.id + "/"))
                live.stream = StreamRunner(source, live.buffer, sleep=lambda seconds: None,
                                           store=live.store)
        # A read that failed because of the store is none of a file's attempts: a store
        # that was away for a few runs must not leave a file behind that nobody reads
        # any more. Such a run fails (`_store_answered`), which is what makes the
        # connection wait longer between two tries.
        live.runner = IngestRunner(live.store, engine, [live.plan], live.files,
                                   on_event=svc.stop_between_events(
                                       live, event_hook(detect, live.plan)),
                                   max_rejects=rejected.PER_OBJECT,
                                   retry_store_failures=True)
        live.runner.on_object = lambda result: self._object(live, result)
        live.signature = signature

    @staticmethod
    def _not_there(live: Live, result: Any) -> bool:
        """True for a read that failed because the object is not in the store any more
        (it was removed after it was listed or announced), which the store says when
        it is asked. That is not a store that failed: asking again gives the same. So
        it is counted as one of the attempts of the object, as it always was, and a
        notification for such an object is not delivered for ever."""
        try:
            if object_info(live.store, result.key) is not None:
                return False
        except Exception:  # noqa: BLE001 - the store cannot be asked: it is the store
            return False
        files, rule_id = live.files.inner, live.plan.rule.id
        seen = files.get(rule_id, result.key, result.etag)
        if seen is not None and seen.status == FAILED:
            seen.attempts += 1
            files.put(seen)
            result.attempts = seen.attempts
        return True

    @staticmethod
    def _object(live: Live, result: Any) -> None:
        """Told each object's outcome by the ingest runner, right after it was
        recorded: note it for the delay measurement, count what is wrong with its
        events, and keep what it refused."""
        if result.status == FAILED and getattr(result, "store_failed", False) \
                and not Worker._not_there(live, result) and live.away is not None:
            live.away.append(result)
            live.spared += 1
        if live.finished is not None:
            live.finished.append((result, time.time()))
        if live.quality is not None:
            quality.note(live.quality, result, live.runner.max_attempts)
        if result.rejects or result.more_rejects or result.status == FAILED:
            if live.rejects is not None:
                live.rejects.result(result, live.runner.max_attempts)
            else:
                result.rejects, result.more_rejects = [], {}

    # -- metering ------------------------------------------------------------------------

    def not_counted(self, connection_id: Optional[str], err: BaseException, index: str,
                    batch: Optional[Batch]) -> None:
        """Told by the meter that it failed for a request the engine accepted
        (`MeteredEngine`). The events are indexed and are not sent again. What was not
        counted is logged, so that the figures of the connection can be made up. A
        part that is written down under a name is counted later, by the pass over
        what has waited (`metering.settle_waiting`), and the log says so."""
        what = "%d events of %d bytes" % (batch.events, batch.bytes) if batch is not None \
            else "the events of a request"
        if batch is not None and batch.void:
            # Nothing was stored and nothing is to count: only the name is still
            # written down, and the pass over what has waited takes it out.
            self.svc.app.log("connections: a part of a request into %s for %s that was "
                             "not stored is still written down as waiting, and is taken "
                             "out later: %s: %s" % (index, connection_id,
                                                    type(err).__name__, err))
            return
        if batch is not None and batch.key is not None:
            self.svc.app.log("connections: %s were indexed in %s for %s and are counted "
                             "later: %s: %s" % (what, index, connection_id,
                                                type(err).__name__, err))
            return
        self.svc.app.log("connections: %s were indexed in %s for %s and not counted: %s: %s"
                         % (what, index, connection_id, type(err).__name__, err))

    def settle(self, key: str, entry: Dict[str, Any], stored: bool) -> None:
        """Told by the pass over what has waited what became of a part nobody
        counted (`metering.settle_waiting`): count it as it was written down, for the
        connection it was written down for when that one is still there."""
        connection_id = entry.get("connection_id")
        if connection_id and self.svc.store.find("connections", connection_id) is None:
            connection_id = None
        self.on_batch(connection_id, str(entry.get("source_type") or ""),
                      metering.batch_of(key, entry, stored), None, False)

    def on_batch(self, connection_id: Optional[str], source_type: str, batch: Batch,
                 live: Optional[Live], sweep: bool = True) -> bool:
        """Count what the engine has of one request, or of one named part of it.
        `live` is None for a backfill, whose events are billed but say nothing about
        when the source sends. Returns whether the usage record counted it now.

        A batch with a name (`Batch.key`) is counted where the name is still written
        down, and the name goes with the count (`metering.Owed.take`,
        `metering.taken`): in the state of the connection first and in the usage
        record last, each as one change. So it is counted once in each, whoever else
        reports it, and a process that is gone in between leaves the name where the
        count is still to come. A batch that says that the part is not stored
        (`Batch.void`) takes the name out and counts nothing.

        sweep: also ask the engine about what has waited long, when that is due."""
        svc = self.svc
        now = svc.now()
        named = batch.key is not None
        mine = [False]     # whether the state of the connection counts the batch now

        def usage() -> bool:
            def record(_entry: Any = None) -> None:
                if not batch.events or batch.void:
                    return
                dimensions = {"index": batch.index, "source_type": source_type}
                if connection_id:
                    dimensions["connection_id"] = connection_id
                svc.app.record_usage("bytes_ingested", batch.bytes, **dimensions)
                svc.app.record_usage("events_ingested", batch.events, **dimensions)
            try:
                if not named or metering.USAGE in batch.loose:
                    record()
                    return not batch.void
                return metering.owed(svc.store).take(batch.key, record) is not None \
                    and not batch.void
            except Exception as err:  # noqa: BLE001 - the events are indexed; never resend
                svc.app.log("connections: usage of %d bytes for %s was not recorded%s: %s: %s"
                            % (batch.bytes, connection_id,
                               " and is recorded later" if named else "",
                               type(err).__name__, err))
                return False

        def change(state: Dict[str, Any]) -> None:
            if not metering.taken(state, batch) or batch.void:
                return
            mine[0] = True
            svc.state.add_hour(connection_id, now,
                               lags=batch.lags if live is not None else (),
                               events=batch.events, bytes=batch.bytes)
            state["events_total"] = int(state.get("events_total") or 0) + batch.events
            state["bytes_total"] = int(state.get("bytes_total") or 0) + batch.bytes
            if batch.rejected:
                state["rejected_total"] = int(state.get("rejected_total") or 0) + batch.rejected
            if live is not None and batch.events:
                state.setdefault("first_arrival_at", now)
                state["last_arrival_at"] = now
                if batch.newest is not None:
                    state["last_event_time"] = max(batch.newest,
                                                   state.get("last_event_time") or 0)

        state: Dict[str, Any] = {}
        if named:
            if connection_id:
                state = svc.state.mutate(connection_id, change)
            counted = usage()
        else:
            counted = usage()
            if connection_id:
                state = svc.state.mutate(connection_id, change)
        if connection_id and mine[0]:
            if batch.rejected:
                rejected.engine_refused(svc, connection_id, batch.index, batch.rejected, now)
            if live is not None and batch.events:
                live.arrived = True
                if live.method == "pull" and batch.times:
                    # A polled event is late by what is left of its age after the
                    # vendor's own delay. What the first poll looked back for was
                    # already there.
                    samples, basis, looked_at = delay.pull_samples(
                        batch.times, now, source_type, state.get("created_at"))
                    svc.state.add_delay(connection_id, now, samples,
                                        batch.events * len(samples) // max(1, looked_at), basis)
        if sweep:
            self.settle_due(now)
        return counted

    def settle_due(self, now: Optional[float] = None) -> int:
        """The pass over what has waited to be counted, when one is due
        (`metering.settle_waiting`): the parts a process that is gone did not live to
        count, and the parts whose count failed. Called where a request is counted and
        at every tick of the service, so that a server that ingests nothing counts
        them as well. Returns how many parts were counted or taken out. Never raises."""
        svc = self.svc
        try:
            return metering.settle_waiting(metering.owed(svc.store), svc.app.engine,
                                           svc.now() if now is None else float(now),
                                           self.settle)
        except Exception as err:  # noqa: BLE001 - the next pass tries again
            svc.app.log("connections: what waits to be counted could not all be looked "
                        "at, and is looked at again later: %s: %s"
                        % (type(err).__name__, err))
            return 0

    def _timed(self, connection_id: str, live: Live, watch: Any, available: Any,
               basis: str) -> Totals:
        """Run `watch()` and note, for every object it read to its end, how long after
        the object became available its events were indexed.

        available: called with a key after the run; the wall-clock time the object
        became available, or None for one that must not be measured (it was there
        before the connection, or its time is not known).
        """
        finished: List[Any] = []
        live.finished = finished   # filled by `_object`
        try:
            return watch()
        finally:
            live.finished = None
            samples: List[float] = []
            events = 0
            for result, indexed_at in finished:
                if result.status != DONE or not result.new_events:
                    continue
                try:
                    since = available(result.key)
                except Exception:  # noqa: BLE001 - a measurement must not fail a run
                    since = None
                if since is not None:
                    samples.append(indexed_at - since)
                    events += result.new_events
            if samples:
                self.svc.state.add_delay(connection_id, self.svc.now(), samples, events,
                                         basis)

    def _count(self, connection_id: str, totals: Totals, now: float) -> None:
        if totals.bad_records or totals.objects:
            self.svc.state.add_hour(connection_id, now, bad_records=totals.bad_records,
                                    files=totals.objects)
        # A file that the store did not hand out is not a file that failed: none of
        # its attempts is used up, and the run says what happened (`_store_answered`).
        live = self.live(connection_id)
        failed, live.spared = totals.failed - live.spared, 0
        if failed > 0:
            self.svc.state.mutate(connection_id, lambda state: state.update(
                failed_objects=int(state.get("failed_objects") or 0) + failed))

    # -- one run -------------------------------------------------------------------------

    def run(self, record: Any, now: Optional[float] = None,
            stop: Optional[threading.Event] = None) -> bool:
        """Do one connection's due work. Returns False when nothing was attempted: the
        previous run is still going, or the connection is backing off.

        stop: set when the run is to end at its next page or batch (`Live.stop`);
        the one of the service when none is given. A run that was told so records
        neither that it went well nor that it failed."""
        with self._guard:   # with `forget`: never a run on what is being dropped
            live = self._lives.setdefault(record.id, Live())
            if not live.lock.acquire(False):
                return False
        try:
            live.stop = stop if stop is not None else self.svc.run_stop()
            now = self.svc.now() if now is None else float(now)
            state = self.svc.state.get(record.id)
            if (state.get("next_run_at") or 0) > now:
                return False
            live.arrived = False
            live.quality = quality.new()
            live.away = []
            live.spared = 0
            stage = [""]
            try:
                self._build(record, live)
                live.rejects = rejected.Keeper(
                    self.svc, record.id, record.body, live.plan.text_mask,
                    [live.settings.get(name) for name in ACCOUNT_SECRETS + ("external_id",)]
                    if live.method == "s3" else ())
                getattr(self, "_run_" + record.body["method"])(record, live, state, now, stage)
                self._store_answered(live)
            except Exception as err:  # noqa: BLE001 - recorded, shown in health, retried
                if not live.stop.is_set():
                    self._failed(record, live, err, now, stage[0])
            else:
                if not live.stop.is_set():
                    self.svc.state.update(record.id, last_run_at=now, consecutive_errors=None,
                                          auth_failures=None, last_error=None,
                                          throttled_until=None, next_run_at=None,
                                          gone_buffers=None)
            finally:
                keeper, live.rejects = live.rejects, None
                if keeper is not None:
                    keeper.flush()
                if live.files is not None:
                    live.files.release_all()
                if live.arrived:
                    self.svc.state.add_hour(record.id, self.svc.now(), arrivals=1)
                counted, live.quality = live.quality, None
                try:
                    quality.save(self.svc, record.id, counted, self.svc.now())
                except Exception as err:  # noqa: BLE001 - the events are indexed
                    self.svc.app.log("connections: the data checks of %s were not "
                                     "recorded: %s: %s" % (record.id, type(err).__name__, err))
            return True
        finally:
            self._done(record.id, live)

    @staticmethod
    def _store_answered(live: Live) -> None:
        """Fail a run in which a file could not be read because of the store, after
        everything else of the run was done. Nothing of such a file is given up: the
        read was none of its attempts, it is still on the list of what waits (the
        cursor of a pull stays, a notification is not acknowledged, the listing shows
        it again), and it is read again by the next runs. Those come later and later
        while the store hands nothing out; a run that did index other files is
        followed by the next one at the usual time (`_failed`)."""
        away, live.away = live.away, None
        if not away:
            return
        first = away[0]
        own = live.method != "s3"
        # What the store said, without the name of the file, which comes before it.
        why = scrub(str(first.error or "").split(first.key, 1)[-1].lstrip(": "),
                    () if own else [live.settings.get(name)
                                    for name in ACCOUNT_SECRETS + ("external_id",)])
        raise StoreAway(
            "%d file(s) could not be read because %s did not answer: %s%s%s. Nothing of "
            "them is given up: they are read again by the next runs."
            % (len(away), "Trailgrep's own store" if own else "the store of this connection",
               first.key, " (%s)" % (why,) if why else "",
               " and %d more" % (len(away) - 1,) if len(away) > 1 else ""),
            BUFFER_AWAY_FIX if own else STORE_AWAY_FIX)

    def _failed(self, record: Any, live: Live, err: BaseException, now: float,
                stage: str) -> None:
        body = record.body
        prefix = live.plan.rule.prefix if live.plan is not None else ""
        why = explain(err, body.get("method") or "", body.get("source_type") or "",
                      live.settings, prefix, stage)
        throttled = why["kind"] == "throttled"

        def change(state: Dict[str, Any]) -> None:
            if throttled:
                wait = float(why["retry_after"] or THROTTLE_SECONDS)
                state["throttled_until"] = now + wait
                state["next_run_at"] = now + wait
            else:
                streak = int(state.get("consecutive_errors") or 0) + 1
                state["consecutive_errors"] = streak
                if why["kind"] == "auth":
                    state["auth_failures"] = int(state.get("auth_failures") or 0) + 1
                # A stream of which one partition or shard failed while the others
                # were read (`partial`) is not made to wait longer and longer for it.
                state["next_run_at"] = now + min(
                    MAX_BACKOFF_SECONDS, FIRST_BACKOFF_SECONDS * 2 ** (
                        0 if getattr(err, "partial", False) else min(streak - 1, 10)))
                if isinstance(err, StoreAway) and live.arrived:
                    # The store handed other files out in this run, so it is not away:
                    # the files that do come must not wait for one that does not.
                    state.pop("next_run_at", None)
            state["last_error"] = {"at": rfc3339(now), "kind": why["kind"],
                                   "message": why["message"], "fix": why["fix"]}
        self.svc.state.mutate(record.id, change)
        self.svc.state.add_hour(record.id, now, **({"throttled": 1} if throttled
                                                   else {"api_errors": 1}))
        self.svc.app.log("connections: %s (%s): %s" % (body.get("name"), record.id,
                                                       why["message"]))

    # -- storage -------------------------------------------------------------------------

    def _warm_start(self, record: Any, live: Live, state: Dict[str, Any],
                    now: float) -> None:
        """Once, on the first run of a new S3 connection: read the newest file that was
        already under the prefix, when it was written in the last 24 hours. That is
        what shows the first events within a minute instead of with the vendor's next
        delivery. Everything older waits for a backfill. Retried until it succeeds."""
        if state.get("warm_started"):
            return
        plan = live.plan
        floor = state.get("live_since") or 0
        started = time.time()
        cutoff = started - WARM_START_SECONDS
        newest: Any = None
        for info in live.store.list(plan.rule.prefix):
            if live.stop.is_set():
                return  # told to stop: the next run looks for the newest file again
            when = info.last_modified.timestamp()
            if cutoff <= when < floor and plan.matches(info.key) and (
                    newest is None or when > newest.last_modified.timestamp()) and (
                    not _still_growing(live, info.key, started)):
                newest = info
        if newest is not None:
            self._count(record.id, live.runner.watch([newest]), now)
            if live.away:
                return  # the store did not hand it out: the next run tries it again
        self.svc.state.update(record.id, warm_started=True,
                              warm_start_key=newest.key if newest is not None else None)

    def _run_s3(self, record: Any, live: Live, state: Dict[str, Any], now: float,
                stage: List[str]) -> None:
        _folder_must_exist(live)
        self._warm_start(record, live, state, now)
        if live.stop.is_set():
            return  # told to stop: the queue and the listing are left as they are
        since = state.get("live_since") or 0
        if live.queue is not None:
            self._queue_depth(record.id, live, state, now)
            for _ in range(QUEUE_POLLS):
                if live.stop.is_set():
                    break  # told to stop: what the queue still holds waits in it
                stage[0] = "queue"
                events = live.queue.poll()
                if not events:
                    break
                stage[0] = ""
                done = set()

                def ack(event: Any, _done: set = done) -> None:
                    _done.add(id(event))
                    live.queue.ack(event)
                looked_up = [0]

                def modified(key: str, _looked_up: List[int] = looked_up) -> Optional[float]:
                    # The notification does not say when the object was written, so a
                    # few objects per poll are looked up.
                    if _looked_up[0] >= QUEUE_DELAY_LOOKUPS:
                        return None
                    _looked_up[0] += 1
                    info = object_info(live.store, key)
                    when = info.last_modified.timestamp() if info is not None else None
                    return when if when is not None and when >= since else None
                try:
                    self._count(record.id, self._timed(
                        record.id, live, lambda: live.runner.watch(events, ack=ack),
                        modified, delay.OBJECT_MODIFIED), now)
                except RunAborted:
                    for event in events:  # deliver the rest again soon, not in 5 minutes
                        if id(event) not in done:
                            live.queue.fail(event)
                    raise
                finally:
                    live.queue.flush()
            return
        if (state.get("next_list_at") or 0) > now:
            return
        floor = max(state.get("live_since") or 0, state.get("list_floor") or 0)
        started = time.time()
        plan = live.plan

        written: Dict[str, float] = {}
        growing: List[float] = []
        skipped: List[str] = []        # the newest new object the key pattern left out

        def new_objects() -> Any:
            for info in live.store.list(plan.rule.prefix):
                if live.stop.is_set():
                    return  # told to stop: the listing ends here (see below)
                if info.last_modified.timestamp() < floor:
                    continue
                if not plan.matches(info.key):
                    skipped[:] = [info.key]
                    continue
                if _still_growing(live, info.key, started):
                    # Read once, when its hour is over. Until then the listing
                    # must keep seeing it, so the floor stays at or below it.
                    growing.append(info.last_modified.timestamp())
                    continue
                written[info.key] = info.last_modified.timestamp()
                yield info
        totals = self._timed(record.id, live, lambda: live.runner.watch(new_objects()),
                             written.get, delay.OBJECT_MODIFIED)
        self._count(record.id, totals, now)
        if live.stop.is_set():
            # The listing may not have been walked to its end. The floor stays, and
            # the next run lists from it at once: it passes over the files that are
            # written down as read and goes on with the rest.
            return
        changes: Dict[str, Any] = {"next_list_at": now + live.interval}
        if not totals.failed:
            changes["list_floor"] = min([started - LIST_GRACE_SECONDS] + growing)
        if skipped and not state.get("last_arrival_at"):
            # For the health of a connection that still waits for its first file: new
            # files do arrive under the prefix, and their names are why none is read.
            changes["skipped_file"] = {"key": skipped[0], "at": rfc3339(now)}
        self.svc.state.update(record.id, **changes)

    def _queue_depth(self, connection_id: str, live: Live, state: Dict[str, Any],
                     now: float) -> None:
        """Once a minute, note how many notifications are waiting, for the health page.
        A role that may not ask is not an error: the depth is then simply unknown."""
        if (state.get("queue_depth_at") or 0) + QUEUE_DEPTH_SECONDS > now:
            return
        try:
            depth = self.svc.clients.queue_depth(live.settings)
        except Exception:  # noqa: BLE001
            depth = None
        self.svc.state.update(connection_id, queue_depth=depth, queue_depth_at=now)

    # -- collect buffers -----------------------------------------------------------------

    def _settled(self, live: Live, info: Any) -> bool:
        found = live.files.inner.get(live.plan.rule.id, info.key, info.etag)
        return found is not None and (found.status == DONE or (
            found.status == FAILED and found.attempts >= live.runner.max_attempts))

    def _index(self, connection_id: str, live: Live, infos: List[Any],
               now: float) -> List[str]:
        """Index buffer objects that are in the store. Returns the keys that need no
        more work, also when the engine stopped the run half way (the exception still
        propagates)."""
        settled: List[str] = []
        # A buffer object is written when a push request or a stream read arrives, so
        # its time is the receive time. A poll's buffer is measured per event instead.
        received = {} if live.method == "pull" else {
            info.key: info.last_modified.timestamp() for info in infos}
        try:
            self._count(connection_id, self._timed(
                connection_id, live, lambda: live.runner.watch(infos), received.get,
                delay.RECEIVED), now)
        finally:
            settled.extend(info.key for info in infos if self._settled(live, info))
            self.svc.state.remove_pending(connection_id, settled)
        return settled

    def _ingest(self, connection_id: str, live: Live, keys: List[str], now: float) -> List[str]:
        """Index the buffer objects of a push or a stream. Returns the keys that need
        no more work, also when the engine stopped the run half way (the exception
        still propagates).

        A key whose object is not in the store is not one of them, unless the object
        was indexed to its end before it went (`_over`): what the store called each
        object is written down when it is first looked at, and the file state says by
        that name, or by the key alone, whether the object is done. Such an object is
        not missed. Of any other object that is gone nothing certain was indexed: the
        objects that are there are indexed first, then the run fails with `BufferGone`
        (see `_gone`)."""
        looked: List[Any] = []
        for key in keys:
            if live.stop.is_set():
                # Told to stop: the keys that were not looked for wait as they are.
                # They must not pass for objects that are gone.
                keys = keys[:len(looked)]
                break
            looked.append(object_info(live.store, key))
        infos = [info for info in looked if info]
        there = set(info.key for info in infos)
        state = self.svc.state
        noted = state.pending_etags(connection_id, keys=keys)
        for info in infos:
            was = noted.get(info.key)
            if was == info.etag:
                continue
            # Put back since it was looked at; or looked at for the first time, and
            # then what an earlier version, or a backfill, sent of it is found by its
            # key. What was sent is not sent again.
            sent = self._sent(live, info.key, was) if was else self._earlier(live, info.key)
            if sent is not None:
                self._carry(live, info.key, sent.etag, info.etag, sent.events)
        state.note_pending(connection_id, {info.key: info.etag for info in infos
                                            if noted.get(info.key) != info.etag})
        gone = [key for key in keys if key not in there]
        done = [key for key in gone if self._over(live, key, noted.get(key))]
        if done:
            # Indexed, and then lost before it was taken off the list: a run that
            # stopped between the two, or a list that could not be written to.
            state.remove_pending(connection_id, done)
            gone = [key for key in gone if key not in done]
        if gone and live.method == "push":
            # On the list, and its file has not got its final name: the request that
            # writes it is not answered yet, or never was. It is not missing.
            gone = unlisted.finishing(self, connection_id, live, gone, now)
        settled = self._index(connection_id, live, infos, now) + done
        if gone:
            self._gone(connection_id, live, gone)
        return settled

    def _over(self, live: Live, key: str, etag: Optional[str]) -> bool:
        """True for a pushed or streamed buffer object that is not in the store and
        needs no more work. It was indexed to its end, or given up, as the object the
        list names (`etag`, what the store called it when it was looked at); or it was
        indexed to its end under any other name the store had for it: by a version
        that did not write that name down, by a backfill before this connection looked
        at it, or before the object was put back (`_earlier`)."""
        if etag and self._settled(live, _Named(key, etag)):
            return True
        earlier = self._earlier(live, key)
        return earlier is not None and earlier.status == DONE

    def _gone(self, connection_id: str, live: Live, gone: List[str]) -> None:
        """Fail the run for pushed or streamed buffer objects that are remembered and
        are not in the store. Their events were not indexed, so they are not taken for
        work that is done.

        Such an object stays on the list, because a disk that is not mounted lists as
        empty and comes back. After `GONE_ATTEMPTS` runs in a row it is given up like
        any file that failed that often, and counted as a failed file. The buffer of a
        poll never comes here: its events are asked for again (`_poll_indexed`)."""
        names = gone[0] if len(gone) == 1 else "%s and %d more" % (gone[0], len(gone) - 1)
        given_up: List[str] = []

        def change(state: Dict[str, Any]) -> None:
            before = state.get("gone_buffers") or {}
            looks = {key: int(before.get(key) or 0) + 1 for key in gone}
            given_up[:] = [key for key in gone if looks[key] >= GONE_ATTEMPTS]
            left = {key: count for key, count in looks.items() if count < GONE_ATTEMPTS}
            if left:
                state["gone_buffers"] = left
            else:
                state.pop("gone_buffers", None)
            if given_up:
                state["failed_objects"] = int(state.get("failed_objects") or 0) + len(given_up)
        self.svc.state.mutate(connection_id, change)
        if not given_up:
            raise BufferGone(
                "%d buffer file(s) are not in Trailgrep's store (%s), so their events are "
                "not indexed. Trailgrep looks for a file on %d runs before it gives it up."
                % (len(gone), names, GONE_ATTEMPTS), BUFFER_FIX)
        self.svc.state.remove_pending(connection_id, given_up)
        if live.quality is not None:
            live.quality["failed_objects"] += len(given_up)
            live.quality["examples"]["failed_objects"] = {"file": given_up[0]}
        raise BufferGone(
            "%d buffer file(s) were not in Trailgrep's store on %d runs in a row and were "
            "given up, so their events were not indexed: %s%s."
            % (len(given_up), GONE_ATTEMPTS, given_up[0],
               " and %d more" % (len(given_up) - 1,) if len(given_up) > 1 else ""),
            BUFFER_FIX + " The events of a file that was given up have to be sent again.")

    # -- the buffer objects of one poll --------------------------------------------------

    def _buffer_poll(self, record: Any, live: Live,
                     events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Lay the events of a poll out in buffer objects, without writing one. Returns
        one entry for each object, in the order of the events: `{"key", "etag", "ids",
        "data"}`. `ids` names the events that go into the object, in their order
        (`runtime.pack_ids`); it is what tells, when the vendor has to be asked again,
        which events of its answer are indexed already. `data` is the bytes of the
        object and `etag` is "" until it is written (`_write_poll`).

        An event that can never be written (`NotWritable`: half of a surrogate pair, a
        value JSON has no form for) goes into no object: it is left out and kept in
        the connection's rejected records, and the poll goes on with the others. The
        same poll would bring it again for ever, and the position would never move."""
        kept = Kept()
        prefix = collect_prefix(record.body["collect_rule_id"])
        buffer = PushBuffer(kept, prefix, record.body["source_type"],  # type: ignore[arg-type]
                            max_bytes=MAX_BYTES, max_age=NEVER, clock=self.svc.now)
        files: List[Dict[str, Any]] = []
        ids: List[bytes] = []
        refused: List[Dict[str, Any]] = []
        for event in events:
            try:
                line = encode_event(event)
            except NotWritable:
                refused.append(event)
                continue
            ids.append(event_id(event))
            if buffer.add_line(line):
                files.append(self._laid(kept, ids))
                ids = []
        if buffer.flush():
            files.append(self._laid(kept, ids))
        self._not_writable(record, refused)
        return files

    def _not_writable(self, record: Any, events: List[Dict[str, Any]], more: int = 0) -> None:
        """Keep, in the rejected records of the connection, the events of a poll or of
        a stream that can never be written to a buffer object. `more`: how many others
        there were that are only counted. Never raises."""
        if not events and not more:
            return
        code = rejected.RECORD_NOT_WRITABLE
        rejected.collected_refused(
            self.svc, record, "buffer", [(code, unwritable_text(event)) for event in events],
            {code: more} if more else None)
        self.svc.app.log(
            "connections: %s (%s): %d event(s) can never be written to a buffer file "
            "(text that is not valid Unicode, or a value JSON has no form for) and were "
            "left out. They are in the connection's rejected records."
            % (record.body.get("name"), record.id, len(events) + more))

    @staticmethod
    def _laid(kept: Kept, ids: List[bytes]) -> Dict[str, Any]:
        key, data = kept.objects.pop()
        return {"key": key, "etag": "", "ids": pack_ids(ids), "data": data}

    def _write_poll(self, connection_id: str, live: Live, pending: Dict[str, Any],
                    files: List[Dict[str, Any]]) -> None:
        """Write the buffer objects of a poll that was saved a moment ago
        (`_buffer_poll`), and write down what the store calls them.

        The poll is saved first, so that a run that stops here leaves no object behind
        that nothing knows of. What it leaves is a poll of which objects are not there,
        or one whose objects are there under an etag that was not written down: the
        first is asked for again, the second is taken from the objects when they hold
        the events of the poll (`_look`)."""
        for item in files:
            data = item.pop("data", None)
            if data is None:
                continue  # written again by `_rewrite`, under the key it had
            live.store.put(item["key"], data)
            info = object_info(live.store, item["key"])
            item["etag"] = info.etag if info is not None else ""
        pending.pop("written", None)
        pending["files"] = self._named(files)
        self.svc.state.update(connection_id, pending=pending)

    @staticmethod
    def _named(files: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """The buffer objects of a poll as they are saved with it."""
        return [{"key": item["key"], "etag": item["etag"], "ids": item["ids"]}
                for item in files]

    @staticmethod
    def _poll_files(pending: Dict[str, Any]) -> List[Dict[str, Any]]:
        """The buffer objects of a saved poll as `_buffer_poll` wrote them down. A poll
        that was saved before that was done names only its keys: the etag is "" and
        `ids` is None, and both are taken from the object when it is there."""
        keys = [str(key) for key in pending.get("keys") or []]
        saved = pending.get("files")
        if isinstance(saved, list) and keys == [
                item.get("key") if isinstance(item, dict) else None for item in saved]:
            return [{"key": item["key"], "etag": str(item.get("etag") or ""),
                     "ids": item["ids"] if isinstance(item.get("ids"), str) else None}
                    for item in saved]
        return [{"key": key, "etag": "", "ids": None} for key in keys]

    def _save_poll(self, connection_id: str, pending: Dict[str, Any],
                   files: List[Dict[str, Any]]) -> None:
        """Write down the buffer objects of the saved poll as they are now."""
        self.svc.state.update(connection_id, pending=dict(pending, files=self._named(files)))

    @staticmethod
    def _sent(live: Live, key: str, etag: str) -> Optional[FileRecord]:
        """The record the ingest runner keeps of one buffer object, for the object with
        this etag. An answer of the engine that is still outstanding for it is asked
        for first, so that `events` counts what the engine has for certain; RunAborted
        while the engine cannot tell."""
        files, rule_id = live.files.inner, live.plan.rule.id
        seen = files.get(rule_id, key, etag)
        if seen is not None and seen.pending is not None:
            live.runner._resume(live.plan, seen)  # settles the receipt, saves the record
            seen = files.get(rule_id, key, etag)
        return seen

    @staticmethod
    def _carry(live: Live, key: str, etag: str, now_etag: str, events: int) -> None:
        """A buffer object was written again with the same events (`_look`, `_rewrite`).
        Write down, for the object as it is now, how many of its events the engine has,
        so that it is read on from there and not from its start. Nothing is written
        when nothing was sent, or when the object as it is now has a record already."""
        if not events or not now_etag or now_etag == etag:
            return
        files, rule_id = live.files.inner, live.plan.rule.id
        if files.get(rule_id, key, now_etag) is not None:
            return
        before = files.get(rule_id, key, etag) if etag else None
        files.put(FileRecord(
            rule_id=rule_id, key=key, etag=now_etag, status=PARTIAL, events=events,
            raw_bytes=before.raw_bytes if before is not None else 0,
            bad_records=before.bad_records if before is not None else 0,
            rejected=before.rejected if before is not None else 0))

    @staticmethod
    def _earlier(live: Live, key: str) -> Optional[FileRecord]:
        """What is on record for a buffer object, found by its key alone: under whatever
        etag the store had for it. None when nothing is on record.

        For an object of which nothing says what the store called it when it was
        read: a poll or a list that an earlier version saved, an object that a
        backfill read before the connection looked at it. A buffer object is written
        once, under a key of its own, so until this version writes it again a record
        of that key is a record of the same events, whatever the etag: a file that was
        put back (a data directory that was copied, a store that was restored) has
        another etag in a folder. Of several records the one that got furthest.

        Where the etag is written down, the record under that etag is the one to go
        by (`_sent`), and this is not asked: a stream may write a lost object again
        with fewer events, and writes its etag down when it does."""
        versions = getattr(live.files.inner, "versions", None)
        if versions is None:
            return None
        best: Optional[FileRecord] = None
        for found in versions(live.plan.rule.id, key):
            if found.pending is not None:  # ask the engine first what it has for certain
                found = Worker._sent(live, key, found.etag) or found
            if best is None or (found.status == DONE, found.events) > (
                    best.status == DONE, best.events):
                best = found
        return best

    def _look(self, live: Live, item: Dict[str, Any]) -> Any:
        """Where one buffer object of a saved poll stands. Sets `item["where"]`,
        `item["events"]` (how many of its events the engine has) and `item["gone"]`,
        and returns the listing entry of an object that is READY.

            FINISHED  every event of it is indexed. The object is not needed any more,
                      so it is not missed when it is gone. Also an object that holds
                      what was written and failed in `max_attempts` runs all the same
                      (a transform step that fails on one of its events): it is given
                      up and counted as a failed file, as it was before. The vendor's
                      answer would hold the same events and end the same.
            READY     it is in the store and holds the events of the poll: it is
                      indexed, or read on from where it stopped.
            LOST      it is gone, or it is not what was written: cut short, empty,
                      other content.
        """
        key, etag = item["key"], item["etag"]
        # A poll that an earlier version saved does not say what the store called the
        # object: what is on record for it is then found by its key.
        seen = self._sent(live, key, etag) if etag else self._earlier(live, key)
        item["events"] = seen.events if seen is not None else 0
        item["where"], item["gone"] = LOST, False
        if seen is not None and seen.status == DONE:
            item["where"] = FINISHED
            return None
        info = object_info(live.store, key)
        if info is None:
            item["gone"] = True
            return None
        if info.etag != etag:
            # It is not the object that was written: a store that was restored, a file
            # that was put back, or a poll that was saved before etags were written
            # down. Only what holds the events of the poll goes on, and from where the
            # object stopped, not from its start.
            if item["ids"] is not None and self._unreadable(live, item):
                return None
            self._carry(live, key, seen.etag if seen is not None else etag, info.etag,
                        item["events"])
            item["etag"] = info.etag
            seen = self._sent(live, key, info.etag)
            item["events"] = seen.events if seen is not None else 0
            if seen is not None and seen.status == DONE:
                item["where"] = FINISHED
                return None
        if self._tried_out(live, seen):
            item["where"] = LOST if self._unreadable(live, item) else FINISHED
            return None
        item["where"] = READY
        return info

    @staticmethod
    def _tried_out(live: Live, seen: Optional[FileRecord]) -> bool:
        """An object that was tried `max_attempts` times and is not tried again."""
        return seen is not None and seen.status == FAILED \
            and seen.attempts >= live.runner.max_attempts

    @staticmethod
    def _unreadable(live: Live, item: Dict[str, Any]) -> bool:
        """An object that is in the store and is not, to its end, what the poll wrote."""
        have = buffer_ids(live.store, item["key"])
        return have is None or (item["ids"] is not None
                                and have != unpack_ids(item["ids"]))

    def _poll_indexed(self, record: Any, live: Live, pending: Dict[str, Any],
                      now: float) -> bool:
        """Index the buffer objects of one poll: True when every event of the poll is
        indexed, so that the cursor may move past it. False while an object is still
        being retried.

        When an object of the poll is lost (`_look`) the run fails with `BufferGone`,
        after the objects that are there were indexed. Once those are indexed to their
        end the poll is forgotten and the cursor stays where it was, so the next run
        asks the vendor for the same events again; what is indexed of the poll is
        remembered, so that it is not taken a second time (`_ask_again`)."""
        files = self._poll_files(pending)
        before = [item["etag"] for item in files]
        ready = [info for info in [self._look(live, item) for item in files]
                 if info is not None]
        if pending.get("written") is False and not any(item["gone"] for item in files):
            # Every object of the poll is in the store: the run that saved the poll
            # wrote them all and stopped before it could say so.
            pending = {name: value for name, value in pending.items() if name != "written"}
            before = []
        if [item["etag"] for item in files] != before:
            self._save_poll(record.id, pending, files)
        if ready:
            self._index(record.id, live, ready, now)
        waiting = False
        for item in files:
            if item["where"] != READY:
                continue
            seen = live.files.inner.get(live.plan.rule.id, item["key"], item["etag"])
            item["events"] = seen.events if seen is not None else 0
            if seen is not None and seen.status == DONE:
                item["where"] = FINISHED
            elif self._tried_out(live, seen):
                item["where"] = LOST if self._unreadable(live, item) else FINISHED
            else:
                waiting = True
        lost = [item for item in files if item["where"] == LOST]
        if not lost:
            return not waiting
        names = lost[0]["key"] if len(lost) == 1 \
            else "%s and %d more" % (lost[0]["key"], len(lost) - 1)
        fix = BUFFER_FIX
        if pending.get("written") is False and all(item["gone"] for item in lost):
            # The run that saved the poll stopped before it had written this object.
            what = "was not written before the poll was interrupted"
            fix = INTERRUPTED_FIX
        elif all(item["gone"] for item in lost):
            what = "is not in Trailgrep's store any more"
        elif any(item["gone"] for item in lost):
            what = "is not in Trailgrep's store any more or cannot be read to its end"
        else:
            what = "cannot be read to its end"
        if waiting:
            raise BufferGone(
                "A buffer file of the last poll %s (%s). The other files of that poll "
                "are indexed first; then its events are asked for again from the "
                "position before that poll." % (what, names), fix)
        said = self._ask_again(record.id, live, pending, files)
        raise BufferGone(
            "A buffer file of the last poll %s (%s), so not all events of that poll "
            "were indexed. They are asked for again from the position before that "
            "poll.%s" % (what, names, said), fix)

    def _ask_again(self, connection_id: str, live: Live, pending: Dict[str, Any],
                   files: List[Dict[str, Any]]) -> str:
        """Forget a poll of which a buffer object is lost, so that the next run asks the
        vendor from the same position, and remember what must not be taken from that
        answer a second time. Returns what the error of the run says about it.

        Saved as `refetch` in the state of the connection:

            skip     ids of the events that are indexed: those of the objects that were
                     indexed to their end, and those an earlier answer was already
                     relieved of for this poll. They are left out of the answer.
            restore  the objects that were indexed in part and are lost, with their
                     ids and how many of their events the engine has. Each is written
                     again from the answer and read on from there (`_rewrite`).
            expect   ids of the events of the lost objects nothing was sent of. They
                     are indexed with the answer like any event; a vendor that does not
                     send them again is said so.
            polls    for how many more polls this is kept (`REFETCH_POLLS`).
        """
        skip = unpack_ids(pending.get("skipped"))
        expect: List[bytes] = []
        restore: List[Dict[str, Any]] = []
        kept = unsure = 0
        for item in files:
            if item["where"] == LOST and not item["gone"]:
                self._leave(live, item["key"])
            ids = unpack_ids(item["ids"]) if item["ids"] is not None else None
            if ids is None and item["where"] == FINISHED:
                # A poll that was saved before ids were written down: read them from
                # the object, when it is there.
                ids = buffer_ids(live.store, item["key"])
            if item["where"] == FINISHED or item["events"]:
                if ids is None:
                    unsure += item["events"]
                elif item["where"] == FINISHED:
                    skip.extend(ids)
                    kept += item["events"]
                else:
                    restore.append({"key": item["key"], "etag": item["etag"],
                                    "ids": pack_ids(ids), "events": item["events"]})
                    kept += item["events"]
            elif ids is not None:
                expect.extend(ids)

        def change(state: Dict[str, Any]) -> None:
            before = state.get("refetch")
            before = before if isinstance(before, dict) else {}
            state["refetch"] = {
                "skip": pack_ids(unpack_ids(before.get("skip")) + skip),
                "expect": pack_ids(unpack_ids(before.get("expect")) + expect),
                "restore": [entry for entry in before.get("restore") or []
                            if isinstance(entry, dict)] + restore,
                "polls": REFETCH_POLLS}
            state.pop("pending", None)
        self.svc.state.mutate(connection_id, change)
        said = ""
        if kept:
            said += (" The %d events of that poll that are indexed are not taken from the "
                     "vendor's answer again, so they are not stored twice." % (kept,))
        if unsure:
            said += (" %d events of that poll are indexed and cannot be told apart in the "
                     "vendor's answer (the poll was saved by an earlier version), so "
                     "they are stored twice." % (unsure,))
        return said

    @staticmethod
    def _leave(live: Live, key: str) -> None:
        """A buffer object of a poll that is forgotten is still in the store and is not
        what the poll wrote. Its events are asked for again, so what it holds now must
        not be indexed by anybody: not by a later run and not by a backfill, for which
        an object without a record is one that was not read yet. It is written down as
        an object that was given up."""
        info = object_info(live.store, key)
        if info is None:
            return
        files, rule_id = live.files.inner, live.plan.rule.id
        seen = files.get(rule_id, key, info.etag)
        if seen is not None and (seen.status == DONE
                                 or seen.attempts >= live.runner.max_attempts):
            return
        files.put(FileRecord(
            rule_id=rule_id, key=key, etag=info.etag, status=FAILED,
            events=seen.events if seen is not None else 0,
            error="it is not the buffer file the poll wrote; its events were asked for "
                  "again", attempts=live.runner.max_attempts))

    def _rewrite(self, live: Live, entry: Dict[str, Any],
                 events: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Write a buffer object again that was indexed in part and is lost: the same
        events in the same order, under its key. The engine has the first
        `entry["events"]` of what the object gives, which is written down for the
        object as it is now, so that it is read on from there (`_carry`)."""
        key = str(entry["key"])
        live.store.put(key, buffer_payload(events))
        info = object_info(live.store, key)
        if info is None:
            raise IOError("the buffer file %s was written again and is not in the store"
                          % (key,))
        self._carry(live, key, str(entry.get("etag") or ""), info.etag,
                    int(entry.get("events") or 0))
        return {"key": key, "etag": info.etag, "ids": entry["ids"]}

    def _taken_again(self, record: Any, live: Live, again: Dict[str, Any],
                     events: List[Dict[str, Any]]) -> Any:
        """Take out of an answer of the vendor what is indexed already of a poll that
        had to be asked for again (`_ask_again`). Returns `(the events that are left,
        the buffer objects that were written again, the ids that were left out, what is
        remembered for the next polls or None, what the run has to say or None)`."""
        answer = Answer(events)
        polls = int(again.get("polls") or 0) - 1
        have = set(answer.ids)
        entries = [(entry, unpack_ids(entry.get("ids")))
                   for entry in again.get("restore") or [] if isinstance(entry, dict)]
        if polls > 0 and any(0 < len([i for i in ids if i in have]) < len(ids)
                             for _, ids in entries):
            # A part of the events of a file that was indexed in part came (a poll that
            # failed half way). Which of them the engine has can only be told from the
            # whole file, so nothing of this answer is used and the vendor is asked
            # again, as long as there are polls left to wait for it.
            self.svc.state.update(record.id, refetch=dict(again, polls=polls))
            raise BufferGone(
                "The vendor sent only a part of the events of a buffer file that was "
                "indexed in part and is lost. Nothing of that answer was indexed; the "
                "events are asked for again from the same position.", BUFFER_FIX)
        files: List[Dict[str, Any]] = []
        later: List[Dict[str, Any]] = []
        twice = lost = 0
        for entry, ids in entries:
            found = answer.take(ids) if ids else None
            if found is not None:
                files.append(self._rewrite(live, entry, found))
            elif polls > 0 and ids and not any(i in have for i in ids):
                later.append(entry)  # nothing of it came; a later answer may hold it
            elif any(i in have for i in ids):
                # Not all of its events came again, so which of them the engine has
                # cannot be told: what came of them is indexed.
                twice += int(entry.get("events") or 0)
            else:
                lost += max(0, len(ids) - int(entry.get("events") or 0))
        wanted = unpack_ids(again.get("skip"))
        left = answer.drop(wanted)
        skipped = not_among(wanted, left)
        events, ids = answer.rest()
        missing = not_among(unpack_ids(again.get("expect")), ids)
        notes: List[str] = []
        if twice:
            notes.append(
                "A buffer file that was indexed in part is lost, and the vendor did not "
                "send all of its events again, so it could not be put together again. "
                "Up to %d of its events are stored twice." % (twice,))
        keep: Any = None
        if (left or missing or later) and polls > 0:
            keep = {"skip": pack_ids(left), "expect": pack_ids(missing),
                    "restore": later, "polls": polls}
        elif missing or lost:
            notes.append(
                "%d events of buffer files that were lost before they were indexed did "
                "not come again in the vendor's answers. They are not indexed."
                % (len(missing) + lost,))
        said = " ".join(notes) or None
        self.svc.app.log(
            "connections: %s (%s) asked the vendor again for a poll whose buffer files "
            "were lost: %d events of the answer were left out as indexed, %d buffer "
            "file(s) written again.%s"
            % (record.body.get("name"), record.id, len(skipped), len(files),
               " " + said if said else ""))
        return events, files, skipped, keep, said

    def _run_push(self, record: Any, live: Live, state: Dict[str, Any], now: float,
                  stage: List[str]) -> None:
        held = self._buffers.get(record.id)
        if held is not None and len(held):
            with held.lock:
                held.flush()
        state_ = self.svc.state
        if unlisted.restoring(self.svc, record):
            # The database was put back from a backup. Before anything is indexed on
            # its word, the folder is looked through: what the index holds already is
            # written down, and what no list names is put on the list.
            unlisted.look(self, record, live, now)
            if unlisted.restoring(self.svc, record):
                return  # a long folder: the look goes on in the next run
        live.finishing = []
        try:
            keys = state_.pending(record.id, PENDING_PER_RUN)
            if keys:
                self._ingest(record.id, live, keys, now)
            if unlisted.due(self, record, now) and unlisted.look(self, record, live, now):
                # Buffer files that no list named are on the list now.
                keys = state_.pending(record.id, PENDING_PER_RUN)
                if keys:
                    self._ingest(record.id, live, keys, now)
        finally:
            waiting, live.finishing = live.finishing, None
            unlisted.note_finishing(self.svc, record.id,
                                    state.get(unlisted.FINISHING_KEY), waiting)

    def _run_stream(self, record: Any, live: Live, state: Dict[str, Any], now: float,
                    stage: List[str]) -> None:
        # Up to `STREAM_STEPS` reads, then the buffer files that wait are indexed.
        from trailgrep.streams.connection import run_stream
        try:
            run_stream(self, record, live, now)
        finally:
            # What the reads left out because it can never be written, however the
            # run ended.
            taken = getattr(live.stream, "take_unwritable", None)
            if taken is not None:
                self._not_writable(record, *taken())

    def _run_pull(self, record: Any, live: Live, state: Dict[str, Any], now: float,
                  stage: List[str]) -> None:
        update = self.svc.state.update
        pending = state.get("pending")
        if pending:
            if not self._poll_indexed(record, live, pending, now):
                return  # an object is still being retried; do not poll past it
            state = update(record.id, cursor={"value": pending.get("cursor")}, pending=None)
        if (state.get("next_poll_at") or 0) > now:
            return
        if live.stop.is_set():
            return  # told to stop: the vendor is not asked
        saved = state.get("cursor")
        events, cursor = live.collector.poll(saved.get("value") if isinstance(saved, dict)
                                             else None)
        if live.stop.is_set():
            # Told to stop while the vendor was asked. Its answer is not kept: nothing
            # is saved, the cursor stays, and the next run asks for the same events. A
            # poll saved from here on would be one the run does not index any more,
            # beside the poll of the process that runs the connection by now.
            return
        update(record.id, next_poll_at=now + live.interval)
        events = [event for event in events if isinstance(event, dict)]
        again = state.get("refetch")
        files: List[Dict[str, Any]] = []
        skipped: List[bytes] = []
        keep: Any = None
        said: Optional[str] = None
        if isinstance(again, dict):
            # An earlier poll was asked for again: this answer holds what is indexed
            # of it, and that is taken out before anything is buffered.
            events, files, skipped, keep, said = self._taken_again(record, live, again,
                                                                    events)
        if events or files:
            files = files + self._buffer_poll(record, live, events)
            # `written` is False until every object of the poll is in the store.
            pending = {"cursor": cursor, "keys": [item["key"] for item in files],
                       "files": self._named(files), "written": False}
            if skipped:
                # Until the cursor is past this poll the vendor may be asked for it
                # once more, and these events must be left out again.
                pending["skipped"] = pack_ids(skipped)
            update(record.id, pending=pending, refetch=keep)
            self._write_poll(record.id, live, pending, files)
            if self._poll_indexed(record, live, pending, now):
                update(record.id, cursor={"value": cursor}, pending=None)
        else:
            update(record.id, cursor={"value": cursor}, refetch=keep)
        problems = list(getattr(live.collector, "errors", None) or [])
        if problems:
            raise problems[0]  # part of the poll failed; what it did return is indexed
        if said:
            raise BufferGone(said, BUFFER_FIX)


__all__ = ["Live", "Worker", "object_info"]
