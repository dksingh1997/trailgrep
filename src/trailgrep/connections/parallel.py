"""The workers of a backfill.

A backfill hands objects to a bounded number of workers in small chunks. A worker reads
its objects through the ordinary ingest pipeline and sends the events to the engine
itself; it reports back, per chunk, the outcome of each object, the engine requests
that were accepted and any failure. Only the process that runs the backfill writes to
the record of finished files (`ingest_files`), so that record has one writer and an
object is marked done only after the engine accepted every event of it.

Three ways to run a chunk, chosen by `Crew`:

    processes  one Python process per worker. Parsing is CPU-bound, so this is what
               makes a backfill several times faster. Used when the engine can be
               copied to another process (it says so with `process_safe = True`, as
               the engine contract describes) and the object store can be rebuilt
               there from the storage account (no injected transport or factory).
    threads    the same workers as threads. Downloads, decompression and engine
               requests overlap; parsing does not. Used when processes cannot be.
    inline     one worker: the chunk runs in the caller.

The number of workers is the setting `backfill_workers` (`TRAILGREP_BACKFILL_WORKERS`),
from 1 to 32. Without it a running server uses 4, or the number of CPUs when that is
smaller.

One large object that is read line by line and stored plain is cut into byte ranges
(`pieces.py`), and each range is a chunk of its own, so a single 90 MB file is read by
several workers too.

What is written down before the engine publishes. An engine that goes by receipts
(the chunk engine) tells the runner when a segment is stored and not yet part of the
index, and the runner then saves the position each object would go on from, with the
receipt to ask about (`IngestRunner._checkpoint`). In a chunk those positions go to the
backfill (`Crew.checkpoint`), which writes them to the record of finished files, and
the engine publishes only when that returned: in every mode, and for a byte range
under the range's own row. So whichever process is gone at whichever moment (a worker,
or the backfill itself), the next backfill finds the receipt, asks the engine what
became of it and goes on behind the events that are stored. When the engine cannot
tell, the chunk stops and nothing is sent again. Kept in memory instead, as these
positions were with threads, with one worker and for every byte range, they were gone
with the process, and the next backfill stored the same events a second time.

What is counted before a chunk is done. A chunk can be many requests: a large object,
or a byte range of one, is read as a stream of them. Each time the positions of a
request are written down, the chunk hands over with them what it has finished since
the time before (`Crew.so_far`): the outcome of every object that settled and what
the engine has of every request it answered. The backfill counts that and writes it
down then, and not when the chunk reports. A chunk whose process is gone has then
left uncounted only what it stored after its last positions were saved, which is the
request the receipt in those positions names: the meter gave it a name, the
backfill wrote down under that name what it is billed, and whoever learns that it is
stored counts it by taking the name out (`metering`). Kept until the chunk reported, as all of it was, what the
requests before were billed was gone with the process, and the events of a large file
that was read half way were in the index and in no count.

Detections. With threads or inline the `on_event` hook (`runtime.event_hook`) is
called in the worker, before the event is indexed, exactly as in live ingest. A worker
process cannot reach the detection service, so it sends back the events that are young
enough for the stream matcher to still accept (`relay_since`) and the backfill passes
those through the same hook.
"""

from __future__ import annotations

import multiprocessing
import os
import queue
from concurrent.futures import FIRST_COMPLETED, BrokenExecutor, ThreadPoolExecutor, wait
from typing import Any, Callable, Dict, Iterable, Iterator, List, Mapping, Optional, Tuple

from trailgrep.core.timeutil import event_id
from trailgrep.ingest import FileRecord, IngestRunner, MemoryFileState, RunAborted

from . import pieces
from . import rejects as rejected
from .ingestrules import build_rule, compile_checked
from .metering import MeteredEngine, rfc3339

DEFAULT_WORKERS = 4
MAX_WORKERS = 32
CHUNK_OBJECTS = 32                     # objects a worker takes at once, at most
CHUNK_BYTES = 64 * 1024 * 1024         # stored bytes a worker takes at once, about
ORDER_WINDOW = 20000                   # tasks put in order of size at a time
RELAY_MAX_EVENTS = 20000               # young events one chunk may send back for detections
WINDOW = 2                             # chunks handed out per worker and not yet reported
PROCESS_POLL_SECONDS = 1.0             # how often a waiting backfill looks for a dead worker,
#                                        and a waiting worker for a backfill that is gone
PROCESS_EXIT_SECONDS = 10.0            # how long a worker gets to exit before it is stopped

Task = Tuple[Any, Optional[FileRecord]]   # (ObjectInfo, the record of an earlier attempt)


def worker_count(svc: Any) -> int:
    """How many workers a backfill of this service uses. See the module text."""
    config = getattr(svc.app, "config", None) or {}
    wanted = config.get("backfill_workers")
    if wanted in (None, ""):
        wanted = os.environ.get("TRAILGREP_BACKFILL_WORKERS")
    if wanted in (None, ""):
        if not getattr(svc, "threaded", False):
            return 1   # a service that was not started does everything in the caller
        return max(1, min(DEFAULT_WORKERS, os.cpu_count() or 1))
    try:
        number = int(wanted)
    except (TypeError, ValueError):
        return 1
    return max(1, min(MAX_WORKERS, number))


def _engine_is_portable(engine: Any) -> bool:
    """True when a copy of the engine in a worker process works like this one. The
    engine says so itself (`process_safe` in `trailgrep.engine.contract`): a client that
    holds only an address is, an engine that keeps its events in this process is not.
    An engine that does not say is taken as not portable, and the workers are threads."""
    return bool(getattr(engine, "process_safe", False))


def _clients_are_portable(clients: Any, account: Mapping[str, Any]) -> bool:
    """True when another process can build the same object store from the account
    alone: nothing was injected that lives only in this process, and Trailgrep's own
    store (used when there is no account) has a configured place."""
    from .clients import Clients
    if type(clients) is not Clients or any(
            getattr(clients, name, None) is not None
            for name in ("object_store_factory", "credentials_factory", "aws_transport",
                         "sts_transport")):
        return False
    return bool(account) or bool(clients.config.get("objstore_url")
                                 or clients.config.get("data_dir"))


def mode_for(svc: Any, account: Mapping[str, Any], workers: int) -> str:
    """How the chunks of a backfill with this many workers would run: `processes`,
    `threads` or `inline`."""
    if workers <= 1:
        return "inline"
    if _engine_is_portable(svc.app.engine) and _clients_are_portable(svc.clients, account):
        return "processes"
    return "threads"


class _Recording(MemoryFileState):
    """The file state of one chunk: knows the earlier attempts of its objects and keeps
    every outcome in the order it was recorded.

    forward: where the positions go that the runner writes down before the engine
    publishes a segment, and when it has asked what became of one (`checkpoint`): to
    the backfill, which puts them in the record of finished files. A worker process
    hands them over and waits for the answer; a thread, and the backfill itself when
    it runs a chunk, writes them there directly. Without that they would exist in
    the memory of one process alone, and a process that was gone after the engine
    published would leave nothing to say that its events are stored: the next
    backfill would send them again."""

    def __init__(self, forward: Optional[Callable[[List[FileRecord]], Any]] = None) -> None:
        MemoryFileState.__init__(self)
        self.puts: List[FileRecord] = []
        self._forward = forward

    def checkpoint(self, records: List[FileRecord]) -> None:
        """What `IngestRunner` calls with the positions of a request whose outcome is
        not settled yet. Returns only when they are written down where they last."""
        MemoryFileState.checkpoint(self, records)   # as before: not among the outcomes
        if self._forward is not None:
            self._forward(list(records))

    def seed(self, record: FileRecord) -> None:
        MemoryFileState.put(self, record)

    def put(self, record: FileRecord) -> None:
        MemoryFileState.put(self, record)
        self.puts.append(record)


def run_chunk(store: Any, engine: Any, plan: Any, tasks: List[Task],
              on_event: Optional[Callable[[Dict[str, Any]], Any]] = None,
              relay_since: Optional[str] = None, max_rejects: int = 0,
              checkpoint: Optional[Callable[[List[FileRecord]], Any]] = None,
              so_far: Optional[Callable[[Dict[str, Any]], Any]] = None
              ) -> Dict[str, Any]:
    """Read the objects of one chunk and send their events to the engine.

    max_rejects: keep this many refused records of each object, with their masked
    text, and report them as `refused` (see `rejects.refused_of`); at most
    `rejects.MAX_ENTRIES` of them for the chunk, the others as counts. 0 keeps none.

    Returns `{"records", "batches", "relayed", "relay_dropped", "stopped", "span"}`:
    the `FileRecord` of each object that settled, in order; one `(index, events, bytes,
    rejected, newest, key, void)` for what the engine has of each request or of each
    named part of one, as the meter reports it (`metering.Batch`; `key` is the name
    a part is written down under and None for what has none, `void` says that the
    engine does not have the named part); the events newer than `relay_since` (only
    when there is no `on_event`); when the engine or the hook refused, the reason as
    text; and the oldest and newest `_time` that was read. An object the engine took
    only part of is recorded `partial` with the number of events it did take, so a
    retry sends the rest. Raises what the object store raises for a failure that is
    not about one object.

    checkpoint: called with the file records the runner writes down before the engine
    publishes (see `_Recording`); it returns when they are saved. Those of a piece of
    a large object are handed over under the piece's own key, which is where the
    record of finished files keeps a piece (`pieces.Splitter.settle`): the row of the
    object itself says only that it is read in pieces.

    so_far: called each time `checkpoint` is called, with what the chunk finished
    since the time before: `{"records", "batches"}` as in what is returned, which then
    holds only what `so_far` was not given. The named batches are handed over before
    `checkpoint` and the rest after it. The positions that `checkpoint` saves replace
    the receipts of the requests before, and a named part is counted by whoever
    finds its name: handed over first, a backfill that is gone between the two leaves
    a receipt that still says what to ask, and one that is gone after them has
    counted. What has no name is counted after its files are written down, as it
    was. `so_far` is given each thing once, also when it raises: the request whose
    positions were being saved is then not published, and the chunk stops. A piece
    gives its one outcome with its report.
    """
    # A piece of a large object: read only its lines, and number its events from the
    # piece's first byte so that no two pieces of the object give the same `_id`.
    piece = pieces.result_piece(tasks)
    handed = [0]        # how many of the outcomes `so_far` has

    def forward(records: List[FileRecord]) -> Any:
        if so_far is not None:
            named = [batch for batch in batches if batch[5]]
            if named:
                batches[:] = [batch for batch in batches if not batch[5]]
                so_far({"records": [], "batches": named})
        answer = checkpoint([pieces.as_piece_row(piece, record) for record in records]
                            if piece is not None else records)
        if so_far is not None:
            part = {"records": state.puts[handed[0]:] if piece is None else [],
                    "batches": list(batches)}
            if part["records"] or part["batches"]:
                handed[0] += len(part["records"])
                del batches[:]
                so_far(part)
        return answer
    state = _Recording(forward if checkpoint is not None else None)
    for _info, seed in tasks:
        if seed is not None:
            state.seed(seed)
    #: The number of the piece's next event, counted from the piece's first one. None
    #: until the first event that is not skipped: only then is it known how many the
    #: engine has (see `seen`).
    numbered: List[Optional[int]] = [None]
    if piece is not None:
        store = pieces.PieceStore(store, piece)
    batches: List[Tuple[Any, ...]] = []
    relayed: List[Dict[str, Any]] = []
    dropped = [0]
    hook = on_event
    # `2026-12-20T11:00:00` sorts before every spelling of that second and after
    # every spelling of the one before it.
    floor = relay_since.rstrip("Z") if relay_since else ""
    if hook is None and relay_since is not None:
        def hook(event: Dict[str, Any]) -> None:
            when = event.get("_time")
            if isinstance(when, str) and when >= floor:
                if len(relayed) < RELAY_MAX_EVENTS:
                    relayed.append(event)
                else:
                    dropped[0] += 1
    span: List[Optional[str]] = [None, None]

    def seen(event: Dict[str, Any]) -> None:
        if piece is not None:
            if numbered[0] is None:
                # The events the engine already has are skipped and never come here.
                # How many they are is in the piece's row as the runner left it when
                # it decided where to go on: after it asked the engine about a receipt
                # that was pending, which the row of the earlier attempt cannot say.
                row = state.get(plan.rule.id, piece.key, piece.etag)
                numbered[0] = int(row.events or 0) if row is not None else 0
            event["_id"] = event_id(piece.key, piece.start + numbered[0])
            numbered[0] += 1
        when = event.get("_time")
        if isinstance(when, str):
            if span[0] is None or when < span[0]:
                span[0] = when
            if span[1] is None or when > span[1]:
                span[1] = when
        if hook is not None:
            hook(event)
    # No `intend`: the meter names the parts, and the backfill writes the names down
    # when it saves the receipts that hold them (`checkpoint`).
    metered = MeteredEngine(engine, lambda batch: batches.append(
        (batch.index, batch.events, batch.bytes, batch.rejected, batch.newest,
         batch.key, batch.void)))
    # A read the store failed says nothing about the object and is none of its
    # attempts, as for the connection's own reader: the next backfill reads it.
    runner = IngestRunner(store, metered, [plan], state, on_event=seen,
                          max_rejects=max_rejects, retry_store_failures=True)
    refused: List[Any] = []
    if max_rejects:
        # A piece is kept under its own name: its line numbers count from its start.
        name = pieces.piece_key(piece.key, piece.start, piece.end) if piece is not None \
            else None
        room = [rejected.MAX_ENTRIES]

        def settled(result: Any) -> None:
            found = rejected.refused_of(result, runner.max_attempts, name)
            result.rejects, result.more_rejects = [], {}
            if found is None:
                return
            key, etag, kept, more, failure = found
            for code in [item[0] for item in kept[room[0]:]]:
                more[code] = more.get(code, 0) + 1
            kept = kept[:room[0]]
            room[0] -= len(kept)
            refused.append((key, etag, kept, more, failure))
        runner.on_object = settled
    stopped: Optional[str] = None
    try:
        runner.watch(info for info, _seed in tasks)
    except RunAborted as err:
        cause = err.__cause__ or err
        stopped = "%s: %s" % (type(cause).__name__, cause)
    return {"records": state.puts[handed[0]:], "batches": list(batches),
            "relayed": relayed,
            "relay_dropped": dropped[0], "stopped": stopped, "span": (span[0], span[1]),
            "piece": pieces.as_tuple(piece) if piece is not None else None,
            "refused": refused}


# -- worker processes ------------------------------------------------------------------

_WORKER: Dict[str, Any] = {}
_NOTHING = object()                    # no chunk was handed out while the worker waited


def _start_worker(config: Dict[str, Any], environ: Optional[Dict[str, str]],
                  account: Dict[str, Any], rule_id: str, rule_body: Dict[str, Any],
                  engine: Any) -> None:
    """Runs once in each worker process: build the object store from the storage
    account (a store copied from another process would have lost its role session)
    and compile the rule."""
    from trailgrep.core.plugins import load_plugins, plugin_names
    from .clients import Clients
    # A worker starts as a new Python process: the deployment's own source types, steps
    # and object stores are added here as they were in the server.
    load_plugins(plugin_names(config, os.environ if environ is None else environ))
    clients = Clients(config, environ=environ)
    _WORKER["store"] = clients.object_store(account) if account else clients.system_store()
    _WORKER["plan"] = compile_checked(build_rule(rule_id, rule_body))
    _WORKER["engine"] = engine


def _work(tasks: List[Task], relay_since: Optional[str],
          max_rejects: int = 0, parts: bool = False,
          checkpoint: Optional[Callable[[List[FileRecord]], Any]] = None,
          so_far: Optional[Callable[[Dict[str, Any]], Any]] = None) -> Dict[str, Any]:
    """One chunk in a worker process. A failure is sent back as plain values: many
    exception classes cannot be rebuilt in another process.

    parts: the backfill takes what the chunk finished on the way (`run_chunk`'s
    `so_far`). It says so with the chunk: a worker hands nothing over that nobody
    takes."""
    try:
        return run_chunk(_WORKER["store"], _WORKER["engine"], _WORKER["plan"], tasks,
                         None, relay_since, max_rejects, checkpoint,
                         so_far if parts else None)
    except Exception as err:  # noqa: BLE001 - reported to the backfill, which explains it
        return {"records": [], "batches": [], "relayed": [], "relay_dropped": 0,
                "stopped": None, "span": (None, None),
                "raised": {"type": type(err).__name__, "text": str(err),
                           "code": str(getattr(err, "code", "") or ""),
                           "region": getattr(err, "region", None)}}


def rebuild_error(raised: Mapping[str, Any]) -> Exception:
    """An exception that explains like the one a worker process hit: the same class
    name and the same `code`, which is what the wording is chosen by."""
    made = type(str(raised.get("type") or "WorkerError"), (Exception,), {})(
        str(raised.get("text") or ""))
    made.code = raised.get("code") or ""          # type: ignore[attr-defined]
    made.region = raised.get("region")            # type: ignore[attr-defined]
    return made


class _Done(object):
    """A chunk that already ran, shaped like a future."""

    def __init__(self, call: Callable[[], Dict[str, Any]]):
        self._result: Any = None
        self._error: Optional[BaseException] = None
        try:
            self._result = call()
        except Exception as err:  # noqa: BLE001 - raised again by result()
            self._error = err

    def result(self) -> Dict[str, Any]:
        if self._error is not None:
            raise self._error
        return self._result


def _process_main(inbox: Any, outbox: Any, setup: Tuple[Any, ...], number: int = 0,
                  saved: Any = None) -> None:
    """A worker process: build the store once, then run chunks until told to stop."""
    problem: Optional[Dict[str, Any]] = None
    try:
        _start_worker(*setup)
    except Exception as err:  # noqa: BLE001 - every chunk is answered with the reason
        problem = {"type": type(err).__name__, "text": str(err),
                   "code": str(getattr(err, "code", "") or ""),
                   "region": getattr(err, "region", None)}
    _serve(inbox, outbox, number, saved, problem)


def _serve(inbox: Any, outbox: Any, number: int = 0, saved: Any = None,
           problem: Optional[Dict[str, Any]] = None) -> None:
    """Run chunks until told to stop.

    saved: this worker's end of a pipe the backfill answers on. Before the engine
    publishes, the worker sends the positions it would resume from and waits there
    for the word that they are saved. The backfill owns the record of finished
    files, so nothing is published that it has not written down first; a pipe that
    closes (the backfill stopped, or is gone) is a refusal, and nothing is published.
    What the chunk finished since the time before goes the same way, right after
    (`run_chunk`'s `so_far`), and the worker waits for that as well.
    """
    def handed(message: Dict[str, Any]) -> None:
        outbox.put(dict(message, worker=number))
        try:
            saved.recv_bytes()
        except (EOFError, OSError) as err:
            outbox.cancel_join_thread()   # nobody reads this queue any more
            raise RuntimeError("the backfill stopped before the checkpoint was saved") from err

    def checkpoint(records: List[FileRecord]) -> None:
        handed({"checkpoint": records})

    def so_far(part: Dict[str, Any]) -> None:
        handed({"so_far": part})

    # The process that runs the backfill. When it is gone nobody takes a result or
    # writes a position down, so the worker takes no further chunk and ends: it would
    # otherwise wait here for ever, and send the chunks that were already handed out
    # to an engine whose answers nobody records.
    backfill = multiprocessing.parent_process()
    while True:
        try:
            job = inbox.get(timeout=PROCESS_POLL_SECONDS)
        except queue.Empty:
            job = _NOTHING
        if backfill is not None and not backfill.is_alive():
            outbox.cancel_join_thread()
            return
        if job is _NOTHING:
            continue
        if job is None:
            return
        if problem is not None:
            outbox.put({"records": [], "batches": [], "relayed": [], "relay_dropped": 0,
                        "stopped": None, "span": (None, None), "raised": problem})
        else:
            outbox.put(_work(*job, checkpoint=checkpoint if saved is not None else None,
                             so_far=so_far if saved is not None else None))


class _Processes(object):
    """A fixed set of worker processes fed from one queue. Started with `spawn`, so a
    worker shares nothing with this process but what it is handed."""

    def __init__(self, count: int, setup: Tuple[Any, ...], main: Any = None):
        context = multiprocessing.get_context("spawn")
        self.inbox = context.Queue()
        self.outbox = context.Queue()
        # One pipe to each worker: the answer to the checkpoint it sent (`_serve`).
        self.saved = [context.Pipe(duplex=False) for _ in range(count)]
        self.members = [context.Process(target=main or _process_main,
                                        args=(self.inbox, self.outbox, setup, number,
                                              self.saved[number][0]),
                                        name="trailgrep-backfill-worker-%d" % number,
                                        daemon=True)
                        for number in range(count)]
        #: How many times `get` could not write a worker's positions down. Each time
        #: it raised without a chunk having come back (`Crew.take`).
        self.unsaved = 0
        for member, (receiver, _sender) in zip(self.members, self.saved):
            member.start()
            receiver.close()    # the worker is the only reader

    def put(self, job: Any) -> None:
        self.inbox.put(job)

    def get(self, save: Optional[Callable[[List[FileRecord]], Any]] = None,
            take: Optional[Callable[[Dict[str, Any]], Any]] = None) -> Dict[str, Any]:
        """The next finished chunk. Raises `BrokenExecutor` when a worker died.

        save: called with the file records a worker wants written down before its
        engine publishes. The worker is answered after `save` returned; when `save`
        raises, the worker is not answered and publishes nothing.
        take: called with what a worker finished since it last asked (`run_chunk`'s
        `so_far`), and answered in the same way."""
        while True:
            try:
                item = self.outbox.get(timeout=PROCESS_POLL_SECONDS)
            except queue.Empty:
                dead = [member for member in self.members if not member.is_alive()]
                if dead:
                    raise BrokenExecutor("worker %s exited with code %s"
                                         % (dead[0].name, dead[0].exitcode))
                continue
            if "checkpoint" not in item and "so_far" not in item:
                return item
            try:
                if "checkpoint" in item:
                    if save is not None:
                        save(item["checkpoint"])
                elif take is not None:
                    take(item["so_far"])
                else:
                    raise RuntimeError("a backfill worker handed over what it had "
                                       "finished, and this backfill takes none of it")
            except BaseException:
                # Not written down. The worker gets its refusal now and reports
                # the chunk as stopped: left waiting for an answer, it would hold
                # the chunk for as long as the backfill waits for that chunk.
                self._refuse(item["worker"])
                self.unsaved += 1
                raise
            try:
                self.saved[item["worker"]][1].send_bytes(b"")
            except OSError:
                pass    # the worker is gone: the dead-worker check above says so

    def _refuse(self, number: int) -> None:
        """Close the pipe a worker is answered on: what it waits for, and everything
        it asks from now on, is refused, and it publishes nothing more."""
        try:
            self.saved[number][1].close()
        except OSError:
            pass

    def close(self) -> None:
        # A worker that waits for the answer to a checkpoint gets a refusal.
        for _receiver, sender in self.saved:
            try:
                sender.close()
            except OSError:
                pass
        for _member in self.members:
            try:
                self.inbox.put(None)
            except (OSError, ValueError):
                break
        for member in self.members:
            member.join(timeout=PROCESS_EXIT_SECONDS)
            if member.is_alive():
                member.terminate()
                member.join(timeout=PROCESS_EXIT_SECONDS)
        for line in (self.inbox, self.outbox):
            line.close()
            line.cancel_join_thread()


class Crew(object):
    """The workers of one backfill. Use as a context manager: `submit` hands a chunk
    out, `take` waits for the next chunk to come back, `outstanding` says how many are
    out, and `window` how many may be.

    svc: the connections service. rule: the saved index rule. plan: it compiled.
    store: the object store of this process. account: the storage account with its
    secrets ({} for Trailgrep's own store). hook: `runtime.event_hook(detect, plan)`.
    """

    def __init__(self, svc: Any, rule: Any, plan: Any, store: Any,
                 account: Mapping[str, Any], hook: Any, workers: int,
                 relay_since: Optional[float] = None, max_rejects: int = 0,
                 checkpoint: Optional[Callable[[List[FileRecord]], Any]] = None,
                 so_far: Optional[Callable[[Dict[str, Any]], Any]] = None):
        self.svc = svc
        #: Takes what a chunk finished on the way: its outcomes and what the engine
        #: has of its requests, as `run_chunk` hands them over each time `checkpoint`
        #: has returned. Called where `checkpoint` is called, so from several threads
        #: at once as well. None: a chunk gives everything with its report.
        self.so_far = so_far
        #: Saves the file records a worker hands over before its engine publishes,
        #: and returns when they are in the record of finished files. For a worker
        #: process it runs in the thread that calls `take` (`_Processes.get`); a
        #: thread, and a chunk that runs in the caller (`here`), calls it itself, so
        #: it has to be safe to call from several threads at once.
        self.checkpoint = checkpoint
        self.plan = plan
        self.store = store
        self.hook = hook
        self.max_rejects = max_rejects   # see `run_chunk`
        self.workers = max(1, int(workers))
        self.relay_since = rfc3339(relay_since) if relay_since is not None else None
        self.mode = mode_for(svc, account or {}, self.workers)
        self.outstanding = 0
        self._pool: Any = None
        self._ready: List[Any] = []     # inline results, and thread futures
        self._setup = (dict((name, svc.clients.config[name])
                            for name in ("objstore_url", "data_dir", "plugins")
                            if svc.clients.config.get(name)),
                       dict(svc.clients.environ) if isinstance(svc.clients.environ, dict)
                       else None,
                       dict(account or {}), rule.id, dict(rule.body), svc.app.engine)

    def __enter__(self) -> "Crew":
        if self.mode == "processes":
            try:
                self._pool = _Processes(self.workers, self._setup)
            except Exception as err:  # noqa: BLE001 - no processes here: use threads
                self.svc.app.log("connections: backfill workers run as threads, because "
                                 "processes could not be started: %s: %s"
                                 % (type(err).__name__, err))
                self.mode = "threads"
        if self.mode == "threads":
            self._pool = ThreadPoolExecutor(max_workers=self.workers,
                                            thread_name_prefix="trailgrep-backfill-worker")
        return self

    def __exit__(self, *error: Any) -> None:
        pool, self._pool = self._pool, None
        if pool is None:
            return
        if self.mode == "processes":
            pool.close()
        else:
            pool.shutdown(wait=True)

    @property
    def window(self) -> int:
        """How many chunks may be out at once."""
        return 1 if self.mode == "inline" else self.workers * WINDOW

    def here(self, tasks: List[Task], engine: Any = None) -> Dict[str, Any]:
        """Run a chunk in this thread, with the real hook. What the runner writes down
        before the engine publishes goes to `checkpoint`, as from a worker process."""
        return run_chunk(self.store, engine or self.svc.app.engine, self.plan, tasks,
                         self.hook, max_rejects=self.max_rejects,
                         checkpoint=self.checkpoint, so_far=self.so_far)

    def submit(self, tasks: List[Task]) -> None:
        """Hand a chunk to a worker."""
        self.outstanding += 1
        if self.mode == "processes":
            self._pool.put((tasks, self.relay_since if self.hook else None,
                            self.max_rejects, self.so_far is not None))
        elif self.mode == "threads":
            self._ready.append(self._pool.submit(self.here, tasks))
        else:
            self._ready.append(_Done(lambda: self.here(tasks)))

    def take(self) -> Dict[str, Any]:
        """Wait for a chunk to come back and return what it reports. Raises what the
        chunk raised, or `BrokenExecutor` when a worker process died."""
        if not self.outstanding:
            raise RuntimeError("no chunk is out")
        self.outstanding -= 1
        if self.mode == "processes":
            unsaved = getattr(self._pool, "unsaved", 0)
            try:
                if self.so_far is None:
                    return self._pool.get(self.checkpoint)
                return self._pool.get(self.checkpoint, self.so_far)
            except BrokenExecutor:
                self.outstanding = 0   # nothing more will come back
                raise
            except BaseException:
                if getattr(self._pool, "unsaved", 0) != unsaved:
                    # A position could not be written down. No chunk came back: the
                    # one it belongs to is still out, its worker was refused and
                    # reports it as stopped.
                    self.outstanding += 1
                raise
        if self.mode == "threads":
            wait(self._ready, return_when=FIRST_COMPLETED)
            item = [future for future in self._ready if future.done()][0]
            self._ready.remove(item)
            return item.result()
        return self._ready.pop(0).result()


def largest_first(tasks: Iterable[Task], window: int = ORDER_WINDOW) -> Iterator[Task]:
    """The tasks, the largest stored object first.

    A compressed file, a CSV file and a Zeek log are read from start to end by one
    worker, so a folder of them is done when its slowest worker is. Handing out the
    large files first lets the small ones fill the gaps at the end, instead of one
    worker starting the largest file when the others have nothing left to do. Tasks of
    one size keep the order they were listed in.

    The listing is not held in memory as a whole: `window` tasks are ordered at a time.
    """
    held: List[Task] = []
    for task in tasks:
        held.append(task)
        if len(held) >= window:
            held.sort(key=_weight, reverse=True)
            for item in held:
                yield item
            held = []
    held.sort(key=_weight, reverse=True)
    for item in held:
        yield item


def _weight(task: Task) -> int:
    return int(getattr(task[0], "size", 0) or 0)


def chunks(tasks: Iterable[Task], max_objects: int = CHUNK_OBJECTS,
           max_bytes: int = CHUNK_BYTES) -> Iterator[List[Task]]:
    """Group tasks so that small objects share a chunk (and so engine requests) and a
    large object has a chunk to itself."""
    chunk: List[Task] = []
    size = 0
    for task in tasks:
        if isinstance(task[0], pieces.Piece):     # a piece is always a chunk of its own
            if chunk:
                yield chunk
                chunk, size = [], 0
            yield [task]
            continue
        weight = int(getattr(task[0], "size", 0) or 0)
        if chunk and (len(chunk) >= max_objects or size + weight > max_bytes):
            yield chunk
            chunk, size = [], 0
        chunk.append(task)
        size += weight
    if chunk:
        yield chunk


__all__ = ["CHUNK_BYTES", "CHUNK_OBJECTS", "Crew", "DEFAULT_WORKERS", "MAX_WORKERS",
           "ORDER_WINDOW", "chunks", "largest_first", "mode_for", "rebuild_error",
           "run_chunk", "worker_count"]
