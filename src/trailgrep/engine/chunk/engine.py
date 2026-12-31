"""The chunk engine: a search engine provider that keeps events in compressed chunks
and a small index of which chunk holds which token.

    TRAILGREP_ENGINE=chunk
    TRAILGREP_ENGINE_URL=/var/lib/trailgrep/chunks     (a folder; `file:///...` works too)
    TRAILGREP_ENGINE_URL=s3://my-bucket/trailgrep      (a bucket; `gs://` and `az://` too)

Where Quickwit keeps, for every event, a stored copy, a token index with
positions and value columns, this engine keeps the events once, compressed about ten
to one, and for every token only the chunks it occurs in. A search asks the index
which chunks can hold a match, reads those, and checks their rows with the query
itself. Nothing is approximate: every query form, comparison and aggregation of the
engine contract is answered exactly, by the same code the in-memory engine of the
tests uses on the rows. What is given up is speed on a query the index cannot narrow
(a comparison over all events, a count over everything): that reads every chunk in
the time range. See docs/spec/chunk-engine.md.

The parts: `rows.py` (an event as a row), `codec.py` (rows as bytes), `tokenindex.py`
(token to chunks), `segment.py` and `store.py` (files and folders), `remote.py` (the
same in a bucket, with a cache on the local disk), `maintain.py` (writing, removing,
merging), `prune.py` and `search.py` (reading).
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import contextlib
import logging
import contextvars
import multiprocessing
import os
import re
import threading
import time
import traceback
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Tuple
from urllib.parse import unquote, urlparse

from ... import measurements
from ...core.scrub import scrub
from ..contract import checked_origins, exact_total
from .. import (INDEX_NAME, PROFILES, EngineError, IndexCaps, caps_for, engine_index_id)
from ..fake import parse_query_text, plan_search
from . import fanout, holdmark, maintain, remote, search, store
from .prune import ANY, chunk_mask, need_of, time_bounds, tokens_of
from .rows import ROW_ORIGIN, row_time
from .segment import KIND_BITS, SUFFIX, ChunkInfo, Segment
from .store import (COMMITS, Formats, IndexFolder, META_FILE, asked, by_receipt,
                    settings_stored, uid_of)

__all__ = ["ChunkEngine", "DEFAULT_URL", "CHECK_VARIABLE", "DEFAULT_CHECK_SECONDS",
           "MAINTENANCE_VARIABLE", "MAINTENANCE_FAILURES", "background_maintenance"]

log = logging.getLogger(__name__)

DEFAULT_URL = "trailgrep-data/chunks"
META_VERSION = 1
#: The delete tasks an index remembers (the newest).
MAX_DELETE_TASKS = 100
#: Seconds `commit_timeout` reports for an index made without one. An event can be
#: searched when `ingest` returns; a caller that wants a number above zero gets one.
COMMIT_SECONDS = 1.0
#: Times a search is run when a segment it was reading was merged away or deleted.
_VANISHED_TRIES = 4
#: In `delete_tasks`: a deletion that was begun and did not finish.
STARTED = "started"
#: Seconds `ingest` goes on asking, after it wrote events, whether the index is still
#: the one they were written for, when the store does not answer. After that the call
#: fails and says that it does not know (`EngineError.unknown`).
CHECK_VARIABLE = "TRAILGREP_CHUNK_CHECK_SECONDS"
DEFAULT_CHECK_SECONDS = 8.0
#: Whether the worker processes of an ingest node tidy an index on a thread of their
#: own, after the call that stored the events has answered (`_Maintenance`): `1` (the
#: default) or `0`, which tidies before the call answers, as every other writer does.
MAINTENANCE_VARIABLE = "TRAILGREP_CHUNK_BACKGROUND_MAINTENANCE"
#: Counts the rounds of maintenance that failed (`ChunkEngine._round_failed`), as
#: `trailgrep_writer_maintenance_failures_total`.
MAINTENANCE_FAILURES = "writer_maintenance_failures_total"
#: The first pause between two such questions; each one after it is twice as long, up
#: to `_CHECK_LONGEST`.
_CHECK_PAUSE = 0.05
_CHECK_LONGEST = 1.0

# A node can checkpoint before a receipt makes events searchable. Keep the hook
# local to the request, including when another thread shares the same engine.
_Publication = Callable[[Dict[str, Any], int, int], None]
_observer: contextvars.ContextVar[Optional[Tuple[Any, _Publication]]] = contextvars.ContextVar(
    "chunk_publication", default=None)


def _days_of(meta: Dict[str, Any]) -> Optional[int]:
    """The retention period in the settings of an index, in days; None for none."""
    days = meta.get("retention_days")
    return days if isinstance(days, int) and not isinstance(days, bool) and days >= 1 else None


def _settled(err: BaseException, accepted: int, rejected: int) -> None:
    """Say on the error of a failed `ingest` how many of the events, counted from the
    first, are settled: stored, or rejected for good (`contract.EngineError`). The
    caller sends the others again."""
    try:
        err.accepted = accepted  # type: ignore[attr-defined]
        err.rejected = rejected  # type: ignore[attr-defined]
    except AttributeError:
        pass   # an exception that takes no attributes says nothing


def _pending(err: BaseException, name: str, uid: Optional[str], accepted: int,
             rejected: int, record: Optional[int] = None) -> None:
    """On the error of an `ingest` that does not know what became of some events
    (`EngineError.unknown`): what `resolve` needs to find out later, and how many
    events of the call are settled when it finds that they are stored. `record`: the
    number of the newest commit record the call knew before it wrote, for a write
    that could not be looked at (`IndexFolder.unwritten`)."""
    pending = getattr(err, "pending", None)
    if getattr(err, "unknown", False) and isinstance(pending, dict):
        pending.update(index=name, uid=uid, accepted=accepted, rejected=rejected)
        if record is not None and pending.get("unseen") is True:
            pending["record"] = record


def _said(err: BaseException) -> str:
    """An error as a log gets it: its kind and what it says, without anything that
    looks like a credential. A store names its requests in its errors, signed ones
    too."""
    try:
        return scrub("%s: %s" % (type(err).__name__, err))
    except Exception:  # noqa: BLE001 - what cannot be said or cleaned is not written
        return type(err).__name__


def _root_of(url: Any) -> str:
    text = str(url or "").strip()
    if not text:
        text = DEFAULT_URL
    low = text.lower()
    if low.startswith("http://") or low.startswith("https://"):
        raise EngineError("the chunk engine keeps its indexes in a folder or in a bucket: "
                          "set the engine address to a path such as "
                          "/var/lib/trailgrep/chunks or a bucket such as s3://bucket/prefix, "
                          "not %r" % (text,))
    if low.startswith("file:"):
        parsed = urlparse(text)
        text = unquote((parsed.netloc or "") + (parsed.path or "")) or DEFAULT_URL
    elif "://" in text:
        raise EngineError("the chunk engine keeps its indexes in a folder or in a bucket, and "
                          "%r is neither: give a path, or a bucket as s3://bucket/prefix, "
                          "gs://bucket/prefix or az://container/prefix" % (text,))
    return os.path.abspath(os.path.expanduser(text))


def _search_nodes(given: Any) -> List[str]:
    """The addresses of the search nodes: what was passed, else what
    `TRAILGREP_CHUNK_SEARCH_NODES` says. A worker process asks none."""
    if given is None:
        given = os.environ.get("TRAILGREP_CHUNK_SEARCH_NODES", "")
        if multiprocessing.current_process().name != "MainProcess":
            given = ""
    if not given or (isinstance(given, str) and not given.strip()):
        return []
    from ...cluster.remotefan import parse_nodes

    try:
        return parse_nodes(given)
    except ValueError as err:
        raise EngineError("chunk engine: %s" % (err,))


def _renamed(err: EngineError) -> EngineError:
    """An error of the shared query planner, under this engine's name."""
    message = str(err)
    if not message.startswith("fake engine: "):
        # Preserve typed cancellation/deadline errors for the caller.
        return err
    message = "chunk engine: " + message[len("fake engine: "):]
    return EngineError(message, status=err.status, body=err.body)


def _staying() -> bool:
    """What `ChunkEngine.leaving` says until a node sets it: nobody told it to stop."""
    return False


def background_maintenance(value: Any = None) -> bool:
    """What `MAINTENANCE_VARIABLE` says, or `value` in its place: True when it is not
    set. Anything but `1` and `0` is an error, and not a guess at what was meant."""
    text = str(os.environ.get(MAINTENANCE_VARIABLE, "") if value is None else value).strip()
    if text in ("", "1"):
        return True
    if text == "0":
        return False
    raise EngineError("chunk engine: %s must be 1 or 0, got %r" % (MAINTENANCE_VARIABLE, text))


class _Maintenance:
    """One worker per dedicated writer. Queue at most one follow-up per index."""

    def __init__(self) -> None:
        self._pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="chunk-maintenance")
        self._lock = threading.Lock()
        self._queued: set = set()
        self._closed = False

    def offer(self, name: str, work: Callable[[str], None]) -> bool:
        """True when the work will be done here: it is queued now, or one for this
        index waits already. False when this takes no more work, because it was closed
        or its thread cannot be started: the caller then does the work itself, so an
        engine that is used after `close` still tidies what it writes."""
        with self._lock:
            if self._closed:
                return False
            if name in self._queued:
                return True
            self._queued.add(name)
            try:
                self._pool.submit(self._run, name, work)
            except Exception:
                # The batch already has a durable receipt. Never invite a replay.
                self._queued.discard(name)
                logging.getLogger(__name__).exception("Cannot schedule maintenance for %s", name)
                return False
        return True

    def _run(self, name: str, work: Callable[[str], None]) -> None:
        with self._lock:
            self._queued.remove(name)
        try:
            work(name)
        except Exception:
            logging.getLogger(__name__).exception("Background maintenance failed for %s", name)

    def close(self) -> None:
        with self._lock:
            self._closed = True
        self._pool.shutdown(wait=True)


class ChunkEngine(object):
    """The provider. One object serves any number of threads; a copy in another process
    works on the same folder."""

    name = "chunk"
    process_safe = True
    commits_immediately = True
    default_url = DEFAULT_URL

    def __init__(self, url: Any = DEFAULT_URL, timeout: float = 60.0, **options: Any) -> None:
        #: The bucket the indexes are kept in (`remote.Bucket`); None: a folder.
        self.bucket = remote.bucket_of(url, options)
        self.root = _root_of(url) if self.bucket is None \
            else (self.bucket.folder or self.bucket.address_root)
        self.base = self.root
        self.timeout = timeout
        self.formats = Formats(options.get("reference"))
        # A malformed setting of the automatic merge is refused here, before anything
        # is stored, and not by the first merge.
        maintain.check_merge_settings()
        self._maintenance = _Maintenance() if options.get("background_maintenance") else None
        #: `CHECK_VARIABLE`.
        self.check_seconds = min(remote._seconds(options.get("check_seconds"), CHECK_VARIABLE,
                                                 DEFAULT_CHECK_SECONDS), 600.0)
        #: Events per chunk. Smaller chunks make the index larger and a search that
        #: finds few events faster; tests use small ones.
        self.chunk_rows = int(options.get("chunk_rows") or maintain.CHUNK_ROWS)
        #: A chunk is also cut at this much text in the values of its events.
        self.chunk_bytes = int(options.get("chunk_bytes") or maintain.CHUNK_BYTES)
        #: Worker processes for searches that read every chunk (`fanout`); 0: none.
        workers = options.get("scan_workers")
        self.scan_workers = fanout.default_workers() if workers is None else int(workers)
        if self.bucket is not None and not self.bucket.shared:
            # A store that was handed over as an object cannot be opened again in
            # another process.
            self.scan_workers = 0
            self.process_safe = False
        #: The fewest rows a search reads before it is fanned out; None: the default.
        self.scan_min_rows = options.get("scan_min_rows")
        #: Search nodes that read the chunks of a search (`cluster.remotefan`), as
        #: `http://host:port` addresses; none: only this machine reads. They read the
        #: place this engine's address names, so it has to be one they see as well.
        self.search_nodes = _search_nodes(options.get("search_nodes"))
        if self.bucket is not None and not self.bucket.shared:
            self.search_nodes = []
        #: The key requests to the nodes are signed with; None: `TRAILGREP_CLUSTER_KEY`.
        self.cluster_key = options.get("cluster_key")
        #: Asked before each merge that nobody asked for (`_tidy`): True when the node
        #: this engine writes for was told to stop. An ingest node sets it to its own
        #: stop signal. A merge started then would be cut off when the node is killed
        #: at the end of the time it is given to stop, and over a slow store one merge
        #: takes longer than that.
        self.leaving: Callable[[], bool] = _staying
        self._fan_lock = threading.Lock()
        self._fan: Any = None
        self._folders: Dict[str, IndexFolder] = {}
        #: Per index, what the writer remembers between two `ingest` calls.
        self._places: Dict[str, Dict[str, List[int]]] = {}
        #: Per index whose last round of maintenance failed, the kind of failure: a
        #: round that fails the same way is not said again (`_round_failed`).
        self._failing: Dict[str, Tuple[Any, ...]] = {}
        #: In a bucket, the names of the indexes as they were last listed, and when.
        self._names: Optional[Tuple[float, List[str], Any]] = None

    @property
    def reader(self) -> str:
        """What reads the chunks: `native` (the library written in Rust), `python`, or
        `reference`. `TRAILGREP_CHUNK_NATIVE` decides between the first two, and the
        processes of a fanned-out search read it for themselves."""
        return self.formats.reader

    @property
    def writer(self) -> str:
        """What writes new chunks: `native` (the library written in Rust), `python`, or
        `reference`. Where the native reader is used the native writer is too, unless
        `TRAILGREP_CHUNK_NATIVE_WRITE` is `off`."""
        return self.formats.chunk_writer

    def __getstate__(self) -> Dict[str, Any]:
        state = {"root": self.root, "timeout": self.timeout, "chunk_rows": self.chunk_rows,
                 "chunk_bytes": self.chunk_bytes, "reference": not self.formats.compact,
                 "scan_workers": self.scan_workers, "check_seconds": self.check_seconds}
        bucket = self.bucket
        if bucket is not None:
            if not bucket.shared:
                raise EngineError("chunk engine: an engine that was given a store object "
                                  "cannot be copied to another process")
            state["bucket"] = {"url": bucket.url, "cache_dir": bucket.cache.directory,
                               "cache_bytes": bucket.cache.limit, "grace": bucket.grace,
                               "list_seconds": bucket.list_seconds}
            state["folder"] = bucket.folder
        return state

    def __setstate__(self, state: Dict[str, Any]) -> None:
        kept = state.get("bucket")
        self.bucket = remote.Bucket(**kept) if kept else None
        if self.bucket is not None:
            self.bucket.folder = state.get("folder")
        self.root = self.base = state["root"]
        self.timeout = state["timeout"]
        self.chunk_rows = state["chunk_rows"]
        self.chunk_bytes = state.get("chunk_bytes") or maintain.CHUNK_BYTES
        self.check_seconds = float(state.get("check_seconds", DEFAULT_CHECK_SECONDS))
        self.formats = Formats(True if state.get("reference") else None)
        self._maintenance = None
        # A copy in a worker process of an ingest does not start processes of its own.
        self.scan_workers = min(int(state.get("scan_workers") or 0),
                                fanout.default_workers())
        self.scan_min_rows = None
        # Nor does it ask the search nodes: it writes.
        self.search_nodes = []
        self.cluster_key = None
        # The stop signal of a node is not copied with its engine: the copy is asked
        # for itself, and nothing has told it to stop.
        self.leaving = _staying
        self._fan_lock = threading.Lock()
        self._fan = None
        self._folders = {}
        self._places = {}
        self._failing = {}
        self._names = None

    # -- folders -----------------------------------------------------------------

    def _folder(self, name: str, must_exist: bool = True) -> IndexFolder:
        folder = self._folders.get(name)
        if folder is None:
            # Either checks the name.
            folder = IndexFolder(self.root, name, self.formats) if self.bucket is None \
                else remote.IndexBucket(self.bucket, name, self.formats)
            self._folders[name] = folder
        if must_exist and not folder.exists():
            self._folders.pop(name, None)
            raise EngineError("index %r not found" % (engine_index_id(name),), status=404)
        return folder

    def _plan(self, body: Any, start: Optional[int], end: Optional[int]) -> Any:
        try:
            return plan_search(body, start, end)
        except EngineError as err:
            raise _renamed(err)

    # -- Engine protocol: reading --------------------------------------------------

    def search(self, indexes: List[str], body: Dict[str, Any],
               start: Optional[int] = None, end: Optional[int] = None) -> Dict[str, Any]:
        if not indexes:
            raise EngineError("no index to search")
        plan = self._plan(body, start, end)
        vanished = 0
        looks = store.RECEIPT_LOOKS
        while True:
            looks -= 1
            sources = []
            uncertain = []
            unproven = False
            for name in indexes:
                folder = self._folder(name)
                view = folder.read_view()
                sources.append((name, view.live()))
                if view.unacked:
                    low, high = time_bounds(plan.query)
                    inside = [segment for segment in view.unacked
                              if segment.in_time(low, high)]
                    if inside:
                        uncertain.append((folder, inside))
                    # A look that could not be told from one across a commit: what it
                    # left out may be published, and a later look cannot say it was not.
                    unproven = unproven or bool(inside and view.doubted)
            try:
                answer = search.run(plan, body, sources, self.formats.decode,
                                    self.formats.token_hash, self._fanned())
                # Only a look that has a segment without a receipt is asked about
                # again. Never add a newer segment to this snapshot: a segment whose
                # receipt says "published" by now may have been published before the
                # look (`IndexFolder.left_out`), so the look is taken again and the
                # search run again, `store.RECEIPT_LOOKS` looks at most.
                late = False
                for owner, segments in () if unproven else uncertain:
                    said = owner.left_out(segments)
                    if store.ABSENT in said:
                        unproven = True
                        break
                    late = late or store.LATE in said
                if late and not unproven and looks:
                    for name in indexes:
                        self._folder(name, must_exist=False).refresh()
                    continue
                if unproven or late:
                    answer["partial"] = True
                    answer["unacknowledged"] = True
                    total = answer["hits"]["total"]
                    # Preserve the count of the visible snapshot for aggregation
                    # checks. A fast top-k search may itself have stopped early.
                    if total.get("relation") == "eq":
                        answer["visible_total"] = total["value"]
                    total["relation"] = "gte"
                return answer
            except remote.Vanished:
                # A segment was merged away or deleted after the index was listed (an
                # object in a bucket, or a file a worker process opens by its path):
                # what it held is in the segments listed now.
                vanished += 1
                if vanished == _VANISHED_TRIES:
                    raise
                looks += 1                 # not a look that a late receipt cost
                for name in indexes:
                    self._folder(name, must_exist=False).refresh()
            except EngineError as err:
                raise _renamed(err)

    def _fanned(self) -> Any:
        """What reads the chunks of a search side by side: the search nodes when some
        are named, else the worker processes of this machine, else None."""
        # First requests can arrive concurrently. Share one discovery and pool,
        # including when this engine was reconstructed in a spawned process.
        with self._fan_lock:
            if self._fan is None and (self.search_nodes or self.scan_workers >= 2):
                self._fan = self._new_fan()
            return self._fan

    def _new_fan(self) -> Any:
        local = None
        if self.scan_workers >= 2:
            local = fanout.Fan(self.scan_workers, not self.formats.compact,
                               self.scan_min_rows)
        if not self.search_nodes:
            return local
        from ...cluster import remotefan, signing

        key = self.cluster_key
        try:
            key = key.encode("utf-8") if isinstance(key, str) else (key or
                                                                    signing.cluster_key())
        except ValueError as err:
            raise EngineError("chunk engine: %s" % (err,))
        if not key:
            raise EngineError("chunk engine: search nodes are named in %s, and the key "
                              "they share is not set: set %s to the same value here and "
                              "on every node" % (remotefan.NODES_VARIABLE,
                                                 signing.KEY_VARIABLE))
        return remotefan.RemoteFan(
            self.search_nodes, key, root=self.root if self.bucket is None else None,
            reference=not self.formats.compact, local=local, min_rows=self.scan_min_rows,
            footers=self.bucket.footers.get if self.bucket is not None else None)

    def search_readers(self) -> Optional[Dict[str, Any]]:
        """For the metrics page: what the last look at the search nodes found
        (`RemoteFan.known`), or None when no node is named. Nothing is asked here, and
        before the first search nothing was looked for."""
        if not self.search_nodes:
            return None
        known = getattr(self._fan, "known", None)
        if known is None:
            return {"addresses": len(self.search_nodes), "ready": 0, "busy": 0, "age": None}
        return known()

    def survey_search_nodes(self) -> Optional[List[Dict[str, Any]]]:
        """For `trailgrep engine show`: every search node that is named, asked now
        (`RemoteFan.survey`), or None when no node is named."""
        if not self.search_nodes:
            return None
        return self._fanned().survey()

    def close(self) -> None:
        """Stop the worker processes of this engine object, if it started any."""
        if self._maintenance is not None:
            self._maintenance.close()
        with self._fan_lock:
            fan, self._fan = self._fan, None
        if fan is not None:
            fan.close()
        if self.bucket is not None:
            self.bucket.close()

    @contextlib.contextmanager
    def snapshot(self) -> Iterator[None]:
        """The calls this thread makes inside the block see one listing of each index
        they read, and ask the bucket for it once. Nothing to do for a folder."""
        if self.bucket is None:
            yield
            return
        with self.bucket.view():
            yield

    def _meta(self, name: str) -> Dict[str, Any]:
        """The settings of an index; a 404 `EngineError` when it does not exist."""
        return self._folder(name, must_exist=False).meta()

    def list_indexes(self) -> List[str]:
        prefix = engine_index_id("a")[:-1]
        if self.bucket is not None:
            # A view keeps the names it listed for itself, as it keeps its listings.
            view = self.bucket.viewing()
            if view is not None and view.names is not None:
                return list(view.names)
            kept = self._names
            if kept is not None and self.bucket.list_seconds > 0 \
                    and time.monotonic() - kept[0] <= self.bucket.list_seconds:
                names = kept[1]
            else:
                # One listing that leaves the segments out: their names start with `0`.
                found = []
                for info in self.bucket.list(prefix, "/0"):
                    folder, _, rest = info.key.partition("/")
                    name = folder[len(prefix):]
                    # The mark of an index that was deleted is no index.
                    if rest == META_FILE and INDEX_NAME.match(name) \
                            and int(info.size) != remote.GONE_SIZE:
                        found.append(name)
                names = sorted(found)
                self._names = (time.monotonic(), names, None)
            if view is not None:
                view.names = list(names)
            return list(names)
        # "No such folder" and "no settings" are asked again before they are taken
        # for "no index" (`store.asked`): one such answer, or one error, once left
        # indexes out of a search over a pattern, which then called its count exact.
        try:
            entries = asked(self.root, os.listdir, "cannot list %s" % (self.root,))
        except FileNotFoundError:
            return []
        found = []
        for entry in entries:
            name = entry[len(prefix):]
            if entry.startswith(prefix) and INDEX_NAME.match(name) \
                    and settings_stored(os.path.join(self.root, entry, META_FILE), name):
                found.append(name)
        return sorted(found)

    def unlisted_indexes(self) -> List[str]:
        """The names under which segments are stored and no settings. `list_indexes`
        names none of them, so nothing reads their events and nothing else says that
        they are there: an index that lost its `index.json` (a copy that came without
        it), or what the deletion of an index could not remove. In a bucket the mark
        of a deleted index says which of the two it is, and what such an index left
        is not named here. Not part of the engine contract."""
        prefix = engine_index_id("a")[:-1]
        holds: Dict[str, bool] = {}       # per name: whether settings are stored
        if self.bucket is not None:
            for info in self.bucket.list(prefix):
                folder, _, rest = info.key.partition("/")
                name = folder[len(prefix):]
                if not INDEX_NAME.match(name) or "/" in rest:
                    continue
                if rest == META_FILE:
                    holds[name] = True     # settings, or the mark of a deleted index
                elif rest.endswith(SUFFIX):
                    holds.setdefault(name, False)
            return sorted(name for name, settings in holds.items() if not settings)
        try:
            entries = os.listdir(self.root)
        except FileNotFoundError:
            return []
        except OSError as err:
            raise EngineError("chunk engine: cannot list %s: %s" % (self.root, err))
        for entry in entries:
            name = entry[len(prefix):]
            if not entry.startswith(prefix) or not INDEX_NAME.match(name):
                continue
            try:
                stored = os.listdir(os.path.join(self.root, entry))
            except NotADirectoryError:
                continue
            except FileNotFoundError:
                continue                   # deleted since the folder was listed
            except OSError as err:
                raise EngineError("chunk engine: cannot list %s: %s"
                                  % (os.path.join(self.root, entry), err))
            # The settings are asked for by their name: a folder can list its files
            # late, and an index that is whole must not be called one without them.
            if META_FILE not in stored and any(item.endswith(SUFFIX) for item in stored) \
                    and not settings_stored(os.path.join(self.root, entry, META_FILE), name):
                holds[name] = False
        return sorted(holds)

    def health(self) -> bool:
        if self.bucket is not None and self.bucket.folder is None:
            try:
                self.bucket.list(engine_index_id("a")[:-1], "/")
            except EngineError:
                return False
            return True
        try:
            os.makedirs(self.root, exist_ok=True)
        except OSError:
            return False
        return os.access(self.root, os.R_OK | os.W_OK | os.X_OK)

    def explicit_index_exists(self, name: str) -> bool:
        """Probe a literal directly. Its listing is reused inside the query snapshot."""
        return bool(INDEX_NAME.fullmatch(name)) and self.index_exists(name)

    def index_exists(self, name: str) -> bool:
        return self._folder(name, must_exist=False).exists()

    def index_uid(self, name: str) -> Optional[str]:
        """A text that is different for every time an index was created under this
        name: what tells an index from one that was deleted and made again, and from
        one of the same name somewhere else. An index from before indexes had an
        identity is told by the second it was created in. A 404 `EngineError` when the
        index does not exist."""
        meta = self._meta(name)
        found = uid_of(meta)
        if found is not None:
            return found
        created = meta.get("created")
        if isinstance(created, (int, float)) and not isinstance(created, bool):
            return "created-%d" % int(created)
        return None

    def index_origins(self, name: str) -> List[Dict[str, Any]]:
        """The indexes this one is a copy of, nearest first, as `set_index_origins`
        left them in the settings: `[{"uid", "at"}]`; empty for an index that was not
        copied. Settings that hold something else there name no origin. A 404
        `EngineError` when the index does not exist."""
        kept = self._meta(name).get("origins") or []
        try:
            return checked_origins(kept)
        except EngineError:
            return []

    def set_index_origins(self, name: str, origins: List[Dict[str, Any]]) -> None:
        """Write into the settings of the index which indexes it is a copy of. Its
        own identity (`index_uid`) stays as it is: that is what tells its segments
        from those of another index, and a copy has segments of its own."""
        kept = checked_origins(origins)
        folder = self._folder(name)
        uid = folder.uid()
        with folder.locked():
            self._held(folder, name, uid)
            meta = folder.meta()
            meta["origins"] = kept
            folder.write_meta(meta)

    def _forget_names(self) -> None:
        """The names of the indexes have changed: list them again."""
        self._names = None
        if self.bucket is not None:
            view = self.bucket.viewing()
            if view is not None:
                view.names = None

    def index_receipts(self, name: str) -> bool:
        """Whether the index has gone by receipts since it was created (`"commits": 2`
        in its settings): a segment of new events is part of it only from its receipt
        on. A 404 `EngineError` when the index does not exist."""
        return by_receipt(self._meta(name))

    def index_caps(self, name: str) -> IndexCaps:
        """Every index answers every query form by itself, whatever profile it was made
        with: the rows are checked with the query. The profile is kept as the index's
        label (it decides the price of its ingest) and is what this reports."""
        profile = self._meta(name).get("profile")
        return IndexCaps(profile if profile in PROFILES else "full", True, True, True, None)

    def field_types(self, indexes: List[str], fields: Optional[Iterable[str]] = None,
                    start: Optional[int] = None, end: Optional[int] = None) -> Dict[str, Any]:
        """`{field: frozenset of FIELD_KINDS}` from the footers of the segments that
        hold an event in `[start, end)`; no event is read. A kind may be named that
        only an event of such a segment outside the range has."""
        wanted = sorted(set(fields)) if fields is not None else []
        patterns = [re.compile(".*".join(re.escape(piece) for piece in name.split("*")) + r"\Z",
                               re.DOTALL) for name in wanted]
        low = None if start is None else int(start) * 1000000000
        high = None if end is None else int(end) * 1000000000
        found: Dict[str, int] = {}
        for name in indexes or []:
            # With the segments of the look that have no receipt: one of them may be
            # published, with a receipt the look was not shown (`IndexFolder.left_out`),
            # and a kind too many is allowed here where one too few is not.
            view = self._folder(name).read_view()
            for segment in view.live() + view.unacked:
                if not segment.in_time(low, high):
                    continue
                for path, mask in segment.kinds.items():
                    if patterns and not any(pattern.match(path) for pattern in patterns):
                        continue
                    found[path] = found.get(path, 0) | int(mask)
        return dict((path, frozenset(kind for kind, bit in KIND_BITS.items() if mask & bit))
                    for path, mask in found.items() if mask)

    def describe(self, name: str) -> Dict[str, Any]:
        """The figures of the index (`Engine.describe`), with `num_published_splits`.
        `num_unacknowledged_splits` is there when segments of new events are stored
        that the figures leave out: they have no receipt, or the look that was taken
        cannot say whether they have (`IndexFolder.settled_view`). The figures are
        then those of the rest."""
        view, left = self._folder(name).settled_view()
        live = view.live()
        lows = [segment.min_ns for segment in live if segment.min_ns is not None]
        highs = [segment.max_ns for segment in live if segment.max_ns is not None]
        found = {"num_published_docs": sum(segment.rows for segment in live),
                 "size_published_splits": sum(segment.size for segment in live),
                 "min_timestamp": min(lows) // 1000000000 if lows else None,
                 "max_timestamp": max(highs) // 1000000000 if highs else None,
                 "num_published_splits": len(live)}
        if left:
            found["num_unacknowledged_splits"] = len(left)
        return found

    def verify_index(self, name: str, deep: bool = False) -> Dict[str, Any]:
        """Read-only inventory of one publication view. Deep verification reads all bytes."""
        folder = self._folder(name)
        # Not counted, and not verified: a segment whose receipt says "published"
        # and that the look is without, and one that has no receipt, or of which the
        # look cannot say (`IndexFolder.checked_view`). The look is taken again
        # before a segment whose receipt is there is counted so.
        view, late = folder.checked_view()
        # Not verified either: what can be read as two different indexes, each of
        # them made of segments that are whole (`IndexFolder.undecided`). The
        # sentences that say what was found are in the answer when there are any.
        undecided = folder.undecided(view)
        unresolved = len(late) + len(undecided)
        sizes: Dict[str, Any] = {"events": 0, "segments": 0, "chunks": 0, "bytes": 0,
                                 "unresolved": unresolved}
        if undecided:
            sizes["undecided"] = undecided
        # Nor verified: events that a deletion took out and that are stored again.
        # Every segment is asked when all of it is read anyway; else those no commit
        # record names yet, which is where a copy leaves such a segment.
        again = self._deleted_again(name, folder, view.live() if deep else
                                    view.unsealed() if view.record is not None else [])
        if again:
            sizes["deleted_events"] = again
            sizes["unresolved"] += len(set(item["segment"] for item in again))
        for segment in view.live():
            sizes["segments"] += 1
            sizes["events"] += segment.rows
            sizes["bytes"] += segment.size
            sizes["chunks"] += sum(1 for chunk in segment.chunks if chunk.rows)
            if deep:
                # Check the complete token index CRC even if a search would prune it.
                segment.token_index_bytes()
                for ordinal, info in enumerate(segment.chunks):
                    if info.length:
                        chunk = self.formats.decode(segment.chunk_bytes(ordinal))
                        if chunk.count != info.rows:
                            raise EngineError("chunk row count differs from segment metadata")
        return sizes

    def storage(self, name: str) -> Dict[str, int]:
        """Bytes on disk by what they hold: `chunks` (the events), `token_index`,
        `footers`, and `total`. `unacknowledged_segments` is there when segments of
        new events are stored that are not counted here (`describe`). Not part of the
        engine contract."""
        out = {"chunks": 0, "token_index": 0, "footers": 0, "total": 0, "segments": 0,
               "chunk_count": 0, "events": 0}
        view, left = self._folder(name).settled_view()
        if left:
            out["unacknowledged_segments"] = len(left)
        for segment in view.live():
            chunks = sum(info.length for info in segment.chunks)
            index = segment.token_index_size
            out["chunks"] += chunks
            out["token_index"] += index
            out["footers"] += segment.size - chunks - index
            out["total"] += segment.size
            out["segments"] += 1
            out["chunk_count"] += sum(1 for info in segment.chunks if info.rows)
            out["events"] += segment.rows
        return out

    def commit_timeout(self, name: str) -> float:
        """The commit timeout the index was created with. An event can be searched when
        `ingest` returns (`commits_immediately`), so this is an upper bound that is
        never reached; live tail sizes its look-back window from it."""
        configured = self._meta(name).get("commit_timeout_secs")
        if isinstance(configured, (int, float)) and not isinstance(configured, bool) \
                and configured > 0:
            return float(configured)
        return COMMIT_SECONDS

    # -- Engine protocol: writing --------------------------------------------------

    def create_index(self, name: str, commit_timeout_secs: int = 10,
                     retention_days: Optional[int] = None, exist_ok: bool = True,
                     profile: Optional[str] = None) -> None:
        caps = caps_for(profile)
        _check_days(retention_days)
        folder = self._folder(name, must_exist=False)
        # Making an index is a look, a lock, a commit record and the settings, and the
        # place can change between any two of them: a deletion of the index of that
        # name ends and takes its folder away, another creator gets in first, the
        # lease of this one ends. None of that is an error of this call: it starts
        # over from the look, as many times as the settings of an index are asked
        # for (`store.SETTINGS_LOOKS`), and ends with the index that is there, its
        # own or the one it found. It once failed with "not found", or with "was
        # rewritten by another writer", for an index it was asked to make.
        last: Optional[EngineError] = None
        for _ in range(store.SETTINGS_LOOKS):
            try:
                return self._create(folder, name, caps, commit_timeout_secs, retention_days,
                                    exist_ok)
            except EngineError as err:
                # The events of an index that lost its settings are under the name:
                # that does not change by itself, and is said as it is.
                if isinstance(err, store.SettingsLost) or (
                        err.status not in (404, 409)
                        and not isinstance(err, remote.LeaseLost)):
                    raise
                last = err
        if folder.exists():
            if not exist_ok:
                raise EngineError("index %r already exists" % (name,), status=400)
            return
        raise EngineError("chunk engine: the index %r was not created: each of the %d times "
                          "this call started, the place changed before it was done (a "
                          "deletion of the index of that name that ended, another creator, "
                          "a lease that ended). The last time: %s. Nothing of this call is "
                          "an index. Run it again." % (name, store.SETTINGS_LOOKS, last),
                          status=503)

    def _create(self, folder: IndexFolder, name: str, caps: IndexCaps,
                commit_timeout_secs: int, retention_days: Optional[int],
                exist_ok: bool) -> None:
        """One go at `create_index`, from the look on. An `EngineError` that is a 404
        or a 409, or that says the lease ended (`remote.LeaseLost`), means that the
        place changed meanwhile: `create_index` starts over."""
        if folder.exists():
            if not exist_ok:
                raise EngineError("index %r already exists" % (name,), status=400)
            return
        # A local lock lives inside its directory. In a bucket, create() instead
        # cleans up a previous generation and must run under the lease: another
        # creator may have written its first record but not its settings yet.
        if self.bucket is None:
            folder.create()
        self._forget_names()
        with folder.locked():
            if not folder.exists():
                if self.bucket is not None:
                    folder.create()
                else:
                    # Segments that a commit record names, no settings and no mark
                    # of a deletion: an index that lost its settings. It is not
                    # started over (in a bucket `create` says the same).
                    held = folder.stranded()
                    if held:
                        raise store.settings_lost(name, held)
                # `uid` is this creation of the index: every segment written for it
                # names it, and one that names another is not read (`store.py`).
                # `commits`: the index goes by commit records from the start, so that
                # a rewritten segment no record names is never part of it, and by
                # receipts, so that a segment of new events is part of it from its
                # receipt on and not before (`store.COMMITS`). Its first record is
                # written before its settings: an index is never without. The settings
                # are written only when there are none: a request of an earlier
                # creation that arrives late does not replace them.
                uid = os.urandom(8).hex()
                record, older = folder.start(uid)
                made = folder.write_meta({"v": META_VERSION, "profile": caps.profile,
                                          "retention_days": retention_days,
                                          "commit_timeout_secs": commit_timeout_secs,
                                          "created": int(time.time()), "delete_tasks": [],
                                          "opstamp": 0, "uid": uid, "commits": COMMITS()},
                                         new=True)
                # Two creators at the same moment: the one whose settings were not
                # written takes back its record and has the index of the other one.
                # It lost nothing and is told of no error. What was stored before
                # goes only for the one that made the index (`IndexFolder.started`).
                folder.started(record, older, made)
                if not made and not exist_ok:
                    raise EngineError("index %r already exists" % (name,), status=400)
            elif not exist_ok:
                raise EngineError("index %r already exists" % (name,), status=400)

    def delete_index(self, name: str, missing_ok: bool = True) -> None:
        folder = self._folder(name, must_exist=False)
        self._folders.pop(name, None)
        self._places.pop(name, None)
        if not folder.exists():
            if not missing_ok:
                raise EngineError("index %r not found" % (name,), status=404)
            return
        self._forget_names()
        # With the lock: no merge, deletion or expiry is rewriting the index while it
        # goes, and none writes a segment under its name afterwards. A writer of new
        # events holds no lock; what it writes late names this index and is not read
        # by a later one of the name.
        try:
            # The index this call is for is the one that is there now. While the call
            # waits for the lock, someone else may delete it and make it again: that
            # is another index, with events of its own, and it stays.
            uid = folder.uid()
            with folder.locked():
                if self._still(folder, uid):
                    # The hold as the index itself says it: a caller that goes by a
                    # store which does not know the hold is stopped here.
                    holdmark.refuse(folder.meta(), name, "it cannot be deleted")
                    folder.destroy(uid)
        except EngineError as err:
            if err.status != 404:
                raise
            # Deleted by someone else meanwhile: it is gone, which is what was asked.
            # That is taken from the settings and from nothing else: when they are
            # still there, something else was answered "not there" (its lock, its
            # listing), and the index was not deleted.
            if folder.exists():
                raise EngineError("chunk engine: the index %r was not deleted: the store "
                                  "said that it is not there (%s), and its settings are. "
                                  "Run the call again." % (name, err), status=503)

    @staticmethod
    def _still(folder: IndexFolder, uid: Optional[str]) -> bool:
        """With the lock of the index held: whether it is still the index it was when
        the operation began, which had the identity `uid`. It is not when it was
        deleted meanwhile, or deleted and created again."""
        try:
            return folder.uid() == uid
        except EngineError as err:
            if err.status != 404:
                raise
            return False

    def _held(self, folder: IndexFolder, name: str, uid: Optional[str]) -> None:
        """With the lock held, before an index is changed: stop when it is not the
        index the operation was asked for (`_still`). What was asked of an index that
        is gone is not done to another one of its name."""
        if self._still(folder, uid):
            return
        self._folders.pop(name, None)
        raise EngineError("chunk engine: the index %r was deleted, or deleted and created "
                          "again, while this call waited for it. Nothing was changed: run "
                          "it again for the index as it is now." % (name,), status=409)

    @contextlib.contextmanager
    def checkpoint_publication(self, save: _Publication) -> Iterator[None]:
        """Tell an ingest node what to resolve if it dies during publication."""
        token = _observer.set((self, save))
        try:
            yield
        finally:
            _observer.reset(token)

    def ingest(self, name: str, events: Iterable[Dict[str, Any]], commit: str = "auto",
               retries: int = 60) -> Dict[str, int]:
        """Write the events as one or more new segments. They can be searched when this
        returns, whatever `commit` says. When it raises, the error says how many of
        the events are settled, and whether the others may be stored all the same
        (`EngineError.accepted`, `EngineError.unknown`). The index is tidied after the
        events are stored, and a tidy that fails is no error of the call (`_maintain`)."""
        if commit not in ("auto", "wait_for", "force"):
            raise EngineError("commit must be auto, wait_for or force")
        folder = self._folder(name)
        uid, receipts = folder.identity()
        known = folder.committed(uid)    # before anything is written (`resolve`)
        writer = maintain.SegmentWriter(folder, chunk_rows=self.chunk_rows,
                                        chunk_bytes=self.chunk_bytes,
                                        places=self._places.setdefault(name, {}),
                                        index_uid=uid, receipts=receipts)
        totals = {"ingested": 0, "rejected": 0}
        #: How many events were taken, and how many of them rejected, when the last
        #: segment was written: those are settled whatever happens next.
        settled = (0, 0)
        taking = 0       # 1 while an event is being taken that is not counted yet
        observer = _observer.get()
        if receipts and observer is not None and observer[0] is self:
            save = observer[1]

            def checkpoint(segment: str, size: int) -> None:
                pending = {"kind": "receipt", "segment": segment, "size": size,
                           "written": time.time(), "index": name, "uid": uid,
                           "accepted": sum(totals.values()) + taking,
                           "rejected": totals["rejected"]}
                save(pending, settled[0], settled[1])

            writer.before_receipt = checkpoint
        try:
            for event in events:
                before = len(writer.written)
                taking = 1
                if writer.add(event):
                    totals["ingested"] += 1
                else:
                    totals["rejected"] += 1
                taking = 0
                if len(writer.written) != before:
                    settled = (totals["ingested"] + totals["rejected"], totals["rejected"])
            writer.close()
        except BaseException as err:
            # The call failed, and its caller will send the events again: what was
            # taken and not written is dropped, not written now. Writing it here, on
            # the way out, stored events of a call that then said it had failed, and
            # the second sending stored them twice.
            writer.abort()
            _settled(err, settled[0], settled[1])
            # A segment whose receipt got no answer holds every event taken since the
            # last segment, the one that was being taken included.
            _pending(err, name, uid, totals["ingested"] + totals["rejected"] + taking,
                     totals["rejected"], known)
            raise
        if writer.written:
            try:
                self._same_index(folder, name, uid, writer.ids)
            except EngineError as err:
                _pending(err, name, uid, totals["ingested"] + totals["rejected"],
                         totals["rejected"])
                raise
            if self._maintenance is None \
                    or not self._maintenance.offer(name, self._background_tidy):
                try:
                    self._maintain(name, folder)
                except BaseException as err:
                    # No tidy that failed, which `_maintain` keeps: the call was
                    # interrupted. Its events are stored, and it says so as it leaves.
                    _settled(err, totals["ingested"] + totals["rejected"], totals["rejected"])
                    raise
        return totals

    def _background_tidy(self, name: str) -> None:
        self._maintain(name)

    def _maintain(self, name: str, folder: Optional[IndexFolder] = None) -> None:
        """Tidy an index after events were stored in it (`_tidy`): in the call that
        stored them, or on the thread of a worker (`_Maintenance`), which gives no
        folder.

        Whatever the round fails with ends here. The events are stored, and a call
        that raised now would tell its caller that they are not: every caller sends
        the events of a failed call again, and they would be stored twice. So the
        call answers with what it stored. The round is counted and said
        (`_round_failed`), and the next one, after the next events or when retention
        is applied, tries again."""
        try:
            if folder is None:
                # Never hand off the writer's mutable listing or lock state. _tidy still
                # acquires the normal cross-node maintenance lock before changing anything.
                folder = (IndexFolder(self.root, name, self.formats) if self.bucket is None
                          else remote.IndexBucket(self.bucket, name, self.formats))
            done = self._tidy(folder)
        except Exception as err:  # noqa: BLE001 - the events are stored whatever it is
            self._round_failed(name, err)
        else:
            if done is True:
                self._round_worked(name)

    def _round_failed(self, name: str, err: BaseException) -> None:
        """Count a round of maintenance that failed with something the engine does
        not give up on by itself (`_tidy`), and say it.

        Every such round is counted (`MAINTENANCE_FAILURES`). It is said when it is
        the first, or of another kind than the round before it (the class of the
        error, and its number where it has one): a failure that stays, such as a disk
        without room for a merge, would otherwise write one entry for every request
        into a log on that disk. `_round_worked` says when it is over. The entry
        names the frames the error came from, which hold no value, and not the
        traceback, whose last line is the error as it was raised."""
        measurements.inc(MAINTENANCE_FAILURES)
        kind = (type(err).__name__, getattr(err, "errno", None), getattr(err, "status", None))
        if self._failing.get(name) == kind:
            return
        self._failing[name] = kind
        log.error("Maintenance of the index %s failed (%s). The events are stored, and "
                  "the next round tries again. Until one goes through, the segments of "
                  "new events gather and searches open more of them; trailgrep_%s counts "
                  "the rounds that failed. It came from:\n%s", name, _said(err),
                  MAINTENANCE_FAILURES,
                  "".join(traceback.format_tb(err.__traceback__)).rstrip())

    def _round_worked(self, name: str) -> None:
        """After a round of maintenance that did what was due: say so when one before
        it had failed (`_round_failed`). A round that found nothing due, or the lock
        taken, shows nothing either way."""
        if self._failing.pop(name, None) is not None:
            log.warning("Maintenance of the index %s works again.", name)

    def resolve(self, name: str, pending: Any) -> Optional[bool]:
        """Find out what became of the events of an `ingest` that failed without
        knowing (`EngineError.unknown`); `pending` is what its error carried. True:
        they are part of the index. False: they are not and will not be. None: it
        still cannot be told; ask again.

        There are two such errors. The index could not be looked at after the events
        were written (`_same_index`): they are part of it when it is still the index
        they were written for, and that is asked again. Or the receipt of a segment
        got no answer (`IndexBucket._acknowledge`): the void receipt is written again,
        which settles it one way or the other (`IndexBucket.acknowledged`).

        Of an index that is not there, False is said once what the call wrote was
        taken back (`IndexFolder.take_back`), and not before. Of a segment whose
        write could not be looked at (`unseen` in what the error carried), False is
        said when it is proved that the segment never was stored
        (`IndexFolder.unwritten`), and not because it is not there: a segment that
        was merged and emptied since is not there either."""
        if not isinstance(pending, dict) or pending.get("index") != name \
                or pending.get("kind") not in ("index", "receipt"):
            raise EngineError("chunk engine: this is not what an error of ingest into the "
                              "index %r carries" % (name,), status=400)
        uid = pending.get("uid")
        try:
            folder = self._folder(name)
            if folder.uid() != uid:
                # Deleted and created again: what was written names an index that is
                # gone, and nothing reads it.
                if pending["kind"] == "index":
                    folder.take_back([str(item) for item in pending.get("segments") or []],
                                     uid)
                return False
            if pending["kind"] == "index":
                # A generation match is necessary but cannot prove that this
                # batch is still represented. A real merge leaves evidence.
                folder.refresh()
                found = folder.read_view()
                if found.uid != uid:
                    return False
                if found.confirms(pending.get("segments") or []):
                    return True
                # The write itself could not be looked at (`unseen`). "Not stored"
                # is said of it when that is proved, and of nothing else.
                if pending.get("unseen") is True and folder.unwritten(
                        [str(item) for item in pending.get("segments") or []], found,
                        pending.get("record")):
                    return False
                return None
            return folder.acknowledged(str(pending.get("segment")), int(pending.get("size")),
                                       uid, float(pending.get("written") or 0.0))
        except EngineError as err:
            if err.status != 404:
                return None
            if pending["kind"] != "index":
                return False
        except Exception:  # noqa: BLE001 - whatever kept the store from answering
            return None
        # No such index, as far as it can be asked. What the call wrote is taken back
        # before "they are not stored" is said. A segment that stays, because a commit
        # record names it or because nothing says that the index is gone, may be part
        # of an index whose settings the store did not show (`_same_index`).
        try:
            left = self._folder(name, must_exist=False).take_back(
                [str(item) for item in pending.get("segments") or []], uid)
        except Exception:  # noqa: BLE001 - whatever kept the store from answering
            return None
        finally:
            self._folders.pop(name, None)
        return None if left else False

    def _same_index(self, folder: IndexFolder, name: str, uid: Optional[str],
                    written: List[str]) -> None:
        """After events were written: the index has to be the one they were written
        for. When it was deleted meanwhile, or deleted and made again, the segments
        name an index that is gone and nothing reads them; they are removed, and the
        call fails so that its caller knows the events are not stored.

        When the index cannot be looked at (the store does not answer), it is asked
        again for `check_seconds`. If it still cannot be, the call fails and says that
        it does not know (`EngineError.unknown`): the events are stored, and they are
        part of the index unless it was deleted meanwhile. Saying that they are
        ingested would be wrong in the one case, and a plain failure in the other; the
        caller is told which of the two it is not."""
        gone, what, last = None, "", None    # type: Optional[bool], str, Any
        until, pause = time.monotonic() + self.check_seconds, 0.0
        while gone is None:
            if pause:
                time.sleep(pause)
            try:
                gone, what = folder.uid() != uid, "deleted and created again"
            except EngineError as err:
                if err.status == 404:
                    # No settings, each time they were asked for and in no listing
                    # (`store.asked`): one such answer is not taken for it.
                    gone, what = True, "deleted"
                last = err
            except Exception as err:  # noqa: BLE001 - whatever kept the store from answering
                last = err
            if gone is None:
                if time.monotonic() >= until:
                    break
                pause = min(max(pause * 2, _CHECK_PAUSE), _CHECK_LONGEST,
                            max(until - time.monotonic(), 0.001))
        if gone is None:
            error = EngineError(
                "chunk engine: the events of this call were written for the index %r, and "
                "whether it is still the index they were written for could not be found "
                "out in %g seconds (%s). They are part of the index unless it was deleted "
                "or created again meanwhile. Sending them again stores them a second "
                "time if they are." % (name, self.check_seconds, last), status=503)
            error.unknown = True
            error.pending = {"kind": "index", "segments": list(written)}
            _settled(error, 0, 0)
            raise error
        if not gone:
            return
        left = folder.take_back(written, uid)
        self._folders.pop(name, None)
        if left and what == "deleted":
            # No settings, and this call did not take back what it wrote: a commit
            # record names it, somebody else took it away (a merge takes segments
            # in), the store did not answer, or it is a bucket that does not say that
            # the index was deleted (`IndexBucket.take_back`). The index took the
            # events, or may have. That is no "send them again". An index that was
            # created again is another index, whatever is left of this one.
            error = EngineError(
                "chunk engine: the index %r looked %s after events were written to it, "
                "and what this call wrote was not taken back: a commit record names it, "
                "it is no longer where it was written, the store did not answer, or the "
                "bucket does not say that the index was deleted. "
                "Whether the events are stored cannot be told now. Sending them again "
                "stores them a second time if they are." % (name, what), status=503)
            error.unknown = True
            error.pending = {"kind": "index", "segments": list(written)}
            _settled(error, 0, 0)
            raise error
        error = EngineError("chunk engine: the index %r was %s while events were written "
                            "to it: the events of this call are not in it. Send them again."
                            % (name, what), status=409)
        _settled(error, 0, 0)
        raise error

    def _tidy(self, folder: IndexFolder) -> bool:
        """Merge small segments when enough have gathered and nobody else is at it,
        and name the segments of new events in the commit record of the index when
        they are old enough (`IndexFolder.seal`). In a bucket, also delete the segments
        a merge replaced a while ago, and write the object that holds the footers of
        the segments when it is due.

        True when it had the lock of the index and did what was due. False when
        nothing was due, when another writer had the lock, and when the engine gave
        the round up (`EngineError`: other writers kept changing the segments, a
        store did not answer, a lease was taken). That is no error of whoever asked,
        and the next round tries again. Anything else is raised, and `_maintain`
        keeps it from a call that stored events."""
        try:
            looked = folder.survey()
            found = looked.found
            # A node that is leaving starts no merge. What is quick is still done: the
            # segments of new events are named in the commit record, and the footers
            # object is written.
            merge = maintain.wants_merge(looked.live()) and not self.leaving()
            overdue = folder.overdue(found)
            if not merge and not overdue and not folder.seal_due(looked) \
                    and not folder.footers_due(found):
                return False
            with folder.locked(wait=False) as held:
                if held and merge:
                    maintain.compact(folder, leaving=self.leaving)      # sweeps first
                elif held and overdue:
                    folder.sweep()
                if held:
                    # The segments of new events that are old enough are named in the
                    # commit record: from then on the loss of one is noticed.
                    folder.seal()
                    folder.write_footers()
                return bool(held)
        except EngineError:
            return False  # the events are stored; the next call tries the merge again

    def compact(self, name: str) -> int:
        """Merge the index's small segments and chunks now, and return the number of
        merges. Not part of the engine contract."""
        folder = self._folder(name)
        with folder.locked():
            done = maintain.compact(folder, force=True)
            folder.seal(force=True)
            folder.write_footers(force=True)
            return done

    def repair(self, name: str, without_record: bool = False,
               unacknowledged: Optional[str] = None) -> Dict[str, Any]:
        """Go on without the segments an index has lost. The commit record of an index
        and the receipts name its segments, and a search fails while one of them is
        not stored (`IndexFolder.survey`): it would answer without that segment's
        events. This writes a record without them, so the index is searched again,
        with what is left. Returns `{"index", "lost_segments", "record_rewritten"}`:
        the list is empty when no segment was lost, and nothing was written when the
        index was whole.

        When the record itself is gone or cannot be read, this refuses (409): what is
        stored does not say which merges and deletions were completed. With
        `without_record` it writes a record from the stored segments all the same,
        which can bring back events that were deleted (`IndexFolder.repair`). It
        refuses as well (409), and changes nothing, where what is stored can be read
        as two different indexes (`IndexFolder.undecided`).

        `"unacknowledged"` in the answer lists the segments of new events that are
        stored without a receipt of any kind, each as `{"segment", "events",
        "bytes"}`: they are not part of the index, and nothing says whether their
        writer was stopped before it was done or their receipt was lost. With
        `unacknowledged="adopt"` they are taken in, with `"drop"` removed
        (`IndexFolder.repair`); `"unacknowledged_action"` says which was done.
        `"assumed"`, when there are any, lists in the same form the segments of new
        events that `without_record` took in although no receipt stands for them: the
        lost record may have named them, and nothing that is stored says.
        `"deleted_events"`, when there are any, lists the segments that hold events
        a deletion had taken out of the index (`_deleted_again`). Not part of the
        engine contract."""
        folder = self._folder(name)
        uid = folder.uid()
        excluded = 0

        def prepare(segments: List[Segment]) -> List[Segment]:
            nonlocal excluded
            excluded, changed = self._prepare_adoption(name, folder, segments)
            return changed

        with folder.locked():
            self._held(folder, name, uid)
            lost, wrote, bare, assumed = folder.repair(
                without_record=without_record, unacknowledged=unacknowledged, prepare=prepare)
            folder.write_footers(force=True)
            # What is left to say: events a deletion took out that are stored again.
            # After a record was written from the segments alone, every segment is
            # asked: that is the repair that can bring deleted events back.
            looked = folder.survey(go_on=True)
            again = self._deleted_again(
                name, folder, looked.live() if wrote and without_record else
                looked.unsealed() if looked.record is not None else [])
        result = {"index": name, "lost_segments": lost, "record_rewritten": wrote,
                  "unacknowledged": [{"segment": segment.id, "events": segment.rows,
                                      "bytes": segment.size} for segment in bare],
                  "unacknowledged_action": unacknowledged if bare else None}
        if excluded:
            result["excluded_events"] = excluded
        if assumed:
            result["assumed"] = [{"segment": segment.id, "events": segment.rows,
                                  "bytes": segment.size} for segment in assumed]
        if again:
            result["deleted_events"] = again
        return result

    def _deleted_again(self, name: str, folder: IndexFolder,
                       segments: List[Segment]) -> List[Dict[str, Any]]:
        """Of some segments of the index, those that hold events which match a
        deletion that was completed after the events were written: each as
        `{"segment", "events", "query", "opstamp"}`, once for every such deletion.

        A deletion takes the events that match it out of every segment of the index,
        and ends with a commit record that names every segment. Events that were
        written before a deletion and match it were no part of the index then. A
        copy that keeps what the index removed stores their segment again, and its
        receipt with it. When every event of the segment had been deleted, no
        segment of the index holds any of them, so nothing says that it was ever
        taken out (`IndexFolder._merged`): its events were searched again, and
        `verify` passed. A record that `repair` wrote from the segments alone can
        name such a segment as well. When an event was written its chunk says,
        through every merge since (`IndexFolder.written_before`).

        The other way to hold such events is a writer that took longer than that
        allows from its segment to its receipt, with the deletion in between.
        Nothing is removed here: the answer says what was found, and the deletion
        can be made again. A deletion that was begun and not finished says nothing,
        and neither does one whose filter cannot be read."""
        tasks = [task for task in folder.meta().get("delete_tasks") or []
                 if isinstance(task, dict) and task.get("query") and not task.get("state")]
        found: List[Dict[str, Any]] = []
        token_hash = self.formats.token_hash
        for task in tasks if segments else ():
            opstamp = int(task.get("opstamp") or 0)
            plan: Any = None
            for segment in segments:
                old = folder.written_before(segment, opstamp / 1000.0)
                if old is None:
                    continue
                if plan is None:
                    try:
                        plan, _ = self._selection(name, task["query"], task.get("start"),
                                                  task.get("end"))
                    except EngineError:
                        break
                    need = need_of(plan.query)
                    low, high = time_bounds(plan.query)
                mask = segment.in_time(low, high)
                if mask and need != ANY:
                    try:
                        mask = chunk_mask(
                            need,
                            lambda token: segment.token_index().lookup(token_hash(token)),
                            segment.types_mask, mask)
                    except ValueError as err:
                        raise EngineError("chunk engine: the token index of %s cannot be "
                                          "read: %s" % (segment.path, err))
                events = 0
                for ordinal, info in enumerate(segment.chunks):
                    first = info.origins if info.origins is not None else (info.uid,)
                    if not info.rows or not (mask >> ordinal) & 1 \
                            or (old is not True and old.isdisjoint(first)):
                        continue
                    chunk = self.formats.decode(segment.chunk_bytes(ordinal))
                    rows = search.matching_ordinals(chunk, info, name, need, plan.matcher)
                    if old is True or info.origins is None:
                        events += len(rows)
                    elif rows:
                        events += sum(1 for row in chunk.rows(rows)
                                      if info.origins[row[ROW_ORIGIN]] in old)
                if events:
                    found.append({"segment": segment.id, "events": events,
                                  "query": task["query"], "opstamp": opstamp})
        return found

    def _prepare_adoption(self, name: str, folder: IndexFolder,
                          segments: List[Segment]) -> Tuple[int, List[Segment]]:
        """Apply deletions a segment missed while it had no receipt. Nothing is
        published until every candidate has been checked under the same lease."""
        meta = folder.meta()
        tasks = meta.get("delete_tasks") or []
        days = _days_of(meta)
        cutoff = int(time.time() - days * 86400) * 1000000000 if days else None
        if not tasks and not meta.get("opstamp") and cutoff is None:
            return 0, []
        if (meta.get("opstamp") and not tasks) or len(tasks) >= MAX_DELETE_TASKS:
            raise EngineError("chunk engine: cannot adopt segments in index %s because "
                              "its deletion history may be incomplete" % name, status=409)
        plans = []
        for task in tasks:
            if not isinstance(task, dict) or not task.get("query") or task.get("state"):
                raise EngineError("chunk engine: cannot adopt segments in index %s while "
                                  "a deletion is incomplete" % name, status=409)
            plan, _ = self._selection(name, task["query"], task.get("start"), task.get("end"))
            plans.append((task, need_of(plan.query), plan.matcher))

        active: List[Any] = []

        def mask_of(segment: Segment) -> int:
            active.clear()
            for task, need, matcher in plans:
                # A deletion remembers the segments it found without a receipt, so
                # that it reaches them whatever the clocks of two writers say. One
                # it does not name is passed over only when it was written after
                # the deletion. A segment that was part of the index when the
                # deletion ran, and is stored again without a receipt, is not named
                # either: the deletion took its events out once, and has to again.
                if segment.id not in (task.get("unacknowledged") or ()) \
                        and int(task.get("opstamp", 0)) < int(segment.created * 1000):
                    continue
                active.append((need, matcher))
            return (1 << len(segment.chunks)) - 1 if active or cutoff is not None else 0

        def pick(chunk: Any, info: ChunkInfo) -> List[int]:
            removed = set()
            if cutoff is not None:
                removed.update(i for i, row in enumerate(chunk.rows())
                               if (row_time(row) or 0) < cutoff)
            for need, matcher in active:
                removed.update(search.matching_ordinals(chunk, info, name, need, matcher))
            return list(removed)

        return maintain.stage_removals(folder, segments, lambda info: False, mask_of, pick)

    # -- Engine protocol: retention and deletion -----------------------------------

    def retention(self, name: str) -> Optional[int]:
        return _days_of(self._meta(name))

    def set_retention(self, name: str, days: Optional[int]) -> Optional[int]:
        _check_days(days)
        folder = self._folder(name)
        uid = folder.uid()
        with folder.locked():
            self._held(folder, name, uid)
            meta = folder.meta()
            meta["retention_days"] = days
            folder.write_meta(meta)
        return self.retention(name)

    def legal_hold(self, name: str) -> Optional[Dict[str, Any]]:
        """The mark of a legal hold the index carries in its settings, or None
        (`holdmark`). A 404 `EngineError` when the index does not exist."""
        return holdmark.of(self._meta(name))

    def set_legal_hold(self, name: str, mark: Optional[Dict[str, Any]]
                       ) -> Optional[Dict[str, Any]]:
        """Write the mark of a legal hold into the settings of the index, or take it
        out with None, and return what the settings carry afterwards. While they carry
        one, this engine removes nothing from the index: it expires no old event,
        deletes no matching event and does not delete the index."""
        kept = None if mark is None else holdmark.clean(mark)
        folder = self._folder(name)
        uid = folder.uid()
        with folder.locked():
            self._held(folder, name, uid)
            meta = folder.meta()
            if kept is None:
                meta.pop(holdmark.KEY, None)
            else:
                meta[holdmark.KEY] = kept
            folder.write_meta(meta)
        return self.legal_hold(name)

    def apply_retention(self, name: str, now: Optional[float] = None) -> int:
        """Remove the events older than the index's retention period. A chunk that is
        old as a whole goes without being read."""
        folder = self._folder(name)
        if self.retention(name) is None:
            # Nothing is too old, but an index that is no longer written to may still
            # hold segments a merge replaced: this is the call that comes regularly.
            self._tidy(folder)
            return 0
        with folder.locked():
            # The period as it is now, read with the lock held: it may have been made
            # longer or switched off since this call began, and events are removed by
            # the settings of the moment they go, not by older ones.
            meta = folder.meta()
            days = _days_of(meta)
            if days is None or holdmark.of(meta) is not None:
                # Under legal hold nothing is too old, whatever period the settings
                # carry: the mark is with the index, and the caller may not know it.
                return 0
            cutoff = int((time.time() if now is None else now) - days * 86400) * 1000000000

            def mask_of(segment: Segment) -> int:
                return segment.in_time(None, cutoff)

            def pick(chunk: Any, info: ChunkInfo) -> List[int]:
                return [ordinal for ordinal, row in enumerate(chunk.rows())
                        if (row_time(row) or 0) < cutoff]

            folder.sweep()
            removed = maintain.remove_rows(folder, lambda info: info.max_ns < cutoff,
                                           mask_of, pick)
            maintain.compact(folder)
            folder.seal(force=True)
            folder.write_footers(force=True)
        return removed

    def _selection(self, name: str, query: str, start: Optional[int], end: Optional[int],
                   within: Any = None) -> Tuple[Any, Any]:
        try:
            asked: Any = parse_query_text(query)
        except EngineError as err:
            raise _renamed(err)
        if within is not None:
            asked = {"bool": {"filter": [within, asked]}}
        return self._plan({"query": asked, "size": 0}, start, end), asked

    def delete_matching(self, name: str, query: str, start: Optional[int] = None,
                        end: Optional[int] = None) -> Dict[str, Any]:
        """Remove every event that matches `query` and lies in `[start, end)`. The
        removal is done when this returns, and the time range bounds the events
        themselves. Returns `{"opstamp", "create_timestamp"}`."""
        folder = self._folder(name)
        uid = folder.uid()
        plan, _ = self._selection(name, query, start, end)
        need = need_of(plan.query)
        low, high = time_bounds(plan.query)
        token_hash = self.formats.token_hash

        def mask_of(segment: Segment) -> int:
            mask = segment.in_time(low, high)
            if mask and need != ANY:
                try:
                    mask = chunk_mask(
                        need, lambda token: segment.token_index().lookup(token_hash(token)),
                        segment.types_mask, mask)
                except ValueError as err:
                    raise EngineError("chunk engine: the token index of %s cannot be read: %s"
                                      % (segment.path, err))
            return mask

        def pick(chunk: Any, info: ChunkInfo) -> List[int]:
            return search.matching_ordinals(chunk, info, name, need, plan.matcher)

        with folder.locked():
            self._held(folder, name, uid)
            holdmark.refuse(folder.meta(), name, "no event in it can be deleted")
            folder.sweep()
            # The task is written down before the first event goes, as `started`: a
            # deletion that stops before it is done (an error, the machine) has then
            # left a record that it was begun, and is not a deletion nobody knows of.
            meta = folder.meta()
            now = time.time()
            opstamp = max(int(meta.get("opstamp") or 0) + 1, int(now * 1000))
            task: Dict[str, Any] = {"opstamp": opstamp, "create_timestamp": int(now),
                                    "query": query, "state": STARTED}
            # A segment without a receipt is invisible to remove_rows. Record its
            # identity so a later repair cannot reintroduce deleted rows, even when
            # the two writers' clocks differ.
            looked, left = folder.settled_view(folder.survey)
            # One whose receipt says "published" when it is asked for by its name,
            # after every look that left the segment out, is part of the index, and
            # the deletion would pass over its events and say that it is done.
            hidden = [segment.id for segment, said in left if said == store.LATE]
            if hidden:
                raise EngineError(
                    "chunk engine: the index %s holds %d published segments (%s) that "
                    "%d looks at it left out: their receipts are not listed and were "
                    "said not to be there, and are there when they are asked for again. "
                    "A deletion would pass over their events, so no event was deleted. "
                    "Run it again." % (name, len(hidden), ", ".join(hidden[:3]),
                                       store.RECEIPT_LOOKS), status=503)
            task["unacknowledged"] = sorted(segment.id for segment in looked.unacked)
            if start is not None:
                task["start"] = start
            if end is not None:
                task["end"] = end
            meta["opstamp"] = opstamp
            meta["delete_tasks"] = (list(meta.get("delete_tasks") or []) + [task])[
                -MAX_DELETE_TASKS:]
            folder.write_meta(meta)
            if need != ANY:
                # In a bucket: what the token indexes are asked, fetched side by side.
                remote.warm_token_indexes(
                    [segment for segment in folder.live()
                     if segment.remote is not None and segment.in_time(low, high)],
                    [token_hash(token) for token in tokens_of(need)])
            maintain.remove_rows(folder, lambda info: False, mask_of, pick)
            # Done: this task, and every earlier one for the same events that was
            # begun and not finished, which this one has finished.
            meta = folder.meta()
            tasks = []
            for item in meta.get("delete_tasks") or []:
                if isinstance(item, dict) and item.get("state") == STARTED \
                        and item.get("query") == query and item.get("start") == start \
                        and item.get("end") == end:
                    item = dict((key, value) for key, value in item.items()
                                if key != "state")
                tasks.append(item)
            meta["delete_tasks"] = tasks
            folder.write_meta(meta)
            folder.seal(force=True)
            folder.write_footers(force=True)
        return {"opstamp": opstamp, "create_timestamp": task["create_timestamp"]}

    def delete_tasks(self, name: str) -> List[Dict[str, Any]]:
        """The deletions the index remembers, the oldest first, in the shape of
        Quickwit's delete tasks. One that was begun and did not finish (the call
        failed, or the machine stopped) says `"state": "started"`. A deletion is one
        commit record, so none of its events are gone or all of them are; the same
        deletion run again finishes it either way."""
        tasks = []
        for item in self._meta(name).get("delete_tasks") or []:
            if isinstance(item, dict):
                task = {"opstamp": int(item.get("opstamp") or 0),
                        "create_timestamp": item.get("create_timestamp"),
                        "query": item.get("query")}
                if item.get("state") == STARTED:
                    task["state"] = STARTED
                tasks.append(task)
        return sorted(tasks, key=lambda task: task["opstamp"])

    def splits(self, name: str) -> List[Dict[str, Any]]:
        """The segments that hold events, in the shape of Quickwit's splits. A deletion
        is applied before `delete_matching` returns, so every segment has had every
        task: `delete_opstamp` is past the newest one. A segment whose receipt the
        look was not shown is looked for again first (`IndexFolder.settled_view`)."""
        folder = self._folder(name)
        applied = max(int(folder.meta().get("opstamp") or 0), int(time.time() * 1000)) + 1
        return [{"split_id": segment.id, "state": "Published", "delete_opstamp": applied,
                 "create_timestamp": int(segment.created), "num_docs": segment.rows}
                for segment in folder.settled_view()[0].live() if segment.rows]

    def count_delete_query(self, name: str, query: str, start: Optional[int] = None,
                           end: Optional[int] = None, within: Any = None) -> int:
        _, asked = self._selection(name, query, start, end, within)
        found = self.search([name], {"size": 0, "track_total_hits": True, "query": asked},
                            start, end)
        return exact_total(found)


def _check_days(days: Any) -> None:
    if days is not None and (isinstance(days, bool) or not isinstance(days, int) or days < 1):
        raise EngineError("retention must be a whole number of days, 1 or more")
