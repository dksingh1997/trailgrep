"""A reader: a process that reads chunks of the chunk engine for the searches another
process plans.

    trailgrep node search --listen 0.0.0.0:8291 --workers 8

The process that plans a search (the server, or a `trailgrep search` command) knows
which chunks can hold a match. It sends each node some of them, as the names of
segments and the numbers of chunks in them, with the body of the search. A node
reads those chunks from the place its own engine address names (the same bucket, or
a folder it sees as well), with its own worker processes and its own cache, and
answers per chunk with the count of matches, what the aggregations read, and which
rows can be on the page: what a worker process of one machine answers
(`engine.chunk.fanout`). The planner puts the answers together, so a search gives
the same result whoever read the chunks.

A node keeps nothing but its cache. It can be started and stopped at any time; the
planner reads the chunks of a node that does not answer somewhere else.

    GET  /healthz      {"ok": true, "role": "search", "workers": 8}   not signed
    GET  /readyz       available to take new work, not signed
    GET  /metrics      Prometheus text, read-only bearer token
    POST /v1/scan      the answers of `search.scan_chunk` for some chunks; with them the
                       planner names the object that holds the footers of the segments
    POST /v1/page      rows of some chunks, for the page of a search
    GET  /v1/stats     what the node has done since it started

The /v1 endpoints require the cluster signature (`signing.py`).
"""

from __future__ import annotations

import hashlib
import io
import itertools
import json
import os
import re
import socket
import sys
import threading
import time
from collections import OrderedDict
from concurrent.futures import Future, wait
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Iterator, List, Optional, Tuple

from .. import searchguard
from ..engine import EngineError
from ..engine.chunk import fanout
from ..engine.chunk.segment import Vanished
from . import signing, telemetry, wire
from .readerpool import Busy, ReaderPool
from .transport import REUSE, NodeServer

__all__ = ["SearchNode", "make_server", "serve", "DEFAULT_PORT", "SCAN_PATH", "PAGE_PATH",
           "HEALTH_PATH", "STATS_PATH", "MAX_REQUEST_BYTES", "REPLY_CACHE_VARIABLE"]

DEFAULT_PORT = 8291
SCAN_PATH, PAGE_PATH, HEALTH_PATH, STATS_PATH = "/v1/scan", "/v1/page", "/healthz", "/v1/stats"
MAX_REQUEST_BYTES = 64 << 20
#: `<index folder>/<segment>.tgs`: all a node opens.
_SEGMENT_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*\.tgs\Z")
#: The folder of an index, and the object in it that holds the footers of its segments.
_INDEX_FOLDER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\Z")
_FOOTERS_NAME = re.compile(r"footers\.[0-9]+-[0-9a-f]{8}\.tgf\Z")
#: What a process reads itself, it reads one request at a time: the segments it has
#: open and the job it is on are kept per process (`fanout`), not per node object.
_SERIAL = threading.Lock()
_JOBS = itertools.count(1)
_SCAN_BYTES = 64 << 20
_SCAN_ENTRIES = 65536
_SCAN_ITEM_BYTES = 256 << 10
#: How many bytes of whole replies a node keeps (`_Replies`): a number of bytes or a
#: size such as `8MiB`, as `TRAILGREP_CHUNK_CACHE_BYTES` is written. `0` keeps none:
#: every request is then answered from the chunks, or from the scans of `_Scans`.
REPLY_CACHE_VARIABLE = "TRAILGREP_CHUNK_REPLY_CACHE_BYTES"
_REPLY_BYTES = 8 << 20
#: Fixed: the most replies kept and the largest one that is kept. Together they bound
#: what the setting above can make a node hold, at 256 MiB.
_REPLY_ENTRIES = 512
_REPLY_ITEM_BYTES = 512 << 10


@contextmanager
def _serial() -> Iterator[None]:
    """Allow waiting readers to notice their deadline or a lost planner."""
    while True:
        delay = searchguard.wait_time(None)
        if _SERIAL.acquire(timeout=-1 if delay is None else delay):
            break
    try:
        searchguard.check()
        yield
    finally:
        _SERIAL.release()


def _shared(future: Future) -> Any:
    if not future.done():
        while not future.done():
            wait([future], timeout=searchguard.wait_time(None))
        searchguard.check()
    return future.result()


class _Replies:
    """Encoded answers for exact batches of immutable chunks on one node.

    The planner still discovers the live segments and sends every RPC. The key
    includes the operation and all the wire bytes, including the ordered items,
    segment identities, row selectors, scan flags, query and footer versions.
    Store only the reply body. Sign it for the current authenticated request.
    """

    def __init__(self, limit: Optional[int] = None) -> None:
        #: The most bytes kept: None is `_REPLY_BYTES`, 0 keeps no reply.
        self.limit = limit
        self.lock = threading.Lock()
        self.saved: OrderedDict[Tuple[str, bytes], Tuple[bytes, int]] = OrderedDict()
        self.size = self.hits = self.misses = self.evictions = 0

    def _most(self) -> int:
        return _REPLY_BYTES if self.limit is None else self.limit

    def get(self, key: Tuple[str, bytes]) -> Optional[Tuple[bytes, int]]:
        with self.lock:
            item = self.saved.get(key)
            if item is None:
                self.misses += 1
            else:
                self.saved.move_to_end(key)
                self.hits += 1
            return item

    def put(self, key: Tuple[str, bytes], data: bytes, chunks: int) -> None:
        most = self._most()
        if len(data) > min(most, _REPLY_ITEM_BYTES):
            return
        with self.lock:
            # Another request can have filled this entry while we were reading.
            if key in self.saved:
                return
            self.saved[key] = data, chunks
            self.size += len(data)
            while self.size > most or len(self.saved) > _REPLY_ENTRIES:
                self.size -= len(self.saved.popitem(last=False)[1][0])
                self.evictions += 1

    def stats(self) -> Dict[str, int]:
        with self.lock:
            return {"hits": self.hits, "misses": self.misses,
                    "entries": len(self.saved), "bytes": self.size, "limit": self._most(),
                    "evictions": self.evictions}


class _Scans:
    """Share work on immutable chunks, including across overlapping requests.

    The planner still selects the current segments on *every* search. A node
    serves only exact matches of body, segment, size, ordinal, index and scan
    flags. Keep JSON bytes to bound resident payloads and isolate later users
    from mutations. The second limit bounds storage for keys and tiny counts.
    """

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.saved: OrderedDict[bytes, bytes] = OrderedDict()
        self.pending: Dict[bytes, Tuple[Future, int]] = {}
        self.size = self.hits = self.shared = self.misses = self.evictions = 0

    def read(self, payload: Any, items: List[Any], run: Any) -> List[Any]:
        # Hash each item with the complete packed body, preserving key order.
        # Never retain the request, including a potentially very large query.
        # Weighed answers (`search.scan_chunk`) are other answers than plain ones.
        body = hashlib.sha256(wire.dumps(payload["body"])
                              + (b"\0weigh" if payload.get("weigh") is True else b"")).digest()
        keys = [hashlib.sha256(body + wire.dumps(item)).digest() for item in payload["items"]]
        flight: Future = Future()
        owned: List[bytes] = []
        todo = []
        answers: List[Any] = []
        with self.lock:
            for key, item in zip(keys, items):
                saved = self.saved.get(key)
                if saved is not None:
                    self.saved.move_to_end(key)
                    self.hits += 1
                    answers.append(saved)
                    continue
                if key not in self.pending:
                    self.pending[key] = (flight, len(todo))
                    owned.append(key)
                    todo.append(item)
                    self.misses += 1
                else:
                    self.shared += 1
                answers.append(self.pending[key])

        # Finish everything we own before waiting on other requests. No lock
        # spans a bucket read, worker dispatch, encoding, or wait.
        if todo:
            try:
                results = run(todo)
                if len(results) != len(todo):
                    raise wire.WireError("incomplete scan from a worker")
                encoded = []
                for key, result in zip(owned, results):
                    raw = json.dumps(result, separators=(",", ":")).encode("utf-8")
                    if len(raw) <= _SCAN_ITEM_BYTES:
                        encoded.append((key, raw))
                with self.lock:
                    for key, raw in encoded:
                        self.saved[key] = raw
                        self.size += len(raw)
                        while self.size > _SCAN_BYTES or len(self.saved) > _SCAN_ENTRIES:
                            self.size -= len(self.saved.popitem(last=False)[1])
                            self.evictions += 1
                flight.set_result(results)
            except BaseException as error:
                flight.set_exception(error)
                raise
            finally:
                with self.lock:
                    for key in owned:
                        del self.pending[key]
        retry = []
        for at, answer in enumerate(answers):
            try:
                answers[at] = (json.loads(answer) if isinstance(answer, bytes)
                               else _shared(answer[0])[answer[1]])
            except (searchguard.SearchCancelled, searchguard.SearchTimeout):
                # A shared scan's owner might have lost a hedge race. Only
                # abandon our own client if our own budget has expired.
                searchguard.check()
                retry.append(at)
        if retry:
            recovered = run([items[at] for at in retry])
            if len(recovered) != len(retry):
                raise wire.WireError("incomplete retry of shared scan")
            for at, answer in zip(retry, recovered):
                answers[at] = answer
        return answers

    def stats(self) -> Dict[str, int]:
        with self.lock:
            return {"hits": self.hits, "shared": self.shared, "misses": self.misses,
                    "entries": len(self.saved), "bytes": self.size, "pending": len(self.pending),
                    "limit": _SCAN_BYTES, "evictions": self.evictions}


class SearchNode(object):
    """What a node does with a request, without the HTTP around it.

    engine: a chunk engine at the address the planner's engine has.
    key: the cluster key. workers: worker processes; fewer than 2 reads in the
    process itself, one request at a time. reply_cache_bytes: how many bytes of
    whole replies are kept (None: what `TRAILGREP_CHUNK_REPLY_CACHE_BYTES` says, 8 MiB
    when it is not set; 0: none).
    """

    def __init__(self, engine: Any, key: bytes, workers: Optional[int] = None,
                 reply_cache_bytes: Any = None) -> None:
        if getattr(engine, "name", None) != "chunk":
            raise ValueError("a search node reads the indexes of the chunk engine: set "
                             "TRAILGREP_ENGINE=chunk and the engine address the server has")
        if not key:
            raise ValueError("a search node needs the cluster key: set %s"
                             % (signing.KEY_VARIABLE,))
        self.engine = engine
        self.key = key
        self.workers = max(0, int(engine.scan_workers if workers is None else workers))
        self.reference = not engine.formats.compact
        self._fan: Optional[fanout.Fan] = None
        self._fan_lock = threading.Lock()
        self._scans = _Scans()
        # A size that is none is an `EngineError`, when the node starts.
        from ..engine.chunk.remote import _size

        self._replies = _Replies(_size(reply_cache_bytes, REPLY_CACHE_VARIABLE, _REPLY_BYTES))
        #: `hung_up`: the asker closed the connection before its answer was written
        #: (a planner that gave up on this node, or asked another one as well).
        self._counts = {"scans": 0, "pages": 0, "chunks": 0, "refused": 0, "failed": 0,
                        "hung_up": 0, "busy_seconds": 0.0, "last_progress_timestamp_seconds": 0.0}
        self._count_lock = threading.Lock()
        self.started = time.time()
        self.admission = ReaderPool()
        self.monitor = telemetry.NodeMetrics("reader", self.stats, self.ready)

    # -- the chunks a request names ----------------------------------------------------

    def _locator(self, key: Any, size: Any) -> Any:
        """What opens a segment in a worker process (`Segment.locator`), from the name
        the planner gave: only a segment of an index under this node's own address."""
        if not isinstance(key, str) or not _SEGMENT_KEY.match(key) or ".." in key:
            raise wire.WireError("not the name of a segment: %r" % (key,))
        bucket = self.engine.bucket
        if bucket is not None:
            return ("bucket", bucket.spec, key, int(size))
        return os.path.join(self.engine.root, *key.split("/"))

    def _pool(self) -> Optional[fanout.Fan]:
        if self.workers < 2:
            return None
        with self._fan_lock:
            if self.admission.closing.is_set():
                raise searchguard.SearchCancelled("reader is stopping", status=499)
            if self._fan is None or self._fan.workers < 2:
                # The first use, or a pool that broke and gave up: a new one.
                self._fan = fanout.Fan(self.workers, self.reference, 0)
            return self._fan

    def _check_footers(self, items: List[Any], footers: Any) -> None:
        """Check even a request whose chunks are already cached."""
        if self.engine.bucket is None or footers is None:
            return
        if not isinstance(footers, dict):
            raise wire.WireError("the footers of a request are named in an object")
        for group in {item[0][2].rpartition("/")[0] for item in items}:
            if group not in footers:
                continue
            named = footers[group]
            if not (_INDEX_FOLDER.match(group) and isinstance(named, list) and len(named) == 2
                    and isinstance(named[0], str) and _FOOTERS_NAME.match(named[0])
                    and isinstance(named[1], int) and not isinstance(named[1], bool)
                    and named[1] >= 0):
                raise wire.WireError("not the name of a footers object: %r" % (named,))

    def _warm(self, pairs: List[Tuple[Any, int]], footers: Any = None) -> None:
        """In a bucket: fetch the chunks that are about to be read, side by side, into
        the cache the worker processes read from. `footers` is what the planner said
        of the object that holds the footers of the segments of each index, as
        `{index: [name, size]}`: the footers this node lacks come from it with one
        request, and not from the end of every segment."""
        bucket = self.engine.bucket
        if bucket is None:
            return
        from ..engine.chunk.remote import open_bucket, warm

        wanted: Dict[str, Dict[str, int]] = {}
        if footers is not None:
            for locator, _ in pairs:
                group, _, name = locator[2].rpartition("/")
                if group in footers:
                    wanted.setdefault(group, {})[name[:-len(".tgs")]] = int(locator[3])
        with _serial():
            for group in sorted(wanted):
                named = footers[group]
                # The bucket object the readers of this process share.
                open_bucket(bucket.spec).install_footers(group, named[0], named[1],
                                                         sorted(wanted[group].items()))
            segments = [(fanout._segment(locator, self.engine.formats), ordinal)
                        for locator, ordinal in pairs]
        # Keep strong references to these immutable segments after leaving the
        # process-wide LRU lock. Network transfers for unrelated scans can overlap.
        warm(segments)

    def _count(self, name: str, amount: Any = 1) -> None:
        with self._count_lock:
            self._counts[name] += amount
            if name in ("scans", "pages"):
                self._counts["last_progress_timestamp_seconds"] = time.time()

    # -- the requests --------------------------------------------------------------------

    def scan(self, payload: Any) -> Any:
        """`{"body": ..., "items": [[segment, size, chunk, index, inside, within,
        paged], ...]}` to the packed answers, in the order of the items. With
        `"weigh": true` the aggregation documents of a chunk come with the number of
        events each stands for, and not once per event (`search.scan_chunk`): a
        planner that can read that asks for it."""
        started = time.monotonic()
        weigh = payload.get("weigh") is True
        body = wire.unpack(payload["body"])
        if not isinstance(body, dict):
            raise wire.WireError("the body of a search is an object")
        items = [(self._locator(key, size), int(ordinal), str(index), bool(inside),
                  bool(within), bool(paged))
                 for key, size, ordinal, index, inside, within, paged in payload["items"]]
        footers = payload.get("footers")
        self._check_footers(items, footers)
        results = self._scans.read(payload, items,
                                   lambda todo: self._scan(body, todo, footers, weigh))
        self._count("scans")
        self._count("chunks", len(items))
        self._count("busy_seconds", time.monotonic() - started)
        return results

    def _scan(self, body: Dict[str, Any], items: List[Any], footers: Any,
              weigh: bool = False) -> List[Any]:
        self._warm([(item[0], item[1]) for item in items], footers)
        results = None
        pool = self._pool()
        if pool is not None:
            results = pool.scan(body, items, weigh)
        if results is None:
            with _serial():
                results = fanout.scan(("node-%d-%d" % (os.getpid(), next(_JOBS)), body,
                                       self.reference, items, weigh))
        return wire.pack_scanned(results)

    def page(self, payload: Any) -> Any:
        """`{"items": [[segment, size, chunk, index, rows], ...]}` to, for each item,
        its rows as `[row, number of the event]`."""
        started = time.monotonic()
        items = [(self._locator(key, size), int(ordinal), str(index),
                  [int(row) for row in rows])
                 for key, size, ordinal, index, rows in payload["items"]]
        self._check_footers(items, payload.get("footers"))
        self._warm([(item[0], item[1]) for item in items], payload.get("footers"))
        results = None
        pool = self._pool()
        if pool is not None:
            results = pool.page(items)
        if results is None:
            with _serial():
                results = fanout.page((self.reference, items))
        self._count("pages")
        self._count("chunks", len(items))
        self._count("busy_seconds", time.monotonic() - started)
        return wire.pack(results)

    def ready(self) -> bool:
        return self.admission.ready()

    def health(self) -> Dict[str, Any]:
        result = {"ok": True, "role": "search", "workers": max(1, self.workers)}
        if not self.ready():
            result["ready"] = False
        return result

    def stats(self) -> Dict[str, Any]:
        with self._count_lock:
            out: Dict[str, Any] = dict(self._counts)
        out["busy_seconds"] = round(out["busy_seconds"], 3)
        out["scan_cache"] = self._scans.stats()
        out["reply_cache"] = self._replies.stats()
        out["workers"] = max(1, self.workers)
        out["pool"] = self.admission.stats()
        fan = self._fan
        out["worker_restarts_total"] = fan.replaced if fan is not None else 0
        out["workers_alive"] = (1 if self.workers < 2 else
                                fan.alive() if fan is not None else 0)
        out["uptime_seconds"] = round(time.time() - self.started, 1)
        bucket = self.engine.bucket
        if bucket is not None:
            # What this process asked of the bucket for the chunks it was sent: the
            # object its readers share (`remote.open_bucket`), not the engine's own.
            from ..engine.chunk.remote import open_bucket

            out["bucket"] = open_bucket(bucket.spec).stats()
        return out

    def encoded_answer(self, path: str, body: bytes) -> bytes:
        """Only called after authenticating a POST. Never reuse errors or signatures."""
        key = (path, hashlib.sha256(body).digest())
        hit = self._replies.get(key)
        if hit is not None:
            data, chunks = hit
            self._count("scans" if path == SCAN_PATH else "pages")
            self._count("chunks", chunks)
            return data
        try:
            payload = wire.loads(body)
            answer = self.answer(path, payload)
            data = wire.dumps(answer)
        except wire.WireError as err:
            return wire.dumps({"error": {"kind": "wire", "message": str(err)}})
        results = answer.get("results")
        if isinstance(results, list) and results and len(results) == len(payload["items"]):
            if path == SCAN_PATH or (path == PAGE_PATH and all(
                    isinstance(rows, list) and len(rows) == len(item[4])
                    for rows, item in zip(results, payload["items"]))):
                self._replies.put(key, data, len(results))
        return data

    def answer(self, path: str, payload: Any) -> Dict[str, Any]:
        """The answer to a signed request, as `{"results": ...}` or `{"error": ...}`.
        An error of the index is told as it is; the planner then does what it does
        when a worker process of its own says the same."""
        try:
            if path == SCAN_PATH:
                return {"results": self.scan(payload)}
            if path == PAGE_PATH:
                return {"results": self.page(payload)}
            raise wire.WireError("no such request: %s" % (path,))
        except Vanished as err:
            return {"error": {"kind": "vanished", "message": str(err)}}
        except (searchguard.SearchCancelled, searchguard.SearchTimeout):
            raise
        except EngineError as err:
            self._count("failed")
            return {"error": {"kind": "engine", "message": str(err),
                              "status": getattr(err, "status", None)}}
        except wire.WireError as err:
            self._count("failed")
            return {"error": {"kind": "wire", "message": str(err)}}
        except (KeyError, TypeError, ValueError) as err:
            self._count("failed")
            return {"error": {"kind": "wire", "message": "%s: %s" % (type(err).__name__, err)}}
        except Exception as err:  # noqa: BLE001 - said to the planner, which reads elsewhere
            self._count("failed")
            return {"error": {"kind": "node", "message": "%s: %s" % (type(err).__name__, err)}}

    def close(self) -> None:
        self.admission.stop()
        with self._fan_lock:
            fan, self._fan = self._fan, None
        if fan is not None:
            fan.close()
        self.engine.close()


class _ReaderInput(io.RawIOBase):
    """One deadline for the request line and all headers, even on a reused socket."""

    def __init__(self, connection: socket.socket) -> None:
        self.connection = connection
        self.until = 0.0
        self.left = 0

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        if self.until:
            remaining = self.until - time.monotonic()
            if remaining <= 0 or self.left <= 0:
                raise socket.timeout("reader header limit exceeded")
            self.connection.settimeout(remaining)
            size = self.connection.recv_into(buffer, min(self.left, len(buffer)))
            self.left -= size
            return size
        return self.connection.recv_into(buffer)


class _BodyMismatch(Exception):
    """The signed digest did not match the bytes on the wire."""


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "trailgrep-node"
    disable_nagle_algorithm = True
    wbufsize = 16384
    sys_version = ""

    def setup(self) -> None:
        super().setup()
        # Keep one buffered stream across headers and body so bytes arriving
        # with the last header are not lost. Limit every underlying receive.
        self.rfile.close()
        self._input = _ReaderInput(self.connection)
        self.rfile = io.BufferedReader(self._input)
        self._first = True

    def handle_one_request(self) -> None:
        seconds = self.server.connection_timeout if self._first else 1.0
        self._input.until = time.monotonic() + seconds
        self._input.left = 32 << 10
        super().handle_one_request()

    def parse_request(self) -> bool:
        if not super().parse_request():
            return False
        if self._first and not self.server.headers_ready(self.connection):
            self.close_connection = True
            return False  # the incomplete connection was retired under pressure
        self._first = False
        self._input.until = 0.0
        self.connection.settimeout(10.0)
        return True

    def log_message(self, *args: Any) -> None:    # the node keeps counts, not a log
        return

    def _send(self, status: int, body: bytes, signature: Optional[str] = None,
              kind: str = "application/octet-stream") -> None:
        self.send_response(status)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        if signature is not None:
            self.send_header(signing.SIGNATURE_HEADER, signature)
        # Only negotiate short reuse for authenticated work. Refuse to hold
        # a socket idle once it could displace active requests or probes.
        reuse = status == 200 and signature is not None and self.headers.get(REUSE) == "1"
        if reuse and self.server.keep(self.connection):
            self.send_header(REUSE, "1")
        else:
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()
        if reuse and not self.close_connection:
            self.connection.settimeout(1)

    def _signed(self, method: str, digest: str) -> Optional[str]:
        """The signature of the request when it is good, else None after a 401."""
        node: SearchNode = self.server.node     # type: ignore[attr-defined]
        signature = self.headers.get(signing.SIGNATURE_HEADER)
        if not signing.verify_digest(node.key, method, self.path, digest,
                                     self.headers.get(signing.TIME_HEADER), signature,
                                     budget=self.headers.get("X-Trailgrep-Budget-Ms", ""),
                                     reuse=self.headers.get(REUSE, "")):
            node._count("refused")
            self._send(401, b"not signed with the cluster key\n")
            return None
        return signature

    def _reply(self, request_signature: str, value: Any) -> None:
        node: SearchNode = self.server.node     # type: ignore[attr-defined]
        try:
            body = wire.dumps(value)
        except wire.WireError as err:
            body = wire.dumps({"error": {"kind": "wire", "message": str(err)}})
        self._send(200, body, signing.sign_reply(node.key, request_signature, 200, body))

    def do_GET(self) -> None:  # noqa: N802 - the name http.server asks for
        node: SearchNode = self.server.node     # type: ignore[attr-defined]
        if self.path == HEALTH_PATH:
            # Plain JSON: a load balancer and a person with curl read it as well.
            body = json.dumps(node.health(), sort_keys=True).encode("utf-8") + b"\n"
            self._send(200, body, kind="application/json")
            return
        if self.path in ("/metrics", "/readyz"):
            auth = self.headers.get_all("Authorization", [])
            status, kind, data = node.monitor.response(self.path, auth[0] if len(auth) == 1 else "")
            self._send(status, data, kind=kind)
            return
        if self.path == STATS_PATH:
            signature = self._signed("GET", hashlib.sha256(b"").hexdigest())
            if signature is not None:
                self._reply(signature, {"results": node.stats()})
            return
        self._send(404, b"not found\n")

    def do_POST(self) -> None:  # noqa: N802
        node: SearchNode = self.server.node     # type: ignore[attr-defined]
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if ("Transfer-Encoding" in self.headers or
                (hasattr(self.headers, "get_all") and any(
                    len(self.headers.get_all(name, [])) > 1 for name in
                    ("Content-Length", signing.SIGNATURE_HEADER, signing.TIME_HEADER,
                     signing.BODY_HEADER, REUSE, "X-Trailgrep-Budget-Ms")))):
            self.close_connection = True
            self._send(400, b"ambiguous request headers\n")
            return
        if length < 0 or length > MAX_REQUEST_BYTES:
            self.close_connection = True
            self._send(413, b"the request is too large\n")
            return
        digest = self.headers.get(signing.BODY_HEADER, "")
        signature = self._signed("POST", digest)
        if signature is None:
            self.close_connection = True
            return
        limit = float(node.admission.timeout)
        text = self.headers.get("X-Trailgrep-Budget-Ms", "")
        if text and len(text) <= 10 and text.isascii() and text.isdigit():
            limit = min(limit, max(1, int(text)) / 1000)
        until = time.monotonic() + limit
        try:
            from ..server.httpd import _disconnected
            next_poll = time.monotonic() + 0.05

            def disconnected() -> bool:
                nonlocal next_poll
                if node.admission.closing.is_set():
                    return True
                now = time.monotonic()
                if now < next_poll:
                    return False
                next_poll = now + 0.05
                return _disconnected(self.connection)

            left = until - time.monotonic()
            if left <= 0:
                raise searchguard.SearchTimeout("reader deadline", status=504)
            with searchguard.budget(left, cancelled=disconnected), node.admission.request(length):
                searchguard.check()
                # Charge the declared length before reading, even when the body
                # is interrupted or turns out not to match the signed digest.
                body = self._read_body(length, until)
                if hashlib.sha256(body).hexdigest() != digest:
                    raise _BodyMismatch
                searchguard.check()
                data = node.encoded_answer(self.path, body)
                searchguard.check()
                self._send(200, data, signing.sign_reply(node.key, signature, 200, data))
        except _BodyMismatch:
            self.close_connection = True
            node._count("refused")
            self._send(401, b"body does not match the signed request\n")
        except Busy:
            self.close_connection = True
            self._send(429, b"reader busy\n")
        except (searchguard.SearchTimeout, socket.timeout):
            self.close_connection = True
            self._send(504, b"reader deadline exceeded\n")
        except searchguard.SearchCancelled:
            self.close_connection = True
            node._count("hung_up")

    def _read_body(self, length: int, until: float) -> bytes:
        # read1 performs at most one underlying read. A trickle of data must
        # never renew the deadline, including time spent in the reader queue.
        data = bytearray()
        while len(data) < length:
            left = until - time.monotonic()
            if left <= 0:
                raise searchguard.SearchTimeout("reader body deadline", status=504)
            timeout = min(10.0, left)
            if timeout != self.connection.gettimeout():
                self.connection.settimeout(timeout)
            try:
                block = self.rfile.read1(min(length - len(data), 65536))
            except socket.timeout as exc:
                raise searchguard.SearchTimeout("reader body timeout", status=504) from exc
            if not block:
                raise searchguard.SearchCancelled("incomplete request")
            data.extend(block)
        return bytes(data)


class _Server(NodeServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128

    def __init__(self, address: Tuple[str, int], node: SearchNode) -> None:
        self.node = node
        self.connection_timeout = min(3, node.admission.timeout)
        # Leave room for probes and signed stats when the search queue is full.
        limit = node.admission.capacity + node.admission.queue_capacity
        self._pending: Dict[Any, str] = {}
        self._peer_limit = max(4, min(64, limit))
        self._keepers: set = set()
        self._keep_limit = min(8, node.admission.capacity)
        super().__init__(address, _Handler, max_connections=limit + 8 + self._keep_limit)

    def process_request(self, request: Any, client_address: Any) -> None:
        # Bound unfinished TLS handshakes and first headers per source and in
        # total. Retire the oldest incomplete peer to let a planner or probe
        # behind the same NAT make progress. Never evict an admitted request.
        peer = client_address[0]
        evicted = None
        with self._slot_lock:
            if len(self._pending) >= self._peer_limit:
                same = [conn for conn, ip in self._pending.items() if ip == peer]
                if len(same) >= self._peer_limit:
                    evicted = same[0]
            # Signed work, keepalives and handshakes all consume the same
            # transport slots. Leave room to accept probes while a retired
            # handler exits, but only retire peers still waiting for headers.
            if evicted is None and self._pending and len(self._claimed) >= self._max_connections - 4:
                evicted = next(iter(self._pending))
            if evicted is not None:
                del self._pending[evicted]
            self._pending[request] = peer
        if evicted is not None:
            self.node._count("refused")
            try:
                evicted.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        super().process_request(request, client_address)

    def headers_ready(self, request: Any) -> bool:
        with self._slot_lock:
            return self._pending.pop(request, None) is not None

    def keep(self, request: Any) -> bool:
        with self._slot_lock:
            if request in self._keepers:
                return True
            if len(self._keepers) >= self._keep_limit:
                return False
            self._keepers.add(request)
            return True

    def close_request(self, request: Any) -> None:
        with self._slot_lock:
            self._pending.pop(request, None)
            self._keepers.discard(request)
        super().close_request(request)

    def server_close(self) -> None:
        # Closing the listening socket alone leaves accepted connections open.
        with self._slot_lock:
            self._keep_limit = 0
            sockets = list(self._keepers) + list(self._pending)
            self._pending.clear()
            self._keepers.clear()
        for sock in sockets:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        super().server_close()

    def refuse(self, request: Any) -> None:
        self.node._count("refused")
        super().refuse(request)

    def handle_error(self, request: Any, client_address: Any) -> None:
        # A planner that waits no longer for this node hangs up, and the answer then
        # has nowhere to go. That is counted; it is not a fault of the node to print.
        if isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionError, TimeoutError)):
            self.node._count("hung_up")
            return
        ThreadingHTTPServer.handle_error(self, request, client_address)


def make_server(node: SearchNode, host: str = "127.0.0.1", port: int = DEFAULT_PORT) -> Any:
    """The listening server of a node; `serve_forever` runs it, `server_address` says
    where it listens (port 0 picks a free one)."""
    return _Server((host, int(port)), node)


def serve(node: SearchNode, host: str = "127.0.0.1", port: int = DEFAULT_PORT,
          ready: Any = None) -> None:
    """Answer requests until Ctrl-C or SIGTERM, then stop the worker processes."""
    from ..server.httpd import stop_on_terminate

    with stop_on_terminate():
        try:
            with make_server(node, host, port) as server:
                if ready is not None:
                    ready(server)
                server.serve_forever(poll_interval=0.5)
        except KeyboardInterrupt:
            pass
        finally:
            # Keep repeated SIGTERM from interrupting engine cleanup, including
            # cleanup after a failed TLS setup or bind.
            node.close()
