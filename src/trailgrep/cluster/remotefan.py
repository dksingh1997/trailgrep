"""Reading the chunks of one search on other machines.

`RemoteFan` is to search nodes what `engine.chunk.fanout.Fan` is to the worker
processes of one machine, and the search code uses either: `worth`, `scan`, `page`,
`workers`, `min_chunks`. It splits the chunks of a call among the nodes that answer,
in proportion to their worker processes, sends each its share in one request and
puts the answers back in order.

    TRAILGREP_CHUNK_SEARCH_NODES=http://10.0.0.5:8291,http://10.0.0.6:8291
    TRAILGREP_CHUNK_SEARCH_NODES=http://trailgrep-search:8291    one name, many addresses

A host name that stands for several addresses (a headless service in Kubernetes, a
service scaled up in Docker Compose) is asked for all of them every
`REFRESH_SECONDS`, so nodes come and go without the list being changed.

What happens when a node fails:

- It does not answer `/healthz`: it gets no chunks until it does.
- It fails in the middle of a search (no connection, no answer within the timeout,
  an answer that is not signed): its share is sent to the other nodes; when none is
  left, the worker processes of this machine read it, and without those the search
  reads the chunks itself. The answer is the same in every case.
- It says the index is damaged or a segment is gone: that is true for everyone, and
  the search does what it does when a worker process says so.
"""

from __future__ import annotations

import http.client
import json
import os
import socket
import threading
import time
from array import array
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from ..engine import EngineError
from ..engine.chunk import fanout
from ..engine.chunk.segment import Vanished
from ..engine.fake import DEFAULT_SIZE
from . import NODES_VARIABLE, signing, wire
from .searchnode import DEFAULT_PORT, HEALTH_PATH, PAGE_PATH, SCAN_PATH, STATS_PATH

__all__ = ["RemoteFan", "parse_nodes", "TIMEOUT_VARIABLE", "DEFAULT_TIMEOUT",
           "REFRESH_SECONDS"]

#: Seconds a node has to answer a request before its chunks are read elsewhere.
TIMEOUT_VARIABLE = "TRAILGREP_CHUNK_SEARCH_NODE_TIMEOUT"
DEFAULT_TIMEOUT = 120.0
#: Seconds between two looks at which nodes there are and which of them answer.
REFRESH_SECONDS = 10.0
_HEALTH_TIMEOUT = 2.0
_MAX_THREADS = 64
_CODE_BYTES = array("I").itemsize   # search._Thin.export


def _complete_scan(body: Dict[str, Any], item: Any, result: Any) -> bool:
    """Reject a chunk whose total arrived without the promised keys or aggregation."""
    count, collected, keys = result
    if count < 0:
        return False
    aggregated = bool(body.get("aggs") or body.get("aggregations"))
    if (collected is not None) != (aggregated and count > 0):
        return False
    if collected is not None and (not collected[0] or len(collected[1]) != count * _CODE_BYTES):
        return False
    if (keys is not None) != (item[5] and count > 0):
        return False
    if keys is not None:
        offered = len(keys[0]) + len(keys[1])
        # search_after can put any number of matches before the cursor.
        minimum = 0 if body.get("search_after") is not None else min(
            count, body.get("size", DEFAULT_SIZE))
        if not minimum <= offered <= count:
            return False
    return True


def _complete_page(item: Any, pairs: Any) -> bool:
    """A whole chunk reply must include one event for every requested row."""
    return (isinstance(pairs, list) and len(pairs) == len(item[3])
            and all(isinstance(row, dict) and type(seq) is int for row, seq in pairs))


def parse_nodes(text: Any) -> List[str]:
    """The addresses in a setting: `http://host:port` or `https://host:port`, apart
    by commas or spaces. ValueError for anything else."""
    if isinstance(text, (list, tuple)):
        items = [str(item) for item in text]
    else:
        items = str(text or "").replace(",", " ").split()
    out = []
    for item in items:
        parts = urlsplit(item)
        if parts.scheme not in ("http", "https") or not parts.hostname \
                or parts.path not in ("", "/") or parts.query or parts.username:
            raise ValueError("%s: an address of a search node is written as "
                             "http://host:port, not %r" % (NODES_VARIABLE, item))
        try:
            parts.port
        except ValueError:
            raise ValueError("%s: %r has no usable port" % (NODES_VARIABLE, item))
        if item.rstrip("/") not in out:
            out.append(item.rstrip("/"))
    return out


class _Down(Exception):
    """A node did not give an answer that can be used: its chunks go elsewhere."""


def _said(body: bytes) -> Any:
    """What a node says of itself on `/healthz`: JSON."""
    return json.loads(body.decode("utf-8"))


class _Node(object):
    """One address that answers."""

    def __init__(self, name: str, host: str, port: int, secure: bool, workers: int) -> None:
        self.name = name            # for messages: the address as it was given
        self.host = host            # what is connected to
        self.port = port
        self.secure = secure
        self.workers = max(1, int(workers))

    @property
    def place(self) -> Tuple[str, int]:
        return (self.host, self.port)


class RemoteFan(object):
    """The search nodes of one engine object.

    nodes: their addresses (`parse_nodes`). key: the cluster key.
    root: for an index in a folder, the folder: a segment is named by its path below
        it, and a node opens the same path below its own folder.
    local: the worker processes of this machine (`fanout.Fan`) or None; they read
        what no node could.
    footers: for indexes in a bucket, what gives for the folder of an index the name
        and size of the object that holds the footers of its segments, or None
        (`remote.Bucket.footers.get`). A node is told it with its chunks, so that one
        with an empty cache fetches that object and not the end of every segment.
    """

    def __init__(self, nodes: Sequence[str], key: bytes, root: Optional[str] = None,
                 reference: bool = False, local: Optional[fanout.Fan] = None,
                 min_rows: Optional[int] = None, timeout: Optional[float] = None,
                 footers: Any = None) -> None:
        self.addresses = parse_nodes(list(nodes))
        if not self.addresses:
            raise ValueError("no search node was named")
        if not key:
            raise ValueError("search nodes are named, and the cluster key is not set: "
                             "set %s to the key the nodes have" % (signing.KEY_VARIABLE,))
        self.key = key
        self.root = os.path.abspath(root) if root else None
        self.reference = bool(reference)
        self.local = local
        self.footers = footers
        if min_rows is None:
            text = (os.environ.get(fanout.MIN_ROWS_VARIABLE) or "").strip()
            min_rows = int(text) if text.isdigit() else None
        self.min_chunks = fanout.MIN_CHUNKS if min_rows is None else 1
        self.min_rows = fanout.MIN_ROWS if min_rows is None else min_rows
        if timeout is None:
            text = (os.environ.get(TIMEOUT_VARIABLE) or "").strip()
            try:
                timeout = float(text) if text else DEFAULT_TIMEOUT
            except ValueError:
                timeout = DEFAULT_TIMEOUT
        self.timeout = max(1.0, float(timeout))
        self._nodes: List[_Node] = []
        self._looked = 0.0
        self._first_look = threading.Lock()
        self._lock = threading.Lock()
        self._threads: Optional[ThreadPoolExecutor] = None
        #: What was asked of the nodes: for the health page and the benchmarks.
        self.counts = {"requests": 0, "failed": 0, "moved_chunks": 0, "local_chunks": 0}

    # -- which nodes there are -----------------------------------------------------------

    def _pool(self) -> ThreadPoolExecutor:
        with self._lock:
            if self._threads is None:
                self._threads = ThreadPoolExecutor(_MAX_THREADS,
                                                   thread_name_prefix="trailgrep-nodes")
            return self._threads

    def _places(self) -> List[Tuple[str, str, int, bool]]:
        """`(name, host to connect to, port, secure)` for every address behind the
        names that were given."""
        found: List[Tuple[str, str, int, bool]] = []
        seen = set()
        for address in self.addresses:
            parts = urlsplit(address)
            secure = parts.scheme == "https"
            port = parts.port or (443 if secure else DEFAULT_PORT)
            hosts = [parts.hostname or ""]
            if not secure:
                # A certificate is for the name; without one every address is asked.
                try:
                    listed = socket.getaddrinfo(parts.hostname, port, type=socket.SOCK_STREAM)
                    # A DNS refresh may shuffle the same readers. Keep each one's
                    # share of the hot chunks when membership hasn't changed.
                    hosts = sorted({item[4][0] for item in listed}) or hosts
                except OSError:
                    hosts = []
            for host in hosts:
                if (host, port) not in seen:
                    seen.add((host, port))
                    found.append((address, host, port, secure))
        return found

    def _health(self, place: Tuple[str, str, int, bool]) -> Optional[_Node]:
        name, host, port, secure = place
        try:
            status, _, body = self._request(host, port, secure, "GET", HEALTH_PATH, b"", {},
                                            _HEALTH_TIMEOUT)
            said = _said(body) if status == 200 else None
        except (OSError, http.client.HTTPException, ValueError):
            return None
        if not isinstance(said, dict) or said.get("role") != "search":
            return None
        try:
            return _Node(name, host, port, secure, int(said.get("workers") or 1))
        except (TypeError, ValueError):
            return None

    def nodes(self, fresh: bool = False) -> List[_Node]:
        """The nodes that answered the last look. The first look is waited for; a later
        one, when the last is `REFRESH_SECONDS` old, goes on beside the searches."""
        if not self._looked:
            # Other cold searches must not mistake discovery in progress for
            # an empty fleet and all start scanning on the planner at once.
            with self._first_look:
                if not self._looked:
                    found = self._look()
                    self._looked = time.monotonic()
                    return found
        with self._lock:
            due = fresh or time.monotonic() - self._looked >= REFRESH_SECONDS
            kept = list(self._nodes)
            if not due:
                return kept
            self._looked = time.monotonic()
        if fresh:
            return self._look()
        try:
            self._pool().submit(self._look)
        except RuntimeError:        # the threads were stopped: `close` was called
            pass
        return kept

    def _look(self) -> List[_Node]:
        try:
            places = self._places()
            found = [node for node in self._pool().map(self._health, places)
                     if node is not None]
        except RuntimeError:
            return []
        with self._lock:
            self._nodes = found
        return list(found)

    def _drop(self, node: _Node) -> None:
        with self._lock:
            self._nodes = [kept for kept in self._nodes if kept.place != node.place]
            self.counts["failed"] += 1

    # -- what the search code asks ---------------------------------------------------------

    @property
    def remote(self) -> bool:
        """Whether chunks are read on other machines right now: this machine then
        does not fetch them first."""
        return bool(self.nodes())

    @property
    def workers(self) -> int:
        total = sum(node.workers for node in self.nodes())
        if total:
            return max(2, total)
        return self.local.workers if self.local is not None else 0

    def worth(self, chunks: int, rows: int) -> bool:
        return self.workers > 1 and chunks >= self.min_chunks and rows >= self.min_rows

    def scan(self, body: Dict[str, Any], items: List[Any]) -> Optional[List[Any]]:
        """`search.scan_chunk` for every item, in order (`fanout.Fan.scan`)."""
        try:
            packed = wire.pack(body)
        except wire.WireError:
            return self.local.scan(body, items) if self.local is not None else None
        return self._spread(
            SCAN_PATH, items,
            lambda share: self._with_footers(
                {"body": packed, "items": [self._named(item[0]) + list(item[1:])
                                           for item in share]}, share),
            wire.unpack_scanned,
            lambda item, result: _complete_scan(body, item, result),
            lambda share: self.local.scan(body, share) if self.local is not None else None)

    def page(self, items: List[Any]) -> Optional[List[Any]]:
        """Rows of some chunks as `(row, number of the event)` (`fanout.Fan.page`)."""
        return self._spread(
            PAGE_PATH, items,
            lambda share: self._with_footers(
                {"items": [self._named(item[0]) + list(item[1:]) for item in share]}, share),
            wire.unpack, _complete_page,
            lambda share: self.local.page(share) if self.local is not None else None)

    def stats(self) -> List[Dict[str, Any]]:
        """What every node that answers says it has done (`/v1/stats`)."""
        out = []
        for node in self.nodes(fresh=True):
            try:
                said = self._ask(node, "GET", STATS_PATH, None, _HEALTH_TIMEOUT * 2)
            except (_Down, EngineError):
                continue
            if isinstance(said, dict):
                out.append(dict(said, node="%s:%d" % node.place))
        return out

    def close(self) -> None:
        with self._lock:
            threads, self._threads = self._threads, None
        if threads is not None:
            threads.shutdown(wait=False)
        if self.local is not None:
            self.local.close()

    # -- spreading a call over the nodes -----------------------------------------------------

    def _named(self, locator: Any) -> List[Any]:
        """How a segment is named to a node: its key below the engine address, and
        its size."""
        if isinstance(locator, str):
            if self.root is None:
                raise _Down("a segment in a folder, and the folder is not known")
            return [os.path.relpath(locator, self.root).replace(os.sep, "/"), 0]
        return [locator[2], int(locator[3])]

    def _with_footers(self, payload: Dict[str, Any], share: List[Any]) -> Dict[str, Any]:
        """The request with, for each index in a bucket it names chunks of, the object
        that holds the footers of its segments: `{"footers": {index: [name, size]}}`."""
        if self.footers is None:
            return payload
        named: Dict[str, Any] = {}
        for item in share:
            locator = item[0]
            if isinstance(locator, str):
                continue
            group = locator[2].rpartition("/")[0]
            if group not in named:
                named[group] = self.footers(group)
        found = dict((group, [known[0], int(known[1])])
                     for group, known in named.items() if known)
        if found:
            payload["footers"] = found
        return payload

    def _spread(self, path: str, items: List[Any], payload_of: Any, read: Any,
                complete: Any, here: Any) -> Optional[List[Any]]:
        def valid(share: List[int], answers: Any) -> bool:
            try:
                return (isinstance(answers, list) and len(answers) == len(share)
                        and all(complete(items[at], result) for at, result in zip(share, answers)))
            except (KeyError, IndexError, TypeError, ValueError, OverflowError):
                return False

        results: List[Any] = [None] * len(items)
        left = list(range(len(items)))
        failed: set = set()
        moved = False
        while left:
            nodes = [node for node in self.nodes() if node.place not in failed]
            if not nodes:
                break
            if path == SCAN_PATH and not moved and len(nodes) > 1:
                # Segment names sort by creation time. Appending a new segment,
                # even one searched newest first, then leaves existing chunks on
                # their warm readers. Keep the same weighted slots and restore
                # the planner's exact order through the original positions.
                def position(at: int) -> Tuple[str, int]:
                    locator, ordinal = items[at][:2]
                    name = locator if isinstance(locator, str) else locator[2]
                    return os.path.basename(name), ordinal

                left.sort(key=position)
            slots = [number for number, node in enumerate(nodes)
                     for _ in range(min(node.workers, len(left)))]
            shares: List[List[int]] = [[] for _ in nodes]
            for count, at in enumerate(left):
                shares[slots[count % len(slots)]].append(at)
            asked = [(node, share) for node, share in zip(nodes, shares) if share]
            try:
                payloads = [payload_of([items[at] for at in share]) for _, share in asked]
            except _Down:
                break
            if moved:
                self.counts["moved_chunks"] += len(left)

            def ask(pair: Tuple[_Node, Any]) -> Any:
                try:
                    return read(self._ask(pair[0], "POST", path, pair[1], self.timeout))
                except (_Down, KeyError, IndexError, TypeError, ValueError, OverflowError) as err:
                    return err

            answers = list(self._pool().map(ask, zip([node for node, _ in asked], payloads)))
            left = []
            for (node, share), answer in zip(asked, answers):
                if not valid(share, answer):
                    failed.add(node.place)
                    self._drop(node)
                    left.extend(share)
                    continue
                for at, result in zip(share, answer):
                    results[at] = result
            left.sort()
            moved = True
        if left:
            # No node could: the worker processes of this machine, else the caller.
            self.counts["local_chunks"] += len(left)
            got = here([items[at] for at in left])
            if not valid(left, got):
                return None
            for at, result in zip(left, got):
                results[at] = result
        return results

    # -- one request -----------------------------------------------------------------------

    def _request(self, host: str, port: int, secure: bool, method: str, path: str,
                 body: bytes, headers: Dict[str, str], timeout: float
                 ) -> Tuple[int, Optional[str], bytes]:
        opener = http.client.HTTPSConnection if secure else http.client.HTTPConnection
        connection = opener(host, port, timeout=timeout)
        try:
            connection.request(method, path, body=body or None, headers=headers)
            response = connection.getresponse()
            return (response.status, response.getheader(signing.SIGNATURE_HEADER),
                    response.read())
        finally:
            connection.close()

    def _ask(self, node: _Node, method: str, path: str, payload: Any, timeout: float) -> Any:
        """The results of one signed request. `_Down` when the node cannot be used;
        `Vanished` or `EngineError` when it says what is wrong with the index."""
        body = wire.dumps(payload) if payload is not None else b""
        headers = dict(signing.sign(self.key, method, path, body))
        headers["Content-Type"] = "application/octet-stream"
        self.counts["requests"] += 1
        try:
            status, signature, data = self._request(node.host, node.port, node.secure,
                                                    method, path, body, headers, timeout)
        except (OSError, http.client.HTTPException) as err:
            raise _Down("%s: %s: %s" % (node.name, type(err).__name__, err))
        if status == 401:
            raise _Down("%s refused the request: it has another cluster key, or its "
                        "clock is more than %d seconds off"
                        % (node.name, signing.WINDOW_SECONDS))
        if status != 200:
            raise _Down("%s answered with status %d" % (node.name, status))
        if not signing.verify_reply(self.key, headers[signing.SIGNATURE_HEADER], status,
                                    data, signature):
            raise _Down("%s gave an answer that is not signed with the cluster key"
                        % (node.name,))
        said = wire.loads(data)
        if not isinstance(said, dict):
            raise _Down("%s gave an answer that cannot be read" % (node.name,))
        error = said.get("error")
        if error is None:
            return said.get("results")
        kind = error.get("kind") if isinstance(error, dict) else None
        message = str(error.get("message") if isinstance(error, dict) else error)
        if kind == "vanished":
            raise Vanished(message)
        if kind == "engine":
            status_of = error.get("status")
            raise EngineError(message, status=status_of if isinstance(status_of, int) else None)
        raise _Down("%s: %s" % (node.name, message))
