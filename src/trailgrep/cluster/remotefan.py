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
- It is gone without a word (its machine stopped, the network between dropped): a
  connection that is not taken within `TRAILGREP_CHUNK_SEARCH_NODE_CONNECT_TIMEOUT`
  counts as a failure, and not only one that is refused.
- It stops answering while a search waits for it (the process is frozen, the machine
  hangs): every `TRAILGREP_CHUNK_SEARCH_NODE_PROBE_SECONDS` the search asks the nodes
  it waits for whether they are there. One that does not say so `PROBE_MISSES` times
  in a row is given up at once, not when the timeout is over. The nodes are asked
  side by side: a look takes as long as one node may take to say so, however many of
  them are silent. After the first look a node misses, what it owes is also asked of
  a node that answered, and when that one answers the silent node is given up as
  well: a search of several rounds does not wait for it in each.
- It is there and one request of it is stuck or slow (a worker process that hangs, a
  disk that does): when a node has answered, or one was asked nothing, and
  `TRAILGREP_CHUNK_SEARCH_NODE_HEDGE_SECONDS` pass without another answer, what is
  still owed is also asked of such a node. When that one is silent for as long, it
  is asked of a further one, as long as there is one. A node that was waited for
  that long is asked last the next time. The first answer is used and the other
  requests are dropped. Reading a chunk changes nothing, so asking twice is safe; it
  costs the work of the slower one.
- It says the index is damaged or a segment is gone: that is true for everyone, and
  the search does what it does when a worker process says so.
"""

from __future__ import annotations

import http.client
import json
import os
import select
import socket
import ssl
import threading
import time
from array import array
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor
from concurrent.futures import wait as wait_for
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlsplit

from .. import searchguard
from ..engine import EngineError
from ..engine.chunk import fanout
from ..engine.chunk.segment import Vanished
from ..engine.fake import DEFAULT_SIZE
from . import NODES_VARIABLE, signing, telemetry, transport, wire
from .searchnode import DEFAULT_PORT, HEALTH_PATH, PAGE_PATH, SCAN_PATH, STATS_PATH

__all__ = ["RemoteFan", "parse_nodes", "TIMEOUT_VARIABLE", "DEFAULT_TIMEOUT",
           "CONNECT_VARIABLE", "DEFAULT_CONNECT", "PROBE_VARIABLE", "DEFAULT_PROBE",
           "PROBE_MISSES", "HEDGE_VARIABLE", "DEFAULT_HEDGE", "REFRESH_SECONDS"]

#: Seconds a node has to answer a request before its chunks are read elsewhere.
TIMEOUT_VARIABLE = "TRAILGREP_CHUNK_SEARCH_NODE_TIMEOUT"
DEFAULT_TIMEOUT = 120.0
#: Seconds a node has to take a connection. A node that is gone without a word does
#: not refuse a connection, it is silent: this is how long that silence is waited for.
CONNECT_VARIABLE = "TRAILGREP_CHUNK_SEARCH_NODE_CONNECT_TIMEOUT"
DEFAULT_CONNECT = 3.0
#: Seconds between two looks at the nodes a search waits for: does each still answer
#: `/healthz`? One that does not, `PROBE_MISSES` times in a row, is given up; so is one
#: that did not once, when another node has answered for it meanwhile. 0: a node is
#: waited for until the timeout, whatever becomes of it.
PROBE_VARIABLE = "TRAILGREP_CHUNK_SEARCH_NODE_PROBE_SECONDS"
DEFAULT_PROBE = 2.0
PROBE_MISSES = 2
#: Seconds without an answer before what a node still owes is also asked of another:
#: one that has answered in this round, or one that was asked nothing in it. A node
#: that is asked second and is silent for as long is followed by a third. What a node
#: owes that did not say it is there is asked of another at once. 0: never.
HEDGE_VARIABLE = "TRAILGREP_CHUNK_SEARCH_NODE_HEDGE_SECONDS"
DEFAULT_HEDGE = 5.0
#: The longest a search sleeps between two looks at its requests, when it has to look.
_TICK = 0.5
#: Seconds between two looks at which nodes there are and which of them answer.
REFRESH_SECONDS = 10.0
_HEALTH_TIMEOUT = 2.0
#: The threads that ask the nodes a search waits for whether they are there.
_LOOKERS = 8
_MAX_THREADS = 64
# One spare socket per address. Never retain a connection across discovery
# intervals, even if a busy planner keeps it in use.
_MAX_IDLE = 8
_IDLE_SECONDS = 0.25
_CODE_BYTES = array("I").itemsize   # search._Thin.export


def _complete_scan(body: Dict[str, Any], item: Any, result: Any, weigh: bool = False) -> bool:
    """Reject a chunk whose total arrived without the promised keys or aggregation.
    `weigh`: weighed aggregation documents were asked for; a node that runs older
    code still answers with one per event, which is taken as well."""
    count, collected, keys = result
    if count < 0:
        return False
    aggregated = bool(body.get("aggs") or body.get("aggregations"))
    if (collected is not None) != (aggregated and count > 0):
        return False
    if collected is not None and len(collected) > 3:
        # Every document once for a stretch of events, and the events it stands for.
        if not weigh or not collected[0] or len(collected[3]) != len(collected[1]) \
                or len(collected[3]) % _CODE_BYTES:
            return False
        weights = array("I")
        weights.frombytes(collected[3])
        if sum(weights) != count or 0 in weights:
            return False
    elif collected is not None and (not collected[0]
                                    or len(collected[1]) != count * _CODE_BYTES):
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
    strict = transport.required()
    for item in items:
        parts = urlsplit(item)
        if strict and parts.scheme != "https":
            raise ValueError(NODES_VARIABLE + " requires https:// when " + transport.REQUIRE + " is set")
        if parts.username is not None or parts.password is not None or parts.query or parts.fragment:
            raise ValueError(NODES_VARIABLE + " disallows credentials, queries and fragments")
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


def _stale(sock: Any) -> bool:
    """Whether a socket nothing was asked on is of no use: the other side closed it, or
    there is something to read on it. Asked with poll() where there is one: select()
    refuses a descriptor numbered 1024 or more, and a process that holds many files and
    sockets would use none of its spare sockets again."""
    if hasattr(select, "poll"):
        watch = select.poll()
        watch.register(sock, select.POLLIN | select.POLLPRI | select.POLLERR | select.POLLHUP)
        return bool(watch.poll(0))
    return bool(select.select([sock], [], [], 0)[0])


class _Down(Exception):
    """A node did not give an answer that can be used: its chunks go elsewhere."""


class _Busy(_Down):
    """Retry elsewhere on this search. A saturated reader is still alive."""


def _seconds(value: Optional[float], variable: str, default: float, least: float) -> float:
    """A number of seconds: `value`, else what the variable says, else the default;
    never less than `least`. A variable that is no number counts as not set."""
    if value is None:
        text = (os.environ.get(variable) or "").strip()
        try:
            value = float(text) if text else default
        except ValueError:
            value = default
    value = float(value)
    if value != value:              # not a number
        value = default
    return max(least, value)


class _Call(object):
    """One request on its way, which the search that waits for it can give up."""

    def __init__(self) -> None:
        left = searchguard.remaining()
        self.deadline = None if left is None else time.monotonic() + left
        self.given_up = False
        self._connection: Any = None
        self._lock = threading.Lock()

    def attach(self, connection: Any) -> None:
        """Said by the thread of the request once it is connected."""
        with self._lock:
            if self.given_up:
                raise _Down("the request was given up before it was sent")
            self._connection = connection

    def detach(self) -> bool:
        """Transfer a completed call's socket only if cancellation has not won."""
        with self._lock:
            self._connection = None
            return not self.given_up

    def give_up(self) -> None:
        """Wake the thread that waits for the answer: it then sees a connection that
        ended. The socket is shut and not closed here; the thread of the request closes
        it, so that its number cannot have become another socket's meanwhile."""
        with self._lock:
            self.given_up = True
            connection = self._connection
        sock = getattr(connection, "sock", None)
        if sock is not None:
            try:
                socket.socket.shutdown(sock, socket.SHUT_RDWR)
            except (OSError, ValueError):
                pass                # it ended by itself


class _Share(object):
    """The chunks one node was asked for in a round, and who is asked for them now."""

    def __init__(self, node: _Node, places: List[int]) -> None:
        self.node = node            # the node that was asked first
        self.places = places        # where the chunks are in the call
        self.asked: set = set()     # the requests for them that are on their way
        self.done = False
        self.hedged = False
        #: Every node that was asked for them, and when.
        self.sent: Dict[Tuple[str, int], float] = {}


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
    timeout, connect, probe, hedge: seconds, as the four variables above say them
        when they are not given here.
    """

    def __init__(self, nodes: Sequence[str], key: bytes, root: Optional[str] = None,
                 reference: bool = False, local: Optional[fanout.Fan] = None,
                 min_rows: Optional[int] = None, timeout: Optional[float] = None,
                 footers: Any = None, connect: Optional[float] = None,
                 probe: Optional[float] = None, hedge: Optional[float] = None) -> None:
        self.addresses = parse_nodes(list(nodes))
        if not self.addresses:
            raise ValueError("no search node was named")
        if not key:
            raise ValueError("search nodes are named, and the cluster key is not set: "
                             "set %s to the key the nodes have" % (signing.KEY_VARIABLE,))
        self.key = key
        # Some system TLS libraries ignore SSL_CERT_FILE when loading the
        # platform defaults. Load a configured bundle explicitly, once, and
        # keep both chain and host name verification enabled.
        self._tls = None
        if any(urlsplit(address).scheme == "https" for address in self.addresses):
            self._tls = ssl.create_default_context(cafile=os.environ.get("SSL_CERT_FILE") or None)
        self.root = os.path.abspath(root) if root else None
        self.reference = bool(reference)
        self.local = local
        self.footers = footers
        if min_rows is None:
            text = (os.environ.get(fanout.MIN_ROWS_VARIABLE) or "").strip()
            min_rows = int(text) if text.isdigit() else None
        self.min_chunks = fanout.MIN_CHUNKS if min_rows is None else 1
        self.min_rows = fanout.MIN_ROWS if min_rows is None else min_rows
        self.timeout = _seconds(timeout, TIMEOUT_VARIABLE, DEFAULT_TIMEOUT, 1.0)
        self.connect = min(self.timeout,
                           _seconds(connect, CONNECT_VARIABLE, DEFAULT_CONNECT, 0.1))
        self.probe = _seconds(probe, PROBE_VARIABLE, DEFAULT_PROBE, 0.0)
        self.hedge = _seconds(hedge, HEDGE_VARIABLE, DEFAULT_HEDGE, 0.0)
        self._idle: Dict[Tuple[str, int, bool], Tuple[float, float, Any]] = {}
        self._closing = False
        self._nodes: List[_Node] = []
        self._saturated: set = set()
        self._looked = 0.0
        self._first_look = threading.Lock()
        self._discovery: Optional[Future] = None
        self._lock = threading.Lock()
        self._threads: Optional[ThreadPoolExecutor] = None
        self._lookers: Optional[ThreadPoolExecutor] = None
        #: What was asked of the nodes: for the health page and the benchmarks.
        self.counts = {"requests": 0, "failed": 0, "moved_chunks": 0, "local_chunks": 0,
                       "given_up": 0, "hedged_chunks": 0}
        #: When a node was last waited for until another had to be asked for its
        #: chunks: such a node is the last to be asked for the chunks of another.
        self._slow: Dict[Tuple[str, int], float] = {}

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

    def _health(self, place: Tuple[str, str, int, bool],
                readiness: bool = True) -> Optional[_Node]:
        name, host, port, secure = place
        try:
            status, _, body = self._request(host, port, secure, "GET", HEALTH_PATH, b"", {},
                                            _HEALTH_TIMEOUT)
            said = _said(body) if status == 200 else None
        except (OSError, http.client.HTTPException, ValueError):
            return None
        if readiness:
            with self._lock:
                if (isinstance(said, dict) and said.get("role") == "search"
                        and said.get("ok") is not False and said.get("ready") is False):
                    self._saturated.add((host, port))
                else:
                    self._saturated.discard((host, port))
        if (not isinstance(said, dict) or said.get("role") != "search"
                or said.get("ok") is False or (readiness and said.get("ready") is False)):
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
                    if self._discovery is None:
                        self._discovery = self._pool().submit(self._look)
                    future = self._discovery
                else:
                    future = None
            if future is not None:
                # A slow name lookup must not hold all cold callers past their
                # deadlines. Discovery belongs to the fleet, not to its first caller.
                while not future.done():
                    wait_for([future], timeout=searchguard.wait_time(None))
                searchguard.check()
                with self._first_look:
                    if self._discovery is future:
                        self._discovery = None
                        if future.exception() is None:
                            self._looked = time.monotonic()
                return list(future.result())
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
            with self._lock:
                self._saturated.intersection_update((host, port) for _, host, port, _ in places)
            found = [node for node in self._pool().map(self._health, places)
                     if node is not None]
        except RuntimeError:
            return []
        # A DNS change must not leave old endpoints occupying the idle cache.
        active = {(node.host, node.port, node.secure) for node in found}
        with self._lock:
            self._nodes = found
            removed = [self._idle.pop(k) for k in list(self._idle) if k not in active]
        for _, _, connection in removed:
            connection.close()
        return list(found)

    def known(self) -> Dict[str, Any]:
        """What the last look found, for the metrics page. Nothing is asked and nothing
        is waited for: a search makes the looks, so an idle planner keeps the count of
        its last one. `ready`: the nodes that take chunks. `busy`: those that answered
        and take none for now. `age`: the seconds since that look, None before the
        first."""
        with self._lock:
            ready, busy, looked = len(self._nodes), len(self._saturated), self._looked
        return {"addresses": len(self.addresses), "ready": ready, "busy": busy,
                "age": max(0.0, time.monotonic() - looked) if looked else None}

    def survey(self) -> List[Dict[str, Any]]:
        """Every address that was named, asked now and side by side, for `trailgrep
        engine show`: the node behind it, whether a search node answers there, whether
        it takes chunks and how many worker processes it has. An address whose name
        gives no host is listed without a node. The searches are told nothing of it.

        The nodes have, all together, as long as one look may take (a connection and
        an answer). The timeout of a request is for each step of it, so a node that
        sends its answer a byte at a time would never run into it: such a node does
        not answer, and its request is given up, which frees the thread that made it.
        A node that no thread was free to ask in that time is listed with
        `asked: False`: nothing is known of it."""
        def ask(place: Tuple[str, str, int, bool], call: _Call) -> Dict[str, Any]:
            name, host, port, secure = place
            try:
                status, _, body = self._request(host, port, secure, "GET", HEALTH_PATH, b"",
                                                {}, _HEALTH_TIMEOUT, call)
                said = _said(body) if status == 200 else None
            except (OSError, http.client.HTTPException, ValueError, _Down):
                said = None
            workers = 0
            there = (isinstance(said, dict) and said.get("role") == "search"
                     and said.get("ok") is not False)
            if there:
                try:
                    workers = int(said.get("workers") or 1)
                except (TypeError, ValueError):
                    there = False
            return {"address": name, "node": "%s:%d" % (host, port), "answers": there,
                    "ready": there and said.get("ready") is not False, "workers": workers}

        places = self._places()
        calls = [_Call() for _ in places]
        asked = [self._pool().submit(ask, place, call) for place, call in zip(places, calls)]
        wait_for(asked, timeout=2 * _HEALTH_TIMEOUT + _TICK)
        # What was not started is taken back first: a thread that a request given up
        # below sets free then finds nothing left to ask.
        unasked = set(future for future in asked if future.cancel())
        found = []
        for (name, host, port, _), call, future in zip(places, calls, asked):
            if future not in unasked and future.done():
                found.append(future.result())
                continue
            call.give_up()
            late = {"address": name, "node": "%s:%d" % (host, port), "answers": False,
                    "ready": False, "workers": 0}
            if future in unasked:       # every thread was held: nothing is known of it
                late["asked"] = False
            found.append(late)
        reached = set(place[0] for place in places)
        found.extend({"address": address, "node": None, "answers": False, "ready": False,
                      "workers": 0} for address in self.addresses if address not in reached)
        return found

    def _drop(self, node: _Node) -> None:
        with self._lock:
            self._nodes = [kept for kept in self._nodes if kept.place != node.place]
            idle = self._idle.pop((node.host, node.port, node.secure), None)
            self.counts["failed"] += 1
            telemetry.inc("search_remote_failures_total", 1)
        if idle is not None:
            idle[2].close()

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
        if self.local is None and self._saturated:
            raise searchguard.SearchBusy("no reader has capacity")
        return self.local.workers if self.local is not None else 0

    def worth(self, chunks: int, rows: int) -> bool:
        return self.workers > 1 and chunks >= self.min_chunks and rows >= self.min_rows

    def scan(self, body: Dict[str, Any], items: List[Any],
             weigh: bool = False) -> Optional[List[Any]]:
        """`search.scan_chunk` for every item, in order (`fanout.Fan.scan`)."""
        try:
            packed = wire.pack(body)
        except wire.WireError:
            return self.local.scan(body, items, weigh) if self.local is not None else None

        def request(share: List[Any]) -> Dict[str, Any]:
            asked = {"body": packed, "items": [self._named(item[0]) + list(item[1:])
                                               for item in share]}
            if weigh:
                asked["weigh"] = True
            return self._with_footers(asked, share)

        return self._spread(
            SCAN_PATH, items, request, wire.unpack_scanned,
            lambda item, result: _complete_scan(body, item, result, weigh),
            lambda share: (self.local.scan(body, share, weigh)
                           if self.local is not None else None))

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
            self._closing = True
            idle, self._idle = self._idle, {}
            threads, self._threads = self._threads, None
            lookers, self._lookers = self._lookers, None
        for _, _, connection in idle.values():
            connection.close()
        for pool in (threads, lookers):
            if pool is not None:
                pool.shutdown(wait=False)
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
        # None denotes a live but saturated peer. Only actual node loss
        # starts the recovery timer, even if several rounds are needed.
        failed: Dict[Tuple[str, int], Optional[float]] = {}
        moved = False
        while left:
            searchguard.check()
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
                telemetry.inc("search_moved_chunks_total", len(left))
            idle = [node for node, share in zip(nodes, shares) if not share]
            left = self._round(path, asked, payloads, items, payload_of, read, valid,
                               results, failed, idle)
            left.sort()
            moved = True
        if left:
            if self.local is None and (None in failed.values() or self._saturated):
                raise searchguard.SearchBusy("no reader has capacity")
            # No node could: the worker processes of this machine, else the caller.
            self.counts["local_chunks"] += len(left)
            telemetry.inc("search_local_fallback_chunks_total", len(left))
            got = here([items[at] for at in left])
            if not valid(left, got):
                return None
            for at, result in zip(left, got):
                results[at] = result
        dropped = [at for at in failed.values() if at is not None]
        if dropped:
            telemetry.observe("search_recovery_seconds", time.monotonic() - min(dropped))
        return results

    # -- one round: every share on its way, until each is answered or given up ---------------

    def _answer(self, node: _Node, path: str, payload: Any, read: Any, call: _Call) -> Any:
        """What a node says of a share, or the error that makes the share another's."""
        try:
            timeout = self.timeout
            if call.deadline is not None:
                timeout = min(timeout, call.deadline - time.monotonic())
            if timeout <= 0:
                raise _Busy("the caller stopped waiting before dispatch")
            return read(self._ask(node, "POST", path, payload, timeout, call))
        except (_Down, KeyError, IndexError, TypeError, ValueError, OverflowError) as err:
            return err
        except Exception:  # noqa: BLE001 - what a socket that was shut under it raises
            if call.given_up:
                return _Down("%s: the request was given up" % (node.name,))
            raise

    def _alive(self, node: _Node) -> bool:
        # A saturated node still owns the share it accepted earlier.
        return self._health((node.name, node.host, node.port, node.secure), False) is not None

    def _there(self, nodes: List[_Node]) -> Set[Tuple[str, int]]:
        """The places of those of `nodes` that say they are there. They are asked side
        by side and waited for as long as one look may take (a connection and an
        answer): one that has not said so by then, because its name is still being
        looked up, has not. A node that could not be asked at all (every thread that
        asks is held by an earlier look) is not counted against: nothing is known of
        it."""
        try:
            with self._lock:
                if self._lookers is None:
                    self._lookers = ThreadPoolExecutor(_LOOKERS,
                                                       thread_name_prefix="trailgrep-looks")
                lookers = self._lookers
            asked = [(lookers.submit(self._alive, node), node) for node in nodes]
        except RuntimeError:        # the threads were stopped: `close` was called
            return set([node.place for node in nodes])
        pending = {future for future, _ in asked}
        until = time.monotonic() + 2 * _HEALTH_TIMEOUT + _TICK
        done: set = set()
        try:
            while pending and time.monotonic() < until:
                ready, pending = wait_for(
                    pending, timeout=searchguard.wait_time(max(0.0, until - time.monotonic())))
                done.update(ready)
            searchguard.check()
        except (searchguard.SearchCancelled, searchguard.SearchTimeout):
            for pending_call in pending:
                pending_call.cancel()
            raise
        there = set()
        for future, node in asked:
            if future in done:
                try:
                    if future.result():
                        there.add(node.place)
                except Exception:   # noqa: BLE001 - a look that failed is a miss
                    pass
            elif future.cancel():
                there.add(node.place)
        return there

    def _round(self, path: str, asked: List[Tuple[_Node, List[int]]], payloads: List[Any],
               items: List[Any], payload_of: Any, read: Any, valid: Any,
               results: List[Any], failed: Dict[Tuple[str, int], Optional[float]],
               idle: Sequence[_Node] = ()) -> List[int]:
        """Send every share to its node and wait. The answers go into `results`; the
        places of the chunks nobody answered for are returned, and the nodes that
        failed are added to `failed`. `idle`: the nodes that got no share.

        While it waits the search looks at its requests every `_TICK`: a node that no
        longer says it is there is given up (`probe`), and what a slow node owes is
        also asked of one that answered or was asked nothing (`hedge`), and of a
        further one when that one is silent as well. A node that did not say it is
        there and that another answered for is given up too: a search of several
        rounds, and the searches after it, would wait for it again in each."""
        pool = self._pool()
        waiting: Dict[Future, Tuple[_Node, _Share, _Call]] = {}

        def send(node: _Node, share: _Share, payload: Any) -> None:
            call = _Call()
            future = pool.submit(self._answer, node, path, payload, read, call)
            share.asked.add(future)
            share.sent[node.place] = time.monotonic()
            waiting[future] = (node, share, call)

        def forget(future: Future) -> _Share:
            node, share, call = waiting.pop(future)
            call.give_up()
            telemetry.inc("search_abandoned_total")
            share.asked.discard(future)
            return share

        def give_up(node: _Node) -> None:
            """The node is not waited for, in this call and in those to come, until a
            look at the nodes finds it again."""
            failed[node.place] = time.monotonic()
            self._drop(node)
            self.counts["given_up"] += 1
            for future in [future for future, sent in waiting.items()
                           if sent[0].place == node.place]:
                share = forget(future)
                if not share.asked and not share.done:
                    left.extend(share.places)

        shares = []
        for (node, places), payload in zip(asked, payloads):
            shares.append(_Share(node, places))
            send(node, shares[-1], payload)
        left: List[int] = []
        answered: List[_Node] = []      # the nodes that gave a good answer, the first first
        misses: Dict[Tuple[str, int], int] = {}
        watched = bool(self.probe or self.hedge)
        tick = min([_TICK] + [seconds for seconds in (self.probe, self.hedge) if seconds])
        last = time.monotonic()         # when the last good answer came
        look = last + self.probe        # when the nodes are asked next whether they are there
        try:
            while waiting:
                delay = searchguard.wait_time(tick if watched else None)
                done, _ = wait_for(list(waiting), timeout=delay, return_when=FIRST_COMPLETED)
                searchguard.check()
                for future in done:
                    if future not in waiting:
                        continue                # given up a moment ago: its twin answered
                    node, share, _ = waiting.pop(future)
                    share.asked.discard(future)
                    answer = future.result()    # raises what a node says of the index
                    if valid(share.places, answer):
                        share.done = True
                        for at, result in zip(share.places, answer):
                            results[at] = result
                        answered.append(node)
                        last = time.monotonic()
                        if self.hedge:
                            for place, since in share.sent.items():
                                if place != node.place and last - since >= self.hedge:
                                    self._slow[place] = last    # it was waited for
                        for other in list(share.asked):
                            forget(other)       # the same chunks, asked of a second node
                        first = share.node
                        if (first.place != node.place and misses.get(first.place)
                                and first.place not in failed):
                            give_up(first)      # not there, and another did its work
                        continue
                    if isinstance(answer, _Busy):
                        failed.setdefault(node.place, None)
                    else:
                        failed[node.place] = time.monotonic()
                        self._drop(node)
                    if not share.asked:
                        left.extend(share.places)
                if not waiting:
                    break
                if self.probe and time.monotonic() >= look:
                    owing: Dict[Tuple[str, int], _Node] = {}
                    for node, _, _ in waiting.values():
                        owing.setdefault(node.place, node)
                    there = self._there(list(owing.values()))
                    for place, node in owing.items():
                        if place in there:
                            misses.pop(place, None)
                            continue
                        misses[place] = misses.get(place, 0) + 1
                        if misses[place] >= PROBE_MISSES:
                            # It took the request and is no longer there: not waited for.
                            give_up(node)
                    look = time.monotonic() + self.probe
                if self.hedge and (answered or idle):
                    now = time.monotonic()
                    late = now - last >= self.hedge
                    # Who can be asked as well: a node that has answered, or one that
                    # was asked nothing. Those that were not waited for lately first.
                    able: List[_Node] = []
                    for node in list(answered) + list(idle):
                        if node.place not in failed and all(node.place != other.place
                                                            for other in able):
                            able.append(node)
                    able.sort(key=lambda node: self._slow.get(node.place, 0.0))
                    number = 0
                    for share in shares:
                        if not share.asked or share.done:
                            continue
                        if share.hedged:
                            # The node that was asked as well is silent too: a further one.
                            due = now - max(share.sent.values()) >= self.hedge
                        else:
                            due = late or bool(misses.get(share.node.place))
                        others = [node for node in able if node.place not in share.sent]
                        if not due or not others:
                            continue
                        try:
                            payload = payload_of([items[at] for at in share.places])
                        except _Down:
                            continue
                        share.hedged = True
                        self.counts["hedged_chunks"] += len(share.places)
                        telemetry.inc("search_hedged_chunks_total", len(share.places))
                        send(others[number % len(others)], share, payload)
                        number += 1
        finally:
            for future in list(waiting):        # an error ends the call: nothing is waited for
                forget(future)
        return left

    # -- one request -----------------------------------------------------------------------

    def _borrow(self, key: Tuple[str, int, bool]) -> Tuple[float, Any]:
        now = time.monotonic()
        with self._lock:
            saved = self._idle.pop(key, None)
        if saved is not None:
            opened, returned, connection = saved
            if now - returned < _IDLE_SECONDS and now - opened < REFRESH_SECONDS:
                try:
                    # A FIN or unexpected unread bytes invalidate an idle socket.
                    if not _stale(connection.sock):
                        return opened, connection
                except (OSError, ValueError, TypeError):
                    pass
            connection.close()
        return now, None

    def _request(self, host: str, port: int, secure: bool, method: str, path: str,
                 body: bytes, headers: Dict[str, str], timeout: float,
                 call: Optional[_Call] = None, *, signed: bool = False, fresh: bool = False
                 ) -> Tuple[int, Optional[str], bytes]:
        key = (host, port, secure)
        keep = signed and call is not None and method == "POST"
        started = time.monotonic()
        opened, connection = self._borrow(key) if keep and not fresh else (started, None)
        reused = connection is not None
        try:
            if connection is None:
                opening = min(timeout, self.connect)
                if secure:
                    connection = http.client.HTTPSConnection(host, port, timeout=opening,
                                                             context=self._tls)
                else:
                    connection = http.client.HTTPConnection(host, port, timeout=opening)
                connection.connect()
            if call is not None:
                call.attach(connection)
            if keep:
                telemetry.inc("search_reader_connections_total",
                              labels={"kind": "reused" if reused else "new"})
            else:
                headers["Connection"] = "close"
            connection.sock.settimeout(timeout)
            connection.request(method, path, body=body or None, headers=headers)
            response = connection.getresponse()
            status = response.status
            signature = response.getheader(signing.SIGNATURE_HEADER)
            data = response.read()
            if signed and status == 200 and not signing.verify_reply(
                    self.key, headers[signing.SIGNATURE_HEADER], status, data, signature):
                raise _Down("%s:%d gave an answer that is not signed with the cluster key"
                            % (host, port))
            if (keep and call is not None and status == 200 and not response.will_close
                    and response.getheader(transport.REUSE) == "1" and connection.sock is not None
                    and call.detach()):
                with self._lock:
                    if (not self._closing and key not in self._idle
                            and len(self._idle) < _MAX_IDLE):
                        self._idle[key] = opened, time.monotonic(), connection
                        connection = None
            return status, signature, data
        except (OSError, http.client.HTTPException):
            # An idle keep-alive may have expired between the probe and write.
            # Retry this read-only RPC once, on a new socket, within the same budget.
            left = timeout - (time.monotonic() - started)
            if not reused or not call or not call.detach() or left <= 0:
                raise
            connection.close()
            connection = None
            if call.deadline is not None:
                headers.update(signing.sign(self.key, method, path, body,
                                            budget=str(max(1, int(left * 1000))), reuse="1"))
            return self._request(host, port, secure, method, path, body, headers,
                                 left, call, signed=signed, fresh=True)
        finally:
            if connection is not None:
                connection.close()

    def _ask(self, node: _Node, method: str, path: str, payload: Any, timeout: float,
             call: Optional[_Call] = None) -> Any:
        """The results of one signed request. `_Down` when the node cannot be used;
        `Vanished` or `EngineError` when it says what is wrong with the index. `call`:
        what the request can be given up through while it is on its way."""
        if call is not None and call.given_up:
            raise _Down("the caller stopped waiting before dispatch")
        body = wire.dumps(payload) if payload is not None else b""
        budget = ""
        if call is not None and call.deadline is not None:
            timeout = min(timeout, call.deadline - time.monotonic())
            if timeout <= 0:
                raise _Busy("reader deadline elapsed before dispatch")
            budget = str(max(1, int(timeout * 1000)))
        reuse = "1" if call is not None and method == "POST" else ""
        headers = dict(signing.sign(self.key, method, path, body, budget=budget, reuse=reuse))
        headers["Content-Type"] = "application/octet-stream"
        self.counts["requests"] += 1
        try:
            status, _, data = self._request(node.host, node.port, node.secure,
                                            method, path, body, headers, timeout,
                                            call, signed=True)
        except (OSError, http.client.HTTPException) as err:
            if call and call.deadline is not None and time.monotonic() >= call.deadline:
                raise _Busy("planner deadline elapsed") from err
            raise _Down("%s: %s: %s" % (node.name, type(err).__name__, err))
        if status in (429, 503, 504):
            raise _Busy("reader at capacity or out of time")
        if status == 401:
            raise _Down("%s refused the request: it has another cluster key, or its "
                        "clock is more than %d seconds off"
                        % (node.name, signing.WINDOW_SECONDS))
        if status != 200:
            raise _Down("%s answered with status %d" % (node.name, status))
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
