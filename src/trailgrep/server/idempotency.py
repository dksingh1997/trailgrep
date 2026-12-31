"""`Idempotency-Key`: a POST that is sent twice creates one thing.

    store = IdempotencyStore(clock=app.now)
    found = store.begin("key:key_01", "order-7f3a", fingerprint(request))
    found.state         # "new", "replay", "conflict", "busy" or "changed"
    store.finish("key:key_01", "order-7f3a", response)     # after the handler ran
    store.abandon("key:key_01", "order-7f3a")              # the handler failed

A caller that is not sure whether its POST arrived sends it again with the same key and
gets the first response back; the handler does not run a second time. The same key with
a different method, path or body is a mistake on the caller's side and is refused (409),
so a key can never return the response of some other request.

A stored response can hold what was read under the caller's data scope of that moment
(the panels of a dashboard that was run). `begin` therefore takes the mark of the
caller's data scope (`trailgrep.queryapi.held.mark_of`) and keeps it with the entry. A
retry under another scope gets "changed": the response is not shown again and the
handler does not run again. The key stays taken, so a retry can never create a second
thing, and a caller whose scope is again the stored one gets the replay.

What is kept: successful responses (2xx) only, for 24 hours, per caller and key, in
memory. A failed request leaves nothing behind, so it can be sent again with the same
key. Kept in memory because a stored response can hold a secret that is shown once (a
new API key); the cost is that a retry after a restart runs the request again.
"""

import collections
import hashlib
import re
import threading
from typing import Any, Callable, List, Optional, Tuple

from trailgrep.api import ApiError, Response

__all__ = ["IdempotencyStore", "Found", "fingerprint", "check_key", "HEADER",
           "REPLAY_HEADER", "TTL_SECONDS", "MAX_ENTRIES", "MAX_RESPONSE_BYTES"]

HEADER = "idempotency-key"
REPLAY_HEADER = "Idempotent-Replayed"
TTL_SECONDS = 24 * 3600
MAX_ENTRIES = 10000
MAX_RESPONSE_BYTES = 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
#: A request that holds a key for longer than this is taken to have died.
BUSY_SECONDS = 300
_KEY = re.compile(r"^[\x21-\x7e]{1,255}$")
#: Response headers that are replayed. The rest (request id, rate limit, security
#: headers) belong to the response of the request at hand and are added fresh.
_KEPT_HEADERS = ("location", "content-disposition", "etag", "content-language")


def check_key(value: Optional[str]) -> Optional[str]:
    """The key of a request, or None when it sent none. Raises 400 for a key that is
    empty, longer than 255 characters or holds spaces or control characters."""
    if value is None:
        return None
    key = value.strip()
    if not _KEY.match(key):
        raise ApiError.bad_request(
            "Idempotency-Key must be 1 to 255 printable characters without spaces. A "
            "random UUID is a good key.", "invalid_idempotency_key")
    return key


def fingerprint(method: str, path: str, query: Any, body: bytes) -> str:
    """What makes two requests the same request: method, path, query string and body."""
    digest = hashlib.sha256()
    for part in (method.upper(), path, repr(sorted((query or {}).items()))):
        digest.update(part.encode("utf-8", "replace"))
        digest.update(b"\x00")
    digest.update(body or b"")
    return digest.hexdigest()


class Found(object):
    """The answer of `begin`."""

    __slots__ = ("state", "response", "retry_after")

    def __init__(self, state: str, response: Optional[Response] = None, retry_after: int = 0):
        self.state = state
        self.response = response
        self.retry_after = retry_after


class _Entry(object):
    __slots__ = ("fingerprint", "created", "status", "body", "content_type", "headers",
                 "done", "mark")

    def __init__(self, print_: str, created: float, mark: Optional[str] = None):
        self.fingerprint = print_
        self.created = created
        #: The caller's data scope when the request was made; None for a store that is
        #: used without marks.
        self.mark = mark
        self.status = 0
        self.body = b""
        self.content_type = None  # type: Optional[str]
        self.headers = []  # type: List[Tuple[str, str]]
        self.done = False

    @property
    def size(self) -> int:
        return len(self.body)


class IdempotencyStore(object):
    """First responses by `(caller, key)`, bounded in number, bytes and age."""

    def __init__(self, clock: Optional[Callable[[], float]] = None,
                 ttl: float = TTL_SECONDS, max_entries: int = MAX_ENTRIES,
                 max_response_bytes: int = MAX_RESPONSE_BYTES,
                 max_total_bytes: int = MAX_TOTAL_BYTES):
        import time
        self.clock = clock or time.time
        self.ttl = float(ttl)
        self.max_entries = int(max_entries)
        self.max_response_bytes = int(max_response_bytes)
        self.max_total_bytes = int(max_total_bytes)
        self._lock = threading.Lock()
        self._entries = collections.OrderedDict()  # type: Any
        self._bytes = 0

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    @property
    def stored_bytes(self) -> int:
        with self._lock:
            return self._bytes

    def _drop(self, key: Tuple[str, str]) -> None:
        entry = self._entries.pop(key, None)
        if entry is not None:
            self._bytes -= entry.size

    def _expire(self, now: float) -> None:
        """Forget what is too old. Entries are in order of creation, oldest first."""
        while self._entries:
            key, entry = next(iter(self._entries.items()))
            if now - entry.created < self.ttl and now >= entry.created:
                break
            self._drop(key)

    def begin(self, caller: str, key: str, print_: str, mark: Optional[str] = None
              ) -> Found:
        """Claim a key for a request, or say what the key already holds. `mark` is the
        caller's data scope at this request; a stored response is replayed only to a
        request with the mark it was made under, every other gets "changed"."""
        now = float(self.clock())
        ident = (caller, key)
        with self._lock:
            self._expire(now)
            entry = self._entries.get(ident)
            if entry is not None and not entry.done and now - entry.created >= BUSY_SECONDS:
                self._drop(ident)
                entry = None
            if entry is None:
                self._entries[ident] = _Entry(print_, now, mark)
                while len(self._entries) > self.max_entries:
                    self._drop(next(iter(self._entries)))
                return Found("new")
            if entry.fingerprint != print_:
                return Found("conflict")
            if not entry.done:
                return Found("busy", retry_after=1)
            if entry.mark != mark:
                return Found("changed")
            response = Response(entry.status, entry.body, entry.content_type,
                                list(entry.headers) + [(REPLAY_HEADER, "true")])
            return Found("replay", response)

    def finish(self, caller: str, key: str, response: Response) -> bool:
        """Keep the response of the request that claimed the key. Returns False, and
        forgets the key, when the response is not kept: it failed, it is streamed or it
        is too large."""
        ident = (caller, key)
        with self._lock:
            entry = self._entries.get(ident)
            if entry is None or entry.done:
                return False
            keep = 200 <= response.status < 300 and not response.streamed
            body = bytes(response.body) if keep else b""  # type: ignore[arg-type]
            if not keep or len(body) > self.max_response_bytes:
                self._drop(ident)
                return False
            entry.status = response.status
            entry.body = body
            entry.content_type = response.content_type
            entry.headers = [(name, value) for name, value in response.headers
                             if name.lower() in _KEPT_HEADERS]
            entry.done = True
            self._bytes += entry.size
            while self._bytes > self.max_total_bytes and len(self._entries) > 1:
                oldest = next(iter(self._entries))
                if oldest == ident:
                    break
                self._drop(oldest)
            return True

    def abandon(self, caller: str, key: str) -> None:
        """The request that claimed the key did not finish: free the key."""
        with self._lock:
            entry = self._entries.get((caller, key))
            if entry is not None and not entry.done:
                self._drop((caller, key))
