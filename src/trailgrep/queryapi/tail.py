"""Live tail: the events that match a filter, as they are ingested, by cursor polling.

    GET  /v1/query/tail?query=...&index=...&after=<cursor>&limit=50
    POST /v1/query/tail   {"query", "index", "after", "limit", "start"}

The search engine makes events searchable in batches (a commit, some seconds after they
were ingested), so there is nothing to push: the client asks again every
`poll_after_ms` with the cursor of the answer before.

Order. Events are ordered by ingest time, then `_id`: `(_ingest_time, _id, _index)` is
the position of an event. Event time (`_time`) plays no part, so an event that arrives
late or carries an old timestamp is still shown, once.

What one call does:

- without `after` (or with `after=latest`): the newest `limit` events, oldest first,
  and a cursor that stands at the newest of what is searchable now;
- with `after`: the events ingested after the cursor that it has not returned yet,
  oldest first, at most `limit`. `more` is true when further ones are waiting.

Late commits. An event is shown by the first call after it became searchable; nothing
waits. But an event stamped at 12:00:03 can become searchable after one stamped at
12:00:05, because indexes and sources commit at different moments, and a commit can take
much longer than the commit timeout: the timeout only starts it, and building and
publishing the index file come on top (9 seconds were measured for a 5 second timeout on
a loaded machine). So a cursor does not stand at the newest event it returned. It stands
`settle_ms` behind the clock, the look-back window (`LOOKBACK_FACTOR` commit timeouts
plus `LOOKBACK_MARGIN`, at least `LOOKBACK_FLOOR` seconds), and carries a short hash of
every event it returned after that point. Each call reads from there again and leaves
out what the hashes name. An event that becomes searchable within `settle_ms` of its
ingest time is therefore returned exactly once, however the commits fall.

Later than that. Each call also reads the `GUARD` seconds below the cursor's position
and counts the events there; the cursor carries the count of the call before. When the
count has grown, events became searchable later than the look-back window. The tail
cannot tell which they are, so it does not show them: it adds their number to `skipped`,
sets `meta.partial`, clears `meta.exact` and says so in `meta.notes`. A search finds
them. An event that takes longer than `settle_ms` plus `GUARD` seconds is not noticed at
all: no tail can wait for ever, and the page about live tail says this limit.

The cursor holds at most `MAX_SEEN` hashes. A tail that returns more events than that
within the look-back window moves its position forward early; the answer says so in
`meta.notes`, and late events are then counted as above. When more events match than one
call can read (`FETCH`), the call reads from the cursor without the guard stretch (and
says that it could not check for late events: `meta.exact` is false), then a shorter
stretch of ingest time; when a single second holds more than that, the tail returns
`limit` of them, says how many it left out in `skipped` and sets `meta.partial`.

Cost. One search for a call in the usual case: the filter and a range on `_ingest_time`,
which is a column (second precision) in every index profile. The range begins
`settle_ms` plus `GUARD` seconds behind the clock, so each call reads the matching events
of that stretch again; that is what exactly-once costs. Two to four searches when the
tail is behind or matches more than `FETCH` events in that stretch, two for the first
call when few events were ingested lately. A filter that names an event field costs one
request for field metadata on top of each search, as it does for every query. The
engine leaves out splits by event time only, so a call consults every split of the
indexes unless the caller bounds the event time with `start`. Calls are not recorded one
by one: `query.tail` is written to the audit log when a tail starts and then at most
once a minute for each caller and query, with the number of calls and events since.
"""

import base64
import binascii
import calendar
import dataclasses
import hashlib
import inspect
import struct
import threading
from typing import Any, Dict, List, Optional, Tuple

from ..api import ApiError
from ..core.timeutil import TimeError, parse_rfc3339
from ..engine import EngineError
from .errors import bad_request
from .timerange import rfc3339

__all__ = ["Tail", "DEFAULT_LIMIT", "MAX_LIMIT", "POLL_MS", "LOOKBACK_FLOOR",
           "LOOKBACK_FACTOR", "LOOKBACK_MARGIN", "GUARD"]

DEFAULT_LIMIT = 50
MAX_LIMIT = 500
FETCH = 2000             # events read of one stretch of ingest time
MAX_SEEN = 500           # hashes of returned events one cursor carries
POLL_MS = 2000
POLL_MORE_MS = 250       # when `more` is true
DEFAULT_COMMIT = 10.0    # seconds, when neither the engine nor the settings say
# The look-back window: how far behind the clock a cursor stands. A commit timeout only
# starts a commit, so the window is several timeouts long. The one measurement there is
# (Quickwit 0.9.3, timeout 5 s, a machine at load 35): searchable 8.5 to 9 s after
# ingest, which these numbers cover three times over.
LOOKBACK_FLOOR = 30.0    # seconds, the shortest window
LOOKBACK_FACTOR = 3.0    # commit timeouts
LOOKBACK_MARGIN = 10.0   # seconds on top
GUARD = 60               # seconds below the cursor where late events are counted
FIRST_WINDOW = 60        # seconds of ingest time, before the cursor, the first call reads
MAX_BEHIND = 300         # seconds; a cursor further behind starts again at the newest events
AUDIT_SECONDS = 60.0
RATE_BURST = 30          # calls one caller may make at once
RATE_PER_SECOND = 5.0    # and how fast that fills up again
COMMIT_CACHE_SECONDS = 300.0
_HASH = 5                # bytes of one hash
_KEY = 200               # characters of `_id` and `_index` a position keeps
_MAGIC = b"\x02"
_UNKNOWN = 0xFFFFFFFF    # a cursor without a count of the guard stretch
_MICRO = 1000000
Position = Tuple[int, str]


def _micros(value: Any) -> Optional[int]:
    """Epoch microseconds of an RFC 3339 time, or None."""
    if not isinstance(value, str):
        return None
    try:
        moment = parse_rfc3339(value)
    except (TimeError, ValueError, OverflowError):
        return None
    return calendar.timegm(moment.utctimetuple()) * _MICRO + moment.microsecond


class _Entry(object):
    """One event read from the engine, with its position and the hash a cursor keeps."""
    __slots__ = ("event", "pos", "mark")

    def __init__(self, event: Dict[str, Any], floor: int):
        self.event = event
        ident = event.get("_id")
        index = event.get("_index")
        if not isinstance(ident, str) or not ident:
            # A role may mask `_id`: the event is then known by what it shows.
            ident = hashlib.sha1(repr(sorted(event.items(), key=lambda item: item[0]))
                                 .encode("utf-8", "replace")).hexdigest()
        index = index if isinstance(index, str) else ""
        when = _micros(event.get("_ingest_time"))
        self.pos = (floor if when is None else when, ("%s\x1f%s" % (ident, index))[:_KEY])
        self.mark = hashlib.blake2b(("%s\x00%s" % (index, ident)).encode("utf-8", "replace"),
                                    digest_size=_HASH).digest()


def fingerprint(text: str, start: Any) -> bytes:
    """What ties a cursor to its query: six bytes of the query text (as it runs, with its
    indexes) and of `start` as written."""
    return hashlib.sha256(("%s\x00%s" % (text, "" if start is None else start))
                          .encode("utf-8", "replace")).digest()[:6]


def encode_cursor(mark: bytes, floor: Position, seen: List[bytes],
                  guard: Optional[int] = None) -> str:
    """`guard`: how many events stood in the guard stretch below `floor`, None when the
    call could not count them."""
    key = floor[1].encode("utf-8")
    count = _UNKNOWN if guard is None else min(int(guard), _UNKNOWN - 1)
    body = _MAGIC + mark + struct.pack(">QIH", floor[0], count, len(key)) + key + b"".join(seen)
    check = hashlib.sha256(b"trailgrep.tail" + body).digest()[:4]
    return base64.urlsafe_b64encode(body + check).decode("ascii").rstrip("=")


def decode_cursor(text: Any, mark: bytes, now: float
                  ) -> Tuple[Position, List[bytes], Optional[int]]:
    """`(position, hashes, guard count)` of a cursor. Raises 400 `invalid_cursor` for
    anything that is not a cursor this endpoint wrote for this query."""
    def refuse(why: str) -> Exception:
        return bad_request("`after` is not a cursor of this tail (%s). Send the `next` of "
                           "the answer before, unchanged, or leave `after` out to start at "
                           "the newest events." % why, "after", "invalid_cursor")
    if not isinstance(text, str) or not text or len(text) > 8192:
        raise refuse("it is empty or too long")
    try:
        raw = base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        raise refuse("it is not base64")
    head = len(_MAGIC) + len(mark) + 14
    if len(raw) < head + 4 or raw[:1] != _MAGIC:
        raise refuse("it is cut short or of another version")
    body, check = raw[:-4], raw[-4:]
    if hashlib.sha256(b"trailgrep.tail" + body).digest()[:4] != check:
        raise refuse("it was changed")
    if body[1:1 + len(mark)] != mark:
        raise refuse("it belongs to another query, index or start")
    micros, count, length = struct.unpack(">QIH", body[1 + len(mark):head])
    rest = body[head:]
    if length > len(rest) or (len(rest) - length) % _HASH or length > 4 * _KEY:
        raise refuse("it is cut short")
    try:
        key = rest[:length].decode("utf-8")
    except UnicodeDecodeError:
        raise refuse("it was changed")
    hashes = rest[length:]
    seen = [hashes[at:at + _HASH] for at in range(0, len(hashes), _HASH)]
    if len(seen) > MAX_SEEN or micros > (now + 3600) * _MICRO:
        raise refuse("it was changed")
    return (micros, key), seen, None if count == _UNKNOWN else count


def _accepts(function: Any, parameter: str) -> bool:
    try:
        parameters = inspect.signature(function).parameters
    except (TypeError, ValueError):
        return False
    return parameter in parameters or any(
        item.kind is inspect.Parameter.VAR_KEYWORD for item in parameters.values())


class _Read(object):
    """What the engine was asked during one call."""

    def __init__(self) -> None:
        self.queries = 0
        self.engine_ms = 0
        self.scanned = 0
        self.exact = True
        self.indexes = []  # type: List[str]
        self.notes = []  # type: List[str]

    def add(self, meta: Dict[str, Any]) -> None:
        self.queries += int(meta.get("engine_queries") or 0) or 1
        self.engine_ms += int(meta.get("engine_ms") or 0)
        self.scanned += int(meta.get("scanned") or 0)
        self.exact = self.exact and bool(meta.get("exact", True))
        for name in meta.get("indexes") or []:
            if name not in self.indexes:
                self.indexes.append(name)

    def note(self, text: str) -> None:
        if text not in self.notes:
            self.notes.append(text)


class Tail(object):
    def __init__(self, app: Any):
        self.app = app
        self.fetch = FETCH
        self.max_seen = MAX_SEEN
        self.guard = GUARD
        self.rate_burst = float(RATE_BURST)
        self.rate_per_second = RATE_PER_SECOND
        self._lock = threading.Lock()
        self._buckets = {}  # type: Dict[str, Tuple[float, float]]
        self._commits = {}  # type: Dict[str, Tuple[float, float]]
        self._tails = {}  # type: Dict[Tuple[str, bytes], Dict[str, Any]]

    # -- how long an event may take to become searchable -----------------------------

    def settle_seconds(self, engine_names: List[str]) -> float:
        """The look-back window of a tail over these indexes: how far behind the clock its
        cursor stands, sized by the commit timeout of the slowest index. An event that
        becomes searchable within this long of its ingest time is returned exactly once."""
        slowest = 0.0
        for name in engine_names:
            slowest = max(slowest, self._commit_timeout(name))
        return max(LOOKBACK_FLOOR,
                   LOOKBACK_FACTOR * (slowest or self._default_commit()) + LOOKBACK_MARGIN)

    def _default_commit(self) -> float:
        value = (getattr(self.app, "config", None) or {}).get("commit_timeout_secs")
        if isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0:
            return float(value)
        return DEFAULT_COMMIT

    def _commit_timeout(self, name: str) -> float:
        now = self.app.now()
        with self._lock:
            held = self._commits.get(name)
        if held is not None and held[0] > now:
            return held[1]
        read = getattr(self.app.engine, "commit_timeout", None)
        seconds = None
        if callable(read):
            try:
                seconds = read(name)
            except EngineError:
                seconds = None
        if not isinstance(seconds, (int, float)) or isinstance(seconds, bool) or seconds <= 0:
            seconds = self._default_commit()
        with self._lock:
            if len(self._commits) > 1000:
                self._commits.clear()
            self._commits[name] = (now + COMMIT_CACHE_SECONDS, float(seconds))
        return float(seconds)

    # -- limits on callers --------------------------------------------------------------

    def _spend(self, principal: Any, now: float) -> None:
        """One call of this caller. Raises 429 when the caller polls faster than a tail
        needs."""
        key = str(getattr(principal, "id", None) or "anonymous")
        with self._lock:
            tokens, stamp = self._buckets.get(key, (self.rate_burst, now))
            tokens = min(self.rate_burst, tokens + max(now - stamp, 0.0) * self.rate_per_second)
            if tokens < 1.0:
                self._buckets[key] = (tokens, now)
                wait = max(int((1.0 - tokens) / self.rate_per_second + 0.999), 1)
                raise ApiError.rate_limited(wait, int(self.rate_per_second * 60), "tail")
            if len(self._buckets) > 10000:
                self._buckets.clear()
            self._buckets[key] = (tokens - 1.0, now)

    # -- reading ----------------------------------------------------------------------

    def _read(self, request: Any, parsed: Any, low: int, high: Optional[int], start: Any,
              limit: int, read: _Read, bounded: bool = True
              ) -> Tuple[List[_Entry], bool, int]:
        """`(entries, whole, matched)`: the matching events with `_ingest_time` in
        `[low, high)` (whole seconds; `high` None is open). `whole` is false when the
        engine holds more than were read."""
        from ..query import ast, format_query
        scan = parsed
        if bounded:
            node = parsed.filter
            parts = [] if isinstance(node, ast.MatchAll) else \
                list(node.children) if isinstance(node, ast.And) else [node]
            parts.append(ast.Term("_ingest_time", ">=", ast.Value(rfc3339(low), True)))
            if high is not None:
                parts.append(ast.Term("_ingest_time", "<", ast.Value(rfc3339(high), True)))
            scan = dataclasses.replace(
                parsed, filter=parts[0] if len(parts) == 1 else ast.And(tuple(parts)))
        query = self.app.query
        options = {"record": False} if _accepts(query, "record") else {}
        try:
            found = query(request, format_query(scan), start, None, limit=limit,
                          source="tail", **options)
        except ApiError as err:
            if bounded and err.code == "masked_field" \
                    and (err.details or {}).get("field") == "_ingest_time":
                raise ApiError(403, "masked_field",
                               "Live tail puts events in order by _ingest_time, which your "
                               "role hides, so it cannot run for you. A search (POST "
                               "/v1/query) works.", field="_ingest_time")
            raise
        meta = found.meta or {}
        read.add(meta)
        events = found.events or []
        whole = not meta.get("more") and not meta.get("partial")
        floor = low * _MICRO
        return [_Entry(event, floor) for event in events], whole, int(meta.get("matched") or 0)

    def poll(self, request: Any, text: str, parsed: Any, after: Any = None,
             limit: int = DEFAULT_LIMIT, start: Any = None, start_written: Any = None,
             engine_names: Optional[List[str]] = None) -> Dict[str, Any]:
        """One call. `text` is the query as it runs (with its indexes), `parsed` the same
        parsed: a filter with no stages. `start` (epoch seconds or None) bounds the event
        time from below; `start_written` is what the caller wrote for it."""
        app = self.app
        now = float(app.now())
        self._spend(request.principal, now)
        limit = max(1, min(int(limit), MAX_LIMIT))
        fetch = max(int(self.fetch), limit + 1)
        most = (getattr(app, "config", None) or {}).get("query_max_limit")
        if isinstance(most, int) and not isinstance(most, bool) and most > 0:
            fetch = max(min(fetch, most), 1)
        settle = self.settle_seconds(list(engine_names or []))
        mark = fingerprint(text, start_written)
        read = _Read()
        begun = after in (None, "")
        state = None
        if not begun and after != "latest":
            state = decode_cursor(after, mark, now)
        reset = False
        if state is not None and now - state[0][0] / float(_MICRO) > MAX_BEHIND + settle:
            read.note("The tail was more than %d seconds behind, so it starts again at the "
                      "newest events. The events in between are not shown here; a search "
                      "finds them." % MAX_BEHIND)
            state, reset = None, True
        if state is None:
            out = self._first(request, parsed, start, limit, fetch, now, settle, read)
        else:
            out = self._next(request, parsed, start, limit, fetch, now, settle, read, state)
        items, floor, seen, more, skipped, guard = out
        newest = max([entry.pos[0] for entry in items] or [0])
        answer = {
            "items": [entry.event for entry in items],
            "next": encode_cursor(mark, floor, seen, guard),
            "more": bool(more),
            "poll_after_ms": POLL_MORE_MS if more else POLL_MS,
            "lag_ms": max(int(now * 1000) - newest // 1000, 0) if items else None,
            "settle_ms": int(round(settle * 1000)),
            "skipped": int(skipped),
            "reset": reset,
            "meta": {"exact": read.exact and not skipped, "partial": bool(skipped),
                     "engine_queries": read.queries, "engine_ms": read.engine_ms,
                     "indexes": read.indexes, "notes": read.notes},
        }
        self._account(request, mark, text, read, begun, len(items), now)
        return answer

    def _trim(self, kept: List[_Entry], floor: Position, read: _Read
              ) -> Tuple[List[_Entry], Position]:
        """Keep the newest `max_seen` of the returned events a cursor remembers; the
        position moves up to the newest one it lets go."""
        if len(kept) <= self.max_seen:
            return kept, floor
        drop = len(kept) - self.max_seen
        read.note(self._early())
        return kept[drop:], max(floor, kept[drop - 1].pos)

    def _early(self) -> str:
        return ("More than %d events arrived within the look-back window, so the tail moved "
                "on early: an event that becomes searchable late is left out and counted "
                "in `skipped`. A narrower filter avoids this." % self.max_seen)

    def _counted(self, entries: List[_Entry], floor: Position, covered: Optional[int]
                 ) -> Optional[int]:
        """How many of `entries` stand in the guard stretch below `floor`, for the next
        call to compare with. `covered` is the second of ingest time from which `entries`
        hold every matching event; None, or a later second than the stretch begins at,
        means that it cannot be counted."""
        if covered is None or covered > floor[0] // _MICRO - int(self.guard):
            return None
        return self._below(entries, floor)

    def _below(self, entries: List[_Entry], floor: Position) -> int:
        """The entries in the guard stretch below `floor`. The first second of the
        stretch is left out: the engine cuts a range on `_ingest_time` at whole seconds,
        and the count must not depend on how it rounds there."""
        edge = (floor[0] // _MICRO - int(self.guard) + 1) * _MICRO
        return sum(1 for entry in entries if entry.pos[0] >= edge and not entry.pos > floor)

    def _first(self, request: Any, parsed: Any, start: Any, limit: int, fetch: int,
               now: float, settle: float, read: _Read
               ) -> Tuple[List[_Entry], Position, List[bytes], bool, int, Optional[int]]:
        """The newest `limit` events and where the tail stands after them."""
        settled = int(now - settle)
        low = settled - max(FIRST_WINDOW, int(self.guard))
        entries, whole, _ = self._read(request, parsed, low, None, start, fetch, read)
        entries.sort(key=lambda entry: entry.pos)
        items = entries[-limit:]
        if not whole:
            # Too many to read: these are the newest by ingest time of the newest `fetch`
            # by event time, and the tail goes on from this second.
            read.note("More than %d events were ingested in the last %d seconds. The tail "
                      "starts at this moment; the events shown first are a sample of the "
                      "newest." % (fetch, int(now) - low))
            floor = (int(now) * _MICRO, "")  # type: Position
            kept = [entry for entry in entries if entry.pos > floor]
        else:
            if len(items) < limit:
                # Little came in lately: fill up with the newest by event time.
                older, _, _ = self._read(request, parsed, low, None, start, limit, read,
                                         bounded=False)
                known = set(entry.mark for entry in entries)
                older = sorted((entry for entry in older
                                if entry.mark not in known and entry.pos[0] < low * _MICRO),
                               key=lambda entry: entry.pos)
                items = older[-(limit - len(items)):] + items
            floor = (settled * _MICRO, "")
            # Everything searchable now counts as shown, returned or not: a tail starts
            # at the end.
            kept = [entry for entry in entries if entry.pos > floor]
        kept, floor = self._trim(kept, floor, read)
        return items, floor, [entry.mark for entry in kept], False, 0, \
            self._counted(entries, floor, low if whole else None)

    def _next(self, request: Any, parsed: Any, start: Any, limit: int, fetch: int,
              now: float, settle: float, read: _Read,
              state: Tuple[Position, List[bytes], Optional[int]]
              ) -> Tuple[List[_Entry], Position, List[bytes], bool, int, Optional[int]]:
        """The events after the cursor that it has not returned, and how many became
        searchable too late to be among them."""
        floor, hashes, guard = state
        seen = set(hashes)
        low = floor[0] // _MICRO
        begins = low - int(self.guard)
        high = None  # type: Optional[int]
        # One read for both: the events after the cursor, and the guard stretch below it.
        covered = begins  # type: Optional[int]
        entries, whole, matched = self._read(request, parsed, begins, None, start, fetch, read)
        if not whole:
            # Too many for one read: leave the guard stretch out.
            covered = low
            entries, whole, matched = self._read(request, parsed, low, None, start, fetch,
                                                 read)
        late = 0
        if covered != begins:
            read.exact = False
            read.note("More than %d events match in the last %d seconds, so the tail cannot "
                      "tell whether an event became searchable late and was left out. A "
                      "narrower filter avoids this." % (fetch, max(int(now) - begins, 1)))
        elif guard is None:
            read.exact = False
            read.note("The tail could not tell whether an event became searchable late "
                      "since the call before. It can from this call on.")
        else:
            late = max(self._below(entries, floor) - guard, 0)
        if late:
            read.note("%d events became searchable more than %d seconds after they were "
                      "ingested. The tail had moved on, so they are left out; a search "
                      "finds them." % (late, int(settle)))
        if not whole:
            # More than one read holds: take a shorter stretch of ingest time, sized by
            # how many matched, and at last a single second.
            span = int((int(now) + 1 - low) * fetch / (2.0 * max(matched, fetch + 1)))
            for width in ([span] if span > 1 else []) + [1]:
                high = low + width
                entries, whole, matched = self._read(request, parsed, low, high, start, fetch,
                                                     read)
                if whole:
                    break
        ahead = [entry for entry in entries if entry.pos > floor]
        fresh = sorted((entry for entry in ahead if entry.mark not in seen),
                       key=lambda entry: entry.pos)
        shown = [entry for entry in ahead if entry.mark in seen]
        items, rest = fresh[:limit], fresh[limit:]
        # A shorter stretch does not reach every event the cursor remembers: those stay
        # remembered, or the call after would return them again.
        beyond = []  # type: List[bytes]
        if high is not None:
            here = set(entry.mark for entry in shown)
            beyond = [mark for mark in hashes if mark not in here]
        if not whole:
            # One second of ingest time holds more matching events than a read returns.
            assert high is not None
            skipped = max(matched - len(shown) - len(items), len(rest))
            read.note("More than %d matching events were ingested in one second (%s). %d of "
                      "them are shown and at least %d are left out; a search finds them."
                      % (fetch, rfc3339(low), len(items), skipped))
            return items, (high * _MICRO, ""), beyond, True, skipped + late, None
        if high is not None:
            # Behind: this stretch is done with, so that the next call reads further.
            limit_pos = (high * _MICRO, "")  # type: Position
            read.note("The tail is behind: it is reading the events ingested up to %s."
                      % rfc3339(high))
            if high > int(now - settle):
                # This stretch reaches into the look-back window and is left behind all
                # the same: a tail this busy cannot wait for late commits.
                read.note(self._early())
        else:
            limit_pos = (int(now - settle) * _MICRO, "")
        kept = sorted(shown + items, key=lambda entry: entry.pos)
        if rest and not limit_pos < rest[0].pos:
            below = [entry.pos for entry in kept if entry.pos < rest[0].pos]
            target = below[-1] if below else floor
        else:
            target = limit_pos
        floor = max(floor, target)
        kept = [entry for entry in kept if entry.pos > floor]
        kept, floor = self._trim(kept, floor, read)
        lost = [entry for entry in rest if not entry.pos > floor]
        if lost:
            rest = [entry for entry in rest if entry.pos > floor]
            read.note("%d events that became searchable late are left out: the tail had "
                      "moved on. A search finds them." % len(lost))
        marks = ([entry.mark for entry in kept] + beyond)[-MAX_SEEN:]
        return items, floor, marks, bool(rest) or high is not None, len(lost) + late, \
            self._counted(entries, floor, covered)

    # -- the audit log and usage ---------------------------------------------------------

    def _account(self, request: Any, mark: bytes, text: str, read: _Read, begun: bool,
                 returned: int, now: float) -> None:
        """Count the call; write `query.tail` when the tail starts and then at most once
        every `AUDIT_SECONDS` for this caller and query."""
        principal = request.principal
        key = (str(getattr(principal, "id", None) or "anonymous"), mark)
        with self._lock:
            entry = self._tails.get(key)
            if entry is None:
                if len(self._tails) > 5000:
                    self._tails.clear()
                entry = self._tails[key] = {"audited": None, "polls": 0, "events": 0,
                                            "scanned": 0, "queries": 0}
            entry.update(principal=principal, query=text, indexes=list(read.indexes),
                         source=getattr(request, "source", "api"), last=now)
            entry["polls"] += 1
            entry["events"] += returned
            entry["scanned"] += read.scanned
            entry["queries"] += read.queries
            first = entry["audited"] is None
            due = first or now - entry["audited"] >= AUDIT_SECONDS
            counts = self._take(entry, now) if due else None
        if counts is not None:
            self._write(request, entry, counts, started=first or begun, ended=False)

    @staticmethod
    def _take(entry: Dict[str, Any], now: float) -> Dict[str, int]:
        counts = dict((name, int(entry[name])) for name in ("polls", "events", "scanned",
                                                            "queries"))
        entry.update(polls=0, events=0, scanned=0, queries=0, audited=now)
        return counts

    def _write(self, who: Any, entry: Dict[str, Any], counts: Dict[str, int], started: bool,
               ended: bool) -> None:
        app = self.app
        actor = getattr(entry["principal"], "id", None)
        try:
            app.audit(who, "query.tail", target=None,
                      detail={"query": entry["query"], "indexes": entry["indexes"],
                              "source": "tail", "started": started, "ended": ended,
                              "polls": counts["polls"], "events": counts["events"],
                              "events_scanned": counts["scanned"]})
            record = getattr(app, "record_usage", None)
            if callable(record):
                record("queries", counts["polls"], actor=actor, source="tail")
                if counts["scanned"]:
                    record("events_scanned", counts["scanned"], actor=actor, source="tail")
        except Exception as err:  # noqa: BLE001 - the tail itself has answered
            app.log("tail: the audit event could not be written: %s: %s"
                    % (type(err).__name__, err))

    def tick(self, now: float) -> int:
        """Close the books of tails nobody polls any more: one last `query.tail` with what
        was not yet recorded. Returns how many tails ended."""
        ended = []
        with self._lock:
            for key, entry in list(self._tails.items()):
                if now - entry.get("last", now) < AUDIT_SECONDS:
                    continue
                del self._tails[key]
                if entry["polls"]:
                    ended.append((entry, self._take(entry, now)))
        for entry, counts in ended:
            self._write(entry["principal"], entry, counts, started=False, ended=True)
        return len(ended)
