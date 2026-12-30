"""Entity search, pages and timelines.

    entities = EntityService(store, now=app.now, services=app.services)
    run = lambda text, start, end, limit, max_scan=None: app.query(
        request, text, start, end, limit, max_scan)
    page = entities.summary(run, "user", "alice")
    lines = entities.timeline(run, "ip", "198.51.100.7", limit=50)

Every read of events goes through the `run` callable the caller hands in, which is
`app.query` bound to the request. So the caller's data scope (indexes, restriction
filter, masked fields) applies to everything here, and this module never sees the
engine. A page costs a fixed number of queries whatever the entity:

    search     1 aggregation per field that holds an entity (22 for every kind), answered
               by the engine without reading events; see `listing.py`. In the risk order
               the same number at most, for the entities of the page by name
    summary    5 queries (events per source, events per hour or day, the count of the
                          last seven days, the newest events for related entities, and
                          one aggregate over the time before the window)
    timeline   1 query per page

Where the figures come from. The counts of a page (`events`, `events_7d`, the events of
each source, the activity chart) are aggregations: `... | stats count() as events by
_type` and `... | timechart span=1d count() as events by _type`. The engine answers
those itself, so they cover every event of the window, a million as well as ten. Rows
are read for two things only: the newest `RELATED_SAMPLE` events, from which related
entities are ranked, and a page of the timeline.

When a figure is less than the whole truth the response says so, next to the figure:

- `partial` is true and `partial_notes` holds a sentence under the name of each field
  that is a lower bound (a read stopped at the scan limit, or only the newest alerts or
  cases were looked through);
- `related_sample` says how many events the related entities were ranked from and how
  many there were;
- a first or last seen time has a `..._precision`: `exact` (the time of an event: the
  engine's `min(_time)` or `max(_time)`, or the newest event read), or `hour` or `day`
  (the start of the UTC hour or day the event fell in, read from the activity counts
  where the engine does not answer `min` and `max` of `_time`);
- the `total` of a timeline is None when the events were not counted.

Times are named `..._at`, and the shapes are the ones the web app reads
(`web/mock/GET_v1_entities*.json`).

Notes, tags and the watchlist flag live in the store kind `entities`, one record per
entity, id `<kind>:<value>`.

The risk score (`risk.py`) is read from the alert store, not from events: one pass over
the newest alerts for a whole list (`alert_pass`), the same pass for a page, and so the
same number for one caller wherever the entity is shown.
"""

import base64
import hashlib
import json
import math
import os
import threading
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Sequence, Tuple

from trailgrep.core.timeutil import TimeError, from_epoch, parse_time, to_rfc3339
from trailgrep.core.tokenize import tokenize
from trailgrep.queryapi.errors import bad_request
from trailgrep.queryapi.timerange import is_all, resolve_range
from trailgrep.store.errors import NotFoundError, ValidationError
from trailgrep.store.records import new_id, timestamp
from trailgrep.store.validators import entity_id

from . import risk as risk_score
from .alerts import alert_entities, alert_summary
from .enrich import enrich, lookups_view
from .fields import KINDS, entities_of_event
from .listing import collect, run_all, sample
from .quoting import (HiddenError, check_kind, check_value, fold, match_filter, quote,
                      spellings_filter, usable_fields)

__all__ = ["EntityService", "resolve_window", "note_view", "LIST_SORTS", "LIST_WORKERS",
           "LIST_RECOUNTS", "RELATED_SAMPLE", "DEFAULT_WINDOW_SECONDS",
           "SEARCH_WINDOW_SECONDS", "HISTORY_SECONDS", "HISTORY_MAX_SCAN", "SEVERITIES"]

#: `run(text, start, end, limit, max_scan=None)`: `app.query` bound to a request.
Run = Callable[..., Any]
Hidden = Optional[Callable[[str], bool]]

#: The orders of the entity list.
LIST_SORTS = ("events", "alerts")
#: Every order the list takes. `risk` is kept apart from `LIST_SORTS`, which other
#: packages offer as it is: the risk order lists other entities (only those that can
#: score) and needs `alerts:read`, so a caller of `search` has to choose to offer it.
SORTS = LIST_SORTS + ("risk",)
#: How many aggregations the entity list runs side by side.
LIST_WORKERS = 8
#: For how many entities of one page the events are counted again with an exact query
#: when two fields of one source hold the value (`listing.Tally.unsure`).
LIST_RECOUNTS = 25
#: With `min_risk` in an order other than `risk`, the events of every entity that passes
#: are read by name. More entities than this are cut to the ones with the highest scores.
LIST_NAMED = 1000
#: How many of the newest events a page reads to rank related entities.
RELATED_SAMPLE = 500
DEFAULT_WINDOW_SECONDS = 30 * 86400
SEARCH_WINDOW_SECONDS = 7 * 86400
#: What `events_7d` and `alerts_7d` count: the seven days before now.
WEEK_SECONDS = 7 * 86400
#: Activity is counted per hour for a window up to this long, per day beyond it.
HOURLY_UP_TO_SECONDS = 2 * 86400
#: A chart gets every bucket of the window, quiet ones included, up to this many.
MAX_ACTIVITY_BUCKETS = 400
MAX_TIMELINE_LIMIT = 500
MAX_NOTE_CHARS = 20000
MAX_NOTES = 500
MAX_TAGS = 50
#: How many of the newest alerts and cases a page looks through for mentions.
RELATED_RECORDS = 500
#: The most stored entity records (the ones with a note, a tag or the watch flag) one
#: call of the entity list reads, newest first: `TRAILGREP_ENTITIES_STORED_SCAN`, from
#: 1,000 to 1,000,000. When there are more, the list says so (`capped` names `stored`).
#: The watchlist is not held to it: the store picks the watched records, all of them.
STORED_SCAN_VARIABLE = "TRAILGREP_ENTITIES_STORED_SCAN"
DEFAULT_STORED_SCAN = 20000


def _stored_scan() -> int:
    """`TRAILGREP_ENTITIES_STORED_SCAN`, read once when the program starts: the default
    when it is not set or is no whole number, and never outside 1,000 to 1,000,000."""
    text = os.environ.get(STORED_SCAN_VARIABLE, "").strip()
    try:
        found = int(text) if text else DEFAULT_STORED_SCAN
    except ValueError:
        found = DEFAULT_STORED_SCAN
    return max(1000, min(found, 1000000))


STORED_SCAN = _stored_scan()
#: The look back over the time before the window gets this long, then the page goes
#: out without it.
HISTORY_SECONDS = 5.0
#: The look back is an aggregation the engine answers. Where it cannot (a filter the
#: engine cannot apply exactly), this many of the newest earlier events are read instead.
HISTORY_MAX_SCAN = 10000
#: The keys of `alerts_7d_by_severity`, most severe first.
SEVERITIES = ("critical", "high", "medium", "low", "info")
_TOP_RELATED = 10
_TOP_OTHERS = 8
#: Errors that mean this code is wrong, which no fallback should hide.
_BUGS = (TypeError, AttributeError, NameError, LookupError, AssertionError, ImportError)
_SPAN_NAMES = {3600: "hour", 86400: "day"}


def resolve_window(start: Any, end: Any, now: float,
                   default_seconds: int = DEFAULT_WINDOW_SECONDS) -> Tuple[int, int]:
    """`(start, end)` in epoch seconds from what a caller sent, in the forms the query
    API takes (`trailgrep.queryapi.timerange`): RFC 3339 text, a relative form (`-7d`,
    `-2w`, `-1y`), `now`, epoch seconds, `all` as the start, or nothing.

    The end is exclusive, so the default end is one second past `now`; the default
    start is `default_seconds` before the end, and `all` starts at 1970. A bound that
    is not a time is a `QueryApiError`: 400 `invalid_request` with the parameter's name
    in `field`."""
    first, last = resolve_range(start, end, now)
    if last is None:
        last = int(math.floor(float(now))) + 1
    if first is None:
        first = 0 if is_all(start) else max(0, last - int(default_seconds))
    if first >= last:
        raise bad_request("`start` must be before `end`.", "start")
    return first, last


class _Mark(NamedTuple):
    """A first or last seen time: the instant, its text, and how precisely it is known
    (`exact`, or `hour` or `day` when it is the start of the bucket the event fell in)."""
    epoch: float
    text: str
    precision: str


class _TimeLimit(Exception):
    """A read took longer than it was given."""


def _within(seconds: Optional[float], call: Callable[[], Any]) -> Any:
    """What `call()` returns, or `_TimeLimit` when it takes longer than `seconds`.

    Nothing can interrupt a query that is waiting for the engine, so the call runs on a
    thread of its own and one that overruns is left to finish unseen. No limit (None or
    0) runs it here."""
    if not seconds or seconds <= 0:
        return call()
    box = {}  # type: Dict[str, Any]

    def work() -> None:
        try:
            box["value"] = call()
        except BaseException as err:  # noqa: BLE001 - handed to the waiting thread
            box["error"] = err

    thread = threading.Thread(target=work, name="trailgrep-entity-history", daemon=True)
    thread.start()
    thread.join(seconds)
    if thread.is_alive():
        raise _TimeLimit()
    if "error" in box:
        raise box["error"]
    return box["value"]


_seen_times_pushdown = None  # type: Optional[bool]


def engine_answers_seen_times() -> bool:
    """True when the query executor hands `min(_time)` and `max(_time)` to the engine.
    Then first and last seen are exact for any number of events; with an executor that
    does not, they are read from the activity counts, to the hour or the day."""
    global _seen_times_pushdown
    if _seen_times_pushdown is None:
        try:
            from trailgrep.query import parse
            from trailgrep.query.pushdown import plan_pushdown
            probe = parse('_type="x" | stats count() as events, min(_time) as first_seen, '
                          "max(_time) as last_seen by _type")
            _seen_times_pushdown = plan_pushdown(probe.stages[0]) is not None
        except Exception:  # noqa: BLE001 - an executor that cannot say does not do it
            _seen_times_pushdown = False
    return _seen_times_pushdown


def _event_key(event: Dict[str, Any]) -> str:
    key = event.get("_id")
    if isinstance(key, str) and key:
        return key
    raw = json.dumps(event, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]


def _dig(event: Dict[str, Any], *path: str) -> Any:
    node = event  # type: Any
    for step in path:
        if not isinstance(node, dict):
            return None
        node = node.get(step)
    if isinstance(node, list):
        node = node[0] if node else None
    return node if isinstance(node, (str, int, float, bool)) else None


def _encode_cursor(time_text: str, keys: Sequence[str], total: Optional[int]) -> str:
    raw = json.dumps({"t": time_text, "k": list(keys), "n": total}, separators=(",", ":"))
    return base64.urlsafe_b64encode(raw.encode("utf-8")).rstrip(b"=").decode("ascii")


def _decode_cursor(cursor: str) -> Tuple[str, List[str], Optional[int]]:
    total = None
    try:
        raw = base64.urlsafe_b64decode(cursor.encode("ascii") + b"=" * (-len(cursor) % 4))
        data = json.loads(raw.decode("utf-8"))
        time_text, keys, total = data["t"], data["k"], data.get("n")
        ok = isinstance(time_text, str) and isinstance(keys, list) \
            and all(isinstance(key, str) for key in keys) \
            and (total is None or (isinstance(total, int) and not isinstance(total, bool)
                                   and total >= 0))
        parse_time(time_text)
    except (ValueError, KeyError, TypeError, AttributeError, UnicodeError):
        ok = False
    if not ok:
        raise ValidationError("cursor is not valid; start again without one", field="cursor")
    return time_text, keys, total


def _encode_list_cursor(sort: str, rank: Sequence[Any]) -> str:
    raw = json.dumps({"s": sort, "r": list(rank)}, separators=(",", ":"))
    return base64.urlsafe_b64encode(raw.encode("utf-8")).rstrip(b"=").decode("ascii")


def _decode_list_cursor(cursor: Any, sort: str) -> List[Any]:
    """The place in the list a cursor stands for: the rank of the last entity of the
    page before. It is only good for the order it was made in."""
    shape = [int, int] + ([int] if sort in ("alerts", "risk") else []) + [int, str, str]
    try:
        raw = base64.urlsafe_b64decode(cursor.encode("ascii") + b"=" * (-len(cursor) % 4))
        data = json.loads(raw.decode("utf-8"))
        rank = data["r"]
        ok = data["s"] == sort and isinstance(rank, list) and len(rank) == len(shape) \
            and all(isinstance(part, kind) and not isinstance(part, bool)
                    for part, kind in zip(rank, shape))
    except (ValueError, KeyError, TypeError, AttributeError, UnicodeError):
        ok = False
    if not ok:
        raise ValidationError("cursor is not valid for this list; start again without one",
                              field="cursor")
    return rank


def _epoch(text: Any) -> Optional[float]:
    if not isinstance(text, str) or not text:
        return None
    try:
        return parse_time(text).timestamp()
    except (TimeError, ValueError, OverflowError):
        return None


def note_view(note: Dict[str, Any]) -> Dict[str, Any]:
    """An analyst note as the API returns it, with the same names as a case note."""
    return {"id": note.get("id"), "at": note.get("created_at"),
            "author": note.get("author"), "text": note.get("text")}


def _blank(kind: str, value: str) -> Dict[str, Any]:
    """A search result before anything is known about the value."""
    return {"kind": kind, "value": value, "first_seen_at": None, "last_seen_at": None,
            "sources": [], "alerts_7d": None, "events_7d": 0, "events": 0,
            "watched": False, "tags": [], "notes": 0, "events_exact": True, "risk": None}


class EntityService(object):
    """Entity pages over the caller's events, plus the stored notes and watchlist."""

    def __init__(self, store: Any, now: Callable[[], float],
                 services: Optional[Dict[str, Any]] = None):
        self.store = store
        self.now = now
        self.services = services if services is not None else {}
        #: How long the look back over the time before a page's window may take.
        self.history_seconds = HISTORY_SECONDS
        #: Whether the engine answers `min(_time)` and `max(_time)`; None asks the query
        #: package (`engine_answers_seen_times`).
        self.seen_times_pushdown = None  # type: Optional[bool]
        #: See `LIST_WORKERS` and `LIST_RECOUNTS`. One worker runs the list in line.
        self.list_workers = LIST_WORKERS
        self.list_recounts = LIST_RECOUNTS
        #: The most alerts one pass over the alert store reads for the risk scores and
        #: `alerts_7d` (`risk.MAX_ALERTS`).
        self.risk_alerts = risk_score.MAX_ALERTS
        #: The most stored records one call of the list reads (`STORED_SCAN`).
        self.stored_records = STORED_SCAN

    # -- stored part: notes, tags, watchlist ----------------------------------------

    def record(self, kind: str, value: str) -> Optional[Any]:
        """The stored record of an entity, or None when nobody has annotated it."""
        return self.store.find("entities", entity_id(check_kind(kind), check_value(value)))

    @staticmethod
    def stored_view(record: Any) -> Dict[str, Any]:
        body = record.body if record is not None else {}
        return {"notes": [note_view(note) for note in body.get("notes") or []],
                "tags": list(body.get("tags") or []),
                "watched": bool(body.get("watched")),
                "updated_at": getattr(record, "updated_at", None)}

    @staticmethod
    def _kept(kind: str) -> None:
        """Refuse a kind the store does not keep records for. The store has its own list
        of entity kinds (`trailgrep.store.validators.ENTITY_KINDS`); a kind this package
        knows and that list does not can be read from events but not annotated."""
        from trailgrep.store import validators
        known = getattr(validators, "ENTITY_KINDS", None)
        if known is not None and kind not in known:
            raise ValidationError(
                "Notes, tags and the watchlist are not kept for the kind %s yet; they "
                "are kept for: %s." % (kind, ", ".join(known)), field="kind")

    def _change(self, kind: str, value: str, change: Callable[[Dict[str, Any]], None],
                actor: Any) -> Any:
        record_id = entity_id(check_kind(kind), check_value(value))
        self._kept(kind)
        with self.store.transaction():
            if not self.store.exists("entities", record_id):
                body = {"kind": kind, "value": value, "notes": [], "tags": [],
                        "watched": False}
                change(body)
                return self.store.create("entities", body, actor=actor)
            return self.store.mutate("entities", record_id, change, actor=actor)

    def add_note(self, kind: str, value: str, text: Any, actor: Any = None,
                 author: Optional[str] = None) -> Dict[str, Any]:
        """Add an analyst note. Returns the note."""
        if not isinstance(text, str) or not text.strip():
            raise ValidationError("text is required", field="text")
        if len(text) > MAX_NOTE_CHARS:
            raise ValidationError("a note may be at most %d characters" % MAX_NOTE_CHARS,
                                  field="text")
        note = {"id": new_id("note", self.now()), "text": text, "author": author,
                "created_at": timestamp(self.now())}

        def change(body: Dict[str, Any]) -> None:
            notes = list(body.get("notes") or [])
            if len(notes) >= MAX_NOTES:
                raise ValidationError("an entity may hold at most %d notes" % MAX_NOTES,
                                      field="notes")
            notes.append(note)
            body["notes"] = notes

        self._change(kind, value, change, actor)
        return note

    def delete_note(self, kind: str, value: str, note_id: str, actor: Any = None) -> None:
        record_id = entity_id(check_kind(kind), check_value(value))

        def change(body: Dict[str, Any]) -> None:
            notes = list(body.get("notes") or [])
            kept = [note for note in notes if note.get("id") != note_id]
            if len(kept) == len(notes):
                raise NotFoundError("no note with id %r on this entity" % (note_id,),
                                    kind="entities", id=record_id)
            body["notes"] = kept

        if not self.store.exists("entities", record_id):
            raise NotFoundError("no note with id %r on this entity" % (note_id,),
                                kind="entities", id=record_id)
        self.store.mutate("entities", record_id, change, actor=actor)

    def update(self, kind: str, value: str, changes: Any, actor: Any = None) -> Dict[str, Any]:
        """Set `tags` and/or `watched`. Returns the stored view."""
        if not isinstance(changes, dict):
            raise ValidationError("the body must be a JSON object")
        unknown = sorted(set(changes) - {"tags", "watched"})
        if unknown:
            raise ValidationError("only tags and watched can be set here, not %s"
                                  % ", ".join(unknown), field=unknown[0])
        tags = changes.get("tags")
        if tags is not None:
            if not isinstance(tags, list) or len(tags) > MAX_TAGS or not all(
                    isinstance(tag, str) and tag.strip() == tag and 0 < len(tag) <= 64
                    for tag in tags) or len(set(tags)) != len(tags):
                raise ValidationError("tags must be a list of at most %d distinct, "
                                      "non-empty strings of at most 64 characters"
                                      % MAX_TAGS, field="tags")
        watched = changes.get("watched")
        if watched is not None and not isinstance(watched, bool):
            raise ValidationError("watched must be true or false", field="watched")

        def change(body: Dict[str, Any]) -> None:
            if tags is not None:
                body["tags"] = list(tags)
            if watched is not None:
                body["watched"] = watched

        return self.stored_view(self._change(kind, value, change, actor))

    def watchlist(self, kind: Optional[str] = None, with_alerts: bool = False,
                  view: Any = None) -> List[Dict[str, Any]]:
        """Watched entities, newest change first, in the shape of a search result. With
        `with_alerts` each has its `risk` and `alerts_7d`, from the alerts `view` lets
        the caller see; no event is read. So `events` and `events_7d` are None, not
        known, and not 0: the list said of an entity with a hundred events that it
        had none. The page of the entity counts them."""
        return self.watchlist_page(kind, with_alerts, view)["items"]

    def watchlist_page(self, kind: Optional[str] = None, with_alerts: bool = False,
                       view: Any = None) -> Dict[str, Any]:
        """The watchlist as the list route answers it: `{"items", "total", "next"}`, the
        items being those of `watchlist`. Their alert figures come from one pass over
        the alert store, as in `search`. When that pass stopped at `risk_alerts` the
        answer says so in the words of the list: `partial` is true, `capped` names
        `alerts_7d` or `risk`, and `notes` holds the sentences."""
        items = [dict(_blank(item["kind"], item["value"]), events=None, events_7d=None, **item)
                 for item in self._stored(kind, "", watched=True)[0]]
        out = {"items": items, "total": len(items), "next": None}  # type: Dict[str, Any]
        if with_alerts and items:
            seen = self.alert_pass(view)
            for item in items:
                key = (item["kind"], fold(item["kind"], item["value"]))
                item["alerts_7d"] = seen.week.get(key, 0)
                item["risk"] = seen.of(item["kind"], item["value"], watched=True)
            capped = []  # type: List[Dict[str, Any]]
            notes = []  # type: List[str]
            self._alert_cuts(seen, capped, notes)
            if capped:
                out.update(partial=True, capped=capped, notes=notes)
        return out

    def _alert_cuts(self, seen: Any, capped: List[Dict[str, Any]], notes: List[str]) -> None:
        """Say what a pass over the alert store that stopped at `risk_alerts` leaves
        short: `alerts_7d` when the last seven days hold more alerts than were read,
        the risk scores when the risk window does."""
        if seen.week_cut:
            capped.append({"what": "alerts_7d", "kind": None, "field": None,
                           "limit": self.risk_alerts})
            notes.append("alerts_7d counts the newest %s alerts of the week only; the "
                         "week holds more." % format(self.risk_alerts, ","))
        if seen.cut:
            capped.append({"what": "risk", "kind": None, "field": None,
                           "limit": self.risk_alerts})
            notes.append("The risk scores are made from the newest %s alerts of the last "
                         "%d days; there are more, so a score may be too low."
                         % (format(self.risk_alerts, ","), seen.config.window_days))

    def _stored(self, kind: Optional[str], needle: str, watched: bool = False
                ) -> Tuple[List[Dict[str, Any]], bool]:
        """`(records, cut)`: the stored records, newest first, read page by page.

        With `watched` the store picks the watched ones and every one of them is read:
        the watchlist is what people put on it, and it is answered whole. Without, at
        most `stored_records` are read, and `cut` says that there are more."""
        filters = {}  # type: Dict[str, Any]
        if kind:
            filters["kind"] = check_kind(kind)
        if watched:
            filters["watched"] = True
        most = None if watched else max(1, int(self.stored_records))
        found = []  # type: List[Dict[str, Any]]
        cursor, read = None, 0
        while True:
            size = 1000 if most is None else max(1, min(1000, most - read))
            page = self.store.list("entities", filters or None, limit=size, cursor=cursor,
                                   order="desc")
            for record in page.items:
                body = record.body
                value = body.get("value")
                if not isinstance(value, str) or needle not in value.lower():
                    continue
                found.append({"kind": body.get("kind"), "value": value,
                              "watched": bool(body.get("watched")),
                              "tags": list(body.get("tags") or []),
                              "notes": len(body.get("notes") or [])})
            read += len(page.items)
            cursor = page.next_cursor
            if cursor is None or (most is not None and read >= most):
                return found, cursor is not None

    # -- search -------------------------------------------------------------------------

    def alert_pass(self, view: Any = None, only: Optional[Tuple[str, str]] = None) -> Any:
        """One pass over the newest alerts, as the caller may see them (`view` is their
        `Visibility`): what the risk scores and `alerts_7d` are made of. See
        `risk.gather`; the list makes one pass for all its rows, the page one for its
        entity, and both get the same score for it."""
        return risk_score.gather(self.store, self.now(), view, limit=self.risk_alerts,
                                 only=only)

    def risk(self, kind: str, value: str, view: Any = None, watched: bool = False
             ) -> Dict[str, Any]:
        """The risk score of one entity for a caller who may read alerts: the same
        object the page and the list give. `watched` is whether it is on the watchlist,
        for a caller who may know that (`cases:read`)."""
        kind, value = check_kind(kind), check_value(value)
        return self.alert_pass(view, (kind, fold(kind, value))).of(kind, value, watched)

    def search(self, run: Run, kind: Optional[str] = None, q: Any = "", start: Any = None,
               end: Any = None, limit: int = 50, hidden: Hidden = None,
               with_stored: bool = True, with_alerts: bool = True,
               view: Any = None, sort: Any = None, cursor: Any = None,
               min_risk: Any = None) -> Dict[str, Any]:
        """The entities of a time range, most active first: the list page.

        Nothing is sampled. Each field that holds an entity is aggregated by the engine
        over the whole range (`listing.py`): its values, how many events hold each, the
        first and the last of them, and the source types. Fields that name the same
        entity are merged. Entities with stored notes, tags or a watch flag are added
        (`with_stored`), and each item gets `alerts_7d`: the alerts of the last seven
        days that name it, counted over the alerts `view` lets the caller see (None when
        `with_alerts` is false).

        `q` narrows to values that hold its words one after the other, the last one as
        the beginning of a word (`_matches`). The engine narrows the events by those
        words and the values are checked here. `sort` is `events` (the default),
        `alerts` or `risk`; a value that is exactly `q`, then one that begins with it,
        comes first either way. `next` is the `cursor` of the following page.

        Each item has its `risk` (`risk.py`; None when `with_alerts` is false), made
        from one pass over the alert store for the whole list. `min_risk` keeps the
        items with at least that score. Only an entity with an alert in the risk window,
        or a watched one, can score above zero, so `sort=risk` and a `min_risk` above
        zero list those entities and nothing else, and read their events by name
        instead of ranking every value of every field: the order is exact however rare
        the entity is, and one that has no event in the time range is still listed,
        with `events` 0. The risk order is by score, then by the number of alerts, then
        by kind and value: none of it comes from events, so events are read for the
        entities of the page only. With `min_risk` in another order the events of every
        entity that passes are read, for at most `LIST_NAMED` of them.

        `events` counts the events of the range that hold the value and `events_7d`
        those of its last seven days; both are exact. `partial` is true only when
        something was cut short, and `capped` says what: a field with more distinct
        values than the engine lists (`listing.VALUES_PER_FIELD`), a field that could
        not be aggregated, more alerts in the week than are looked through, more
        stored records than one call reads (`stored`, see `STORED_SCAN`; the watched
        ones are read whole all the same), or more
        entities on the page whose events had to be counted again than `LIST_RECOUNTS`
        (their `events_exact` is false and `events` is an upper bound).

        One case is still read from events: a caller whose role masks fields. What such
        a caller sees of a normalised field is decided event by event by the server, so
        the engine aggregates nothing for them; the list is then collected from the
        newest `listing.SAMPLE_EVENTS` matching events (`sampled_events` says how many
        were read) and is `partial`, with `capped` naming `sample`, when the range
        holds more.
        """
        kinds = [check_kind(kind)] if kind else list(KINDS)
        text = q.strip() if isinstance(q, str) else ""
        if len(text) > 200:
            raise ValidationError("q may be at most 200 characters", field="q")
        if sort in (None, ""):
            sort = "events"
        if sort not in SORTS:
            raise ValidationError("sort must be one of: %s" % ", ".join(SORTS),
                                  field="sort")
        least = risk_score.check_min_risk(min_risk) if min_risk not in (None, "") else 0
        if not with_alerts and (sort == "risk" or least):
            raise ValidationError("the risk score is made of alerts, which this caller "
                                  "may not read", field="sort" if sort == "risk"
                                  else "min_risk")
        after = _decode_list_cursor(cursor, sort) if cursor not in (None, "") else None
        limit = max(1, int(limit))
        needle = text.lower()
        tokens = tokenize(text)
        first, last = resolve_window(start, end, self.now(), SEARCH_WINDOW_SECONDS)
        week = int(math.floor(self.now())) - WEEK_SECONDS
        notes = []  # type: List[str]
        capped = []  # type: List[Dict[str, Any]]
        usable = []  # type: List[str]
        for name in kinds:
            try:
                usable_fields(name, hidden)
                usable.append(name)
            except HiddenError as err:
                if kind:                # the one kind asked for: say why it is empty
                    notes.append(err.message)
        queries = [0, 0]

        def count(found: Any) -> Any:
            queries[0] += found.queries
            queries[1] += found.engine_queries
            for entry in found.capped:
                if entry not in capped:
                    capped.append(entry)
            for note in found.notes:
                if note not in notes:
                    notes.append(note)
            return found

        kept, kept_cut = self._stored(kind, "") if with_stored else ([], False)
        if kept_cut:
            # More stored records than one call reads. The watch flag is part of the
            # score, so the watched ones are read on their own, all of them: a row and
            # the page of its entity still agree. What the rest of the old records
            # would add (tags, a count of notes, a row without events) is said to be
            # missing.
            have = set((item["kind"], item["value"]) for item in kept)
            kept.extend(item for item in self._stored(kind, "", watched=True)[0]
                        if (item["kind"], item["value"]) not in have)
            capped.append({"what": "stored", "kind": None, "field": None,
                           "limit": self.stored_records})
            notes.append("More than %s entities have a note, a tag or the watch flag; the "
                         "newest %s of those records were read, and every watched one. An "
                         "entity whose record is older is listed without its tags and "
                         "notes, or not at all when it has no event in the time range; "
                         "its page shows them."
                         % (format(self.stored_records, ","),
                            format(self.stored_records, ",")))
        # One pass over the alert store for every row: `alerts_7d` and the risk scores.
        seen = self.alert_pass(view) if with_alerts else None
        universe = None  # type: Optional[Dict[Tuple[str, str], str]]
        names = None  # type: Optional[Dict[str, List[str]]]
        scores = {}  # type: Dict[Tuple[str, str], Dict[str, Any]]
        ranked_total = None  # type: Optional[int]
        ranked_more = False

        def risk_rank(key: Tuple[str, str], found: Dict[str, Any]) -> List[Any]:
            # Nothing in this order comes from events, so it is known before any is read.
            lowered = key[1].lower()
            return [0 if lowered == needle else 1,
                    0 if needle and lowered.startswith(needle) else 1,
                    -found["score"], -found["alerts"], key[0], key[1]]

        if seen is not None and (sort == "risk" or least):
            # Only these can score above zero: the entities the alerts of the risk
            # window name, and the watched ones. They are read by name.
            universe = {}
            watched = set()
            for key in seen.facts:
                spelling = seen.spellings.get(key, key[1])
                if key[0] in usable and _matches(spelling, needle, tokens):
                    universe[key] = spelling
            for stored in kept:
                if stored["watched"] and stored["kind"] in usable \
                        and _matches(stored["value"], needle, tokens):
                    key = (stored["kind"], fold(stored["kind"], stored["value"]))
                    universe.setdefault(key, stored["value"])
                    watched.add(key)
            for key in list(universe):
                scores[key] = seen.of(key[0], key[1], watched=key in watched)
                if scores[key]["score"] < least:
                    del universe[key]
            if sort == "risk":
                # The order is known now: take the page, and read events for it alone.
                order = sorted((risk_rank(key, scores[key]), key) for key in universe)
                if after is not None:
                    order = [pair for pair in order if pair[0] > after]
                ranked_total = len(universe)
                ranked_more = len(order) > limit
                universe = dict((key, universe[key]) for _rank, key in order[:limit])
            elif len(universe) > LIST_NAMED:
                best = sorted(universe, key=lambda key: (-scores[key]["score"], key))
                universe = dict((key, universe[key]) for key in best[:LIST_NAMED])
                capped.append({"what": "min_risk", "kind": None, "field": None,
                               "limit": LIST_NAMED})
                notes.append("More than %s entities have a risk score of at least %d; the "
                             "%s with the highest scores are listed. Raise min_risk or use "
                             "sort=risk to page through all of them."
                             % (format(LIST_NAMED, ","), least, format(LIST_NAMED, ",")))
            names = {}
            for (name, folded), spelling in universe.items():
                wanted = names.setdefault(name, [])
                for value in (spelling, folded):
                    if value not in wanted:
                        wanted.append(value)

        tallies = {}  # type: Dict[Tuple[str, str], Any]
        accept = (lambda value: _matches(value, needle, tokens)) if needle else None
        aggregated, sampled = False, 0
        recent = {}  # type: Dict[Tuple[str, str], int]

        def gathered(probe: bool) -> Any:
            workers = 1 if probe else self.list_workers
            if names is not None:
                return collect(run, usable, first, last, hidden, only=names,
                               workers=workers, probe=probe)
            return collect(run, usable, first, last, hidden, tokens, accept,
                           workers=workers, probe=probe)

        if usable and (names if names is not None else (tokens or not text)):
            answer = None
            if hidden is not None:
                # A role that masks fields: the server may have to work out, event by
                # event, what the caller sees of a normalised field, and then nothing
                # is aggregated. Ask one field before asking them all.
                answer = gathered(True)
                queries[0] += answer.queries
                queries[1] += answer.engine_queries
            probed = answer is not None and answer.unanswered
            if not probed:
                answer = gathered(False)
            if not answer.unanswered:
                aggregated = True
                tallies = count(answer).entities
            else:
                if not probed:          # the probe's queries are counted already
                    queries[0] += answer.queries
                    queries[1] += answer.engine_queries
                read, sampled, cut, recent = sample(run, usable, first, last, hidden, tokens,
                                                    accept, since=week)
                queries[0] += read.queries
                queries[1] += read.engine_queries
                tallies = read.entities
                # For a role with masks the reason is known, and the query layer's own
                # words would be about the one event the probe was allowed to read.
                why = ("your role hides fields, and what such a role may see is worked "
                       "out event by event") if hidden is not None \
                    else ("; ".join(answer.reasons) or "it did not say why")
                if cut:
                    capped.append({"what": "sample", "kind": None, "field": None,
                                   "limit": sampled})
                    notes.append(
                        "The engine could not rank this list for you (%s), so it was "
                        "collected from the newest %s matching events of the time range, "
                        "and there are more. Rarely seen entities may be missing, and the "
                        "figures of an item cover those events only; open the entity for "
                        "its full figures." % (why, format(sampled, ",")))
        alerts = seen.week if seen is not None else {}
        if sort == "alerts" and alerts and aggregated and universe is None:
            # An entity with alerts belongs in this order even when it is not among the
            # most frequent values of its fields: read those by name.
            missing = {}  # type: Dict[str, List[str]]
            for (name, folded), _number in alerts.items():
                if name in usable and (name, folded) not in tallies \
                        and _matches(folded, needle, tokens):
                    missing.setdefault(name, []).append(folded)
            if missing:
                extra = count(collect(run, usable, first, last, hidden, only=missing,
                                      workers=self.list_workers))
                for key, tally in extra.entities.items():
                    tallies.setdefault(key, tally)

        items = {}  # type: Dict[Tuple[str, str], Dict[str, Any]]
        for key, tally in tallies.items():
            if universe is not None and key not in universe:
                continue
            item = _blank(tally.kind, tally.value)
            item.update(events=tally.events, events_7d=tally.events if first >= week else 0,
                        first_seen_at=tally.first_seen, last_seen_at=tally.last_seen,
                        sources=tally.sources)
            if not aggregated:
                item["events_7d"] = recent.get(key, 0)
            items[key] = item
        for key, spelling in (universe or {}).items():
            items.setdefault(key, _blank(key[0], spelling))   # no event in the range
        for stored in kept:
            if stored["kind"] not in usable \
                    or not _matches(stored["value"], needle, tokens):
                continue
            key = (stored["kind"], fold(stored["kind"], stored["value"]))
            if universe is not None and key not in universe:
                continue
            item = items.setdefault(key, _blank(stored["kind"], stored["value"]))
            item.update(watched=stored["watched"], tags=stored["tags"],
                        notes=stored["notes"])
        for key, item in items.items():
            item["events_exact"] = True
            if seen is not None:
                item["alerts_7d"] = alerts.get(key, 0)
                item["risk"] = scores.get(key) \
                    or seen.of(key[0], key[1], watched=bool(item["watched"]))
        if least:
            items = dict((key, item) for key, item in items.items()
                         if item["risk"]["score"] >= least)

        def rank(key: Tuple[str, str], item: Dict[str, Any]) -> List[Any]:
            if sort == "risk":
                return risk_rank(key, item["risk"])
            lowered = item["value"].lower()
            lead = [0 if lowered == needle else 1,
                    0 if needle and lowered.startswith(needle) else 1]
            if sort == "alerts":
                lead.append(-(item["alerts_7d"] or 0))
            return lead + [-item["events"], item["kind"], item["value"]]

        ranked = sorted(((rank(key, item), key) for key, item in items.items()),
                        key=lambda pair: pair[0])
        if after is not None:
            ranked = [pair for pair in ranked if pair[0] > after]
        chosen = ranked[:limit]
        more = ranked_more if ranked_total is not None else len(ranked) > limit
        page = [items[key] for _rank, key in chosen]
        keys = [key for _rank, key in chosen]

        # Events of the page that may have been counted twice: count them again, exactly.
        unsure = [key for key in keys if key in tallies and tallies[key].unsure] \
            if aggregated else []
        recount = unsure[:self.list_recounts]
        if recount:
            exact = self._recount(run, [(key, tallies[key]) for key in recount], first, last,
                                  hidden, queries)
            for key in recount:
                if exact.get(key) is not None:
                    items[key]["events"] = exact[key]
                    if first >= week:
                        items[key]["events_7d"] = exact[key]
                else:
                    items[key]["events_exact"] = False
        for key in unsure[self.list_recounts:]:
            items[key]["events_exact"] = False
        inexact = [key for key in keys if not items[key]["events_exact"]]
        if inexact:
            capped.append({"what": "events", "kind": None, "field": None,
                           "limit": self.list_recounts})
            notes.append("For %d of the entities on this page, events is an upper bound: "
                         "the value is in more than one field of the same source and the "
                         "events were not counted again. Open the entity for its exact "
                         "figures." % len(inexact))
        if aggregated and first < week and last > week and keys:
            # A range longer than a week: the last seven days of the page, by name.
            wanted = {}  # type: Dict[str, List[str]]
            for key in keys:
                if key in tallies:
                    wanted.setdefault(key[0], []).extend(tallies[key].raw)
            recent = count(collect(run, usable, week, last, hidden, only=wanted,
                                   workers=self.list_workers)).entities
            again = [(key, recent[key]) for key in keys
                     if key in recent and recent[key].unsure][:self.list_recounts]
            exact = self._recount(run, again, week, last, hidden, queries) if again else {}
            for key in keys:
                if key in recent:
                    known = exact.get(key)
                    items[key]["events_7d"] = known if known is not None \
                        else recent[key].events
        if seen is not None and page:
            self._alert_cuts(seen, capped, notes)
        if any(entry["what"] in ("values", "field") for entry in capped):
            notes.append("total counts the entities that were found; there may be more.")
        return {"items": page, "total": len(items) if ranked_total is None else ranked_total,
                "next": _encode_list_cursor(sort, chosen[-1][0]) if more and chosen else None,
                "sort": sort, "min_risk": least,
                "window": {"start": _iso(first), "end": _iso(last)},
                "sampled_events": sampled, "partial": bool(capped), "capped": capped,
                "notes": notes,
                "queries": {"run": queries[0], "engine_requests": queries[1]}}

    def _recount(self, run: Run, wanted: Sequence[Tuple[Tuple[str, str], Any]], first: int,
                 last: int, hidden: Hidden, queries: List[int]
                 ) -> Dict[Tuple[str, str], Optional[int]]:
        """The exact number of events of `[first, last)` that hold each of these
        entities in any of its fields: one count per entity, answered by the engine.
        None for one that could not be counted."""
        def job(tally: Any) -> Callable[[], Optional[Tuple[int, int]]]:
            def work() -> Optional[Tuple[int, int]]:
                text = "%s | stats count() as events" % spellings_filter(
                    tally.kind, tally.raw, hidden)
                try:
                    result = run(text, first, last, 1, 1)
                except _BUGS:
                    raise
                except Exception:  # noqa: BLE001 - not counted: the item says so
                    return None
                meta = result.meta or {}
                rows = result.rows or []
                if not meta.get("pushdown") or not rows or not rows[0]:
                    return None
                number = rows[0][0]
                if isinstance(number, bool) or not isinstance(number, (int, float)):
                    return None
                return int(number), int(meta.get("engine_queries") or 0)
            return work

        answers = run_all([job(tally) for _key, tally in wanted], self.list_workers)
        out = {}  # type: Dict[Tuple[str, str], Optional[int]]
        for (key, _tally), answer in zip(wanted, answers):
            queries[0] += 1
            queries[1] += answer[1] if answer is not None else 0
            out[key] = answer[0] if answer is not None else None
        return out

    # -- the page -----------------------------------------------------------------------

    def summary(self, run: Run, kind: str, value: str, start: Any = None, end: Any = None,
                hidden: Hidden = None, with_cases: bool = True,
                with_alerts: bool = True, view: Any = None) -> Dict[str, Any]:
        """Everything the entity page shows. Five queries (four when the window starts
        at the beginning of time, since then there is no earlier time to look back over).

        The counts are aggregations the engine answers, so they are exact for any number
        of events, and so are first and last seen where the engine answers `min(_time)`
        and `max(_time)`. See the top of this module for what `partial`, `partial_notes`
        and the `..._precision` fields say when something is less than that.

        with_cases, with_alerts: whether the caller may read cases (and entity notes) and
        alerts. What they may not read comes back as None and is named in `hidden`.
        """
        text = match_filter(kind, value, hidden)
        first, last = resolve_window(start, end, self.now())
        span = 3600 if last - first <= HOURLY_UP_TO_SECONDS else 86400
        week_end = int(self.now()) + 1
        exact_times = self._exact_seen_times()
        totals = run(text + (" | stats count() as events, min(_time) as first_seen, "
                             "max(_time) as last_seen by _type" if exact_times
                             else " | stats count() as events by _type"), first, last, 1000)
        buckets = run(text + " | timechart span=%s count() as events by _type"
                      % ("1h" if span == 3600 else "1d"), first, last, 5000)
        week = run(text + " | stats count() as events", week_end - WEEK_SECONDS, week_end, 1)
        sample = run(text, first, last, RELATED_SAMPLE)

        why = {}  # type: Dict[str, str]
        for name, result in (("events", totals), ("activity", buckets), ("events_7d", week)):
            note = _lower_bound(result)
            if note is not None:
                why[name] = note
        if "events" in why:
            why["sources"] = why["events"]

        bucket_rows = buckets.records()
        events = sample.events or []
        sample_cut = bool(sample.meta.get("more")) or bool(sample.meta.get("partial"))
        firsts, lasts = _seen_marks(bucket_rows, span, events, complete=not sample_cut)
        if exact_times and _answered_by_engine(totals):
            # The engine's own smallest and largest `_time` of each source. (Computed in
            # memory over a read they would only cover the events read.)
            for row in totals.records():
                name = str(row.get("_type"))
                low = _instant_mark(row.get("first_seen"), first, last)
                high = _instant_mark(row.get("last_seen"), first, last)
                if low is not None:
                    firsts[name] = low
                if high is not None:
                    lasts[name] = high
        first_mark = None  # type: Optional[_Mark]
        last_mark = None  # type: Optional[_Mark]
        for mark in firsts.values():
            first_mark = _earlier(first_mark, mark)
        for mark in lasts.values():
            last_mark = _later(last_mark, mark)
        if first_mark is not None and first_mark.precision != "exact" and "activity" in why:
            why["first_seen_at"] = ("Read from activity counts that stopped at the scan "
                                    "limit: the entity was first seen at or before this time.")

        sources = []
        for row in totals.records():
            name = str(row.get("_type"))
            low, high = firsts.get(name), lasts.get(name)
            sources.append({"type": row.get("_type"), "events": int(row.get("events") or 0),
                            "first_seen_at": low.text if low else None,
                            "first_seen_precision": low.precision if low else None,
                            "last_seen_at": high.text if high else None,
                            "last_seen_precision": high.precision if high else None})
        sources.sort(key=lambda item: (-item["events"], str(item["type"])))
        total = sum(item["events"] for item in sources)

        # What happened before the window: when the entity was first seen at all, and,
        # for a window without events, when it was last seen.
        ever = first_mark
        ever_note = None  # type: Optional[str]
        before = None  # type: Optional[_Mark]
        if first > 0:
            past = self._history(run, text, first)
            ever_note = past.note
            if past.first is not None:
                ever = past.first
            elif not past.known:
                ever = None
            if total == 0:
                before = past.last
        earlier = None  # type: Optional[Dict[str, str]]
        if before is not None:
            stop = min(first, int(before.epoch) + (1 if before.precision == "exact" else 86400))
            earlier = {"start": _iso(max(0, stop - (last - first))), "end": _iso(stop)}

        week_rows = week.records()
        matched = _total(sample)
        related_note = None  # type: Optional[str]
        if sample_cut:
            related_note = ("Related entities are ranked from the newest %s events%s. An "
                            "entity's count there is its count among those events."
                            % (format(len(events), ","),
                               " of %s" % format(matched, ",") if matched else ""))
        found = enrich(kind, value, self.services.get("lookups"))
        hidden_parts = []  # type: List[str]
        out = {
            "kind": kind, "value": value,
            "window": {"start": _iso(first), "end": _iso(last)},
            "first_seen_at": first_mark.text if first_mark else None,
            "first_seen_precision": first_mark.precision if first_mark else None,
            "last_seen_at": last_mark.text if last_mark else None,
            "last_seen_precision": last_mark.precision if last_mark else None,
            "first_seen_ever": ever.text if ever else None,
            "first_seen_ever_precision": ever.precision if ever else None,
            "first_seen_ever_note": ever_note,
            "last_seen_before_window": before.text if before else None,
            "last_seen_before_window_precision": before.precision if before else None,
            "earlier_window": earlier,
            "events": total,
            "events_7d": int(week_rows[0].get("events") or 0) if week_rows else 0,
            "alerts_7d": None,
            "alerts_7d_by_severity": None,
            "alerts_open": None,
            "sources": sources,
            "activity": _activity(bucket_rows, first, last, span),
            "activity_span_seconds": span,
            "related": _related(events, kind, fold(kind, value)),
            "related_sample": {"events": len(events), "matched": matched,
                               "partial": sample_cut, "note": related_note},
            "lookups": lookups_view(found),
            "enrichment": found,
            "query": text,
        }  # type: Dict[str, Any]
        alert_ids = []  # type: List[str]
        if with_alerts:
            facts = self._related_alerts(kind, value, view)
            alert_ids = facts["ids"]
            out.update(alerts=facts["items"], alerts_7d=facts["recent"],
                       alerts_7d_by_severity=facts["by_severity"], alerts_open=facts["open"])
            if facts["cut"]:
                why["alerts"] = ("Only the newest %s alerts were looked through; older alerts "
                                 "that name this entity are not listed or counted."
                                 % format(RELATED_RECORDS, ","))
        else:
            out["alerts"] = None
            hidden_parts.append("alerts")
        if with_cases:
            out["cases"], cut = self._related_cases(kind, value, alert_ids, view)
            if cut:
                why["cases"] = ("Only the newest %s cases were looked through; older cases "
                                "about this entity are not listed."
                                % format(RELATED_RECORDS, ","))
            out.update(self.stored_view(self.record(kind, value) if len(value) <= 200
                                        else None))
        else:
            out["cases"] = None
            out.update({"notes": None, "tags": None, "watched": None, "updated_at": None})
            hidden_parts.extend(["cases", "notes"])
        out["risk"] = None
        if with_alerts:
            # The same pass and the same sum as the list, so the same number.
            seen = self.alert_pass(view, (kind, fold(kind, value)))
            out["risk"] = seen.of(kind, value, watched=bool(out.get("watched")))
            if seen.cut:
                why["risk"] = ("The risk score is made from the newest %s alerts of the "
                               "last %d days; there are more, so it may be too low."
                               % (format(self.risk_alerts, ","), seen.config.window_days))
        out["partial"] = bool(why)
        out["partial_notes"] = why
        out["hidden"] = hidden_parts
        return out

    def _exact_seen_times(self) -> bool:
        if self.seen_times_pushdown is not None:
            return bool(self.seen_times_pushdown)
        return engine_answers_seen_times()

    def _history(self, run: Run, text: str, before: int) -> "_Past":
        """What is known of the entity before the epoch second `before`: one aggregate
        over all earlier time, given `history_seconds` to answer. A page never fails or
        waits long because of it; what it could not find out is said in the note."""

        def read() -> _Past:
            if self._exact_seen_times():
                exact = run(text + " | stats count() as events, min(_time) as first_seen, "
                            "max(_time) as last_seen", None, before, 1, 1)
                if _answered_by_engine(exact):
                    rows = exact.records()
                    if not rows or not int(rows[0].get("events") or 0):
                        return _Past(None, None, True, None)
                    low = _instant_mark(rows[0].get("first_seen"), 0, before)
                    high = _instant_mark(rows[0].get("last_seen"), 0, before)
                    if low is not None and high is not None:
                        return _Past(low, high, True, None)
            days = run(text + " | timechart span=1d count() as events", None, before, 5000,
                       HISTORY_MAX_SCAN)
            firsts, lasts = _seen_marks(days.records(), 86400, (), complete=False)
            low = firsts.get("None")
            high = lasts.get("None")
            if days.meta.get("partial") or days.meta.get("approximate"):
                return _Past(None, high, False,
                             "Only the newest %s events before the window were read, so "
                             "when this was first seen is not known."
                             % format(int(days.meta.get("scanned") or 0), ","))
            return _Past(low, high, True, None)

        try:
            return _within(self.history_seconds, read)
        except _TimeLimit:
            return _Past(None, None, False,
                         "The look back over the time before the window took longer than "
                         "%g seconds and was left out, so what happened before the window "
                         "is not known." % self.history_seconds)
        except _BUGS:
            raise
        except Exception as err:  # noqa: BLE001 - the page is worth more than this one fact
            return _Past(None, None, False,
                         "The look back over the time before the window failed (%s), so "
                         "what happened before the window is not known."
                         % type(err).__name__)

    def _related_alerts(self, kind: str, value: str, view: Any = None) -> Dict[str, Any]:
        """The alerts that name the entity, from the newest `RELATED_RECORDS` alerts:

            items        the newest 50 of them, in the short form
            ids          the ids of all of them
            recent       how many are from the last seven days
            by_severity  those of the last seven days per severity
            open         how many have the status `open`
            cut          there are older alerts that were not looked through

        `view` is the caller's `Visibility`: an alert outside their data scope is not
        found."""
        wanted = (kind, fold(kind, value))
        since = timestamp(self.now() - WEEK_SECONDS)
        found = []
        ids = []
        recent = 0
        still_open = 0
        by_severity = dict((name, 0) for name in SEVERITIES)
        page = self.store.list("alerts", limit=RELATED_RECORDS, order="desc")
        for record in page.items:
            body = _seen_body(record, view)
            if body is None:
                continue
            if any((other, fold(other, name)) == wanted
                   for other, name in alert_entities(body)):
                ids.append(record.id)
                if (body.get("status") or "open") == "open":
                    still_open += 1
                if str(getattr(record, "created_at", "") or "") >= since:
                    recent += 1
                    severity = body.get("severity")
                    name = severity if isinstance(severity, str) and severity in by_severity \
                        else "unknown"
                    by_severity[name] = by_severity.get(name, 0) + 1
                if len(found) < 50:
                    found.append(alert_summary(_Seen(record, body)))
        return {"items": found, "ids": ids, "recent": recent, "by_severity": by_severity,
                "open": still_open, "cut": page.next_cursor is not None}

    def _related_cases(self, kind: str, value: str, alert_ids: Sequence[str],
                       view: Any = None) -> Tuple[List[Dict[str, Any]], bool]:
        """`(the cases about the entity that the caller may see, whether there are older
        cases that were not looked through)`. A case is about the entity when one of its
        linked alerts names it or one of its pinned events mentions it."""
        wanted = (kind, fold(kind, value))
        linked = set(alert_ids)
        found = []
        page = self.store.list("cases", limit=RELATED_RECORDS, order="desc")
        for record in page.items:
            if view is not None and not view.case(self.store, record):
                continue                    # outside the caller's data scope
            body = record.body
            reason = None
            shared = linked.intersection(body.get("alerts") or [])
            if shared:
                reason = "%d linked alert%s about it" % (len(shared),
                                                         "" if len(shared) == 1 else "s")
            else:
                for pin in body.get("pins") or []:
                    event = pin.get("event") if isinstance(pin, dict) else None
                    if any((entity.kind, fold(entity.kind, entity.value)) == wanted
                           for entity in entities_of_event(event)):
                        reason = "a pinned event mentions it"
                        break
            if reason is not None:
                found.append({"id": record.id, "title": body.get("title"),
                              "status": body.get("status") or "open",
                              "severity": body.get("severity"), "reason": reason})
        return found[:50], page.next_cursor is not None

    # -- the timeline -------------------------------------------------------------------

    def timeline(self, run: Run, kind: str, value: str, start: Any = None, end: Any = None,
                 limit: int = 50, cursor: Optional[str] = None,
                 hidden: Hidden = None) -> Dict[str, Any]:
        """One page of the entity's events across all sources, newest first, one compact
        line per event. One query.

        Paging is by time: the cursor holds the time of the last event of the page and
        the ids of the events already shown at that exact time, so events that share a
        timestamp are neither repeated nor lost. `total` is how many events the first
        page's query matched, and it travels in the cursor. It is None when the events
        were not counted: the number read so far is never given as the total. `partial`
        is true, with a `note`, when the read stopped at the scan limit.
        """
        limit = max(1, min(int(limit), MAX_TIMELINE_LIMIT))
        text = match_filter(kind, value, hidden)
        first, last = resolve_window(start, end, self.now())
        shown = []  # type: List[str]
        resume = None
        total = None  # type: Optional[int]
        if cursor:
            resume, shown, total = _decode_cursor(cursor)
            text += " _time<=%s" % quote(resume)
        result = run(text, first, last, limit + len(shown) + 1)
        if not cursor:
            total = _total(result)
        events = [event for event in (result.events or [])
                  if not (resume is not None and event.get("_time") == resume
                          and _event_key(event) in shown)]
        page = events[:limit]
        next_cursor = None
        if len(events) > limit and page:
            edge = page[-1].get("_time")
            if isinstance(edge, str):
                keys = [_event_key(event) for event in page if event.get("_time") == edge]
                if edge == resume:
                    keys = shown + keys
                next_cursor = _encode_cursor(edge, keys, total)
        own = fold(kind, value)
        cut = bool(result.meta.get("partial"))
        return {"kind": kind, "value": value,
                "items": [_line(event, kind, own) for event in page],
                "total": total, "next": next_cursor,
                "window": {"start": _iso(first), "end": _iso(last)},
                "partial": cut,
                "note": ("The read stopped at the scan limit after %s events, so events "
                         "may be missing from this page and the ones after it."
                         % format(int(result.meta.get("scanned") or 0), ",")) if cut else None}


class _Past(NamedTuple):
    """What the look back over the time before the window found.

    known: the whole earlier time was covered, so no `first` means "never seen before".
    note: why something is not known, for the reader of the page."""
    first: Optional[_Mark]
    last: Optional[_Mark]
    known: bool
    note: Optional[str]


def _earlier(one: Optional[_Mark], other: Optional[_Mark]) -> Optional[_Mark]:
    """The earlier of two marks; of two at the same instant, the exact one."""
    if one is None or other is None:
        return one if other is None else other
    if other.epoch < one.epoch or (other.epoch == one.epoch and other.precision == "exact"):
        return other
    return one


def _later(one: Optional[_Mark], other: Optional[_Mark]) -> Optional[_Mark]:
    if one is None or other is None:
        return one if other is None else other
    if other.epoch > one.epoch or (other.epoch == one.epoch and other.precision == "exact"):
        return other
    return one


def _seen_marks(rows: Sequence[Dict[str, Any]], span: int, events: Sequence[Dict[str, Any]],
                complete: bool) -> Tuple[Dict[str, _Mark], Dict[str, _Mark]]:
    """`(first seen, last seen)` per source type, from the counts per bucket and from
    the newest events.

    The counts say which hour or day a source was first and last active in. The events
    are the newest of the window, so the newest event of a source among them is that
    source's last event, exactly; and when they are all the events of the window
    (`complete`), the oldest one of a source is its first."""
    firsts = {}  # type: Dict[str, _Mark]
    lasts = {}  # type: Dict[str, _Mark]
    precision = _SPAN_NAMES.get(span, "day")
    for row in rows:
        when = _epoch(row.get("_time"))
        if when is None or not int(row.get("events") or 0):
            continue
        start = int(when // span) * span
        mark = _Mark(float(start), _iso(start), precision)
        name = str(row.get("_type"))
        if name not in firsts or mark.epoch < firsts[name].epoch:
            firsts[name] = mark
        if name not in lasts or mark.epoch > lasts[name].epoch:
            lasts[name] = mark
    oldest = {}  # type: Dict[str, _Mark]
    newest = {}  # type: Dict[str, _Mark]
    for event in events:
        stamp = event.get("_time")
        when = _epoch(stamp)
        if when is None:
            continue
        mark = _Mark(when, stamp, "exact")
        name = str(event.get("_type"))
        if name not in newest or when > newest[name].epoch:
            newest[name] = mark
        if name not in oldest or when < oldest[name].epoch:
            oldest[name] = mark
    lasts.update(newest)
    if complete:
        firsts.update(oldest)
    return firsts, lasts


def _instant_mark(value: Any, low: float, high: float) -> Optional[_Mark]:
    """An exact mark from what an aggregation of `_time` returned (RFC 3339 text, or
    epoch seconds, milliseconds, microseconds or nanoseconds), or None when it is not a
    time inside `[low, high)`."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        try:
            moment = from_epoch(value)
        except (TimeError, ValueError, OverflowError):
            return None
        when, stamp = moment.timestamp(), to_rfc3339(moment)
    else:
        found = _epoch(value)
        if found is None:
            return None
        when, stamp = found, value
    return _Mark(when, stamp, "exact") if low <= when < high else None


def _answered_by_engine(result: Any) -> bool:
    """True when an aggregation covers every matching event: the engine computed it and
    no read was cut short."""
    meta = result.meta
    return bool(meta.get("pushdown")) and not meta.get("partial") \
        and not meta.get("approximate")


def _lower_bound(result: Any) -> Optional[str]:
    """Why a count from this result is less than the whole, or None when it is whole."""
    meta = result.meta
    if meta.get("partial"):
        return ("Counted from the newest %s events read: the read stopped at the scan "
                "limit, so the real number is higher."
                % format(int(meta.get("scanned") or 0), ","))
    if meta.get("approximate"):
        return ("The engine counted its largest groups only, so the real number may be "
                "higher.")
    return None


def _total(result: Any) -> Optional[int]:
    """How many events an event query matched in all, or None when they were not
    counted. With more events left unread, `matched` is the total only when the engine
    counted them itself; otherwise it is the number read so far."""
    meta = result.meta
    matched = meta.get("matched")
    if isinstance(matched, bool) or not isinstance(matched, int) or matched < 0:
        return None
    if not meta.get("more") and not meta.get("partial"):
        return matched
    if meta.get("exact") and not meta.get("partial") and matched > len(result.events or []):
        return matched
    return None


class _Seen(object):
    """A stored alert with the body one caller may see, where a record is expected."""

    __slots__ = ("id", "body", "created_at")

    def __init__(self, record: Any, body: Dict[str, Any]):
        self.id = record.id
        self.body = body
        self.created_at = getattr(record, "created_at", None)


def _seen_body(record: Any, view: Any) -> Optional[Dict[str, Any]]:
    """The body of a stored alert as the caller may see it (`view` is their
    `trailgrep.server.visibility.Visibility`, or None for no limit); None when the alert is
    outside their data scope."""
    body = record.body if isinstance(getattr(record, "body", None), dict) else {}
    if view is None or getattr(view, "unrestricted", False):
        return body
    return view.alert(dict(body, id=record.id))


def _iso(epoch: float) -> str:
    return timestamp(epoch)[:19] + "Z"


def _matches(value: str, needle: str, tokens: Sequence[str]) -> bool:
    """True when a value answers the search text: its words hold the words of the text
    one after the other, the last one as the beginning of a word. `198.51` finds
    `198.51.100.7`, `ali` finds `alice`, `smith@example` finds `alice.smith@example.com`;
    `lic` does not find `alice`. Text with no letter or digit in it is looked for as it
    is written."""
    if not needle:
        return True
    if not tokens:
        return needle in value.lower()
    have = tokenize(value)
    size = len(tokens)
    for offset in range(len(have) - size + 1):
        if have[offset:offset + size - 1] == list(tokens[:-1]) \
                and have[offset + size - 1].startswith(tokens[-1]):
            return True
    return False


def _activity(rows: Sequence[Dict[str, Any]], first: int, last: int,
              span: int) -> List[Dict[str, Any]]:
    """Counts per bucket of `span` seconds, oldest first, with the quiet buckets filled in
    so a chart can draw them: every bucket of the window, or for a very long window those
    between the first and the last active one."""
    counts = {}  # type: Dict[int, Dict[str, int]]
    for row in rows:
        when = _epoch(row.get("_time"))
        if when is None:
            continue
        per_source = counts.setdefault(int(when // span) * span, {})
        source = str(row.get("_type"))
        per_source[source] = per_source.get(source, 0) + int(row.get("events") or 0)
    bucket, stop = (first // span) * span, last
    if (stop - bucket) // span > MAX_ACTIVITY_BUCKETS:
        if not counts:
            return []
        bucket, stop = min(counts), max(counts) + 1
    out = []
    while bucket < stop:
        per_source = counts.get(bucket, {})
        out.append({"t": _iso(bucket), "events": sum(per_source.values()),
                    "sources": dict(sorted(per_source.items()))})
        bucket += span
    return out


def _related(events: Sequence[Dict[str, Any]], kind: str, own: str) -> List[Dict[str, Any]]:
    """Other entities seen in the same events: the most frequent ten of each kind, listed
    kind by kind in the order of `KINDS`, most frequent first within a kind."""
    counts = {}  # type: Dict[Tuple[str, str], Dict[str, Any]]
    newest = {}  # type: Dict[Tuple[str, str], float]
    for event in events:
        stamp = event.get("_time") if isinstance(event.get("_time"), str) else None
        when = _epoch(stamp)
        for entity in entities_of_event(event):
            if entity.kind == kind and fold(kind, entity.value) == own:
                continue
            key = (entity.kind, entity.value)
            item = counts.setdefault(key, {
                "kind": entity.kind, "value": entity.value, "events": 0,
                "last_seen_at": None, "roles": []})
            item["events"] += 1
            if when is not None and (key not in newest or when > newest[key]):
                newest[key] = when
                item["last_seen_at"] = stamp
            if entity.role not in item["roles"]:
                item["roles"].append(entity.role)
    out = []  # type: List[Dict[str, Any]]
    for name in KINDS:
        ranked = sorted((item for item in counts.values() if item["kind"] == name),
                        key=lambda item: (-item["events"], item["value"]))
        out.extend(ranked[:_TOP_RELATED])
    return out


def _summary(source: Any, action: Any, actor: Optional[str]) -> str:
    """A timeline entry in a few words: `CreateAccessKey by alice`."""
    head = str(action) if action not in (None, "") else "%s event" % (source or "An")
    return "%s by %s" % (head, actor) if actor else head


def _line(event: Dict[str, Any], kind: str, own: str) -> Dict[str, Any]:
    """One timeline entry: time, source, action, outcome and the other entities."""
    when = event.get("_time")
    source = event.get("_type")
    action = _dig(event, "ecs", "event", "action")
    outcome = _dig(event, "ecs", "event", "outcome")
    index = event.get("_index")
    role = None
    actor = None
    others = []
    for entity in entities_of_event(event):
        if actor is None and entity.kind == "user" and entity.role == "actor":
            actor = entity.value
        if entity.kind == kind and fold(kind, entity.value) == own:
            role = role or entity.role
        elif len(others) < _TOP_OTHERS:
            others.append({"kind": entity.kind, "value": entity.value, "role": entity.role})
    parts = [str(part) for part in (when, source, action, outcome) if part not in (None, "")]
    parts.extend("%s=%s" % (other["kind"], other["value"]) for other in others)
    return {"time": when, "source_type": source, "action": action, "outcome": outcome,
            "summary": _summary(source, action, actor), "event_id": event.get("_id"),
            "index": index if isinstance(index, str) else None,
            "role": role, "entities": others, "line": " ".join(parts)}
